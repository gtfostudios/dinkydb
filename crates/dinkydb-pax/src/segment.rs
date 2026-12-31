//! Adaptive cold [`PaxTableSegment`] construction, vectorized/pruned query APIs,
//! `BufferPool` page-chain persistence, and `StorageEngine` hot-to-cold compaction
//! (`#![forbid(unsafe_code)]`).

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use dinkydb_codec::columnar::alp::AlpBlock;
use dinkydb_codec::columnar::fsst::DictFsstBlock;
use dinkydb_codec::columnar::roaring::RoaringBitmap;
use dinkydb_codec::columnar::AdaptiveIntBlock;
use dinkydb_core::{decode_row, IsolationMode, StorageEngine, Value};
use dinkydb_io::{BufferPool, PageKind, PAGE_HEADER_LEN};
use dinkydb_math::{GrafiteFilter, PgmIndex, RadixSpline};

use crate::codec_wire::{decode_segment, encode_segment};
use crate::column::{BytesColumn, ColumnBlock, PaxColumn};
use crate::index::{BrinBlockBound, BrinIndex, ColdRangeIndex};
use crate::{
    decode_i64_ord, encode_i64_ord, ColumnSchema, ColumnType, PaxError, MAX_SEGMENT_BYTES,
    PAX_BLOCK_ROWS,
};

/// Magic prefix at the start of every chained `PageKind::PaxColumnar` page payload.
const CHAIN_MAGIC: &[u8; 4] = b"PAX1";
/// `[magic: 4B][next_page: u64 LE][chunk_len: u32 LE]`.
const CHAIN_HEADER_LEN: usize = 16;

/// Result of a pruned `i64` range query along with block/filter skip counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeFilterResult {
    pub row_ids: Vec<u32>,
    pub blocks_scanned: usize,
    pub blocks_skipped_brin: usize,
    pub skipped_by_grafite: bool,
}

/// Immutable cold PAX columnar segment partitioning rows into 1024-row blocks.
#[derive(Debug, Clone)]
pub struct PaxTableSegment {
    schema: Vec<ColumnSchema>,
    row_count: usize,
    raw_size_bytes: usize,
    columns: Vec<PaxColumn>,
}

impl PaxTableSegment {
    pub(crate) fn from_parts(
        schema: Vec<ColumnSchema>,
        row_count: usize,
        raw_size_bytes: usize,
        columns: Vec<PaxColumn>,
    ) -> Self {
        Self {
            schema,
            row_count,
            raw_size_bytes,
            columns,
        }
    }

    /// Encodes row-oriented [`Value`] slices into an adaptive cold PAX columnar segment.
    pub fn from_rows(schema: Vec<ColumnSchema>, rows: &[Vec<Value>]) -> Result<Self, PaxError> {
        if schema.is_empty() {
            return Err(PaxError::EmptySchema);
        }
        let col_count = schema.len();

        // 1. Validate schema conformance and measure equivalent raw row-serialized bytes.
        let mut raw_size_bytes = 0usize;
        for (ri, row) in rows.iter().enumerate() {
            if row.len() != col_count {
                return Err(PaxError::ColumnCountMismatch {
                    row: ri,
                    expected: col_count,
                    got: row.len(),
                });
            }
            for (ci, val) in row.iter().enumerate() {
                let col = &schema[ci];
                if !matches_type(val, col.col_type) {
                    return Err(PaxError::TypeMismatch {
                        column: col.name.clone(),
                        expected: col.col_type,
                        got: value_type_name(val),
                    });
                }
                raw_size_bytes += estimate_raw_value_bytes(val);
            }
        }

        // 2. Transpose and adaptively compress each column across 1024-row blocks.
        let mut columns = Vec::with_capacity(col_count);
        for (ci, col_schema) in schema.iter().enumerate() {
            let mut null_mask = RoaringBitmap::new();
            let mut blocks = Vec::with_capacity(rows.len().div_ceil(PAX_BLOCK_ROWS));
            let mut brin_bounds = Vec::with_capacity(rows.len().div_ceil(PAX_BLOCK_ROWS));
            let mut non_null_ord = Vec::new();
            let mut last_fill_u64 = encode_i64_ord(0);
            let mut last_fill_f64 = 0.0f64;

            for (bi, chunk) in rows.chunks(PAX_BLOCK_ROWS).enumerate() {
                let base_row = bi * PAX_BLOCK_ROWS;
                match col_schema.col_type {
                    ColumnType::Int | ColumnType::Timestamp => {
                        let mut vals = Vec::with_capacity(chunk.len());
                        let mut bmin: Option<i64> = None;
                        let mut bmax: Option<i64> = None;
                        for (li, row) in chunk.iter().enumerate() {
                            match &row[ci] {
                                Value::Int(v) | Value::Timestamp(v) => {
                                    let ord = encode_i64_ord(*v);
                                    vals.push(ord);
                                    non_null_ord.push(ord);
                                    last_fill_u64 = ord;
                                    bmin = Some(bmin.map_or(*v, |m| m.min(*v)));
                                    bmax = Some(bmax.map_or(*v, |m| m.max(*v)));
                                }
                                Value::Null => {
                                    null_mask.insert((base_row + li) as u32);
                                    // Reuse neighbor value so NULLs do not break runs or monotonicity.
                                    vals.push(last_fill_u64);
                                }
                                _ => unreachable!("validated above"),
                            }
                        }
                        blocks.push(ColumnBlock::Int(AdaptiveIntBlock::encode(&vals)));
                        brin_bounds.push(
                            bmin.zip(bmax)
                                .map(|(min_i64, max_i64)| BrinBlockBound { min_i64, max_i64 }),
                        );
                    }
                    ColumnType::Bool => {
                        let mut vals = Vec::with_capacity(chunk.len());
                        let mut last_bool = 0u64;
                        for (li, row) in chunk.iter().enumerate() {
                            match &row[ci] {
                                Value::Bool(b) => {
                                    let v = u64::from(*b);
                                    vals.push(v);
                                    last_bool = v;
                                }
                                Value::Null => {
                                    null_mask.insert((base_row + li) as u32);
                                    vals.push(last_bool);
                                }
                                _ => unreachable!("validated above"),
                            }
                        }
                        blocks.push(ColumnBlock::Int(AdaptiveIntBlock::encode(&vals)));
                    }
                    ColumnType::Float => {
                        let mut vals = Vec::with_capacity(chunk.len());
                        for (li, row) in chunk.iter().enumerate() {
                            match &row[ci] {
                                Value::Float(f) => {
                                    vals.push(*f);
                                    last_fill_f64 = *f;
                                }
                                Value::Null => {
                                    null_mask.insert((base_row + li) as u32);
                                    vals.push(last_fill_f64);
                                }
                                _ => unreachable!("validated above"),
                            }
                        }
                        blocks.push(ColumnBlock::Float(AlpBlock::encode(&vals)));
                    }
                    ColumnType::Text => {
                        let mut refs: Vec<&[u8]> = Vec::with_capacity(chunk.len());
                        for (li, row) in chunk.iter().enumerate() {
                            match &row[ci] {
                                Value::Text(s) => refs.push(s.as_bytes()),
                                Value::Null => {
                                    null_mask.insert((base_row + li) as u32);
                                    refs.push(b"");
                                }
                                _ => unreachable!("validated above"),
                            }
                        }
                        blocks.push(ColumnBlock::Text(DictFsstBlock::encode(&refs)));
                    }
                    ColumnType::Blob | ColumnType::Uuid | ColumnType::Ip | ColumnType::Decimal => {
                        let mut owned: Vec<&[u8]> = Vec::with_capacity(chunk.len());
                        let mut ip_scratch: Vec<[u8; 16]> = Vec::new();
                        let mut ip_kinds: Vec<(usize, u8)> = Vec::new();
                        let mut dec_scratch: Vec<[u8; 17]> = Vec::new();
                        let mut dec_rows: Vec<usize> = Vec::new();
                        for (li, row) in chunk.iter().enumerate() {
                            match &row[ci] {
                                Value::Blob(b) => owned.push(b.as_slice()),
                                Value::Uuid(u) => owned.push(u.as_slice()),
                                Value::Ip(IpAddr::V4(v4)) => {
                                    let mut buf = [0u8; 16];
                                    buf[..4].copy_from_slice(&v4.octets());
                                    ip_kinds.push((li, 4));
                                    ip_scratch.push(buf);
                                    owned.push(b"");
                                }
                                Value::Ip(IpAddr::V6(v6)) => {
                                    ip_kinds.push((li, 16));
                                    ip_scratch.push(v6.octets());
                                    owned.push(b"");
                                }
                                Value::Decimal(m, s) => {
                                    let mut buf = [0u8; 17];
                                    buf[0] = *s;
                                    buf[1..17].copy_from_slice(&m.to_le_bytes());
                                    dec_rows.push(li);
                                    dec_scratch.push(buf);
                                    owned.push(b"");
                                }
                                Value::Null => {
                                    null_mask.insert((base_row + li) as u32);
                                    owned.push(b"");
                                }
                                _ => unreachable!("validated above"),
                            }
                        }
                        if col_schema.col_type == ColumnType::Ip {
                            for ((li, len), buf) in ip_kinds.iter().zip(ip_scratch.iter()) {
                                owned[*li] = &buf[..usize::from(*len)];
                            }
                        } else if col_schema.col_type == ColumnType::Decimal {
                            for (li, buf) in dec_rows.iter().zip(dec_scratch.iter()) {
                                owned[*li] = &buf[..];
                            }
                        }
                        blocks.push(ColumnBlock::Bytes(BytesColumn::encode(&owned)));
                    }
                }
            }

            // 3. Optimize NULL bitmap and construct cold BRIN/Grafite/PGM/RadixSpline indexes.
            null_mask.run_optimize();
            let (brin, cold_index) = if col_schema.col_type.is_i64_like() {
                let brin = BrinIndex::from_block_bounds(brin_bounds);
                let cold = ColdRangeIndex::build(&non_null_ord, !null_mask.is_empty());
                (Some(brin), Some(cold))
            } else {
                (None, None)
            };

            columns.push(PaxColumn {
                col_type: col_schema.col_type,
                blocks,
                null_mask,
                brin,
                cold_index,
            });
        }

        Ok(Self {
            schema,
            row_count: rows.len(),
            raw_size_bytes,
            columns,
        })
    }

    #[inline]
    pub fn schema(&self) -> &[ColumnSchema] {
        &self.schema
    }

    #[inline]
    pub fn row_count(&self) -> usize {
        self.row_count
    }

    #[inline]
    pub fn block_count(&self) -> usize {
        self.row_count.div_ceil(PAX_BLOCK_ROWS)
    }

    #[inline]
    pub fn raw_size_bytes(&self) -> usize {
        self.raw_size_bytes
    }

    /// Total encoded footprint across all columns, NULL masks, BRIN maps, and cold indexes.
    pub fn encoded_size_bytes(&self) -> usize {
        self.columns.iter().map(PaxColumn::encoded_size_bytes).sum()
    }

    /// Encoded data-only footprint excluding optional cold indexes and zone maps.
    pub fn encoded_data_bytes(&self) -> usize {
        self.columns.iter().map(PaxColumn::data_size_bytes).sum()
    }

    /// Raw bytes divided by encoded bytes (`raw / encoded`).
    pub fn compression_ratio(&self) -> f64 {
        let enc = self.encoded_size_bytes();
        if enc == 0 {
            1.0
        } else {
            self.raw_size_bytes as f64 / enc as f64
        }
    }

    pub fn columns(&self) -> &[PaxColumn] {
        &self.columns
    }

    /// Serializes this segment into its deterministic binary wire format (`PAXS`).
    pub fn to_bytes(&self) -> Vec<u8> {
        encode_segment(self)
    }

    /// Decodes a [`PaxTableSegment`] from bytes produced by [`Self::to_bytes`], rebuilding cold indexes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PaxError> {
        decode_segment(bytes)
    }

    pub fn brin_index(&self, col_idx: usize) -> Option<&BrinIndex> {
        self.columns.get(col_idx)?.brin.as_ref()
    }

    pub fn grafite_filter(&self, col_idx: usize) -> Option<&GrafiteFilter> {
        self.columns
            .get(col_idx)?
            .cold_index
            .as_ref()?
            .grafite
            .as_ref()
    }

    pub fn pgm_index(&self, col_idx: usize) -> Option<&PgmIndex> {
        self.columns.get(col_idx)?.cold_index.as_ref()?.pgm.as_ref()
    }

    pub fn radix_spline(&self, col_idx: usize) -> Option<&RadixSpline> {
        self.columns
            .get(col_idx)?
            .cold_index
            .as_ref()?
            .radix_spline
            .as_ref()
    }

    pub fn null_bitmap(&self, col_idx: usize) -> Option<&RoaringBitmap> {
        Some(&self.columns.get(col_idx)?.null_mask)
    }

    pub fn is_sorted_column(&self, col_idx: usize) -> bool {
        self.columns
            .get(col_idx)
            .and_then(|c| c.cold_index.as_ref())
            .is_some_and(|ci| ci.sorted_dense)
    }

    /// Decodes an `Int` or `Timestamp` column into `Option<i64>` per row.
    pub fn scan_column_i64(&self, col_idx: usize) -> Result<Vec<Option<i64>>, PaxError> {
        let col = self.column_checked(col_idx)?;
        if !col.col_type.is_i64_like() {
            return Err(PaxError::TypeMismatch {
                column: self.schema[col_idx].name.clone(),
                expected: ColumnType::Int,
                got: col_type_name(col.col_type),
            });
        }
        let mut out = Vec::with_capacity(self.row_count);
        for (bi, blk) in col.blocks.iter().enumerate() {
            let base = bi * PAX_BLOCK_ROWS;
            if let ColumnBlock::Int(ib) = blk {
                for (li, u) in ib.decode_all().into_iter().enumerate() {
                    let row_id = (base + li) as u32;
                    if col.null_mask.contains(row_id) {
                        out.push(None);
                    } else {
                        out.push(Some(decode_i64_ord(u)));
                    }
                }
            }
        }
        Ok(out)
    }

    /// Evaluates inclusive range predicate `lo <= col <= hi` using Grafite + BRIN block skipping.
    pub fn filter_range_i64(&self, col_idx: usize, lo: i64, hi: i64) -> Result<Vec<u32>, PaxError> {
        Ok(self.filter_range_i64_with_stats(col_idx, lo, hi)?.row_ids)
    }

    /// Same as [`Self::filter_range_i64`] but reports BRIN block skips and Grafite short-circuits.
    pub fn filter_range_i64_with_stats(
        &self,
        col_idx: usize,
        lo: i64,
        hi: i64,
    ) -> Result<RangeFilterResult, PaxError> {
        let col = self.column_checked(col_idx)?;
        if !col.col_type.is_i64_like() {
            return Err(PaxError::TypeMismatch {
                column: self.schema[col_idx].name.clone(),
                expected: ColumnType::Int,
                got: col_type_name(col.col_type),
            });
        }
        let total_blocks = col.blocks.len();
        if lo > hi || total_blocks == 0 {
            return Ok(RangeFilterResult {
                row_ids: Vec::new(),
                blocks_scanned: 0,
                blocks_skipped_brin: total_blocks,
                skipped_by_grafite: false,
            });
        }

        // 1. Segment-level Grafite range filter short-circuit.
        if let Some(ref cold) = col.cold_index {
            if !cold.may_contain_range_i64(lo, hi) {
                return Ok(RangeFilterResult {
                    row_ids: Vec::new(),
                    blocks_scanned: 0,
                    blocks_skipped_brin: total_blocks,
                    skipped_by_grafite: true,
                });
            }
        }

        let lo_ord = encode_i64_ord(lo);
        let hi_ord = encode_i64_ord(hi);
        let mut row_ids = Vec::new();
        let mut blocks_scanned = 0usize;
        let mut blocks_skipped_brin = 0usize;

        // 2. Per-block BRIN pruning before touching compressed payloads.
        for (bi, blk) in col.blocks.iter().enumerate() {
            if let Some(ref brin) = col.brin {
                if !brin.may_overlap_block(bi, lo, hi) {
                    blocks_skipped_brin += 1;
                    continue;
                }
            }
            blocks_scanned += 1;
            let base = (bi * PAX_BLOCK_ROWS) as u32;
            let has_nulls = !col.null_mask.is_empty();
            if let ColumnBlock::Int(ib) = blk {
                for local in ib.filter_range(lo_ord, hi_ord) {
                    let gid = base + local;
                    if !has_nulls || !col.null_mask.contains(gid) {
                        row_ids.push(gid);
                    }
                }
            }
        }

        Ok(RangeFilterResult {
            row_ids,
            blocks_scanned,
            blocks_skipped_brin,
            skipped_by_grafite: false,
        })
    }

    /// Looks up all row IDs equal to `value` on an `Int`/`Timestamp` column, using `PgmIndex`
    /// or `RadixSpline` when the column is dense and sorted (falling back to BRIN + Grafite).
    pub fn lookup_sorted_i64(&self, col_idx: usize, value: i64) -> Result<Vec<u32>, PaxError> {
        let col = self.column_checked(col_idx)?;
        if !col.col_type.is_i64_like() {
            return Err(PaxError::TypeMismatch {
                column: self.schema[col_idx].name.clone(),
                expected: ColumnType::Int,
                got: col_type_name(col.col_type),
            });
        }
        if let Some(ref cold) = col.cold_index {
            if !cold.may_contain_range_i64(value, value) {
                return Ok(Vec::new());
            }
            if cold.sorted_dense {
                if let Some(pred) = cold.predict_range_i64(value) {
                    // O(log eps) lookup directly over compressed blocks via O(1) point reads
                    // (zero full-column decompression!).
                    let target = encode_i64_ord(value);
                    let get_ord = |row: usize| -> Option<u64> {
                        let bi = row / PAX_BLOCK_ROWS;
                        let li = row % PAX_BLOCK_ROWS;
                        match col.blocks.get(bi)? {
                            ColumnBlock::Int(ib) => ib.get(li),
                            _ => None,
                        }
                    };
                    let mut lo = pred.start.min(self.row_count);
                    let mut hi = pred.end.min(self.row_count);
                    let mut found = None;
                    while lo < hi {
                        let mid = lo + (hi - lo) / 2;
                        match get_ord(mid).cmp(&Some(target)) {
                            std::cmp::Ordering::Less => lo = mid + 1,
                            std::cmp::Ordering::Greater => hi = mid,
                            std::cmp::Ordering::Equal => {
                                found = Some(mid);
                                break;
                            }
                        }
                    }
                    let Some(mid) = found else {
                        return Ok(Vec::new());
                    };
                    let mut first = mid;
                    while first > 0 && get_ord(first - 1) == Some(target) {
                        first -= 1;
                    }
                    let mut last = mid + 1;
                    while last < self.row_count && get_ord(last) == Some(target) {
                        last += 1;
                    }
                    return Ok((first as u32..last as u32).collect());
                }
            }
        }
        self.filter_range_i64(col_idx, value, value)
    }

    /// Evaluates SQL `LIKE` (`%`, `_`) directly in the compressed `DICT-FSST` domain.
    pub fn filter_like_text(&self, col_idx: usize, pattern: &str) -> Result<Vec<u32>, PaxError> {
        let col = self.column_checked(col_idx)?;
        if col.col_type != ColumnType::Text {
            return Err(PaxError::TypeMismatch {
                column: self.schema[col_idx].name.clone(),
                expected: ColumnType::Text,
                got: col_type_name(col.col_type),
            });
        }
        let pat = pattern.as_bytes();
        let mut row_ids = Vec::new();
        for (bi, blk) in col.blocks.iter().enumerate() {
            let base = (bi * PAX_BLOCK_ROWS) as u32;
            if let ColumnBlock::Text(dict_blk) = blk {
                for local in dict_blk.filter_like(pat) {
                    let gid = base + local;
                    if !col.null_mask.contains(gid) {
                        row_ids.push(gid);
                    }
                }
            }
        }
        Ok(row_ids)
    }

    /// Materializes full typed rows for the requested `row_ids`, decoding only touched blocks.
    pub fn materialize_rows(&self, row_ids: &[u32]) -> Result<Vec<Vec<Value>>, PaxError> {
        let col_count = self.schema.len();
        let mut out = vec![vec![Value::Null; col_count]; row_ids.len()];
        if row_ids.is_empty() {
            return Ok(out);
        }

        // 1. Validate bounds and bucket requested row IDs by 1024-row block.
        let mut by_block: BTreeMap<usize, Vec<(usize, usize)>> = BTreeMap::new();
        for (out_idx, &rid) in row_ids.iter().enumerate() {
            let ri = rid as usize;
            if ri >= self.row_count {
                return Err(PaxError::RowOutOfBounds {
                    row_id: rid,
                    row_count: self.row_count,
                });
            }
            by_block
                .entry(ri / PAX_BLOCK_ROWS)
                .or_default()
                .push((ri % PAX_BLOCK_ROWS, out_idx));
        }

        // 2. Decode each touched block once per column and scatter into output rows.
        for (&block_idx, slots) in &by_block {
            let base = (block_idx * PAX_BLOCK_ROWS) as u32;
            for (ci, col) in self.columns.iter().enumerate() {
                match &col.blocks[block_idx] {
                    ColumnBlock::Int(ib) => {
                        let vals = ib.decode_all();
                        for &(local, out_idx) in slots {
                            let gid = base + local as u32;
                            if col.null_mask.contains(gid) {
                                out[out_idx][ci] = Value::Null;
                            } else {
                                out[out_idx][ci] = match col.col_type {
                                    ColumnType::Int => Value::Int(decode_i64_ord(vals[local])),
                                    ColumnType::Timestamp => {
                                        Value::Timestamp(decode_i64_ord(vals[local]))
                                    }
                                    ColumnType::Bool => Value::Bool(vals[local] != 0),
                                    _ => unreachable!("int block matches int/timestamp/bool"),
                                };
                            }
                        }
                    }
                    ColumnBlock::Float(fb) => {
                        let vals = fb.decode_all();
                        for &(local, out_idx) in slots {
                            let gid = base + local as u32;
                            out[out_idx][ci] = if col.null_mask.contains(gid) {
                                Value::Null
                            } else {
                                Value::Float(vals[local])
                            };
                        }
                    }
                    ColumnBlock::Text(tb) => {
                        let vals = tb.decode_all();
                        for &(local, out_idx) in slots {
                            let gid = base + local as u32;
                            if col.null_mask.contains(gid) {
                                out[out_idx][ci] = Value::Null;
                            } else {
                                let s = String::from_utf8(vals[local].clone()).map_err(|_| {
                                    PaxError::InvalidFormat("invalid UTF-8 in text column".into())
                                })?;
                                out[out_idx][ci] = Value::Text(s);
                            }
                        }
                    }
                    ColumnBlock::Bytes(bb) => {
                        let vals = bb.decode_all();
                        for &(local, out_idx) in slots {
                            let gid = base + local as u32;
                            if col.null_mask.contains(gid) {
                                out[out_idx][ci] = Value::Null;
                            } else {
                                out[out_idx][ci] = decode_bytes_value(col.col_type, &vals[local])?;
                            }
                        }
                    }
                }
            }
        }

        Ok(out)
    }

    /// Persists this segment across a linked chain of BLAKE3-authenticated `PageKind::PaxColumnar`
    /// pages inside `pool`, returning the starting `page_id`.
    pub fn write_to_pool(&self, pool: &BufferPool, epoch: u64) -> Result<u64, PaxError> {
        let usable = pool
            .page_size()
            .checked_sub(PAGE_HEADER_LEN + CHAIN_HEADER_LEN)
            .ok_or_else(|| {
                PaxError::InvalidFormat("page size too small for PAX chain header".into())
            })?;
        if usable == 0 {
            return Err(PaxError::InvalidFormat(
                "page size too small for PAX payload".into(),
            ));
        }

        let payload = encode_segment(self);
        if payload.len() > MAX_SEGMENT_BYTES {
            return Err(PaxError::InvalidFormat(format!(
                "PAX segment ({} bytes) exceeds maximum byte limit ({MAX_SEGMENT_BYTES})",
                payload.len()
            )));
        }
        let chunks: Vec<&[u8]> = payload.chunks(usable).collect();
        let page_ids: Vec<u64> = (0..chunks.len()).map(|_| pool.alloc_page_id()).collect();

        for (i, (&pid, &chunk)) in page_ids.iter().zip(chunks.iter()).enumerate() {
            let next_pid = page_ids.get(i + 1).copied().unwrap_or(0);
            let mut page_buf = Vec::with_capacity(CHAIN_HEADER_LEN + chunk.len());
            page_buf.extend_from_slice(CHAIN_MAGIC);
            page_buf.extend_from_slice(&next_pid.to_le_bytes());
            page_buf.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            page_buf.extend_from_slice(chunk);
            pool.put_page(pid, epoch, PageKind::PaxColumnar, page_buf)?;
        }

        Ok(page_ids[0])
    }

    /// Loads and verifies a chained `PageKind::PaxColumnar` segment from `pool`, rebuilding cold indexes.
    pub fn read_from_pool(pool: &BufferPool, start_page: u64) -> Result<Self, PaxError> {
        let mut assembled = Vec::new();
        let mut visited = HashSet::new();
        let mut current = start_page;

        loop {
            if current == 0 || !visited.insert(current) {
                return Err(PaxError::InvalidFormat(
                    "invalid or cyclic PAX page chain".into(),
                ));
            }
            let pd = pool.fetch_page_unpinned(current)?;
            if pd.kind != PageKind::PaxColumnar {
                return Err(PaxError::InvalidFormat(format!(
                    "page {current} has kind {:?}, expected PaxColumnar",
                    pd.kind
                )));
            }
            let raw = pd.payload.as_slice();
            if raw.len() < CHAIN_HEADER_LEN || &raw[0..4] != CHAIN_MAGIC {
                return Err(PaxError::InvalidFormat(format!(
                    "page {current} has invalid PAX chain header"
                )));
            }
            let next_pid = u64::from_le_bytes(raw[4..12].try_into().unwrap());
            let chunk_len = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
            if CHAIN_HEADER_LEN + chunk_len > raw.len() {
                return Err(PaxError::InvalidFormat(format!(
                    "page {current} truncated PAX chunk"
                )));
            }
            if assembled.len().saturating_add(chunk_len) > MAX_SEGMENT_BYTES {
                return Err(PaxError::InvalidFormat(
                    "PAX segment exceeds maximum byte limit".into(),
                ));
            }
            assembled.extend_from_slice(&raw[CHAIN_HEADER_LEN..CHAIN_HEADER_LEN + chunk_len]);
            if next_pid == 0 {
                break;
            }
            current = next_pid;
        }

        decode_segment(&assembled)
    }

    fn column_checked(&self, col_idx: usize) -> Result<&PaxColumn, PaxError> {
        self.columns
            .get(col_idx)
            .ok_or(PaxError::ColumnOutOfBounds {
                col_idx,
                col_count: self.schema.len(),
            })
    }
}

/// Scans a hot MVCC table at a consistent snapshot and compacts its rows into a cold [`PaxTableSegment`].
pub fn compact_table_to_pax(
    engine: &Arc<StorageEngine>,
    table: &str,
    schema: Vec<ColumnSchema>,
) -> Result<PaxTableSegment, PaxError> {
    let mut tx = engine.begin(IsolationMode::Si);
    let kvs = tx.scan_all(table)?;
    tx.rollback();

    let mut rows = Vec::with_capacity(kvs.len());
    for (_key, val_bytes) in kvs {
        rows.push(decode_row(&val_bytes)?);
    }
    PaxTableSegment::from_rows(schema, &rows)
}

#[inline]
fn matches_type(val: &Value, expected: ColumnType) -> bool {
    matches!(
        (val, expected),
        (Value::Null, _)
            | (Value::Int(_), ColumnType::Int)
            | (Value::Float(_), ColumnType::Float)
            | (Value::Bool(_), ColumnType::Bool)
            | (Value::Text(_), ColumnType::Text)
            | (Value::Blob(_), ColumnType::Blob)
            | (Value::Timestamp(_), ColumnType::Timestamp)
            | (Value::Uuid(_), ColumnType::Uuid)
            | (Value::Ip(_), ColumnType::Ip)
            | (Value::Decimal(_, _), ColumnType::Decimal)
    )
}

const fn value_type_name(val: &Value) -> &'static str {
    match val {
        Value::Null => "Null",
        Value::Bool(_) => "Bool",
        Value::Int(_) => "Int",
        Value::Float(_) => "Float",
        Value::Decimal(_, _) => "Decimal",
        Value::Text(_) => "Text",
        Value::Blob(_) => "Blob",
        Value::Timestamp(_) => "Timestamp",
        Value::Uuid(_) => "Uuid",
        Value::Ip(_) => "Ip",
    }
}

const fn col_type_name(t: ColumnType) -> &'static str {
    match t {
        ColumnType::Int => "Int",
        ColumnType::Float => "Float",
        ColumnType::Bool => "Bool",
        ColumnType::Text => "Text",
        ColumnType::Blob => "Blob",
        ColumnType::Timestamp => "Timestamp",
        ColumnType::Uuid => "Uuid",
        ColumnType::Ip => "Ip",
        ColumnType::Decimal => "Decimal",
    }
}

fn estimate_raw_value_bytes(val: &Value) -> usize {
    match val {
        Value::Null => 1,
        Value::Bool(_) => 2,
        Value::Int(_) | Value::Float(_) | Value::Timestamp(_) => 9,
        Value::Decimal(_, _) => 18,
        Value::Text(s) => 5 + s.len(),
        Value::Blob(b) => 5 + b.len(),
        Value::Uuid(_) => 17,
        Value::Ip(IpAddr::V4(_)) => 5,
        Value::Ip(IpAddr::V6(_)) => 17,
    }
}

fn decode_bytes_value(col_type: ColumnType, bytes: &[u8]) -> Result<Value, PaxError> {
    match col_type {
        ColumnType::Blob => Ok(Value::Blob(bytes.to_vec())),
        ColumnType::Uuid => {
            let arr: [u8; 16] = bytes.try_into().map_err(|_| {
                PaxError::InvalidFormat("uuid column value must be 16 bytes".into())
            })?;
            Ok(Value::Uuid(arr))
        }
        ColumnType::Ip => match bytes.len() {
            4 => {
                let o: [u8; 4] = bytes.try_into().unwrap();
                Ok(Value::Ip(IpAddr::V4(Ipv4Addr::from(o))))
            }
            16 => {
                let o: [u8; 16] = bytes.try_into().unwrap();
                Ok(Value::Ip(IpAddr::V6(Ipv6Addr::from(o))))
            }
            n => Err(PaxError::InvalidFormat(format!(
                "invalid encoded IP byte length {n}"
            ))),
        },
        ColumnType::Decimal => {
            if bytes.len() != 17 {
                return Err(PaxError::InvalidFormat(format!(
                    "invalid encoded decimal byte length {}",
                    bytes.len()
                )));
            }
            let scale = bytes[0];
            let mantissa = i128::from_le_bytes(bytes[1..17].try_into().unwrap());
            Ok(Value::Decimal(mantissa, scale))
        }
        _ => unreachable!("bytes column matches blob/uuid/ip/decimal"),
    }
}
