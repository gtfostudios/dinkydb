//! Deterministic binary wire codec for persisting `PaxTableSegment` payloads inside
//! chained `PageKind::PaxColumnar` pages in `dinkydb_io::BufferPool` (`#![forbid(unsafe_code)]`).

use dinkydb_codec::columnar::alp::AlpBlock;
use dinkydb_codec::columnar::fastlanes::{unpack_u64_fastlanes, DeltaBlock, ForBlock, RleBlock};
use dinkydb_codec::columnar::fsst::DictFsstBlock;
use dinkydb_codec::columnar::leco::LeCoBlock;
use dinkydb_codec::columnar::roaring::RoaringBitmap;
use dinkydb_codec::columnar::AdaptiveIntBlock;

use crate::column::{BytesColumn, ColumnBlock, PaxColumn};
use crate::index::{BrinBlockBound, BrinIndex, ColdRangeIndex};
use crate::segment::PaxTableSegment;
use crate::{ColumnSchema, ColumnType, PaxError, MAX_SEGMENT_BYTES, PAX_BLOCK_ROWS};

const SEG_MAGIC: &[u8; 4] = b"PAXS";
const SEG_VERSION_V1: u8 = 1;
const SEG_VERSION: u8 = 2;

// Int block wire tags (v2 persists LeCo directly without OLS refitting; v1 tag 4 remains decodable).
const INT_TAG_FOR: u8 = 1;
const INT_TAG_DELTA: u8 = 2;
const INT_TAG_RLE: u8 = 3;
const INT_TAG_LECO_REENCODE: u8 = 4;
const INT_TAG_LECO_WIRE: u8 = 5;

const ALP_TAG_DECIMAL: u8 = 1;
const ALP_TAG_RD: u8 = 2;

const BYTES_TAG_RAW: u8 = 1;
const BYTES_TAG_DICT: u8 = 2;
const BYTES_TAG_DICT_WIRE: u8 = 3;

#[inline]
const fn zigzag_decode_u64(u: u64) -> i64 {
    ((u >> 1) as i64) ^ (-((u & 1) as i64))
}

/// Encodes a complete [`PaxTableSegment`] into a compact binary buffer.
pub(crate) fn encode_segment(seg: &PaxTableSegment) -> Vec<u8> {
    let mut out = Vec::with_capacity(seg.encoded_size_bytes() + 128);
    // 1. Header: magic + version + row_count + col_count.
    out.extend_from_slice(SEG_MAGIC);
    out.push(SEG_VERSION);
    out.extend_from_slice(&(seg.row_count() as u64).to_le_bytes());
    out.extend_from_slice(&(seg.schema().len() as u32).to_le_bytes());
    out.extend_from_slice(&(seg.raw_size_bytes() as u64).to_le_bytes());

    // 2. Column schema definitions.
    for col_schema in seg.schema() {
        let name_bytes = col_schema.name.as_bytes();
        out.extend_from_slice(&(name_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.push(col_schema.col_type as u8);
    }

    // 3. Per-column NULL bitmap + blocks + BRIN metadata flag.
    for col in seg.columns() {
        let null_bytes = col.null_mask.to_bytes();
        out.extend_from_slice(&(null_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&null_bytes);

        out.extend_from_slice(&(col.blocks.len() as u32).to_le_bytes());
        for blk in &col.blocks {
            match blk {
                ColumnBlock::Int(ib) => encode_int_block(ib, &mut out),
                ColumnBlock::Float(fb) => encode_alp_block(fb, &mut out),
                ColumnBlock::Text(tb) => tb.encode_wire(&mut out),
                ColumnBlock::Bytes(bb) => encode_bytes_column(bb, &mut out),
            }
        }

        // Persist BRIN bounds directly so cold pruning works immediately without scanning.
        match &col.brin {
            Some(brin) => {
                out.push(1);
                out.extend_from_slice(&(brin.blocks.len() as u32).to_le_bytes());
                for b in &brin.blocks {
                    match b {
                        Some(bound) => {
                            out.push(1);
                            out.extend_from_slice(&bound.min_i64.to_le_bytes());
                            out.extend_from_slice(&bound.max_i64.to_le_bytes());
                        }
                        None => out.push(0),
                    }
                }
            }
            None => out.push(0),
        }
    }

    out
}

/// Decodes a [`PaxTableSegment`] produced by [`encode_segment`] and rebuilds cold indexes.
pub(crate) fn decode_segment(bytes: &[u8]) -> Result<PaxTableSegment, PaxError> {
    if bytes.len() > MAX_SEGMENT_BYTES {
        return Err(PaxError::InvalidFormat(
            "segment exceeds maximum byte limit".into(),
        ));
    }
    let mut r = Reader::new(bytes);

    // 1. Validate header.
    let magic = r.read_bytes(4)?;
    if magic != SEG_MAGIC {
        return Err(PaxError::InvalidFormat("bad PAX segment magic".into()));
    }
    let version = r.read_u8()?;
    if version != SEG_VERSION_V1 && version != SEG_VERSION {
        return Err(PaxError::InvalidFormat(format!(
            "unsupported PAX segment version {version}"
        )));
    }
    let row_count = usize::try_from(r.read_u64()?)
        .map_err(|_| PaxError::InvalidFormat("row_count overflow".into()))?;
    let col_count = r.read_u32()? as usize;
    let raw_size_bytes = usize::try_from(r.read_u64()?)
        .map_err(|_| PaxError::InvalidFormat("raw_size_bytes overflow".into()))?;
    if col_count == 0 {
        return Err(PaxError::EmptySchema);
    }

    // 2. Decode schema.
    let mut schema = Vec::with_capacity(col_count.min(4096));
    for _ in 0..col_count {
        let name_len = r.read_u32()? as usize;
        let name_bytes = r.read_bytes(name_len)?;
        let name = String::from_utf8(name_bytes.to_vec())
            .map_err(|_| PaxError::InvalidFormat("invalid UTF-8 column name".into()))?;
        let type_tag = r.read_u8()?;
        let col_type = ColumnType::from_u8(type_tag).ok_or_else(|| {
            PaxError::InvalidFormat(format!("unknown column type tag {type_tag}"))
        })?;
        schema.push(ColumnSchema { name, col_type });
    }

    // 3. Decode columns and rebuild cold indexes for Int/Timestamp columns.
    let mut columns = Vec::with_capacity(col_count.min(4096));
    for col_schema in &schema {
        let null_len = r.read_u32()? as usize;
        let null_bytes = r.read_bytes(null_len)?;
        let null_mask = RoaringBitmap::from_bytes(null_bytes)?;

        let block_count = r.read_u32()? as usize;
        let mut blocks = Vec::with_capacity(block_count.min(65536));
        for _ in 0..block_count {
            let blk = match col_schema.col_type {
                ColumnType::Int | ColumnType::Timestamp | ColumnType::Bool => {
                    ColumnBlock::Int(decode_int_block(&mut r)?)
                }
                ColumnType::Float => ColumnBlock::Float(decode_alp_block(&mut r)?),
                ColumnType::Text => {
                    let tb = if version == SEG_VERSION {
                        DictFsstBlock::decode_wire(r.bytes, &mut r.pos).ok_or_else(|| {
                            PaxError::InvalidFormat("truncated DictFsst wire block".into())
                        })?
                    } else {
                        decode_dict_fsst_block(&mut r)?
                    };
                    ColumnBlock::Text(tb)
                }
                ColumnType::Blob | ColumnType::Uuid | ColumnType::Ip | ColumnType::Decimal => {
                    ColumnBlock::Bytes(decode_bytes_column(&mut r)?)
                }
            };
            blocks.push(blk);
        }

        let has_brin = r.read_u8()?;
        let brin = if has_brin != 0 {
            let b_len = r.read_u32()? as usize;
            let mut bounds = Vec::with_capacity(b_len.min(65536));
            for _ in 0..b_len {
                let present = r.read_u8()?;
                if present != 0 {
                    let min_i64 = r.read_i64()?;
                    let max_i64 = r.read_i64()?;
                    bounds.push(Some(BrinBlockBound { min_i64, max_i64 }));
                } else {
                    bounds.push(None);
                }
            }
            Some(BrinIndex::from_block_bounds(bounds))
        } else {
            None
        };

        // Rebuild Grafite + PGM/RadixSpline cold indexes from decoded non-null keys.
        let cold_index = if col_schema.col_type.is_i64_like() {
            let mut non_null_ord = Vec::with_capacity(row_count);
            for (bi, blk) in blocks.iter().enumerate() {
                if let ColumnBlock::Int(ib) = blk {
                    let base = bi * PAX_BLOCK_ROWS;
                    for (li, val) in ib.decode_all().into_iter().enumerate() {
                        if !null_mask.contains((base + li) as u32) {
                            non_null_ord.push(val);
                        }
                    }
                }
            }
            Some(ColdRangeIndex::build(&non_null_ord, !null_mask.is_empty()))
        } else {
            None
        };

        columns.push(PaxColumn {
            col_type: col_schema.col_type,
            blocks,
            null_mask,
            brin,
            cold_index,
        });
    }

    if !r.is_eof() {
        return Err(PaxError::InvalidFormat(
            "trailing bytes in PAX segment".into(),
        ));
    }

    Ok(PaxTableSegment::from_parts(
        schema,
        row_count,
        raw_size_bytes,
        columns,
    ))
}

fn encode_u64_vec(vals: &[u64], out: &mut Vec<u8>) {
    out.extend_from_slice(&(vals.len() as u32).to_le_bytes());
    for &v in vals {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn decode_u64_vec(r: &mut Reader<'_>) -> Result<Vec<u64>, PaxError> {
    let n = r.read_u32()? as usize;
    let byte_len = n
        .checked_mul(8)
        .ok_or_else(|| PaxError::InvalidFormat("u64 vec length overflow".into()))?;
    let bytes = r.read_bytes(byte_len)?;
    let mut out = Vec::with_capacity(n.min(1 << 20));
    for chunk in bytes.as_chunks::<8>().0 {
        out.push(u64::from_le_bytes(*chunk));
    }
    Ok(out)
}

fn encode_int_block(blk: &AdaptiveIntBlock, out: &mut Vec<u8>) {
    match blk {
        AdaptiveIntBlock::FastLanesFor(f) => {
            out.push(INT_TAG_FOR);
            out.extend_from_slice(&(f.len as u32).to_le_bytes());
            out.extend_from_slice(&f.min_val.to_le_bytes());
            out.extend_from_slice(&f.max_val.to_le_bytes());
            out.push(f.bit_width);
            encode_u64_vec(&f.packed, out);
        }
        AdaptiveIntBlock::FastLanesDelta(d) => {
            out.push(INT_TAG_DELTA);
            out.extend_from_slice(&(d.len as u32).to_le_bytes());
            out.extend_from_slice(&d.first_val.to_le_bytes());
            out.extend_from_slice(&d.min_delta.to_le_bytes());
            out.push(d.bit_width);
            encode_u64_vec(&d.packed_deltas, out);
        }
        AdaptiveIntBlock::Rle(r) => {
            out.push(INT_TAG_RLE);
            out.extend_from_slice(&(r.len as u32).to_le_bytes());
            encode_u64_vec(&r.values, out);
            out.extend_from_slice(&(r.run_lengths.len() as u32).to_le_bytes());
            for &rl in &r.run_lengths {
                out.extend_from_slice(&rl.to_le_bytes());
            }
        }
        AdaptiveIntBlock::LeCo(l) => {
            out.push(INT_TAG_LECO_WIRE);
            l.encode_wire(out);
        }
    }
}

fn decode_int_block(r: &mut Reader<'_>) -> Result<AdaptiveIntBlock, PaxError> {
    let tag = r.read_u8()?;
    match tag {
        INT_TAG_FOR => {
            let len = r.read_u32()? as usize;
            let min_val = r.read_u64()?;
            let max_val = r.read_u64()?;
            let bit_width = r.read_u8()?;
            let packed = decode_u64_vec(r)?;
            Ok(AdaptiveIntBlock::FastLanesFor(ForBlock {
                len,
                min_val,
                max_val,
                bit_width,
                packed,
            }))
        }
        INT_TAG_DELTA => {
            let len = r.read_u32()? as usize;
            let first_val = r.read_u64()?;
            let min_delta = r.read_u64()?;
            let bit_width = r.read_u8()?;
            let packed_deltas = decode_u64_vec(r)?;
            Ok(AdaptiveIntBlock::FastLanesDelta(DeltaBlock {
                len,
                first_val,
                min_delta,
                bit_width,
                packed_deltas,
            }))
        }
        INT_TAG_RLE => {
            let len = r.read_u32()? as usize;
            let values = decode_u64_vec(r)?;
            let rl_len = r.read_u32()? as usize;
            let bytes = r.read_bytes(
                rl_len
                    .checked_mul(4)
                    .ok_or_else(|| PaxError::InvalidFormat("rle len overflow".into()))?,
            )?;
            let mut run_lengths = Vec::with_capacity(rl_len.min(1 << 20));
            for chunk in bytes.as_chunks::<4>().0 {
                run_lengths.push(u32::from_le_bytes(*chunk));
            }
            Ok(AdaptiveIntBlock::Rle(RleBlock {
                len,
                values,
                run_lengths,
            }))
        }
        INT_TAG_LECO_REENCODE => {
            let len = r.read_u32()? as usize;
            if len == 0 {
                return Ok(AdaptiveIntBlock::encode(&[]));
            }
            let first = r.read_u64()?;
            let bw = r.read_u8()?;
            let packed = decode_u64_vec(r)?;
            let deltas = unpack_u64_fastlanes(&packed, len - 1, bw)?;
            let mut vals = Vec::with_capacity(len);
            vals.push(first);
            let mut acc = first;
            for z in deltas {
                acc = acc.wrapping_add_signed(zigzag_decode_u64(z));
                vals.push(acc);
            }
            Ok(AdaptiveIntBlock::encode(&vals))
        }
        INT_TAG_LECO_WIRE => {
            let blk = LeCoBlock::decode_wire(r.bytes, &mut r.pos)
                .ok_or_else(|| PaxError::InvalidFormat("truncated LeCo wire block".into()))?;
            Ok(AdaptiveIntBlock::LeCo(blk))
        }
        _ => Err(PaxError::InvalidFormat(format!(
            "unknown int block tag {tag}"
        ))),
    }
}

fn encode_alp_block(blk: &AlpBlock, out: &mut Vec<u8>) {
    match blk {
        AlpBlock::Decimal {
            len,
            exp,
            fac,
            min_encoded,
            bit_width,
            packed,
            exceptions,
        } => {
            out.push(ALP_TAG_DECIMAL);
            out.extend_from_slice(&(*len as u32).to_le_bytes());
            out.push(*exp);
            out.push(*fac);
            out.extend_from_slice(&min_encoded.to_le_bytes());
            out.push(*bit_width);
            encode_u64_vec(packed, out);
            out.extend_from_slice(&(exceptions.len() as u32).to_le_bytes());
            for &(pos, bits) in exceptions {
                out.extend_from_slice(&pos.to_le_bytes());
                out.extend_from_slice(&bits.to_le_bytes());
            }
        }
        AlpBlock::Rd {
            len,
            right_bits,
            left_dict,
            left_bit_width,
            packed_left_codes,
            packed_right,
            exceptions,
        } => {
            out.push(ALP_TAG_RD);
            out.extend_from_slice(&(*len as u32).to_le_bytes());
            out.push(*right_bits);
            out.extend_from_slice(&(left_dict.len() as u32).to_le_bytes());
            for &ld in left_dict {
                out.extend_from_slice(&ld.to_le_bytes());
            }
            out.push(*left_bit_width);
            encode_u64_vec(packed_left_codes, out);
            encode_u64_vec(packed_right, out);
            out.extend_from_slice(&(exceptions.len() as u32).to_le_bytes());
            for &(pos, bits) in exceptions {
                out.extend_from_slice(&pos.to_le_bytes());
                out.extend_from_slice(&bits.to_le_bytes());
            }
        }
    }
}

fn decode_alp_block(r: &mut Reader<'_>) -> Result<AlpBlock, PaxError> {
    let tag = r.read_u8()?;
    match tag {
        ALP_TAG_DECIMAL => {
            let len = r.read_u32()? as usize;
            let exp = r.read_u8()?;
            let fac = r.read_u8()?;
            let min_encoded = r.read_i64()?;
            let bit_width = r.read_u8()?;
            let packed = decode_u64_vec(r)?;
            let exc_len = r.read_u32()? as usize;
            let mut exceptions = Vec::with_capacity(exc_len.min(65536));
            for _ in 0..exc_len {
                exceptions.push((r.read_u32()?, r.read_u64()?));
            }
            Ok(AlpBlock::Decimal {
                len,
                exp,
                fac,
                min_encoded,
                bit_width,
                packed,
                exceptions,
            })
        }
        ALP_TAG_RD => {
            let len = r.read_u32()? as usize;
            let right_bits = r.read_u8()?;
            let dict_len = r.read_u32()? as usize;
            let dict_bytes = r.read_bytes(
                dict_len
                    .checked_mul(2)
                    .ok_or_else(|| PaxError::InvalidFormat("alp dict overflow".into()))?,
            )?;
            let mut left_dict = Vec::with_capacity(dict_len.min(1024));
            for chunk in dict_bytes.as_chunks::<2>().0 {
                left_dict.push(u16::from_le_bytes(*chunk));
            }
            let left_bit_width = r.read_u8()?;
            let packed_left_codes = decode_u64_vec(r)?;
            let packed_right = decode_u64_vec(r)?;
            let exc_len = r.read_u32()? as usize;
            let mut exceptions = Vec::with_capacity(exc_len.min(65536));
            for _ in 0..exc_len {
                exceptions.push((r.read_u32()?, r.read_u64()?));
            }
            Ok(AlpBlock::Rd {
                len,
                right_bits,
                left_dict,
                left_bit_width,
                packed_left_codes,
                packed_right,
                exceptions,
            })
        }
        _ => Err(PaxError::InvalidFormat(format!(
            "unknown alp block tag {tag}"
        ))),
    }
}

fn decode_dict_fsst_block(r: &mut Reader<'_>) -> Result<DictFsstBlock, PaxError> {
    let row_len = r.read_u32()? as usize;
    let dict_len = r.read_u32()? as usize;
    let mut dict: Vec<&[u8]> = Vec::with_capacity(dict_len.min(65536));
    for _ in 0..dict_len {
        let elen = r.read_u32()? as usize;
        dict.push(r.read_bytes(elen)?);
    }
    let bw = r.read_u8()?;
    let packed = decode_u64_vec(r)?;
    let codes = unpack_u64_fastlanes(&packed, row_len, bw)?;
    let mut refs: Vec<&[u8]> = Vec::with_capacity(row_len.min(65536));
    for c in codes {
        let entry = dict
            .get(c as usize)
            .ok_or_else(|| PaxError::InvalidFormat("dict code out of bounds".into()))?;
        refs.push(*entry);
    }
    Ok(DictFsstBlock::encode(&refs))
}

fn encode_bytes_column(col: &BytesColumn, out: &mut Vec<u8>) {
    match col {
        BytesColumn::Raw { offsets, data } => {
            out.push(BYTES_TAG_RAW);
            out.extend_from_slice(&(offsets.len() as u32).to_le_bytes());
            for &off in offsets {
                out.extend_from_slice(&off.to_le_bytes());
            }
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(data);
        }
        BytesColumn::DictFsst(d) => {
            out.push(BYTES_TAG_DICT_WIRE);
            d.encode_wire(out);
        }
    }
}

fn decode_bytes_column(r: &mut Reader<'_>) -> Result<BytesColumn, PaxError> {
    let tag = r.read_u8()?;
    match tag {
        BYTES_TAG_RAW => {
            let off_len = r.read_u32()? as usize;
            let off_bytes = r.read_bytes(
                off_len
                    .checked_mul(4)
                    .ok_or_else(|| PaxError::InvalidFormat("offsets len overflow".into()))?,
            )?;
            let mut offsets = Vec::with_capacity(off_len.min(65536));
            for chunk in off_bytes.as_chunks::<4>().0 {
                offsets.push(u32::from_le_bytes(*chunk));
            }
            let data_len = r.read_u32()? as usize;
            let data = r.read_bytes(data_len)?.to_vec();
            Ok(BytesColumn::Raw { offsets, data })
        }
        BYTES_TAG_DICT => Ok(BytesColumn::DictFsst(decode_dict_fsst_block(r)?)),
        BYTES_TAG_DICT_WIRE => {
            let blk = DictFsstBlock::decode_wire(r.bytes, &mut r.pos)
                .ok_or_else(|| PaxError::InvalidFormat("truncated DictFsst wire block".into()))?;
            Ok(BytesColumn::DictFsst(blk))
        }
        _ => Err(PaxError::InvalidFormat(format!(
            "unknown bytes col tag {tag}"
        ))),
    }
}

/// Bounds-checked little-endian slice cursor.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    #[inline]
    fn is_eof(&self) -> bool {
        self.pos == self.bytes.len()
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], PaxError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| PaxError::InvalidFormat("buffer offset overflow".into()))?;
        if end > self.bytes.len() {
            return Err(PaxError::InvalidFormat(
                "unexpected EOF in PAX segment".into(),
            ));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, PaxError> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32, PaxError> {
        Ok(u32::from_le_bytes(self.read_bytes(4)?.try_into().unwrap()))
    }

    fn read_u64(&mut self) -> Result<u64, PaxError> {
        Ok(u64::from_le_bytes(self.read_bytes(8)?.try_into().unwrap()))
    }

    fn read_i64(&mut self) -> Result<i64, PaxError> {
        Ok(i64::from_le_bytes(self.read_bytes(8)?.try_into().unwrap()))
    }
}
