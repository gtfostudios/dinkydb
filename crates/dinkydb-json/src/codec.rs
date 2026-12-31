//! Compact codec helpers over `dinkydb_codec::columnar` (`AdaptiveIntBlock`, `AlpBlock`,
//! `DictFsstBlock`, `RoaringBitmap`) providing `O(1)` point reads, presence rank mapping,
//! compressed-domain filtering, and canonical RFC 8259 JSON formatting.

use std::fmt::Write as _;
use std::sync::Mutex;

use dinkydb_codec::columnar::alp::AlpBlock;
use dinkydb_codec::columnar::fastlanes::{for_each_u64_fastlanes, FL_TILE_LEN};
use dinkydb_codec::columnar::fsst::DictFsstBlock;
use dinkydb_codec::columnar::roaring::RoaringBitmap;
use dinkydb_codec::columnar::AdaptiveIntBlock;
use dinkydb_json_tape::format_jcs_number;

/// Rows packed into each dense compressed subcolumn chunk (aligned to FastLanes 1024-lane tiles).
pub(crate) const SUBCOL_BLOCK_ROWS: usize = FL_TILE_LEN;

const POW10: [f64; 19] = [
    1.0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16,
    1e17, 1e18,
];

/// Sign-flips signed `i64` into order-preserving `u64` (matches `dinkydb_core::encode_i64_key`).
#[inline]
pub(crate) const fn encode_i64_flipped(v: i64) -> u64 {
    (v as u64) ^ (1u64 << 63)
}

/// Restores signed `i64` from sign-flipped `u64`.
#[inline]
pub(crate) const fn decode_i64_flipped(u: u64) -> i64 {
    (u ^ (1u64 << 63)) as i64
}

/// Reads a single element directly from a FastLanes 16-lane × 64-step bit-packed word slice.
///
/// Mirrors the exact layout produced by `dinkydb_codec::columnar::fastlanes::pack_u64_fastlanes`.
#[inline]
fn fastlanes_get_u64(words: &[u64], len: usize, bit_width: u8, idx: usize) -> u64 {
    if bit_width == 0 || idx >= len {
        return 0;
    }
    let full_tiles = len / FL_TILE_LEN;
    let slot = if idx < full_tiles * FL_TILE_LEN {
        let tile = idx / FL_TILE_LEN;
        let rem = idx % FL_TILE_LEN;
        let lane = rem / 64;
        let step = rem % 64;
        tile * FL_TILE_LEN + step * 16 + lane
    } else {
        idx
    };
    let bw = usize::from(bit_width);
    let mask = if bit_width == 64 {
        u64::MAX
    } else {
        (1u64 << bit_width) - 1
    };
    let bit_pos = slot * bw;
    let wi = bit_pos / 64;
    let bo = bit_pos % 64;
    let mut v = words[wi] >> bo;
    if bo + bw > 64 {
        v |= words[wi + 1] << (64 - bo);
    }
    v & mask
}

/// Point-reads index `idx` from an [`AdaptiveIntBlock`] without decoding the whole block.
#[inline]
pub(crate) fn adaptive_int_get(blk: &AdaptiveIntBlock, idx: usize) -> Option<u64> {
    match blk {
        AdaptiveIntBlock::FastLanesFor(b) => {
            if idx >= b.len {
                return None;
            }
            let d = fastlanes_get_u64(&b.packed, b.len, b.bit_width, idx);
            Some(d.wrapping_add(b.min_val))
        }
        AdaptiveIntBlock::LeCo(b) => b.get(idx),
        AdaptiveIntBlock::Rle(b) => {
            if idx >= b.len {
                return None;
            }
            let mut rem = idx;
            for (&val, &rl) in b.values.iter().zip(b.run_lengths.iter()) {
                let run = rl as usize;
                if rem < run {
                    return Some(val);
                }
                rem -= run;
            }
            None
        }
        AdaptiveIntBlock::FastLanesDelta(b) => {
            if idx >= b.len {
                return None;
            }
            if idx == 0 {
                return Some(b.first_val);
            }
            // Sum packed deltas 0..idx using the full `b.len - 1` delta count so 1024-element
            // FastLanes tile transposition matches the layout produced during encoding.
            let delta_len = b.len - 1;
            let mut acc = b.first_val;
            for k in 0..idx {
                let d = fastlanes_get_u64(&b.packed_deltas, delta_len, b.bit_width, k);
                acc = acc.wrapping_add(d + b.min_delta);
            }
            Some(acc)
        }
    }
}

/// Evaluates inclusive unsigned range `lo <= v <= hi` directly on an [`AdaptiveIntBlock`].
pub(crate) fn adaptive_int_filter_range(blk: &AdaptiveIntBlock, lo: u64, hi: u64) -> Vec<u32> {
    if lo > hi {
        return Vec::new();
    }
    match blk {
        AdaptiveIntBlock::FastLanesFor(b) => b.filter_range(lo, hi),
        AdaptiveIntBlock::Rle(b) => {
            let mut out = Vec::new();
            let mut cursor = 0u32;
            for (&val, &rl) in b.values.iter().zip(b.run_lengths.iter()) {
                if val >= lo && val <= hi {
                    out.extend(cursor..cursor + rl);
                }
                cursor += rl;
            }
            out
        }
        AdaptiveIntBlock::FastLanesDelta(b) => {
            if b.len == 0 || hi < b.first_val {
                return Vec::new();
            }
            let mut out = Vec::new();
            if b.first_val >= lo && b.first_val <= hi {
                out.push(0);
            }
            if b.len == 1 {
                return out;
            }
            let mut acc = b.first_val;
            let _ = for_each_u64_fastlanes(&b.packed_deltas, b.len - 1, b.bit_width, |i, d| {
                acc = acc.wrapping_add(d + b.min_delta);
                if acc >= lo && acc <= hi {
                    out.push((i + 1) as u32);
                }
            });
            out
        }
        AdaptiveIntBlock::LeCo(b) => {
            let mut out = Vec::new();
            for i in 0..b.len() {
                if let Some(v) = b.get(i) {
                    if v >= lo && v <= hi {
                        out.push(i as u32);
                    }
                }
            }
            out
        }
    }
}

/// Bit-exact `O(1)` point read from an [`AlpBlock`] (with `O(log e)` binary search on exceptions).
#[inline]
pub(crate) fn alp_get(blk: &AlpBlock, idx: usize) -> Option<f64> {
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
            if idx >= *len {
                return None;
            }
            if let Ok(pos) = exceptions.binary_search_by_key(&(idx as u32), |&(i, _)| i) {
                return Some(f64::from_bits(exceptions[pos].1));
            }
            let d = fastlanes_get_u64(packed, *len, *bit_width, idx);
            let enc = (*min_encoded as i128 + d as i128) as i64;
            Some(((enc as f64) * POW10[usize::from(*fac)]) / POW10[usize::from(*exp)])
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
            if idx >= *len {
                return None;
            }
            if let Ok(pos) = exceptions.binary_search_by_key(&(idx as u32), |&(i, _)| i) {
                return Some(f64::from_bits(exceptions[pos].1));
            }
            let code = fastlanes_get_u64(packed_left_codes, *len, *left_bit_width, idx);
            let right = fastlanes_get_u64(packed_right, *len, *right_bits, idx);
            let left = u64::from(left_dict.get(code as usize).copied().unwrap_or(0));
            Some(f64::from_bits((left << *right_bits) | right))
        }
    }
}

/// Encodes a slice of `u64` values into chunked [`AdaptiveIntBlock`]s.
pub(crate) fn encode_int_chunks(values: &[u64]) -> Vec<AdaptiveIntBlock> {
    values
        .chunks(SUBCOL_BLOCK_ROWS)
        .map(AdaptiveIntBlock::encode)
        .collect()
}

/// Encodes a slice of `f64` values into chunked [`AlpBlock`]s.
pub(crate) fn encode_float_chunks(values: &[f64]) -> Vec<AlpBlock> {
    values
        .chunks(SUBCOL_BLOCK_ROWS)
        .map(AlpBlock::encode)
        .collect()
}

/// Chunked `DICT-FSST` string column with a bounded 1-chunk read buffer for fast sequential reads.
///
/// `size_bytes()` strictly reports compressed columnar storage (excluding the transient read buffer).
pub(crate) struct CachedDictFsst {
    chunks: Vec<DictFsstBlock>,
    len: usize,
    last_chunk: Mutex<Option<(usize, Vec<String>)>>,
}

impl CachedDictFsst {
    pub(crate) fn encode(strings: &[&str]) -> Self {
        let len = strings.len();
        let mut chunks = Vec::with_capacity(len.div_ceil(SUBCOL_BLOCK_ROWS));
        for slice in strings.chunks(SUBCOL_BLOCK_ROWS) {
            let byte_refs: Vec<&[u8]> = slice.iter().map(|s| s.as_bytes()).collect();
            chunks.push(DictFsstBlock::encode(&byte_refs));
        }
        Self {
            chunks,
            len,
            last_chunk: Mutex::new(None),
        }
    }

    pub(crate) fn empty() -> Self {
        Self {
            chunks: Vec::new(),
            len: 0,
            last_chunk: Mutex::new(None),
        }
    }

    /// Reads dense string index `dense_idx`, caching at most one 1024-row decoded chunk.
    pub(crate) fn get(&self, dense_idx: usize) -> Option<String> {
        if dense_idx >= self.len {
            return None;
        }
        let chunk_idx = dense_idx / SUBCOL_BLOCK_ROWS;
        let local_idx = dense_idx % SUBCOL_BLOCK_ROWS;
        let mut guard = self.last_chunk.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((cached_idx, ref strings)) = *guard {
            if cached_idx == chunk_idx {
                return strings.get(local_idx).cloned();
            }
        }
        let decoded: Vec<String> = self.chunks[chunk_idx]
            .decode_all()
            .into_iter()
            .map(|b| {
                String::from_utf8(b)
                    .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
            })
            .collect();
        let val = decoded.get(local_idx).cloned();
        *guard = Some((chunk_idx, decoded));
        val
    }

    /// Evaluates SQL `LIKE` directly against each chunk's [`DictFsstBlock::filter_like`].
    pub(crate) fn filter_like(&self, pattern: &str) -> Vec<u32> {
        let pat = pattern.as_bytes();
        let mut out = Vec::new();
        for (ci, blk) in self.chunks.iter().enumerate() {
            let base = (ci * SUBCOL_BLOCK_ROWS) as u32;
            for local in blk.filter_like(pat) {
                out.push(base + local);
            }
        }
        out
    }

    /// Evaluates exact string equality using [`DictFsstBlock::filter_like`].
    ///
    /// Targets containing literal `%` or `_` run a same-length wildcard superset pre-filter
    /// followed by exact verification so wildcards never trigger false positives.
    pub(crate) fn filter_eq(&self, target: &str) -> Vec<u32> {
        if !target.bytes().any(|b| b == b'%' || b == b'_') {
            return self.filter_like(target);
        }
        let superset: String = target
            .chars()
            .map(|c| if c == '%' { '_' } else { c })
            .collect();
        // Because `_` matches 1 byte in `DictFsstBlock::filter_like`, multi-byte UTF-8 chars
        // around `%` could differ in byte length; replace non-ASCII with `%` to guarantee superset.
        let safe_pattern = if superset.is_ascii() {
            superset
        } else {
            target
                .bytes()
                .map(|b| {
                    if b == b'%' || b == b'_' || b >= 0x80 {
                        '_'
                    } else {
                        b as char
                    }
                })
                .collect()
        };
        let candidates = self.filter_like(&safe_pattern);
        candidates
            .into_iter()
            .filter(|&d| self.get(d as usize).as_deref() == Some(target))
            .collect()
    }

    pub(crate) fn size_bytes(&self) -> usize {
        self.chunks
            .iter()
            .map(DictFsstBlock::size_bytes)
            .sum::<usize>()
            + 8
    }
}

/// Compact presence mask pairing a run-optimized [`RoaringBitmap`] with an `O(1)` rank index
/// for mapping `row_id <-> dense_idx` without storing a `Vec<u32>` of present rows.
pub(crate) struct PresenceIndex {
    total_rows: usize,
    present: RoaringBitmap,
    all_present: bool,
    /// Only populated when `!all_present` (`total_rows / 8` bytes).
    row_words: Vec<u64>,
    /// Cumulative set-bit count before each 1024-row block (`16` `u64` words).
    block_prefix: Vec<u32>,
}

impl PresenceIndex {
    /// Builds a presence index from a pre-populated [`RoaringBitmap`].
    pub(crate) fn from_bitmap(total_rows: usize, mut present: RoaringBitmap) -> Self {
        present.run_optimize();
        let card = present.cardinality();
        if card == total_rows as u64 {
            return Self {
                total_rows,
                present,
                all_present: true,
                row_words: Vec::new(),
                block_prefix: Vec::new(),
            };
        }

        let num_words = total_rows.div_ceil(64);
        let mut row_words = vec![0u64; num_words];
        let num_blocks = total_rows.div_ceil(SUBCOL_BLOCK_ROWS);
        let mut block_prefix = Vec::with_capacity(num_blocks);
        let mut running = 0u32;

        for r in 0..total_rows {
            if r % SUBCOL_BLOCK_ROWS == 0 {
                block_prefix.push(running);
            }
            if present.contains(r as u32) {
                row_words[r / 64] |= 1u64 << (r % 64);
                running += 1;
            }
        }

        Self {
            total_rows,
            present,
            all_present: false,
            row_words,
            block_prefix,
        }
    }

    #[inline]
    pub(crate) fn bitmap(&self) -> &RoaringBitmap {
        &self.present
    }

    /// Maps a logical `row_id` to its dense index in `O(1)` time (<=15 popcounts).
    #[inline]
    pub(crate) fn rank_of(&self, row_id: u32) -> Option<usize> {
        let r = row_id as usize;
        if r >= self.total_rows {
            return None;
        }
        if self.all_present {
            return Some(r);
        }
        let wi = r / 64;
        let bi = r % 64;
        let word = self.row_words[wi];
        if (word & (1u64 << bi)) == 0 {
            return None;
        }
        let blk = r / SUBCOL_BLOCK_ROWS;
        let blk_first_word = blk * (SUBCOL_BLOCK_ROWS / 64);
        let mut rank = self.block_prefix[blk] as usize;
        rank += dinkydb_hw::popcnt_u64_slice(&self.row_words[blk_first_word..wi]) as usize;
        let mask = (1u64 << bi) - 1;
        rank += (word & mask).count_ones() as usize;
        Some(rank)
    }

    /// Converts strictly ascending dense indices back into logical `row_id`s in a single pass.
    pub(crate) fn map_dense_to_rows(&self, dense_ids: &[u32]) -> Vec<u32> {
        if dense_ids.is_empty() {
            return Vec::new();
        }
        if self.all_present {
            return dense_ids.to_vec();
        }
        let mut out = Vec::with_capacity(dense_ids.len());
        let mut di = 0usize;
        // Jump directly to the first 1024-row block containing `dense_ids[0]` via `block_prefix`.
        let first_target = dense_ids[0];
        let start_blk = self
            .block_prefix
            .partition_point(|&p| p <= first_target)
            .saturating_sub(1);
        let start_word = start_blk * (SUBCOL_BLOCK_ROWS / 64);
        let mut dense_cursor = self.block_prefix.get(start_blk).copied().unwrap_or(0);
        for (wi, &word) in self.row_words.iter().enumerate().skip(start_word) {
            if di >= dense_ids.len() {
                break;
            }
            let ones = word.count_ones();
            if ones == 0 {
                continue;
            }
            if dense_cursor + ones <= dense_ids[di] {
                dense_cursor += ones;
                continue;
            }
            let base_row = (wi * 64) as u32;
            let mut rem = word;
            while rem != 0 && di < dense_ids.len() {
                if dense_cursor == dense_ids[di] {
                    out.push(base_row + rem.trailing_zeros());
                    di += 1;
                }
                rem &= rem - 1;
                dense_cursor += 1;
            }
        }
        out
    }

    /// Converts strictly ascending dense indices into a run-optimized [`RoaringBitmap`].
    pub(crate) fn map_dense_to_bitmap(&self, dense_ids: &[u32]) -> RoaringBitmap {
        let mut bm = RoaringBitmap::new();
        for row_id in self.map_dense_to_rows(dense_ids) {
            bm.insert(row_id);
        }
        bm.run_optimize();
        bm
    }

    pub(crate) fn size_bytes(&self) -> usize {
        self.present.size_bytes() + self.row_words.len() * 8 + self.block_prefix.len() * 4
    }
}

/// Appends an RFC 8259 escaped JSON string (including surrounding double quotes) to `out`.
pub(crate) fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Formats a finite `f64` canonically using `dinkydb_json_tape::format_jcs_number`.
#[inline]
pub(crate) fn write_json_float(f: f64, out: &mut String) {
    if format_jcs_number(f, out).is_err() {
        out.push_str("null");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fastlanes_point_read_matches_decode_all_across_all_variants() {
        // 1. FOR block (random bounded values across full 1024-tile + tail).
        let for_vals: Vec<u64> = (0..1500u64)
            .map(|i| 50_000 + (i.wrapping_mul(37) % 1024))
            .collect();
        let for_blk = AdaptiveIntBlock::encode(&for_vals);
        for (i, &expected) in for_vals.iter().enumerate() {
            assert_eq!(adaptive_int_get(&for_blk, i), Some(expected));
        }
        assert_eq!(adaptive_int_get(&for_blk, for_vals.len()), None);

        // 2. RLE block (alternating long runs).
        let mut rle_vals = Vec::with_capacity(2048);
        for v in [10u64, 500, 10, 500] {
            rle_vals.extend(std::iter::repeat_n(v, 512));
        }
        let rle_blk = AdaptiveIntBlock::encode(&rle_vals);
        for i in (0..rle_vals.len()).step_by(7) {
            assert_eq!(adaptive_int_get(&rle_blk, i), Some(rle_vals[i]));
        }
        let rle_range = adaptive_int_filter_range(&rle_blk, 100, 600);
        let rle_exp: Vec<u32> = rle_vals
            .iter()
            .enumerate()
            .filter_map(|(i, &v)| (100..=600).contains(&v).then_some(i as u32))
            .collect();
        assert_eq!(rle_range, rle_exp);

        // 3. Monotonic Delta / LeCo block.
        let ts_vals: Vec<u64> = (0..1300u64)
            .map(|i| 1_735_000_000 + i * 100 + (i % 5))
            .collect();
        let ts_blk = AdaptiveIntBlock::encode(&ts_vals);
        for i in (0..ts_vals.len()).step_by(3) {
            assert_eq!(adaptive_int_get(&ts_blk, i), Some(ts_vals[i]));
        }
        let lo = ts_vals[100];
        let hi = ts_vals[250];
        let ts_range = adaptive_int_filter_range(&ts_blk, lo, hi);
        let ts_exp: Vec<u32> = ts_vals
            .iter()
            .enumerate()
            .filter_map(|(i, &v)| (lo..=hi).contains(&v).then_some(i as u32))
            .collect();
        assert_eq!(ts_range, ts_exp);
    }

    #[test]
    fn alp_point_read_is_bit_exact_for_decimal_and_rd_blocks() {
        let mut dec: Vec<f64> = (0..1300).map(|i| ((1995 + i * 5) as f64) / 100.0).collect();
        dec[5] = -0.0;
        dec[42] = 123456.789012345;
        let dec_blk = AlpBlock::encode(&dec);
        let dec_all = dec_blk.decode_all();
        for (i, &expected) in dec_all.iter().enumerate() {
            assert_eq!(alp_get(&dec_blk, i).unwrap().to_bits(), expected.to_bits());
        }

        let rd: Vec<f64> = (0..1200u64)
            .map(|i| 1.0 + ((i.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 12) as f64) * 1e-16)
            .collect();
        let rd_blk = AlpBlock::encode(&rd);
        let rd_all = rd_blk.decode_all();
        for (i, &expected) in rd_all.iter().enumerate() {
            assert_eq!(alp_get(&rd_blk, i).unwrap().to_bits(), expected.to_bits());
        }
    }
}
