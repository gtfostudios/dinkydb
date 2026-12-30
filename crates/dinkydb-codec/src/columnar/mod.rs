//! `#![forbid(unsafe_code)]` zero-extra-dependency columnar database compression codecs:
//! - [`fastlanes`]: Virtual 1024-value transposed bit-packing, FOR, Delta, RLE & compressed range filtering.
//! - [`leco`]: Piecewise-linear learned integer/timestamp compression with `O(1)` random access.
//! - [`alp`]: Adaptive Lossless Floating-Point (`ALP` + `ALPRD`) bit-exact IEEE-754 compression.
//! - [`fsst`]: `FSST`, `FSST+` (shared block prefix), `DICT-FSST`, and compressed-domain `LIKE` / equality.
//! - [`roaring`]: Compact `u32` Roaring bitmaps (Array / Bitmap / Run containers) for selection vectors & masks.

use std::fmt;

pub mod alp;
pub mod fastlanes;
pub mod fsst;
pub mod leco;
pub mod roaring;

/// Errors returned by columnar encoding/decoding operations.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ColumnarError {
    InvalidBitWidth(u8),
    MalformedBlock,
    LengthMismatch { expected: usize, actual: usize },
}

impl fmt::Display for ColumnarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBitWidth(bw) => write!(f, "invalid bit width: {bw}"),
            Self::MalformedBlock => write!(f, "malformed columnar compressed block"),
            Self::LengthMismatch { expected, actual } => {
                write!(f, "length mismatch: expected {expected}, got {actual}")
            }
        }
    }
}

impl std::error::Error for ColumnarError {}

/// Adaptive integer encoding selector: picks the smallest representation
/// among `Rle`, `LeCo` (learned linear), `Delta`, and `FastLanesFor` for a `u64` block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntEncodingKind {
    FastLanesFor,
    FastLanesDelta,
    Rle,
    LeCo,
}

/// Self-describing adaptively compressed `u64` column block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdaptiveIntBlock {
    FastLanesFor(fastlanes::ForBlock),
    FastLanesDelta(fastlanes::DeltaBlock),
    Rle(fastlanes::RleBlock),
    LeCo(leco::LeCoBlock),
}

impl AdaptiveIntBlock {
    /// Evaluates candidate lightweight codecs using a single-pass statistics pre-selector
    /// to skip non-competitive encoders, keeping the most compact block.
    pub fn encode(values: &[u64]) -> Self {
        if values.is_empty() {
            return Self::FastLanesFor(fastlanes::ForBlock::encode(values));
        }

        // 1. Single linear pass collects min/max, monotonicity, run count, and delta bounds.
        let mut min_val = values[0];
        let mut max_val = values[0];
        let mut prev = values[0];
        let mut runs = 1usize;
        let mut monotonic = true;
        let mut min_delta = u64::MAX;
        let mut max_delta = 0u64;

        for &v in &values[1..] {
            min_val = min_val.min(v);
            max_val = max_val.max(v);
            if v != prev {
                runs += 1;
            }
            if v < prev {
                monotonic = false;
            } else if monotonic {
                let d = v - prev;
                min_delta = min_delta.min(d);
                max_delta = max_delta.max(d);
            }
            prev = v;
        }

        let n = values.len();
        let for_bw = fastlanes::bits_needed_u64(max_val - min_val) as usize;
        let est_for_bytes = (n * for_bw).div_ceil(64) * 8 + 32;
        let est_rle_bytes = runs * 12 + 24;
        let est_delta_bytes = if monotonic && n > 1 {
            let dbw = fastlanes::bits_needed_u64(max_delta - min_delta) as usize;
            ((n - 1) * dbw).div_ceil(64) * 8 + 32
        } else {
            usize::MAX
        };

        // 2. Encode only competitive candidates (skipping RLE when runs > ~for_bytes/12 and
        //    skipping LeCo when FOR or RLE already uses <= 1 bit/elem or trivial constant block).
        let for_blk = fastlanes::ForBlock::encode(values);
        let mut best_size = for_blk.size_bytes();
        let mut best = Self::FastLanesFor(for_blk);

        if est_rle_bytes < best_size {
            let rle_blk = fastlanes::RleBlock::encode(values);
            if rle_blk.size_bytes() < best_size {
                best_size = rle_blk.size_bytes();
                best = Self::Rle(rle_blk);
            }
        }
        if est_delta_bytes < best_size {
            if let Ok(delta_blk) = fastlanes::DeltaBlock::encode_monotonic(values) {
                if delta_blk.size_bytes() < best_size {
                    best_size = delta_blk.size_bytes();
                    best = Self::FastLanesDelta(delta_blk);
                }
            }
        }
        // Only run OLS/LeCo when it has realistic headroom to beat `best_size` (header is 40 B).
        if best_size > 40 && est_for_bytes > 40 {
            let leco_blk = leco::LeCoBlock::encode(values);
            if leco_blk.size_bytes() < best_size {
                best = Self::LeCo(leco_blk);
            }
        }
        best
    }

    /// Returns which lightweight codec won for this block.
    pub fn kind(&self) -> IntEncodingKind {
        match self {
            Self::FastLanesFor(_) => IntEncodingKind::FastLanesFor,
            Self::FastLanesDelta(_) => IntEncodingKind::FastLanesDelta,
            Self::Rle(_) => IntEncodingKind::Rle,
            Self::LeCo(_) => IntEncodingKind::LeCo,
        }
    }

    /// Number of encoded integers in this block.
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            Self::FastLanesFor(b) => b.len,
            Self::FastLanesDelta(b) => b.len,
            Self::Rle(b) => b.len,
            Self::LeCo(b) => b.len(),
        }
    }

    /// Returns `true` when this block contains zero elements.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Point-reads index `idx` without decoding the entire block.
    #[inline]
    pub fn get(&self, idx: usize) -> Option<u64> {
        match self {
            Self::FastLanesFor(b) => {
                if idx >= b.len {
                    return None;
                }
                let d = fastlanes::get_u64_fastlanes(&b.packed, b.len, b.bit_width, idx);
                Some(d.wrapping_add(b.min_val))
            }
            Self::LeCo(b) => b.get(idx),
            Self::Rle(b) => {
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
            Self::FastLanesDelta(b) => {
                if idx >= b.len {
                    return None;
                }
                if idx == 0 {
                    return Some(b.first_val);
                }
                // Pass full `b.len - 1` delta count so 1024-element FastLanes tile transposition matches encoding.
                let delta_len = b.len - 1;
                let mut acc = b.first_val;
                for k in 0..idx {
                    let d =
                        fastlanes::get_u64_fastlanes(&b.packed_deltas, delta_len, b.bit_width, k);
                    acc = acc.wrapping_add(d + b.min_delta);
                }
                Some(acc)
            }
        }
    }

    /// Evaluates inclusive unsigned range `lo <= v <= hi` directly on the compressed block.
    pub fn filter_range(&self, lo: u64, hi: u64) -> Vec<u32> {
        if lo > hi {
            return Vec::new();
        }
        match self {
            Self::FastLanesFor(b) => b.filter_range(lo, hi),
            Self::Rle(b) => {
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
            Self::FastLanesDelta(b) => {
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
                let min_d = b.min_delta;
                let mut done = false;
                let _ = fastlanes::for_each_tile_u64_fastlanes(
                    &b.packed_deltas,
                    b.len - 1,
                    b.bit_width,
                    |base, tile| {
                        if done {
                            return;
                        }
                        for (off, &d) in tile.iter().enumerate() {
                            acc = acc.wrapping_add(d + min_d);
                            if acc > hi {
                                // Monotonic non-decreasing: no subsequent element can match.
                                done = true;
                                break;
                            }
                            if acc >= lo {
                                out.push((base + off + 1) as u32);
                            }
                        }
                    },
                );
                out
            }
            Self::LeCo(b) => b.filter_range(lo, hi),
        }
    }

    /// Decodes all values back into a contiguous `Vec<u64>`.
    pub fn decode_all(&self) -> Vec<u64> {
        match self {
            Self::FastLanesFor(b) => b.decode_all(),
            Self::FastLanesDelta(b) => b.decode_all(),
            Self::Rle(b) => b.decode_all(),
            Self::LeCo(b) => b.decode_all(),
        }
    }

    /// Approximate in-memory encoded size in bytes.
    pub fn size_bytes(&self) -> usize {
        match self {
            Self::FastLanesFor(b) => b.size_bytes(),
            Self::FastLanesDelta(b) => b.size_bytes(),
            Self::Rle(b) => b.size_bytes(),
            Self::LeCo(b) => b.size_bytes(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_int_block_selects_optimal_codec_per_distribution() {
        // 1. Alternating low-cardinality status runs -> RLE wins over linear LeCo.
        let mut rle_data = Vec::with_capacity(2048);
        for v in [10u64, 500, 10, 500] {
            rle_data.extend(std::iter::repeat_n(v, 512));
        }
        let b_rle = AdaptiveIntBlock::encode(&rle_data);
        assert_eq!(b_rle.kind(), IntEncodingKind::Rle);
        assert_eq!(b_rle.decode_all(), rle_data);

        // 2. Monotonic timestamps with steady step -> LeCo or Delta wins with huge compression.
        let ts_data: Vec<u64> = (0..1024u64)
            .map(|i| 1_700_000_000 + i * 100 + (i % 5))
            .collect();
        let b_ts = AdaptiveIntBlock::encode(&ts_data);
        assert!(matches!(
            b_ts.kind(),
            IntEncodingKind::LeCo | IntEncodingKind::FastLanesDelta
        ));
        assert!(b_ts.size_bytes() < ts_data.len() * 8 / 8);
        assert_eq!(b_ts.decode_all(), ts_data);
    }

    #[test]
    fn columnar_point_read_range_eq_and_presence_index() {
        // 1. AdaptiveIntBlock::get + filter_range across >1024-tile FastLanesDelta & FOR & RLE
        let mono: Vec<u64> = (0..1030u64).map(|i| 10_000 + i * 7 + (i % 3)).collect();
        let delta = AdaptiveIntBlock::FastLanesDelta(
            fastlanes::DeltaBlock::encode_monotonic(&mono).unwrap(),
        );
        assert_eq!(delta.len(), 1030);
        assert_eq!(delta.get(0), Some(mono[0]));
        assert_eq!(delta.get(1024), Some(mono[1024]));
        assert_eq!(delta.get(1029), Some(mono[1029]));
        assert_eq!(delta.get(1030), None);
        let hits = delta.filter_range(mono[10], mono[15]);
        assert_eq!(hits, vec![10, 11, 12, 13, 14, 15]);

        // 2. AlpBlock::get (bit-exact including NaN/-0.0 exceptions)
        let mut floats: Vec<f64> = (0..64).map(|i| (i as f64) * 0.25).collect();
        floats[5] = -0.0;
        floats[19] = f64::NAN;
        let alp = alp::AlpBlock::encode(&floats);
        assert_eq!(alp.len(), 64);
        assert_eq!(alp.get(5).unwrap().to_bits(), (-0.0f64).to_bits());
        assert!(alp.get(19).unwrap().is_nan());
        assert_eq!(alp.get(40), Some(10.0));

        // 3. DictFsstBlock::get + filter_eq with literal LIKE wildcards `%` and `_`
        let vals: Vec<&[u8]> = vec![b"100%_safe", b"100X_safe", b"100%_safe", b"plain"];
        let df = fsst::DictFsstBlock::encode(&vals);
        assert_eq!(df.get(0).as_deref(), Some(b"100%_safe".as_slice()));
        assert_eq!(df.filter_eq(b"100%_safe"), vec![0, 2]);
        assert!(df.filter_eq(b"missing").is_empty());

        // 4. PresenceIndex O(1) rank_of + map_dense_to_rows
        let mut bm = roaring::RoaringBitmap::new();
        for r in [0u32, 3, 64, 1024, 1027] {
            bm.insert(r);
        }
        let pi = roaring::PresenceIndex::from_bitmap(1100, bm);
        assert_eq!(pi.rank_of(0), Some(0));
        assert_eq!(pi.rank_of(1), None);
        assert_eq!(pi.rank_of(64), Some(2));
        assert_eq!(pi.rank_of(1027), Some(4));
        assert_eq!(pi.map_dense_to_rows(&[0, 2, 4]), vec![0, 64, 1027]);
    }
}
