//! Zero-dependency, `#![forbid(unsafe_code)]` streaming probabilistic sketches:
//! - [`HyperLogLog`]: distinct-count cardinality estimator with LinearCounting small-range correction.
//! - [`CountMinSketch`]: bounded-memory frequency / heavy-hitter estimator with conservative updates.

use std::fmt;

/// Mixing function (SplitMix64 finalizer) ensuring uniform 64-bit hash avalanche.
#[inline]
pub(crate) fn mix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Fast 64-bit byte-slice hash (FNV-1a seeded + SplitMix64 avalanche; non-cryptographic).
#[inline]
pub(crate) fn hash_bytes_64(bytes: &[u8], seed: u64) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64 ^ mix64(seed);
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    mix64(h)
}

/// Errors returned when constructing or deserializing sketches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SketchError {
    InvalidPrecision { got: u8, min: u8, max: u8 },
    InvalidDimensions { width: usize, depth: usize },
    PrecisionMismatch { left: u8, right: u8 },
    DimensionMismatch,
    MalformedBytes,
}

impl fmt::Display for SketchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPrecision { got, min, max } => {
                write!(f, "precision {got} out of supported range {min}..={max}")
            }
            Self::InvalidDimensions { width, depth } => {
                write!(f, "invalid sketch dimensions: width={width}, depth={depth}")
            }
            Self::PrecisionMismatch { left, right } => {
                write!(f, "precision mismatch: {left} != {right}")
            }
            Self::DimensionMismatch => write!(f, "sketch dimensions do not match"),
            Self::MalformedBytes => write!(f, "malformed serialized sketch payload"),
        }
    }
}

impl std::error::Error for SketchError {}

/// HyperLogLog cardinality sketch with LinearCounting small-range correction.
///
/// Precision `p` in `4..=16` allocates `2^p` single-byte registers (e.g. `p = 12` → `4 KiB`,
/// ~1.63% standard error; `p = 14` → `16 KiB`, ~0.81% standard error).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HyperLogLog {
    precision: u8,
    registers: Vec<u8>,
}

impl HyperLogLog {
    pub const MIN_PRECISION: u8 = 4;
    pub const MAX_PRECISION: u8 = 16;
    pub const DEFAULT_PRECISION: u8 = 12;

    /// Creates an empty HyperLogLog with `2^precision` registers.
    pub fn new(precision: u8) -> Result<Self, SketchError> {
        if !(Self::MIN_PRECISION..=Self::MAX_PRECISION).contains(&precision) {
            return Err(SketchError::InvalidPrecision {
                got: precision,
                min: Self::MIN_PRECISION,
                max: Self::MAX_PRECISION,
            });
        }
        Ok(Self {
            precision,
            registers: vec![0u8; 1usize << precision],
        })
    }

    /// Creates an empty HyperLogLog with the default precision (`12`, 4 KiB).
    pub fn default_4k() -> Self {
        Self {
            precision: Self::DEFAULT_PRECISION,
            registers: vec![0u8; 1usize << Self::DEFAULT_PRECISION],
        }
    }

    #[inline]
    pub fn precision(&self) -> u8 {
        self.precision
    }

    #[inline]
    pub fn register_count(&self) -> usize {
        self.registers.len()
    }

    /// Inserts a pre-hashed 64-bit value (must be uniformly distributed).
    #[inline]
    pub fn insert_hash(&mut self, hash: u64) {
        let p = u32::from(self.precision);
        let idx = (hash >> (64 - p)) as usize;
        // Shift out index bits; set a sentinel bit at the bottom so trailing/leading zeros cap cleanly.
        let rem = hash << p;
        let max_zeros = (64 - p) as u8;
        let rho = if rem == 0 {
            max_zeros + 1
        } else {
            (rem.leading_zeros() as u8) + 1
        };
        if rho > self.registers[idx] {
            self.registers[idx] = rho;
        }
    }

    /// Inserts a `u64` value after SplitMix64 mixing.
    #[inline]
    pub fn insert_u64(&mut self, value: u64) {
        self.insert_hash(mix64(value));
    }

    /// Inserts an arbitrary byte slice.
    #[inline]
    pub fn insert_bytes(&mut self, bytes: &[u8]) {
        self.insert_hash(hash_bytes_64(bytes, 0x517c_c1b7_2722_0a95));
    }

    /// Merges another HyperLogLog of identical precision in-place (`max` per register).
    pub fn merge(&mut self, other: &Self) -> Result<(), SketchError> {
        if self.precision != other.precision {
            return Err(SketchError::PrecisionMismatch {
                left: self.precision,
                right: other.precision,
            });
        }
        for (dst, &src) in self.registers.iter_mut().zip(other.registers.iter()) {
            if src > *dst {
                *dst = src;
            }
        }
        Ok(())
    }

    /// Clears all registers to zero.
    pub fn clear(&mut self) {
        self.registers.fill(0);
    }

    /// Estimates distinct cardinality using harmonic mean + LinearCounting for low counts.
    pub fn estimate(&self) -> f64 {
        let m = self.registers.len() as f64;
        let alpha = match self.registers.len() {
            16 => 0.673,
            32 => 0.697,
            64 => 0.709,
            _ => 0.7213 / (1.0 + 1.079 / m),
        };
        let mut sum = 0.0f64;
        let mut zeros = 0usize;
        for &r in &self.registers {
            if r == 0 {
                zeros += 1;
            }
            // 2^(-r) computed via IEEE-754 exponent bit shift for speed (r <= 61).
            let exp_bits = (1023u64.saturating_sub(u64::from(r))) << 52;
            sum += f64::from_bits(exp_bits);
        }
        let raw = alpha * m * m / sum;
        if raw <= 2.5 * m && zeros > 0 {
            m * (m / (zeros as f64)).ln()
        } else {
            raw
        }
    }

    /// Serializes to compact bytes: `[precision: u8][registers...]`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.registers.len());
        out.push(self.precision);
        out.extend_from_slice(&self.registers);
        out
    }

    /// Deserializes from bytes produced by [`Self::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SketchError> {
        let Some(&precision) = bytes.first() else {
            return Err(SketchError::MalformedBytes);
        };
        if !(Self::MIN_PRECISION..=Self::MAX_PRECISION).contains(&precision) {
            return Err(SketchError::InvalidPrecision {
                got: precision,
                min: Self::MIN_PRECISION,
                max: Self::MAX_PRECISION,
            });
        }
        let expected = 1usize << precision;
        if bytes.len() != 1 + expected {
            return Err(SketchError::MalformedBytes);
        }
        Ok(Self {
            precision,
            registers: bytes[1..].to_vec(),
        })
    }
}

/// Bounded-memory Count-Min Sketch with conservative update support for heavy-hitter & skew detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountMinSketch {
    width: usize,
    depth: usize,
    total: u64,
    table: Vec<u64>,
}

impl CountMinSketch {
    const MAX_CELLS: usize = 4 * 1024 * 1024; // 32 MiB ceiling against untrusted dimension inputs

    /// Creates a sketch with `width` buckets per row and `depth` independent hash rows.
    pub fn new(width: usize, depth: usize) -> Result<Self, SketchError> {
        if width == 0 || depth == 0 || width.saturating_mul(depth) > Self::MAX_CELLS {
            return Err(SketchError::InvalidDimensions { width, depth });
        }
        Ok(Self {
            width,
            depth,
            total: 0,
            table: vec![0u64; width * depth],
        })
    }

    /// Creates a sketch tuned to `(epsilon, delta)` error bounds (`width = ceil(e/eps)`, `depth = ceil(ln(1/delta))`).
    pub fn from_error_bounds(epsilon: f64, delta: f64) -> Result<Self, SketchError> {
        if !(epsilon > 0.0 && epsilon < 1.0 && delta > 0.0 && delta < 1.0) {
            return Err(SketchError::InvalidDimensions { width: 0, depth: 0 });
        }
        let width = (std::f64::consts::E / epsilon).ceil() as usize;
        let depth = (1.0 / delta).ln().ceil().max(1.0) as usize;
        Self::new(width, depth)
    }

    #[inline]
    pub fn width(&self) -> usize {
        self.width
    }

    #[inline]
    pub fn depth(&self) -> usize {
        self.depth
    }

    #[inline]
    pub fn total(&self) -> u64 {
        self.total
    }

    #[inline]
    fn row_bucket(&self, h1: u64, h2: u64, row: usize) -> usize {
        // Double hashing: h_i = h1 + i * h2 (mod width).
        let combined = h1.wrapping_add((row as u64).wrapping_mul(h2));
        (combined as usize) % self.width
    }

    /// Adds `count` to the key using standard Count-Min updates.
    #[inline]
    pub fn add_u64(&mut self, key: u64, count: u64) {
        let h1 = mix64(key);
        let h2 = mix64(key ^ 0x9e37_79b9_7f4a_7c15) | 1;
        self.add_hashes(h1, h2, count);
    }

    /// Adds `count` to a byte slice using standard Count-Min updates.
    #[inline]
    pub fn add_bytes(&mut self, bytes: &[u8], count: u64) {
        let h1 = hash_bytes_64(bytes, 1);
        let h2 = hash_bytes_64(bytes, 2) | 1;
        self.add_hashes(h1, h2, count);
    }

    #[inline]
    fn add_hashes(&mut self, h1: u64, h2: u64, count: u64) {
        self.total = self.total.saturating_add(count);
        for row in 0..self.depth {
            let idx = row * self.width + self.row_bucket(h1, h2, row);
            self.table[idx] = self.table[idx].saturating_add(count);
        }
    }

    /// Conservative update (Estan & Varghese): increments only counters below `current_min + count`,
    /// sharply reducing over-estimation on skewed/Zipfian workloads (note: not linearly mergeable with deletions).
    #[inline]
    pub fn add_bytes_conservative(&mut self, bytes: &[u8], count: u64) {
        let h1 = hash_bytes_64(bytes, 1);
        let h2 = hash_bytes_64(bytes, 2) | 1;
        self.total = self.total.saturating_add(count);
        let mut min_val = u64::MAX;
        for row in 0..self.depth {
            let idx = row * self.width + self.row_bucket(h1, h2, row);
            min_val = min_val.min(self.table[idx]);
        }
        let target = min_val.saturating_add(count);
        for row in 0..self.depth {
            let idx = row * self.width + self.row_bucket(h1, h2, row);
            if self.table[idx] < target {
                self.table[idx] = target;
            }
        }
    }

    /// Estimates the frequency upper bound of `key`.
    #[inline]
    pub fn estimate_u64(&self, key: u64) -> u64 {
        let h1 = mix64(key);
        let h2 = mix64(key ^ 0x9e37_79b9_7f4a_7c15) | 1;
        self.estimate_hashes(h1, h2)
    }

    /// Estimates the frequency upper bound of `bytes`.
    #[inline]
    pub fn estimate_bytes(&self, bytes: &[u8]) -> u64 {
        let h1 = hash_bytes_64(bytes, 1);
        let h2 = hash_bytes_64(bytes, 2) | 1;
        self.estimate_hashes(h1, h2)
    }

    #[inline]
    fn estimate_hashes(&self, h1: u64, h2: u64) -> u64 {
        let mut min_val = u64::MAX;
        for row in 0..self.depth {
            let idx = row * self.width + self.row_bucket(h1, h2, row);
            min_val = min_val.min(self.table[idx]);
        }
        min_val
    }

    /// Merges another sketch with identical dimensions.
    pub fn merge(&mut self, other: &Self) -> Result<(), SketchError> {
        if self.width != other.width || self.depth != other.depth {
            return Err(SketchError::DimensionMismatch);
        }
        self.total = self.total.saturating_add(other.total);
        for (dst, &src) in self.table.iter_mut().zip(other.table.iter()) {
            *dst = dst.saturating_add(src);
        }
        Ok(())
    }

    /// Resets all counters and total count to zero.
    pub fn clear(&mut self) {
        self.total = 0;
        self.table.fill(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hll_accuracy_and_merge_roundtrip() {
        let mut a = HyperLogLog::new(12).unwrap();
        let mut b = HyperLogLog::new(12).unwrap();
        for i in 0..25_000u64 {
            a.insert_u64(i);
        }
        for i in 15_000..40_000u64 {
            b.insert_u64(i);
        }
        let est_a = a.estimate();
        assert!((est_a - 25_000.0).abs() / 25_000.0 < 0.05, "est_a={est_a}");

        a.merge(&b).unwrap();
        let est_union = a.estimate();
        assert!(
            (est_union - 40_000.0).abs() / 40_000.0 < 0.05,
            "est_union={est_union}"
        );

        let bytes = a.to_bytes();
        let decoded = HyperLogLog::from_bytes(&bytes).unwrap();
        assert_eq!(a, decoded);
    }

    #[test]
    fn hll_small_cardinality_linear_counting() {
        let mut hll = HyperLogLog::default_4k();
        for i in 0..50u64 {
            hll.insert_bytes(format!("domain-{i}.example").as_bytes());
        }
        let est = hll.estimate();
        assert!((est - 50.0).abs() <= 3.0, "est={est}");
    }

    #[test]
    fn count_min_tracks_heavy_hitters_conservatively() {
        let mut cms = CountMinSketch::from_error_bounds(0.01, 0.01).unwrap();
        for i in 0..5_000u64 {
            cms.add_bytes_conservative(format!("cold-{i}").as_bytes(), 1);
        }
        for _ in 0..800 {
            cms.add_bytes_conservative(b"hot.example.com", 1);
        }
        let hot = cms.estimate_bytes(b"hot.example.com");
        let cold = cms.estimate_bytes(b"cold-42");
        assert!((800..=840).contains(&hot), "hot={hot}");
        assert!((1..=35).contains(&cold), "cold={cold}");
    }
}
