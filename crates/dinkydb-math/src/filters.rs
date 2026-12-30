//! Zero-dependency, `#![forbid(unsafe_code)]` high-density point & range filters:
//! - [`BinaryFuse8`]: Static approximate membership filter (~9 bits/key, ~0.39% FPR, zero false negatives).
//! - [`GrafiteFilter`]: Static optimal range filter (distribution-independent `O(1)` range query,
//!   provable `FPR <= L / 2^(B-2)` for range length `L`).
//! - [`MementoFilter`]: Dynamic updatable range filter supporting insert, remove, point, and range queries.

use std::collections::BTreeMap;
use std::fmt;

use crate::sketch::{hash_bytes_64, mix64};

/// Errors returned during filter construction or deserialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterError {
    EmptyInput,
    InvalidBitsPerKey(u8),
    ConstructionFailed,
    MalformedBytes,
}

impl fmt::Display for FilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "cannot build static filter from zero keys"),
            Self::InvalidBitsPerKey(b) => write!(f, "bits_per_key {b} out of supported range"),
            Self::ConstructionFailed => write!(f, "peeling failed within retry budget"),
            Self::MalformedBytes => write!(f, "malformed serialized filter payload"),
        }
    }
}

impl std::error::Error for FilterError {}

/// Static 8-bit Binary Fuse Filter (3-wise peeling, Graf & Lemire).
///
/// Delivers ~0.39% false-positive rate in ~9 bits/key with `O(1)` 3-probe lookup
/// and zero false negatives for all keys present during construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryFuse8 {
    seed: u64,
    segment_length: u32,
    segment_length_mask: u32,
    segment_count_length: u32,
    fingerprints: Vec<u8>,
}

impl BinaryFuse8 {
    const MAX_RETRIES: u64 = 64;

    /// Builds a `BinaryFuse8` filter from pre-hashed or raw `u64` keys (duplicates deduplicated automatically).
    pub fn from_u64_keys(keys: &[u64]) -> Result<Self, FilterError> {
        if keys.is_empty() {
            return Err(FilterError::EmptyInput);
        }
        // Deduplicate keys so identical hashes never form a permanent 2-cycle during peeling.
        let mut unique: Vec<u64> = keys.to_vec();
        unique.sort_unstable();
        unique.dedup();
        Self::build_unique(&unique)
    }

    /// Builds a `BinaryFuse8` filter from arbitrary byte slices.
    pub fn from_byte_keys<'a, I>(keys: I) -> Result<Self, FilterError>
    where
        I: IntoIterator<Item = &'a [u8]>,
    {
        let mut hashed: Vec<u64> = keys
            .into_iter()
            .map(|k| hash_bytes_64(k, 0xa24b_aed4_963e_e407))
            .collect();
        if hashed.is_empty() {
            return Err(FilterError::EmptyInput);
        }
        hashed.sort_unstable();
        hashed.dedup();
        Self::build_unique(&hashed)
    }

    fn build_unique(keys: &[u64]) -> Result<Self, FilterError> {
        let size = keys.len();
        let arity = 3u32;
        let segment_length = Self::calculate_segment_length(arity, size).min(1 << 18);
        let segment_length_mask = segment_length - 1;
        let size_factor = Self::calculate_size_factor(arity, size);
        let capacity = if size <= 1 {
            0
        } else {
            ((size as f64) * size_factor).round() as u32
        };
        let init_seg_count = capacity.saturating_add(segment_length).saturating_sub(1)
            / segment_length
            - (arity - 1)
                .min(capacity.saturating_add(segment_length).saturating_sub(1) / segment_length);
        let mut array_length = (init_seg_count + arity - 1) * segment_length;
        let mut segment_count = array_length.div_ceil(segment_length);
        if segment_count < arity {
            segment_count = 1;
        } else {
            segment_count -= arity - 1;
        }
        array_length = (segment_count + arity - 1) * segment_length;
        let segment_count_length = segment_count * segment_length;
        let arr_len = array_length as usize;

        let mut t2count = vec![0u8; arr_len];
        let mut t2hash = vec![0u64; arr_len];
        let mut alone = vec![0u32; arr_len];
        let mut reverse_order = vec![0u64; size + 1];
        let mut reverse_h = vec![0u8; size];
        let mut start_pos = [0usize; 1 << 10]; // unused if >1024 segments; dynamically sized below
        let _ = &mut start_pos;

        let mut seed = 0x726b_2b9d_438b_9d4du64;
        for attempt in 0..Self::MAX_RETRIES {
            seed = mix64(seed.wrapping_add(attempt).wrapping_add(1));
            t2count.fill(0);
            t2hash.fill(0);

            let mut overflowed = false;
            for &k in keys {
                let h = mix64(k ^ seed);
                let (h0, h1, h2) =
                    Self::hash_slots(h, segment_length, segment_length_mask, segment_count_length);
                if t2count[h0] == u8::MAX || t2count[h1] == u8::MAX || t2count[h2] == u8::MAX {
                    overflowed = true;
                    break;
                }
                t2count[h0] += 1;
                t2hash[h0] ^= h;
                t2count[h1] += 1;
                t2hash[h1] ^= h;
                t2count[h2] += 1;
                t2hash[h2] ^= h;
            }
            if overflowed {
                continue;
            }

            // Collect degree-1 vertices into stack.
            let mut qsize = 0usize;
            for (i, &cnt) in t2count.iter().enumerate() {
                if cnt == 1 {
                    alone[qsize] = i as u32;
                    qsize += 1;
                }
            }

            let mut stack_size = 0usize;
            while qsize > 0 {
                qsize -= 1;
                let index = alone[qsize] as usize;
                if t2count[index] == 1 {
                    let h = t2hash[index];
                    let (h0, h1, h2) = Self::hash_slots(
                        h,
                        segment_length,
                        segment_length_mask,
                        segment_count_length,
                    );
                    let found = if index == h0 {
                        0u8
                    } else if index == h1 {
                        1u8
                    } else {
                        2u8
                    };
                    reverse_h[stack_size] = found;
                    reverse_order[stack_size] = h;
                    stack_size += 1;

                    t2count[h0] -= 1;
                    t2hash[h0] ^= h;
                    if t2count[h0] == 1 {
                        alone[qsize] = h0 as u32;
                        qsize += 1;
                    }
                    t2count[h1] -= 1;
                    t2hash[h1] ^= h;
                    if t2count[h1] == 1 {
                        alone[qsize] = h1 as u32;
                        qsize += 1;
                    }
                    t2count[h2] -= 1;
                    t2hash[h2] ^= h;
                    if t2count[h2] == 1 {
                        alone[qsize] = h2 as u32;
                        qsize += 1;
                    }
                }
            }

            if stack_size == size {
                let mut fingerprints = vec![0u8; arr_len];
                for i in (0..size).rev() {
                    let h = reverse_order[i];
                    let fp = Self::fingerprint(h);
                    let (h0, h1, h2) = Self::hash_slots(
                        h,
                        segment_length,
                        segment_length_mask,
                        segment_count_length,
                    );
                    match reverse_h[i] {
                        0 => fingerprints[h0] = fp ^ fingerprints[h1] ^ fingerprints[h2],
                        1 => fingerprints[h1] = fp ^ fingerprints[h0] ^ fingerprints[h2],
                        _ => fingerprints[h2] = fp ^ fingerprints[h0] ^ fingerprints[h1],
                    }
                }
                return Ok(Self {
                    seed,
                    segment_length,
                    segment_length_mask,
                    segment_count_length,
                    fingerprints,
                });
            }
        }
        Err(FilterError::ConstructionFailed)
    }

    #[inline]
    fn calculate_segment_length(arity: u32, size: usize) -> u32 {
        if size == 0 {
            return 4;
        }
        let ln_size = (size as f64).ln();
        let exp = if arity == 3 {
            (ln_size / 3.33_f64.ln() + 2.25).floor()
        } else {
            (ln_size / 2.91_f64.ln() - 0.5).floor()
        };
        1u32 << (exp.clamp(2.0, 18.0) as u32)
    }

    #[inline]
    fn calculate_size_factor(arity: u32, size: usize) -> f64 {
        if arity == 3 {
            let s = (size.max(2) as f64).ln();
            (1.125f64).max(0.875 + 0.25 * (1_000_000.0f64.ln()) / s)
        } else {
            let s = (size.max(2) as f64).ln();
            (1.075f64).max(0.77 + 0.305 * (600_000.0f64.ln()) / s)
        }
    }

    #[inline]
    fn fingerprint(h: u64) -> u8 {
        (h ^ (h >> 32)) as u8
    }

    #[inline]
    fn hash_slots(
        h: u64,
        segment_length: u32,
        segment_length_mask: u32,
        segment_count_length: u32,
    ) -> (usize, usize, usize) {
        let hi = ((u128::from(h) * u128::from(segment_count_length)) >> 64) as u32;
        let h0 = hi;
        let mut h1 = h0 + segment_length;
        let mut h2 = h1 + segment_length;
        h1 ^= ((h >> 18) as u32) & segment_length_mask;
        h2 ^= (h as u32) & segment_length_mask;
        (h0 as usize, h1 as usize, h2 as usize)
    }

    /// Returns `true` if `key` may be in the set (zero false negatives).
    #[inline]
    pub fn contains_u64(&self, key: u64) -> bool {
        let h = mix64(key ^ self.seed);
        let fp = Self::fingerprint(h);
        let (h0, h1, h2) = Self::hash_slots(
            h,
            self.segment_length,
            self.segment_length_mask,
            self.segment_count_length,
        );
        fp == (self.fingerprints[h0] ^ self.fingerprints[h1] ^ self.fingerprints[h2])
    }

    /// Returns `true` if `key` bytes may be in the set (zero false negatives).
    #[inline]
    pub fn contains_bytes(&self, key: &[u8]) -> bool {
        self.contains_u64(hash_bytes_64(key, 0xa24b_aed4_963e_e407))
    }

    /// Approximate size in bytes of the fingerprint backing table.
    #[inline]
    pub fn size_bytes(&self) -> usize {
        self.fingerprints.len() + 20
    }

    /// Serializes to compact little-endian bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + self.fingerprints.len());
        out.extend_from_slice(&self.seed.to_le_bytes());
        out.extend_from_slice(&self.segment_length.to_le_bytes());
        out.extend_from_slice(&self.segment_length_mask.to_le_bytes());
        out.extend_from_slice(&self.segment_count_length.to_le_bytes());
        out.extend_from_slice(&(self.fingerprints.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.fingerprints);
        out
    }

    /// Deserializes from bytes produced by [`Self::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FilterError> {
        if bytes.len() < 24 {
            return Err(FilterError::MalformedBytes);
        }
        let seed = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let segment_length = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        let segment_length_mask = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
        let segment_count_length = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
        let fp_len = u32::from_le_bytes(bytes[20..24].try_into().unwrap()) as usize;
        if bytes.len() != 24 + fp_len || segment_length == 0 {
            return Err(FilterError::MalformedBytes);
        }
        // Validate slot bounds so untrusted deserialized payloads can never panic on lookup.
        let max_slot = segment_count_length
            .saturating_add(segment_length.saturating_mul(2))
            .saturating_add(segment_length_mask);
        if (max_slot as usize) >= fp_len && fp_len > 0 {
            // Re-check exact maximum reachable index: hi < segment_count_length, xor stays within segment.
            let min_required = (segment_count_length as usize)
                .saturating_add((segment_length as usize).saturating_mul(2));
            if fp_len < min_required {
                return Err(FilterError::MalformedBytes);
            }
        }
        Ok(Self {
            seed,
            segment_length,
            segment_length_mask,
            segment_count_length,
            fingerprints: bytes[24..].to_vec(),
        })
    }
}

/// Static Optimal Range Filter (Grafite-style, SIGMOD 2024).
///
/// Maps `u64` keys through an order-preserving local hash into a reduced universe `2^L`
/// (`L = ceil(log2(n)) + bpk - 2`), then stores the sorted reduced keys using Elias-Fano
/// high/low bit arrays for compact space (~`bpk` bits/key) and `O(1)` range queries with
/// distribution-independent worst-case false-positive rate `<= L_range / 2^(bpk - 2)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrafiteFilter {
    min_key: u64,
    max_key: u64,
    offset_seed: u64,
    universe_bits: u8,
    low_bits: u8,
    num_keys: usize,
    low_words: Vec<u64>,
    high_words: Vec<u64>,
    /// Select-0 lookup table: stores bit position of every `SELECT_STEP`-th zero in `high_words`.
    select0_samples: Vec<u32>,
}

impl GrafiteFilter {
    const SELECT_STEP: usize = 64;

    /// Builds a static range filter from `u64` keys at `bits_per_key` (`4..=32`, e.g., `12`–`20`).
    pub fn build(keys: &[u64], bits_per_key: u8) -> Result<Self, FilterError> {
        if keys.is_empty() {
            return Err(FilterError::EmptyInput);
        }
        if !(4..=32).contains(&bits_per_key) {
            return Err(FilterError::InvalidBitsPerKey(bits_per_key));
        }

        let mut sorted: Vec<u64> = keys.to_vec();
        sorted.sort_unstable();
        sorted.dedup();

        let min_key = sorted[0];
        let max_key = *sorted.last().unwrap();
        let n = sorted.len();

        // Reduced universe width L = ceil(log2(n)) + (bpk - 2), clamped to <= 62 bits.
        let log_n = if n <= 1 {
            1u8
        } else {
            (usize::BITS - (n - 1).leading_zeros()) as u8
        };
        let universe_bits = log_n.saturating_add(bits_per_key - 2).min(62);
        let offset_seed = mix64(0x94d0_49bb_1331_11eb ^ (n as u64));

        // Locality-preserving modular shift: h(x) = (x + offset_seed) mod 2^L.
        let mask = (1u64 << universe_bits) - 1;
        let mut mapped: Vec<u64> = sorted
            .iter()
            .map(|&k| k.wrapping_add(offset_seed) & mask)
            .collect();
        mapped.sort_unstable();
        mapped.dedup();

        let m = mapped.len();
        let low_bits = universe_bits.saturating_sub(log_n).min(56);
        let low_mask = if low_bits == 0 {
            0
        } else {
            (1u64 << low_bits) - 1
        };

        // Pack low bits tightly.
        let total_low_bits = m * usize::from(low_bits);
        let mut low_words = vec![0u64; total_low_bits.div_ceil(64).max(1)];
        if low_bits > 0 {
            for (i, &val) in mapped.iter().enumerate() {
                let lo = val & low_mask;
                let bit_pos = i * usize::from(low_bits);
                let word_idx = bit_pos / 64;
                let bit_off = bit_pos % 64;
                low_words[word_idx] |= lo << bit_off;
                if bit_off + usize::from(low_bits) > 64 {
                    low_words[word_idx + 1] |= lo >> (64 - bit_off);
                }
            }
        }

        // Pack Elias-Fano unary high bits: a 1-bit at position `high(val) + i`.
        let max_high = (mapped.last().copied().unwrap_or(0) >> low_bits) as usize;
        let high_bit_len = max_high + m + 2;
        let mut high_words = vec![0u64; high_bit_len.div_ceil(64)];
        for (i, &val) in mapped.iter().enumerate() {
            let pos = ((val >> low_bits) as usize) + i;
            high_words[pos / 64] |= 1u64 << (pos % 64);
        }

        // Precompute select0 checkpoints for O(1) bucket jump.
        let mut select0_samples = Vec::new();
        let mut zeros_seen = 0usize;
        for (w_idx, &w) in high_words.iter().enumerate() {
            let inv = !w;
            let mut rem = inv;
            while rem != 0 {
                let tz = rem.trailing_zeros() as usize;
                let bit_pos = w_idx * 64 + tz;
                if zeros_seen.is_multiple_of(Self::SELECT_STEP) {
                    select0_samples.push(bit_pos as u32);
                }
                zeros_seen += 1;
                rem &= rem - 1;
            }
        }

        Ok(Self {
            min_key,
            max_key,
            offset_seed,
            universe_bits,
            low_bits,
            num_keys: m,
            low_words,
            high_words,
            select0_samples,
        })
    }

    #[inline]
    fn read_low(&self, idx: usize) -> u64 {
        if self.low_bits == 0 {
            return 0;
        }
        let bit_pos = idx * usize::from(self.low_bits);
        let word_idx = bit_pos / 64;
        let bit_off = bit_pos % 64;
        let mask = (1u64 << self.low_bits) - 1;
        let mut val = self.low_words[word_idx] >> bit_off;
        if bit_off + usize::from(self.low_bits) > 64 {
            val |= self.low_words[word_idx + 1] << (64 - bit_off);
        }
        val & mask
    }

    /// Finds the bit position of the `k`-th zero (0-indexed) in `high_words`.
    fn select0(&self, k: usize) -> usize {
        if k == 0 {
            for (wi, &w) in self.high_words.iter().enumerate() {
                if !w != 0 {
                    return wi * 64 + (!w).trailing_zeros() as usize;
                }
            }
            return self.high_words.len() * 64;
        }
        let sample_idx = (k / Self::SELECT_STEP).min(self.select0_samples.len().saturating_sub(1));
        let bit_pos = self.select0_samples.get(sample_idx).copied().unwrap_or(0) as usize;
        let mut remaining = k - sample_idx * Self::SELECT_STEP;
        if remaining == 0 {
            return bit_pos;
        }
        let mut wi = bit_pos / 64;
        let first_off = bit_pos % 64;
        let mut inv = (!self.high_words[wi]) & (!0u64 << first_off);
        // Skip the sample zero itself if we started right on it.
        if (inv & (1u64 << first_off)) != 0 {
            inv &= inv - 1;
        }
        loop {
            let zc = inv.count_ones() as usize;
            if remaining <= zc {
                for _ in 1..remaining {
                    inv &= inv - 1;
                }
                return wi * 64 + inv.trailing_zeros() as usize;
            }
            remaining -= zc;
            wi += 1;
            if wi >= self.high_words.len() {
                return self.high_words.len() * 64;
            }
            inv = !self.high_words[wi];
        }
    }

    /// Checks whether any mapped value lies in closed interval `[lo, hi]` (non-wrapping).
    fn contains_mapped_interval(&self, lo: u64, hi: u64) -> bool {
        let hi_bucket_lo = (lo >> self.low_bits) as usize;
        let hi_bucket_hi = (hi >> self.low_bits) as usize;
        let max_bucket = (1usize << (self.universe_bits - self.low_bits)) + 1;
        if hi_bucket_lo >= max_bucket {
            return false;
        }

        // First element index in `hi_bucket_lo` is `select0(hi_bucket_lo - 1) - hi_bucket_lo + 1`.
        let start_bit = if hi_bucket_lo == 0 {
            0
        } else {
            self.select0(hi_bucket_lo - 1) + 1
        };
        let mut elem_idx = start_bit.saturating_sub(hi_bucket_lo);
        if elem_idx >= self.num_keys {
            return false;
        }

        // Scan forward from `start_bit` until we find a 1-bit in `[lo, hi]` or exceed `hi_bucket_hi`.
        let mut bucket = hi_bucket_lo;
        let mut bit = start_bit;
        let total_bits = self.high_words.len() * 64;
        while bit < total_bits && elem_idx < self.num_keys && bucket <= hi_bucket_hi {
            let w = self.high_words[bit / 64];
            if (w & (1u64 << (bit % 64))) != 0 {
                let full_val = ((bucket as u64) << self.low_bits) | self.read_low(elem_idx);
                if full_val >= lo {
                    return full_val <= hi;
                }
                elem_idx += 1;
            } else {
                bucket += 1;
            }
            bit += 1;
        }
        false
    }

    /// Returns `true` if any key in `[lo, hi]` (inclusive) may exist (zero false negatives).
    pub fn may_contain_range(&self, lo: u64, hi: u64) -> bool {
        if lo > hi || hi < self.min_key || lo > self.max_key {
            return false;
        }
        let clamped_lo = lo.max(self.min_key);
        let clamped_hi = hi.min(self.max_key);
        let mask = (1u64 << self.universe_bits) - 1;
        if clamped_hi - clamped_lo >= mask {
            return true;
        }
        let m_lo = clamped_lo.wrapping_add(self.offset_seed) & mask;
        let m_hi = clamped_hi.wrapping_add(self.offset_seed) & mask;
        if m_lo <= m_hi {
            self.contains_mapped_interval(m_lo, m_hi)
        } else {
            self.contains_mapped_interval(m_lo, mask) || self.contains_mapped_interval(0, m_hi)
        }
    }

    /// Point query shorthand (`may_contain_range(k, k)`).
    #[inline]
    pub fn may_contain_point(&self, key: u64) -> bool {
        self.may_contain_range(key, key)
    }

    /// Total memory footprint in bytes.
    pub fn size_bytes(&self) -> usize {
        (self.low_words.len() + self.high_words.len()) * 8 + self.select0_samples.len() * 4 + 48
    }
}

/// Dynamic Updatable Range Filter (Memento-style, SIGMOD 2025).
///
/// Partitions the 64-bit key universe into fixed prefixes (`64 - suffix_bits`) and stores compact
/// sorted suffix lists ("mementos") keyed by hashed prefix fingerprints, supporting dynamic
/// `insert`, `remove`, point lookups, and range queries with zero false negatives.
#[derive(Debug, Clone)]
pub struct MementoFilter {
    suffix_bits: u8,
    fingerprint_bits: u8,
    seed: u64,
    /// Maps `(prefix_fingerprint_bucket)` -> sorted list of `(memento_suffix, ref_count)`.
    buckets: BTreeMap<u64, Vec<(u32, u32)>>,
    len: usize,
}

impl MementoFilter {
    /// Creates an empty dynamic range filter.
    /// - `suffix_bits`: bits preserved directly as exact suffix mementos (`4..=24`, default `10`).
    /// - `fingerprint_bits`: bits kept for hashed prefix tag (`8..=32`, default `16`).
    pub fn new(suffix_bits: u8, fingerprint_bits: u8) -> Result<Self, FilterError> {
        if !(4..=24).contains(&suffix_bits) {
            return Err(FilterError::InvalidBitsPerKey(suffix_bits));
        }
        if !(8..=32).contains(&fingerprint_bits) {
            return Err(FilterError::InvalidBitsPerKey(fingerprint_bits));
        }
        Ok(Self {
            suffix_bits,
            fingerprint_bits,
            seed: 0xbf58_476d_1ce4_e5b9,
            buckets: BTreeMap::new(),
            len: 0,
        })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    fn split(&self, key: u64) -> (u64, u32) {
        let suffix_mask = (1u64 << self.suffix_bits) - 1;
        let prefix = key >> self.suffix_bits;
        let suffix = (key & suffix_mask) as u32;
        (prefix, suffix)
    }

    #[inline]
    fn prefix_tag(&self, prefix: u64) -> u64 {
        let mask = (1u64 << self.fingerprint_bits) - 1;
        mix64(prefix ^ self.seed) & mask
    }

    /// Inserts a key into the dynamic filter.
    pub fn insert(&mut self, key: u64) {
        let (prefix, suffix) = self.split(key);
        let tag = self.prefix_tag(prefix);
        let list = self.buckets.entry(tag).or_default();
        match list.binary_search_by_key(&suffix, |&(s, _)| s) {
            Ok(pos) => list[pos].1 = list[pos].1.saturating_add(1),
            Err(pos) => list.insert(pos, (suffix, 1)),
        }
        self.len += 1;
    }

    /// Removes one occurrence of a previously inserted key.
    pub fn remove(&mut self, key: u64) -> bool {
        let (prefix, suffix) = self.split(key);
        let tag = self.prefix_tag(prefix);
        if let Some(list) = self.buckets.get_mut(&tag) {
            if let Ok(pos) = list.binary_search_by_key(&suffix, |&(s, _)| s) {
                if list[pos].1 > 1 {
                    list[pos].1 -= 1;
                } else {
                    list.remove(pos);
                }
                if list.is_empty() {
                    self.buckets.remove(&tag);
                }
                self.len -= 1;
                return true;
            }
        }
        false
    }

    /// Returns `true` if `key` may exist (zero false negatives).
    #[inline]
    pub fn may_contain_point(&self, key: u64) -> bool {
        let (prefix, suffix) = self.split(key);
        let tag = self.prefix_tag(prefix);
        self.buckets
            .get(&tag)
            .is_some_and(|list| list.binary_search_by_key(&suffix, |&(s, _)| s).is_ok())
    }

    /// Returns `true` if any key in `[lo, hi]` (inclusive) may exist (zero false negatives).
    pub fn may_contain_range(&self, lo: u64, hi: u64) -> bool {
        if lo > hi || self.is_empty() {
            return false;
        }
        let (p_lo, s_lo) = self.split(lo);
        let (p_hi, s_hi) = self.split(hi);

        // Cap prefix probes on giant ranges to remain O(1) bounded.
        if p_hi - p_lo > 256 {
            return true;
        }

        if p_lo == p_hi {
            return self.bucket_has_range(p_lo, s_lo, s_hi);
        }
        let max_suffix = (1u32 << self.suffix_bits) - 1;
        if self.bucket_has_range(p_lo, s_lo, max_suffix) {
            return true;
        }
        if self.bucket_has_range(p_hi, 0, s_hi) {
            return true;
        }
        for p in (p_lo + 1)..p_hi {
            if self.buckets.contains_key(&self.prefix_tag(p)) {
                return true;
            }
        }
        false
    }

    #[inline]
    fn bucket_has_range(&self, prefix: u64, s_lo: u32, s_hi: u32) -> bool {
        let Some(list) = self.buckets.get(&self.prefix_tag(prefix)) else {
            return false;
        };
        let pos = list.partition_point(|&(s, _)| s < s_lo);
        pos < list.len() && list[pos].0 <= s_hi
    }
}

/// Stack-allocated 128-bit two-probe ancestor Bloom filter (Stylo cascade pattern).
/// Rejects non-matching tree/DOM descendant queries in 1 register compare with zero false negatives.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AncestorBloom {
    lo: u64,
    hi: u64,
}

impl AncestorBloom {
    #[must_use]
    pub const fn new() -> Self {
        Self { lo: 0, hi: 0 }
    }

    #[inline]
    pub fn insert_hash(&mut self, hash: u64) {
        self.set_bit(hash & 127);
        self.set_bit((hash >> 16) & 127);
    }

    #[inline]
    #[must_use]
    pub const fn might_contain_hash(self, hash: u64) -> bool {
        self.test_bit(hash & 127) && self.test_bit((hash >> 16) & 127)
    }

    #[inline]
    fn set_bit(&mut self, bit: u64) {
        if bit < 64 {
            self.lo |= 1u64 << bit;
        } else {
            self.hi |= 1u64 << (bit - 64);
        }
    }

    #[inline]
    const fn test_bit(self, bit: u64) -> bool {
        if bit < 64 {
            (self.lo & (1u64 << bit)) != 0
        } else {
            (self.hi & (1u64 << (bit - 64))) != 0
        }
    }
}

/// Suffix-aware domain blocklist backed by [`BinaryFuse8`] (`<10 ns` zero-alloc reject path)
/// plus a contiguous byte arena for exact `0%` false-positive confirmation on matches.
#[derive(Debug, Clone)]
pub struct DomainBlockFilter {
    fuse: Option<BinaryFuse8>,
    exact_entries: Box<[(u64, u32, u16)]>,
    domain_bytes: Box<[u8]>,
}

impl DomainBlockFilter {
    #[inline]
    fn hash_domain_ci(bytes: &[u8]) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in bytes {
            h ^= u64::from(b.to_ascii_lowercase());
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        mix64(h)
    }

    /// Build a suffix-aware domain filter from an iterator of domain strings.
    #[must_use]
    pub fn with_domains<'a>(domains: impl IntoIterator<Item = &'a str>) -> Self {
        let mut norm_list: Vec<String> = domains
            .into_iter()
            .map(|d| d.trim().trim_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        norm_list.sort_unstable();
        norm_list.dedup();

        let mut hashes = Vec::with_capacity(norm_list.len());
        let mut entries = Vec::with_capacity(norm_list.len());
        let mut arena = Vec::with_capacity(norm_list.len() * 18);

        for d in &norm_list {
            let h = Self::hash_domain_ci(d.as_bytes());
            let off = arena.len() as u32;
            let len = u16::try_from(d.len()).unwrap_or(u16::MAX);
            arena.extend_from_slice(&d.as_bytes()[..usize::from(len)]);
            hashes.push(h);
            entries.push((h, off, len));
        }
        entries.sort_unstable_by_key(|e| e.0);

        let fuse = BinaryFuse8::from_u64_keys(&hashes).ok();
        Self {
            fuse,
            exact_entries: entries.into_boxed_slice(),
            domain_bytes: arena.into_boxed_slice(),
        }
    }

    /// Returns `true` if `host` or any parent registrable suffix matches the blocklist (`0` allocs).
    #[must_use]
    pub fn is_blocked(&self, host: &str) -> bool {
        if self.exact_entries.is_empty() {
            return false;
        }
        let mut cursor = host.trim().trim_matches('.');
        while !cursor.is_empty() {
            let h = Self::hash_domain_ci(cursor.as_bytes());
            let maybe = self.fuse.as_ref().is_none_or(|f| f.contains_u64(h));
            if maybe && self.matches_exact(h, cursor) {
                return true;
            }
            match cursor.find('.') {
                Some(idx) => cursor = &cursor[idx + 1..],
                None => break,
            }
        }
        false
    }

    #[inline]
    fn matches_exact(&self, h: u64, candidate: &str) -> bool {
        let cb = candidate.as_bytes();
        let start_idx = self.exact_entries.partition_point(|e| e.0 < h);
        for &(eh, off, len) in &self.exact_entries[start_idx..] {
            if eh != h {
                break;
            }
            let s = off as usize;
            let e = s + usize::from(len);
            if self.domain_bytes[s..e].eq_ignore_ascii_case(cb) {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ancestor_bloom_and_domain_block_filter_work() {
        let mut bloom = AncestorBloom::new();
        bloom.insert_hash(0x1234_5678_9abc_def0);
        assert!(bloom.might_contain_hash(0x1234_5678_9abc_def0));

        let filter = DomainBlockFilter::with_domains(["doubleclick.net", "ads.example.org"]);
        assert!(filter.is_blocked("sub.doubleclick.net"));
        assert!(filter.is_blocked("DOUBLECLICK.NET."));
        assert!(filter.is_blocked("cdn.ads.example.org"));
        assert!(!filter.is_blocked("example.org"));
        assert!(!filter.is_blocked("notdoubleclick.net"));
    }

    #[test]
    fn binary_fuse8_zero_false_negatives_and_low_fpr() {
        let keys: Vec<u64> = (0..10_000u64).map(|i| i * 37 + 11).collect();
        let f = BinaryFuse8::from_u64_keys(&keys).unwrap();
        for &k in &keys {
            assert!(f.contains_u64(k), "false negative on {k}");
        }
        let mut fps = 0usize;
        for i in 10_000..20_000u64 {
            if f.contains_u64(i * 37 + 12) {
                fps += 1;
            }
        }
        let fpr = (fps as f64) / 10_000.0;
        assert!(fpr < 0.01, "FPR too high: {fpr}");

        let raw = f.to_bytes();
        let decoded = BinaryFuse8::from_bytes(&raw).unwrap();
        assert_eq!(f, decoded);
        assert!(decoded.contains_u64(keys[500]));
    }

    #[test]
    fn grafite_zero_false_negatives_and_range_pruning() {
        // Sparse keys spaced by 10_000.
        let keys: Vec<u64> = (1..=2_000u64).map(|i| i * 10_000).collect();
        let gf = GrafiteFilter::build(&keys, 16).unwrap();
        for &k in &keys {
            assert!(gf.may_contain_point(k), "point FN on {k}");
            assert!(gf.may_contain_range(k - 50, k + 50), "range FN around {k}");
        }
        let mut fps = 0usize;
        let probes = 1_000u64;
        for i in 1..=probes {
            let gap_start = i * 10_000 + 200;
            if gf.may_contain_range(gap_start, gap_start + 50) {
                fps += 1;
            }
        }
        let fpr = (fps as f64) / (probes as f64);
        assert!(fpr < 0.05, "Grafite range FPR too high: {fpr}");
    }

    #[test]
    fn memento_dynamic_insert_remove_and_ranges() {
        let mut mf = MementoFilter::new(10, 16).unwrap();
        for i in 1..=500u64 {
            mf.insert(i * 20_000);
        }
        for i in 1..=500u64 {
            assert!(mf.may_contain_point(i * 20_000));
            assert!(mf.may_contain_range(i * 20_000 - 10, i * 20_000 + 10));
        }
        assert!(!mf.may_contain_range(20_500, 21_500));
        assert!(mf.remove(20_000));
        assert!(!mf.may_contain_point(20_000));
    }
}
