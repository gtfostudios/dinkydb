//! Public-safe, zero-dependency deterministic `SplitMix64` PRNG for reproducible fuzzing,
//! randomized jitter, sampling, and load-shedding benchmarks (`#![forbid(unsafe_code)]`).
//!
//! Note: **Not** cryptographically secure; use `dinkydb_sec::token` for security tokens or nonces.

/// Deterministic 64-bit SplitMix64 pseudo-random number generator (8 bytes of state, zero allocs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitMix64(u64);

impl SplitMix64 {
    #[inline]
    pub const fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// Advances state and returns the next well-mixed 64-bit value.
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Returns a uniform `usize` in `[0, bound)` (returns `0` if `bound == 0`).
    #[inline]
    pub fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    /// Returns a uniform `f64` in `[0.0, 1.0)`.
    #[inline]
    pub fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }

    /// Fills `buf` with deterministic pseudo-random bytes.
    pub fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

    /// Picks a deterministic element from `slice`, or `None` if empty.
    #[inline]
    pub fn choose<'a, T>(&mut self, slice: &'a [T]) -> Option<&'a T> {
        if slice.is_empty() {
            None
        } else {
            Some(&slice[self.next_usize(slice.len())])
        }
    }

    /// Computes decorrelated full-jitter exponential backoff in microseconds:
    /// uniform in `[0, min(max_us, base_us << attempt.min(20))]`.
    #[inline]
    pub fn full_jitter_backoff_us(&mut self, attempt: u32, base_us: u64, max_us: u64) -> u64 {
        let cap = base_us
            .saturating_mul(1u64 << attempt.min(20))
            .min(max_us.max(1));
        if cap == 0 {
            0
        } else {
            self.next_u64() % (cap + 1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitmix64_is_deterministic_and_bounded() {
        let mut a = SplitMix64::new(0x5eed_cafe);
        let mut b = SplitMix64::new(0x5eed_cafe);
        for _ in 0..1_000 {
            assert_eq!(a.next_u64(), b.next_u64());
            let f = a.next_f64();
            assert!((0.0..1.0).contains(&f));
            let u = a.next_usize(17);
            assert!(u < 17);
            let _ = b.next_f64();
            let _ = b.next_usize(17);
        }
        assert_eq!(a.next_usize(0), 0);
        assert!(a.choose::<u8>(&[]).is_none());
    }
}
