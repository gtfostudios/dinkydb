//! Learned Compression (`LeCo`, SIGMOD 2024 — `#![forbid(unsafe_code)]`):
//! Fits linear serial-correlation models `y_i = round(intercept + slope * i)` over `u64` columns
//! and bit-packs only zigzag-encoded integer residuals, providing both high compression ratios
//! and `O(1)` random element access without decoding the entire block.

use crate::columnar::fastlanes::bits_needed_u64;

/// ZigZag maps signed `i64` residuals (`0, -1, 1, -2, 2, ...`) to compact unsigned `u64` (`0, 1, 2, 3, 4, ...`).
#[inline]
const fn zigzag_encode(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

#[inline]
const fn zigzag_decode(u: u64) -> i64 {
    ((u >> 1) as i64) ^ (-((u & 1) as i64))
}

/// Learned-compression (`LeCo`) block with linear trend + bit-packed zigzag residuals.
#[derive(Debug, Clone, PartialEq)]
pub struct LeCoBlock {
    len: usize,
    // Keep `base` as an exact integer so values above 2^53 never lose f64 mantissa bits.
    base: u64,
    intercept_delta: f64,
    slope: f64,
    bit_width: u8,
    raw_fallback: bool,
    packed_residuals: Vec<u64>,
}

impl Eq for LeCoBlock {}

impl LeCoBlock {
    /// Fits an ordinary-least-squares linear model on `values` and packs the exact integer residuals.
    pub fn encode(values: &[u64]) -> Self {
        let n = values.len();
        if n == 0 {
            return Self {
                len: 0,
                base: 0,
                intercept_delta: 0.0,
                slope: 0.0,
                bit_width: 0,
                raw_fallback: false,
                packed_residuals: Vec::new(),
            };
        }
        let base = values[0];
        if n == 1 {
            return Self {
                len: 1,
                base,
                intercept_delta: 0.0,
                slope: 0.0,
                bit_width: 0,
                raw_fallback: false,
                packed_residuals: Vec::new(),
            };
        }

        // Shift by `values[0]` before OLS and keep `base` separate from `intercept_delta`
        // so high-bit u64 columns retain full 64-bit precision.
        let nf = n as f64;
        let mean_x = (nf - 1.0) * 0.5;
        let mut min_v = u64::MAX;
        let mut max_v = 0u64;
        for &v in values {
            min_v = min_v.min(v);
            max_v = max_v.max(v);
        }
        let i64_safe = (max_v - min_v) <= (i64::MAX as u64)
            && (base >= min_v && base - min_v <= i64::MAX as u64)
            && (max_v >= base && max_v - base <= i64::MAX as u64);

        let (sum_y, sum_xy) = if i64_safe {
            // 4-way unrolled FP accumulators with zero `i128` software libcalls (`__floattidf`).
            let mut sy0 = 0.0f64;
            let mut sy1 = 0.0f64;
            let mut sy2 = 0.0f64;
            let mut sy3 = 0.0f64;
            let mut sxy0 = 0.0f64;
            let mut sxy1 = 0.0f64;
            let mut sxy2 = 0.0f64;
            let mut sxy3 = 0.0f64;
            let mut i = 0usize;
            while i + 4 <= n {
                let y0 = (values[i].wrapping_sub(base) as i64) as f64;
                let y1 = (values[i + 1].wrapping_sub(base) as i64) as f64;
                let y2 = (values[i + 2].wrapping_sub(base) as i64) as f64;
                let y3 = (values[i + 3].wrapping_sub(base) as i64) as f64;
                let x = i as f64;
                sy0 += y0;
                sy1 += y1;
                sy2 += y2;
                sy3 += y3;
                sxy0 = x.mul_add(y0, sxy0);
                sxy1 = (x + 1.0).mul_add(y1, sxy1);
                sxy2 = (x + 2.0).mul_add(y2, sxy2);
                sxy3 = (x + 3.0).mul_add(y3, sxy3);
                i += 4;
            }
            while i < n {
                let y = (values[i].wrapping_sub(base) as i64) as f64;
                sy0 += y;
                sxy0 = (i as f64).mul_add(y, sxy0);
                i += 1;
            }
            ((sy0 + sy1) + (sy2 + sy3), (sxy0 + sxy1) + (sxy2 + sxy3))
        } else {
            let mut sy = 0.0f64;
            let mut sxy = 0.0f64;
            for (i, &v) in values.iter().enumerate() {
                let x = i as f64;
                let y = (v as i128 - base as i128) as f64;
                sy += y;
                sxy += x * y;
            }
            (sy, sxy)
        };
        let mean_y = sum_y / nf;
        let var_x = nf * (nf * nf - 1.0) / 12.0;
        let raw_slope = if var_x > 0.0 {
            (sum_xy - nf * mean_x * mean_y) / var_x
        } else {
            0.0
        };
        let raw_intercept_delta = mean_y - raw_slope * mean_x;
        let (intercept_delta, slope) = if raw_intercept_delta.is_finite() && raw_slope.is_finite() {
            (raw_intercept_delta, raw_slope)
        } else {
            (0.0, 0.0)
        };

        // Compute exact signed residuals relative to `predict_u64(i)` and check overflow safety.
        let mut zz = Vec::with_capacity(n);
        let mut max_zz = 0u64;
        let mut fallback_raw = false;
        let e0 = intercept_delta;
        let e1 = intercept_delta + slope * ((n - 1) as f64);
        let fast_pred = i64_safe
            && e0.is_finite()
            && e1.is_finite()
            && e0.abs() < 2_251_799_813_685_248.0
            && e1.abs() < 2_251_799_813_685_248.0
            && {
                let min_e = e0.min(e1).floor() as i64;
                let max_e = e0.max(e1).ceil() as i64;
                let min_ok = min_e >= 0 || base >= min_e.unsigned_abs();
                let max_ok = max_e <= 0 || base <= u64::MAX - (max_e as u64);
                min_ok && max_ok
            };

        if fast_pred {
            // Fast path: endpoint range check guarantees zero `i128` casts or clamps.
            for (i, &v) in values.iter().enumerate() {
                let est = (intercept_delta + slope * (i as f64)).round() as i64;
                let pred = base.wrapping_add_signed(est);
                let diff = v.wrapping_sub(pred) as i64;
                // Confirm no wrap beyond signed i64 range when subtracting pred.
                if (v >= pred && diff < 0) || (v < pred && diff > 0) {
                    fallback_raw = true;
                    break;
                }
                let z = zigzag_encode(diff);
                max_zz = max_zz.max(z);
                zz.push(z);
            }
        } else {
            for (i, &v) in values.iter().enumerate() {
                let pred = Self::predict_u64(base, intercept_delta, slope, i);
                let diff = (v as i128) - (pred as i128);
                if diff < i64::MIN as i128 || diff > i64::MAX as i128 {
                    fallback_raw = true;
                    break;
                }
                let z = zigzag_encode(diff as i64);
                max_zz = max_zz.max(z);
                zz.push(z);
            }
        }

        if fallback_raw {
            // Degenerate huge-jump input: store raw 64-bit values explicitly without magic sentinels.
            return Self {
                len: n,
                base: 0,
                intercept_delta: 0.0,
                slope: 0.0,
                bit_width: 64,
                raw_fallback: true,
                packed_residuals: values.to_vec(),
            };
        }

        let bit_width = bits_needed_u64(max_zz);
        let packed_residuals = pack_linear_u64(&zz, bit_width);
        Self {
            len: n,
            base,
            intercept_delta,
            slope,
            bit_width,
            raw_fallback: false,
            packed_residuals,
        }
    }

    #[inline]
    fn predict_u64(base: u64, intercept_delta: f64, slope: f64, index: usize) -> u64 {
        let est = (intercept_delta + slope * (index as f64)).round();
        if !est.is_finite() {
            return base;
        }
        let delta = if est <= -(u64::MAX as f64) {
            -(u64::MAX as i128)
        } else if est >= u64::MAX as f64 {
            u64::MAX as i128
        } else {
            est as i128
        };
        ((base as i128) + delta).clamp(0, u64::MAX as i128) as u64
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
    pub fn bit_width(&self) -> u8 {
        self.bit_width
    }

    /// `O(1)` random element access without decompressing the block.
    #[inline]
    pub fn get(&self, index: usize) -> Option<u64> {
        if index >= self.len {
            return None;
        }
        if self.raw_fallback {
            return self.packed_residuals.get(index).copied();
        }
        let pred = Self::predict_u64(self.base, self.intercept_delta, self.slope, index);
        if self.bit_width == 0 {
            return Some(pred);
        }
        let z = read_linear_u64(&self.packed_residuals, index, self.bit_width);
        let diff = zigzag_decode(z);
        Some(pred.wrapping_add_signed(diff))
    }

    /// Decodes the entire block into a contiguous `Vec<u64>` using tiled SIMD FMA prediction.
    pub fn decode_all(&self) -> Vec<u64> {
        if self.len == 0 {
            return Vec::new();
        }
        if self.raw_fallback {
            return self.packed_residuals[..self.len.min(self.packed_residuals.len())].to_vec();
        }
        let mut out = vec![0u64; self.len];
        const TILE: usize = 1024;
        let mut res_tile = [0u64; TILE];
        let mut start = 0usize;
        while start < self.len {
            let take = (self.len - start).min(TILE);
            if self.bit_width == 0 {
                res_tile[..take].fill(0);
            } else {
                unpack_linear_chunk(
                    &self.packed_residuals,
                    start,
                    take,
                    self.bit_width,
                    &mut res_tile[..take],
                );
            }
            dinkydb_hw::leco_decode_linear_u64(
                &res_tile[..take],
                self.base,
                self.intercept_delta,
                self.slope,
                start,
                &mut out[start..start + take],
            );
            start += take;
        }
        out
    }

    /// Evaluates inclusive unsigned range `lo <= v <= hi` via zero-alloc stack tiles and SIMD.
    pub fn filter_range(&self, lo: u64, hi: u64) -> Vec<u32> {
        if self.len == 0 || lo > hi {
            return Vec::new();
        }
        let mut matches = Vec::new();
        if self.raw_fallback {
            let slice = &self.packed_residuals[..self.len.min(self.packed_residuals.len())];
            dinkydb_hw::filter_range_u64_indices(slice, 0, lo, hi, &mut matches);
            return matches;
        }
        const TILE: usize = 1024;
        let mut res_tile = [0u64; TILE];
        let mut val_tile = [0u64; TILE];
        let mut start = 0usize;
        while start < self.len {
            let take = (self.len - start).min(TILE);
            if self.bit_width == 0 {
                res_tile[..take].fill(0);
            } else {
                unpack_linear_chunk(
                    &self.packed_residuals,
                    start,
                    take,
                    self.bit_width,
                    &mut res_tile[..take],
                );
            }
            dinkydb_hw::leco_decode_linear_u64(
                &res_tile[..take],
                self.base,
                self.intercept_delta,
                self.slope,
                start,
                &mut val_tile[..take],
            );
            dinkydb_hw::filter_range_u64_indices(
                &val_tile[..take],
                start as u32,
                lo,
                hi,
                &mut matches,
            );
            start += take;
        }
        matches
    }

    /// Serializes this `LeCo` block directly without decoding or re-fitting the linear model.
    pub fn encode_wire(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.len as u32).to_le_bytes());
        out.extend_from_slice(&self.base.to_le_bytes());
        out.extend_from_slice(&self.intercept_delta.to_le_bytes());
        out.extend_from_slice(&self.slope.to_le_bytes());
        out.push(self.bit_width);
        out.push(u8::from(self.raw_fallback));
        out.extend_from_slice(&(self.packed_residuals.len() as u32).to_le_bytes());
        for &w in &self.packed_residuals {
            out.extend_from_slice(&w.to_le_bytes());
        }
    }

    /// Deserializes a `LeCo` block written by [`LeCoBlock::encode_wire`], advancing `pos`.
    pub fn decode_wire(buf: &[u8], pos: &mut usize) -> Option<Self> {
        if *pos + 34 > buf.len() {
            return None;
        }
        let len = u32::from_le_bytes(buf[*pos..*pos + 4].try_into().ok()?) as usize;
        *pos += 4;
        let base = u64::from_le_bytes(buf[*pos..*pos + 8].try_into().ok()?);
        *pos += 8;
        let intercept_delta = f64::from_le_bytes(buf[*pos..*pos + 8].try_into().ok()?);
        *pos += 8;
        let slope = f64::from_le_bytes(buf[*pos..*pos + 8].try_into().ok()?);
        *pos += 8;
        let bit_width = buf[*pos];
        *pos += 1;
        let raw_fallback = buf[*pos] != 0;
        *pos += 1;
        if bit_width > 64 {
            return None;
        }
        let nwords = u32::from_le_bytes(buf[*pos..*pos + 4].try_into().ok()?) as usize;
        *pos += 4;
        if *pos + nwords.checked_mul(8)? > buf.len() {
            return None;
        }
        let mut packed_residuals = Vec::with_capacity(nwords);
        for _ in 0..nwords {
            packed_residuals.push(u64::from_le_bytes(buf[*pos..*pos + 8].try_into().ok()?));
            *pos += 8;
        }
        Some(Self {
            len,
            base,
            intercept_delta,
            slope,
            bit_width,
            raw_fallback,
            packed_residuals,
        })
    }

    #[inline]
    pub fn size_bytes(&self) -> usize {
        self.packed_residuals.len() * 8 + 40
    }
}

fn pack_linear_u64(values: &[u64], bit_width: u8) -> Vec<u64> {
    if bit_width == 0 || values.is_empty() {
        return Vec::new();
    }
    let bw = usize::from(bit_width);
    let mask = if bit_width == 64 {
        u64::MAX
    } else {
        (1u64 << bit_width) - 1
    };
    let mut words = vec![0u64; (values.len() * bw).div_ceil(64)];
    for (i, &raw) in values.iter().enumerate() {
        let v = raw & mask;
        let bit_pos = i * bw;
        let wi = bit_pos / 64;
        let bo = bit_pos % 64;
        words[wi] |= v << bo;
        if bo + bw > 64 {
            words[wi + 1] |= v >> (64 - bo);
        }
    }
    words
}

#[inline]
fn read_linear_u64(words: &[u64], index: usize, bit_width: u8) -> u64 {
    let bw = usize::from(bit_width);
    let mask = if bit_width == 64 {
        u64::MAX
    } else {
        (1u64 << bit_width) - 1
    };
    let bit_pos = index * bw;
    let wi = bit_pos / 64;
    let bo = bit_pos % 64;
    let mut v = words[wi] >> bo;
    if bo + bw > 64 {
        v |= words[wi + 1] << (64 - bo);
    }
    v & mask
}

#[inline]
fn unpack_linear_chunk(words: &[u64], start: usize, count: usize, bit_width: u8, dst: &mut [u64]) {
    if bit_width == 64 {
        dst[..count].copy_from_slice(&words[start..start + count]);
        return;
    }
    let bw = usize::from(bit_width);
    let mask = (1u64 << bit_width) - 1;
    let mut bit_pos = start * bw;
    for slot in &mut dst[..count] {
        let wi = bit_pos / 64;
        let bo = bit_pos % 64;
        let mut v = words[wi] >> bo;
        if bo + bw > 64 {
            v |= words[wi + 1] << (64 - bo);
        }
        *slot = v & mask;
        bit_pos += bw;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leco_compresses_noisy_timestamps_with_o1_random_access() {
        let data: Vec<u64> = (0..4096u64)
            .map(|i| 1_735_000_000 + i * 250 + ((i * 13) % 7))
            .collect();
        let blk = LeCoBlock::encode(&data);
        // Original: 32,768 B; LeCo residual bit_width should be <= 4 bits (~2 KiB, >12x ratio!).
        assert!(blk.bit_width() <= 4, "bw={}", blk.bit_width());
        assert!(blk.size_bytes() < 3000, "size={}", blk.size_bytes());
        assert_eq!(blk.get(0), Some(data[0]));
        assert_eq!(blk.get(2047), Some(data[2047]));
        assert_eq!(blk.get(4095), Some(data[4095]));
        assert_eq!(blk.decode_all(), data);
    }

    #[test]
    fn leco_roundtrips_high_bit_u64_values_exactly() {
        let exact_singles = [
            0u64,
            (1u64 << 53) - 1,
            1u64 << 53,
            (1u64 << 53) + 1,
            14_575_958_069_837_493_668u64,
            i64::MAX as u64,
            (i64::MAX as u64) + 1,
            u64::MAX - 1,
            u64::MAX,
        ];
        for v in exact_singles {
            let blk = LeCoBlock::encode(&[v]);
            assert_eq!(blk.get(0), Some(v), "single value mismatch for {v}");
            assert_eq!(blk.decode_all(), vec![v]);
        }

        // Constant and linear sequences above 2^53 stay bit-exact with zero/small residuals.
        let constant_high = vec![14_575_958_069_837_493_668u64; 32];
        let const_blk = LeCoBlock::encode(&constant_high);
        assert_eq!(const_blk.bit_width(), 0);
        assert_eq!(const_blk.decode_all(), constant_high);

        let linear_high: Vec<u64> = (0..128u64)
            .map(|i| 14_575_958_069_837_493_668u64 + i * 17 + (i % 3))
            .collect();
        let lin_blk = LeCoBlock::encode(&linear_high);
        assert_eq!(lin_blk.decode_all(), linear_high);

        // Full-range jumps trigger raw fallback cleanly without sentinel collisions.
        let jumps = vec![
            0u64,
            u64::MAX,
            (1u64 << 53) + 1,
            14_575_958_069_837_493_668u64,
        ];
        assert_eq!(LeCoBlock::encode(&jumps).decode_all(), jumps);

        // Deterministic pseudo-random high-bit u64 blocks across sizes 1..=64.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for len in 1..=64 {
            let mut vals = Vec::with_capacity(len);
            for _ in 0..len {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                vals.push(state | (1u64 << 63));
            }
            let blk = LeCoBlock::encode(&vals);
            assert_eq!(blk.decode_all(), vals, "random high-bit mismatch len={len}");
            for (i, &expected) in vals.iter().enumerate() {
                assert_eq!(blk.get(i), Some(expected));
            }
        }
    }
}
