//! Adaptive Lossless Floating-Point compression (`ALP` & `ALPRD`, SIGMOD 2024 — `#![forbid(unsafe_code)]`).
//!
//! - **ALP**: Losslessly maps decimal-origin IEEE-754 `f64` values into integers via
//!   `(exp, fac)` power-of-10 scaling, packs them with FastLanes FOR, and stores sparse exact-bit
//!   exceptions for non-representable values (`NaN`, `±inf`, `-0.0`, high-precision outliers).
//! - **ALPRD**: Fallback for high-entropy / scientific floats — dictionary-encodes the predictable
//!   upper bits while tightly packing the remaining lower bits.
//!
//! Guarantees 100% bit-exact IEEE-754 roundtrip (`to_bits() == to_bits()`).

use crate::columnar::fastlanes::{
    bits_needed_u64, for_each_tile_u64_fastlanes, get_u64_fastlanes, pack_u64_fastlanes,
    unpack_u64_fastlanes,
};

const POW10: [f64; 19] = [
    1.0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16,
    1e17, 1e18,
];

/// Bit-exact adaptive floating-point compressed block (`ALP` or `ALPRD`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlpBlock {
    Decimal {
        len: usize,
        exp: u8,
        fac: u8,
        min_encoded: i64,
        bit_width: u8,
        packed: Vec<u64>,
        exceptions: Vec<(u32, u64)>,
    },
    Rd {
        len: usize,
        right_bits: u8,
        left_dict: Vec<u16>,
        left_bit_width: u8,
        packed_left_codes: Vec<u64>,
        packed_right: Vec<u64>,
        exceptions: Vec<(u32, u64)>,
    },
}

impl AlpBlock {
    /// Encodes a slice of `f64` values, automatically selecting `ALP` (decimal) or `ALPRD` fallback.
    pub fn encode(values: &[f64]) -> Self {
        if values.is_empty() {
            return Self::Decimal {
                len: 0,
                exp: 0,
                fac: 0,
                min_encoded: 0,
                bit_width: 0,
                packed: Vec::new(),
                exceptions: Vec::new(),
            };
        }

        // 1. Sample up to 64 evenly spaced elements to pick the best `(exp, fac)` pair.
        let (best_exp, best_fac, sample_hits) = Self::select_decimal_params(values);
        let sample_count = values.len().min(64);

        // If >= 75% of sampled floats encode cleanly as PseudoDecimals, use ALP Decimal; else ALPRD.
        if sample_hits * 4 >= sample_count * 3 {
            let dec = Self::encode_decimal(values, best_exp, best_fac);
            // Sanity check: if exceptions spiked above 20%, compare against ALPRD and pick smaller.
            if let Self::Decimal { ref exceptions, .. } = dec {
                if exceptions.len() * 5 > values.len() {
                    let rd = Self::encode_rd(values);
                    return if rd.size_bytes() < dec.size_bytes() {
                        rd
                    } else {
                        dec
                    };
                }
            }
            dec
        } else {
            Self::encode_rd(values)
        }
    }

    fn select_decimal_params(values: &[f64]) -> (u8, u8, usize) {
        let step = (values.len() / 64).max(1);
        let mut samples = [0.0f64; 64];
        let mut sample_len = 0usize;
        for &v in values.iter().step_by(step).take(64) {
            samples[sample_len] = v;
            sample_len += 1;
        }
        let samples = &samples[..sample_len];

        let mut best_score = usize::MAX;
        let mut best_pair = (0u8, 0u8);
        let mut best_hits = 0usize;

        for exp in 0u8..=10 {
            for fac in 0u8..=exp {
                let mut hits = 0usize;
                let mut min_i = i64::MAX;
                let mut max_i = i64::MIN;
                for &v in samples {
                    if let Some(enc) = Self::try_encode_one(v, exp, fac) {
                        hits += 1;
                        min_i = min_i.min(enc);
                        max_i = max_i.max(enc);
                    }
                }
                if hits == 0 {
                    continue;
                }
                let bw = bits_needed_u64(max_i.wrapping_sub(min_i) as u64) as usize;
                let exceptions = samples.len() - hits;
                let est_bits = samples.len() * bw + exceptions * 96;
                if est_bits < best_score {
                    best_score = est_bits;
                    best_pair = (exp, fac);
                    best_hits = hits;
                }
            }
        }
        (best_pair.0, best_pair.1, best_hits)
    }

    #[inline]
    fn try_encode_one(v: f64, exp: u8, fac: u8) -> Option<i64> {
        if !v.is_finite() {
            return None;
        }
        // Divide by exact power-of-10 `POW10[fac]` rather than multiplying by inexact `1e-f`.
        let scaled = (v * POW10[usize::from(exp)]) / POW10[usize::from(fac)];
        if !scaled.is_finite() || scaled.abs() > 4.5e15 {
            return None;
        }
        let rounded = scaled.round() as i64;
        let decoded = Self::decode_one(rounded, exp, fac);
        if decoded.to_bits() == v.to_bits() {
            Some(rounded)
        } else {
            None
        }
    }

    #[inline]
    fn decode_one(enc: i64, exp: u8, fac: u8) -> f64 {
        // Exact IEEE-754 division by `POW10[exp]` avoids 1-ULP drift from inexact `1e-e`.
        ((enc as f64) * POW10[usize::from(fac)]) / POW10[usize::from(exp)]
    }

    fn encode_decimal(values: &[f64], exp: u8, fac: u8) -> Self {
        let mut encoded = vec![0i64; values.len()];
        let mut exc_pos = Vec::new();
        let mut exc_vals = Vec::new();
        let fac_p = POW10[usize::from(fac)];
        let exp_p = POW10[usize::from(exp)];

        let (mut min_i, mut max_i, valid) = dinkydb_hw::alp_encode_decimal_f64(
            values,
            fac_p,
            exp_p,
            fac_p,
            exp_p,
            0,
            &mut encoded,
            &mut exc_pos,
            &mut exc_vals,
        );

        let mut exceptions = Vec::with_capacity(exc_pos.len());
        if valid == 0 {
            min_i = 0;
            max_i = 0;
            for (&pos, &bits) in exc_pos.iter().zip(exc_vals.iter()) {
                exceptions.push((pos, bits));
            }
        } else {
            for (&pos, &bits) in exc_pos.iter().zip(exc_vals.iter()) {
                encoded[pos as usize] = min_i;
                exceptions.push((pos, bits));
            }
        }

        // `|encoded| <= 4.5e15 < 2^52`, so signed wrapping subtraction is 100% exact without `i128`.
        let span = max_i.wrapping_sub(min_i) as u64;
        let bit_width = bits_needed_u64(span);
        let deltas: Vec<u64> = encoded
            .iter()
            .map(|&e| e.wrapping_sub(min_i) as u64)
            .collect();
        let packed = pack_u64_fastlanes(&deltas, bit_width).unwrap_or_default();

        Self::Decimal {
            len: values.len(),
            exp,
            fac,
            min_encoded: min_i,
            bit_width,
            packed,
            exceptions,
        }
    }

    /// ALPRD: dictionary-compresses top 12 bits (sign + exponent + top mantissa bit) and packs bottom 52 bits.
    fn encode_rd(values: &[f64]) -> Self {
        let right_bits = 52u8;
        let right_mask = (1u64 << right_bits) - 1;
        // Direct 4096-entry stack histogram replaces SipHash `HashMap<u16, usize>`.
        let mut freq = [0u32; 4096];
        for &v in values {
            let left = (v.to_bits() >> right_bits) as usize;
            freq[left] = freq[left].saturating_add(1);
        }
        // Keep top 8 most frequent 12-bit prefixes in a 3-bit dictionary (no sort over 4096 needed).
        let mut top = [(0u16, 0u32); 8];
        let mut top_len = 0usize;
        for (k, &cnt) in freq.iter().enumerate() {
            if cnt == 0 {
                continue;
            }
            if top_len < 8 {
                top[top_len] = (k as u16, cnt);
                top_len += 1;
                // Keep descending order
                let mut j = top_len - 1;
                while j > 0 && top[j].1 > top[j - 1].1 {
                    top.swap(j, j - 1);
                    j -= 1;
                }
            } else if cnt > top[7].1 {
                top[7] = (k as u16, cnt);
                let mut j = 7;
                while j > 0 && top[j].1 > top[j - 1].1 {
                    top.swap(j, j - 1);
                    j -= 1;
                }
            }
        }
        let left_dict: Vec<u16> = top[..top_len].iter().map(|&(k, _)| k).collect();
        let left_bit_width = bits_needed_u64(left_dict.len().saturating_sub(1) as u64);

        let mut left_codes = Vec::with_capacity(values.len());
        let mut rights = Vec::with_capacity(values.len());
        let mut exceptions = Vec::new();

        for (i, &v) in values.iter().enumerate() {
            let bits = v.to_bits();
            let left = (bits >> right_bits) as u16;
            // Direct 8-entry stack lookup replaces second SipHash `HashMap<u16, u64>`.
            let mut found = None;
            for (idx, &k) in left_dict.iter().enumerate() {
                if k == left {
                    found = Some(idx as u64);
                    break;
                }
            }
            if let Some(code) = found {
                left_codes.push(code);
                rights.push(bits & right_mask);
            } else {
                left_codes.push(0);
                rights.push(0);
                exceptions.push((i as u32, bits));
            }
        }

        let packed_left_codes = pack_u64_fastlanes(&left_codes, left_bit_width).unwrap_or_default();
        let packed_right = pack_u64_fastlanes(&rights, right_bits).unwrap_or_default();

        Self::Rd {
            len: values.len(),
            right_bits,
            left_dict,
            left_bit_width,
            packed_left_codes,
            packed_right,
            exceptions,
        }
    }

    /// Number of encoded `f64` values in this block.
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            Self::Decimal { len, .. } | Self::Rd { len, .. } => *len,
        }
    }

    /// Returns `true` when this block is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Bit-exact `O(1)` point read (with `O(log e)` binary search on sparse exceptions).
    #[inline]
    pub fn get(&self, idx: usize) -> Option<f64> {
        match self {
            Self::Decimal {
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
                let d = get_u64_fastlanes(packed, *len, *bit_width, idx);
                let enc = min_encoded.wrapping_add(d as i64);
                Some(Self::decode_one(enc, *exp, *fac))
            }
            Self::Rd {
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
                let code = get_u64_fastlanes(packed_left_codes, *len, *left_bit_width, idx);
                let right = get_u64_fastlanes(packed_right, *len, *right_bits, idx);
                let left = u64::from(left_dict.get(code as usize).copied().unwrap_or(0));
                Some(f64::from_bits((left << *right_bits) | right))
            }
        }
    }

    /// Bit-exact decoding back to `Vec<f64>` using stack-tiled SIMD conversion.
    pub fn decode_all(&self) -> Vec<f64> {
        match self {
            Self::Decimal {
                len,
                exp,
                fac,
                min_encoded,
                bit_width,
                packed,
                exceptions,
            } => {
                if *len == 0 {
                    return Vec::new();
                }
                let mut out = vec![0.0f64; *len];
                let fac_mul = POW10[usize::from(*fac)];
                let exp_div = POW10[usize::from(*exp)];
                let _ = for_each_tile_u64_fastlanes(packed, *len, *bit_width, |base, tile| {
                    dinkydb_hw::alp_decode_decimal_f64(
                        tile,
                        *min_encoded,
                        fac_mul,
                        exp_div,
                        &mut out[base..base + tile.len()],
                    );
                });
                for &(pos, bits) in exceptions {
                    if let Some(slot) = out.get_mut(pos as usize) {
                        *slot = f64::from_bits(bits);
                    }
                }
                out
            }
            Self::Rd {
                len,
                right_bits,
                left_dict,
                left_bit_width,
                packed_left_codes,
                packed_right,
                exceptions,
            } => {
                let mut dict_lut = [0u64; 8];
                for (i, &v) in left_dict.iter().take(8).enumerate() {
                    dict_lut[i] = u64::from(v) << *right_bits;
                }
                let codes = unpack_u64_fastlanes(packed_left_codes, *len, *left_bit_width)
                    .unwrap_or_default();
                let rights =
                    unpack_u64_fastlanes(packed_right, *len, *right_bits).unwrap_or_default();
                let mut out = Vec::with_capacity(*len);
                for (code, right) in codes.into_iter().zip(rights) {
                    let left_shifted = dict_lut[(code as usize) & 7];
                    out.push(f64::from_bits(left_shifted | right));
                }
                for &(pos, bits) in exceptions {
                    if let Some(slot) = out.get_mut(pos as usize) {
                        *slot = f64::from_bits(bits);
                    }
                }
                out
            }
        }
    }

    /// Approximate encoded size in bytes.
    pub fn size_bytes(&self) -> usize {
        match self {
            Self::Decimal {
                packed, exceptions, ..
            } => packed.len() * 8 + exceptions.len() * 12 + 32,
            Self::Rd {
                left_dict,
                packed_left_codes,
                packed_right,
                exceptions,
                ..
            } => {
                left_dict.len() * 2
                    + (packed_left_codes.len() + packed_right.len()) * 8
                    + exceptions.len() * 12
                    + 32
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alp_decimal_is_bit_exact_and_highly_compressed() {
        // Use exact decimal-origin floats (`(1995 + i * 5) / 100.0`) as stored from decimal telemetry/prices.
        let mut data: Vec<f64> = (0..1024).map(|i| ((1995 + i * 5) as f64) / 100.0).collect();
        // Mix in tricky IEEE-754 edge cases.
        data[10] = -0.0;
        data[20] = f64::INFINITY;
        data[30] = f64::NAN;

        let blk = AlpBlock::encode(&data);
        assert!(matches!(blk, AlpBlock::Decimal { .. }));
        // Raw: 8192 B; ALP decimal should compress >3x.
        assert!(blk.size_bytes() < 2600, "size={}", blk.size_bytes());

        let decoded = blk.decode_all();
        assert_eq!(decoded.len(), data.len());
        for (a, b) in data.iter().zip(decoded.iter()) {
            assert_eq!(a.to_bits(), b.to_bits());
        }
    }

    #[test]
    fn alprd_fallback_handles_high_entropy_floats_bit_exact() {
        let data: Vec<f64> = (0..512u64)
            .map(|i| 1.0 + ((i.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 12) as f64) * 1e-16)
            .collect();
        let blk = AlpBlock::encode(&data);
        let decoded = blk.decode_all();
        for (a, b) in data.iter().zip(decoded.iter()) {
            assert_eq!(a.to_bits(), b.to_bits());
        }
    }
}
