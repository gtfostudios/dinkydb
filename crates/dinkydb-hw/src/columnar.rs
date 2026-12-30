//! Runtime-dispatched SIMD columnar codec kernels (`AVX2`/`FMA`, `SSE2`, `aarch64` `NEON`,
//! and zero-unsafe scalar fallback):
//! - Branchless SIMD range filters (`filter_range_u64_indices`, `filter_range_u32_indices`)
//! - 4-lane word-interleaved contiguous FastLanes v2 bit-pack / unpack (`fl_v2_*`)
//! - Vectorized FMA LeCo linear prediction + ZigZag decode (`leco_decode_linear_u64`)
//! - Bit-exact IEEE-754 ALP decimal encode / decode (`alp_encode_decimal_f64`, `alp_decode_decimal_f64`)

use crate::caps::cpu_caps;

/// Canonical 1024-element tile length shared by FastLanes v1 and v2.
pub const FL_TILE_LEN: usize = 1024;
/// Upper magnitude bound (`2^51`) for branchless `f64 <-> i64` AVX2 bias conversions.
const BIAS_LIMIT: f64 = 2_251_799_813_685_248.0; // 2^51

// =============================================================================
// 1. Branchless SIMD Range Filters (`u64` & `u32`)
// =============================================================================

/// Appends `base_row + idx` for every element in `values` satisfying `lo <= v && v <= hi`.
#[inline]
pub fn filter_range_u64_indices(
    values: &[u64],
    base_row: u32,
    lo: u64,
    hi: u64,
    out: &mut Vec<u32>,
) {
    if values.is_empty() || lo > hi {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 && values.len() >= 4 {
            // SAFETY: Cached CPUID verified `avx2`.
            unsafe { x86_impl::filter_range_u64_avx2(values, base_row, lo, hi, out) };
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if values.len() >= 2 {
            // SAFETY: `neon` is baseline on `aarch64`.
            unsafe { arm_impl::filter_range_u64_neon(values, base_row, lo, hi, out) };
            return;
        }
    }
    filter_range_u64_scalar(values, base_row, lo, hi, out);
}

#[inline]
pub fn filter_range_u64_scalar(
    values: &[u64],
    base_row: u32,
    lo: u64,
    hi: u64,
    out: &mut Vec<u32>,
) {
    for (i, &v) in values.iter().enumerate() {
        if v >= lo && v <= hi {
            out.push(base_row + i as u32);
        }
    }
}

/// Appends `base_row + idx` for every `u32` element satisfying `lo <= v && v <= hi`.
#[inline]
pub fn filter_range_u32_indices(
    values: &[u32],
    base_row: u32,
    lo: u32,
    hi: u32,
    out: &mut Vec<u32>,
) {
    if values.is_empty() || lo > hi {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 && values.len() >= 8 {
            // SAFETY: Cached CPUID verified `avx2`.
            unsafe { x86_impl::filter_range_u32_avx2(values, base_row, lo, hi, out) };
            return;
        }
        if values.len() >= 4 {
            // SAFETY: `sse2` is baseline on `x86_64`.
            unsafe { x86_impl::filter_range_u32_sse2(values, base_row, lo, hi, out) };
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if values.len() >= 4 {
            // SAFETY: `neon` is baseline on `aarch64`.
            unsafe { arm_impl::filter_range_u32_neon(values, base_row, lo, hi, out) };
            return;
        }
    }
    for (i, &v) in values.iter().enumerate() {
        if v >= lo && v <= hi {
            out.push(base_row + i as u32);
        }
    }
}

// =============================================================================
// 2. FastLanes v2: 4-Lane Word-Interleaved Contiguous SIMD Bit-Packing (1024 u64s)
// =============================================================================

/// Packs 1024 `u64` values (`bw` in `1..=64`) into `16 * bw` `u64` words using a 4-lane
/// word-interleaved layout where `lane = idx & 3`, `step = idx >> 2` (`0..256`).
///
/// Every step `s` across lanes `0..4` shares the exact same word index `(s * bw) / 64` and
/// bit offset `(s * bw) % 64`, enabling 100% contiguous 256-bit AVX2 / 2×128-bit NEON
/// vector loads and stores in exact ascending row order with zero scatter/transpose overhead.
pub fn fl_v2_pack_tile_u64(src: &[u64; FL_TILE_LEN], bw: u8, words: &mut [u64]) {
    let bw_usize = usize::from(bw);
    debug_assert!((1..=64).contains(&bw_usize));
    debug_assert_eq!(words.len(), 16 * bw_usize);
    words.fill(0);
    let mask = if bw == 64 { u64::MAX } else { (1u64 << bw) - 1 };

    let mut bit_pos = 0usize;
    for step in 0..256usize {
        let wi = (bit_pos / 64) * 4;
        let bo = bit_pos % 64;
        let base = step * 4;
        let v0 = src[base] & mask;
        let v1 = src[base + 1] & mask;
        let v2 = src[base + 2] & mask;
        let v3 = src[base + 3] & mask;

        words[wi] |= v0 << bo;
        words[wi + 1] |= v1 << bo;
        words[wi + 2] |= v2 << bo;
        words[wi + 3] |= v3 << bo;

        if bo + bw_usize > 64 {
            let rsh = 64 - bo;
            words[wi + 4] |= v0 >> rsh;
            words[wi + 5] |= v1 >> rsh;
            words[wi + 6] |= v2 >> rsh;
            words[wi + 7] |= v3 >> rsh;
        }
        bit_pos += bw_usize;
    }
}

/// Unpacks 1024 `u64` values from `16 * bw` 4-lane word-interleaved words directly into
/// `dst` in ascending row order, adding `base_add` (use `0` for plain unpack).
#[inline]
pub fn fl_v2_unpack_tile_u64_add(
    words: &[u64],
    bw: u8,
    base_add: u64,
    dst: &mut [u64; FL_TILE_LEN],
) {
    let bw_usize = usize::from(bw);
    debug_assert!((1..=64).contains(&bw_usize));
    debug_assert!(words.len() >= 16 * bw_usize);

    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached CPUID verified `avx2`; slice lengths asserted above.
            unsafe { x86_impl::fl_v2_unpack_tile_avx2(words, bw_usize, base_add, dst) };
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `neon` is baseline on `aarch64`; slice lengths asserted above.
        unsafe { arm_impl::fl_v2_unpack_tile_neon(words, bw_usize, base_add, dst) };
        return;
    }
    #[cfg(not(target_arch = "aarch64"))]
    fl_v2_unpack_tile_scalar(words, bw_usize, base_add, dst);
}

#[inline]
pub fn fl_v2_unpack_tile_scalar(
    words: &[u64],
    bw: usize,
    base_add: u64,
    dst: &mut [u64; FL_TILE_LEN],
) {
    let mask = if bw == 64 { u64::MAX } else { (1u64 << bw) - 1 };
    let mut bit_pos = 0usize;
    for step in 0..256usize {
        let wi = (bit_pos / 64) * 4;
        let bo = bit_pos % 64;
        let base = step * 4;
        let mut v0 = words[wi] >> bo;
        let mut v1 = words[wi + 1] >> bo;
        let mut v2 = words[wi + 2] >> bo;
        let mut v3 = words[wi + 3] >> bo;
        if bo + bw > 64 {
            let lsh = 64 - bo;
            v0 |= words[wi + 4] << lsh;
            v1 |= words[wi + 5] << lsh;
            v2 |= words[wi + 6] << lsh;
            v3 |= words[wi + 7] << lsh;
        }
        dst[base] = (v0 & mask).wrapping_add(base_add);
        dst[base + 1] = (v1 & mask).wrapping_add(base_add);
        dst[base + 2] = (v2 & mask).wrapping_add(base_add);
        dst[base + 3] = (v3 & mask).wrapping_add(base_add);
        bit_pos += bw;
    }
}

// =============================================================================
// 3. Vectorized LeCo Linear Prediction + ZigZag Decode
// =============================================================================

/// Decodes a chunk of LeCo ZigZag-encoded residuals into `dst` using vectorized FMA linear
/// prediction (`base + round_half_away(intercept_delta + slope * (start_idx + i)) + zigzag(r)`).
///
/// Precondition checked by caller (or auto-verified here): endpoints stay within `|est| < 2^51`
/// and `base + est` stays inside `[0, u64::MAX]` so no `i128` clamp is required.
#[inline]
pub fn leco_decode_linear_u64(
    residuals_zz: &[u64],
    base: u64,
    intercept_delta: f64,
    slope: f64,
    start_idx: usize,
    dst: &mut [u64],
) {
    let n = residuals_zz.len().min(dst.len());
    if n == 0 {
        return;
    }
    let e0 = intercept_delta + slope * (start_idx as f64);
    let e1 = intercept_delta + slope * ((start_idx + n - 1) as f64);
    let fast_ok =
        e0.is_finite() && e1.is_finite() && e0.abs() < BIAS_LIMIT && e1.abs() < BIAS_LIMIT && {
            let min_e = e0.min(e1).floor() as i64;
            let max_e = e0.max(e1).ceil() as i64;
            let min_ok = min_e >= 0 || base >= min_e.unsigned_abs();
            let max_ok = max_e <= 0 || base <= u64::MAX - (max_e as u64);
            min_ok && max_ok
        };

    if !fast_ok {
        leco_decode_linear_fallback(
            &residuals_zz[..n],
            base,
            intercept_delta,
            slope,
            start_idx,
            &mut dst[..n],
        );
        return;
    }

    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 && n >= 4 {
            // SAFETY: Cached CPUID verified `avx2`; bounds checked via `n`.
            unsafe {
                x86_impl::leco_decode_linear_avx2(
                    &residuals_zz[..n],
                    base,
                    intercept_delta,
                    slope,
                    start_idx,
                    &mut dst[..n],
                );
            }
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if n >= 2 {
            // SAFETY: `neon` is baseline on `aarch64`; bounds checked via `n`.
            unsafe {
                arm_impl::leco_decode_linear_neon(
                    &residuals_zz[..n],
                    base,
                    intercept_delta,
                    slope,
                    start_idx,
                    &mut dst[..n],
                );
            }
            return;
        }
    }

    for i in 0..n {
        let est = (intercept_delta + slope * ((start_idx + i) as f64)).round() as i64;
        let pred = base.wrapping_add_signed(est);
        let u = residuals_zz[i];
        let diff = ((u >> 1) as i64) ^ -((u & 1) as i64);
        dst[i] = pred.wrapping_add_signed(diff);
    }
}

#[inline]
fn leco_decode_linear_fallback(
    residuals_zz: &[u64],
    base: u64,
    intercept_delta: f64,
    slope: f64,
    start_idx: usize,
    dst: &mut [u64],
) {
    for i in 0..residuals_zz.len() {
        let est = (intercept_delta + slope * ((start_idx + i) as f64)).round();
        let pred = if !est.is_finite() {
            base
        } else {
            let delta = if est <= -(u64::MAX as f64) {
                -(u64::MAX as i128)
            } else if est >= u64::MAX as f64 {
                u64::MAX as i128
            } else {
                est as i128
            };
            ((base as i128) + delta).clamp(0, u64::MAX as i128) as u64
        };
        let u = residuals_zz[i];
        let diff = ((u >> 1) as i64) ^ -((u & 1) as i64);
        dst[i] = pred.wrapping_add_signed(diff);
    }
}

// =============================================================================
// 4. Bit-Exact IEEE-754 ALP Decimal Encode & Decode
// =============================================================================

/// Decodes ALP decimal FOR deltas `((min_encoded + deltas[i]) as f64 * fac_mul) / exp_div`
/// into `dst` with 100% bit-exact IEEE-754 parity.
#[inline]
pub fn alp_decode_decimal_f64(
    deltas: &[u64],
    min_encoded: i64,
    fac_mul: f64,
    exp_div: f64,
    dst: &mut [f64],
) {
    let n = deltas.len().min(dst.len());
    if n == 0 {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 && n >= 4 {
            // SAFETY: Cached CPUID verified `avx2`; bounds checked via `n`.
            unsafe {
                x86_impl::alp_decode_decimal_avx2(
                    &deltas[..n],
                    min_encoded,
                    fac_mul,
                    exp_div,
                    &mut dst[..n],
                );
            }
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if n >= 2 {
            // SAFETY: `neon` is baseline on `aarch64`; bounds checked via `n`.
            unsafe {
                arm_impl::alp_decode_decimal_neon(
                    &deltas[..n],
                    min_encoded,
                    fac_mul,
                    exp_div,
                    &mut dst[..n],
                );
            }
            return;
        }
    }
    for i in 0..n {
        let enc = min_encoded.wrapping_add(deltas[i] as i64);
        dst[i] = ((enc as f64) * fac_mul) / exp_div;
    }
}

/// Encodes `values` using bit-exact ALP decimal parameters `(fac_div, exp_mul, fac_mul, exp_div)`.
///
/// Writes encoded integers into `encoded_out` (with `0` placeholder on exception lanes) and
/// appends any non-bit-exact elements into `(exc_pos, exc_vals)` with row index `base_idx + i`.
/// Returns `(min_valid, max_valid, valid_count)`.
#[allow(clippy::too_many_arguments)]
pub fn alp_encode_decimal_f64(
    values: &[f64],
    fac_div: f64,
    exp_mul: f64,
    fac_mul: f64,
    exp_div: f64,
    base_idx: u32,
    encoded_out: &mut [i64],
    exc_pos: &mut Vec<u32>,
    exc_vals: &mut Vec<u64>,
) -> (i64, i64, usize) {
    let n = values.len().min(encoded_out.len());
    if n == 0 {
        return (0, 0, 0);
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 && n >= 4 {
            // SAFETY: Cached CPUID verified `avx2`; bounds checked via `n`.
            return unsafe {
                x86_impl::alp_encode_decimal_avx2(
                    &values[..n],
                    fac_div,
                    exp_mul,
                    fac_mul,
                    exp_div,
                    base_idx,
                    &mut encoded_out[..n],
                    exc_pos,
                    exc_vals,
                )
            };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if n >= 2 {
            // SAFETY: `neon` is baseline on `aarch64`; bounds checked via `n`.
            return unsafe {
                arm_impl::alp_encode_decimal_neon(
                    &values[..n],
                    fac_div,
                    exp_mul,
                    fac_mul,
                    exp_div,
                    base_idx,
                    &mut encoded_out[..n],
                    exc_pos,
                    exc_vals,
                )
            };
        }
    }
    alp_encode_decimal_scalar(
        &values[..n],
        fac_div,
        exp_mul,
        fac_mul,
        exp_div,
        base_idx,
        &mut encoded_out[..n],
        exc_pos,
        exc_vals,
    )
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn alp_encode_one_scalar(
    v: f64,
    fac_div: f64,
    exp_mul: f64,
    fac_mul: f64,
    exp_div: f64,
) -> Option<i64> {
    if !v.is_finite() {
        return None;
    }
    let scaled = (v * exp_mul) / fac_div;
    if !scaled.is_finite() || scaled.abs() > 4.5e15 {
        return None;
    }
    let enc = scaled.round() as i64;
    let decoded = ((enc as f64) * fac_mul) / exp_div;
    (decoded.to_bits() == v.to_bits()).then_some(enc)
}

#[allow(clippy::too_many_arguments)]
fn alp_encode_decimal_scalar(
    values: &[f64],
    fac_div: f64,
    exp_mul: f64,
    fac_mul: f64,
    exp_div: f64,
    base_idx: u32,
    encoded_out: &mut [i64],
    exc_pos: &mut Vec<u32>,
    exc_vals: &mut Vec<u64>,
) -> (i64, i64, usize) {
    let mut min_i = i64::MAX;
    let mut max_i = i64::MIN;
    let mut valid = 0usize;
    for i in 0..values.len() {
        if let Some(enc) = alp_encode_one_scalar(values[i], fac_div, exp_mul, fac_mul, exp_div) {
            encoded_out[i] = enc;
            min_i = min_i.min(enc);
            max_i = max_i.max(enc);
            valid += 1;
        } else {
            encoded_out[i] = 0;
            exc_pos.push(base_idx + i as u32);
            exc_vals.push(values[i].to_bits());
        }
    }
    (min_i, max_i, valid)
}

// =============================================================================
// Architecture-Specific Implementations
// =============================================================================

#[cfg(target_arch = "x86_64")]
mod x86_impl {
    use core::arch::x86_64::*;

    const MAGIC_F64: f64 = 6_755_399_441_055_744.0; // 2^52 + 2^51
    const BIAS_MAX_I64: i64 = (1i64 << 51) - 1;

    /// Exact IEEE-754 ties-away-from-zero `round()` on 4×`f64` (matches Rust `f64::round()`).
    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn round_away_pd(x: __m256d) -> __m256d {
        let abs_mask = _mm256_castsi256_pd(_mm256_set1_epi64x(0x7FFF_FFFF_FFFF_FFFF));
        let sign_mask = _mm256_castsi256_pd(_mm256_set1_epi64x(i64::MIN));
        let half = _mm256_set1_pd(0.5);
        let one = _mm256_set1_pd(1.0);
        let trunc = _mm256_round_pd::<{ _MM_FROUND_TO_ZERO | _MM_FROUND_NO_EXC }>(x);
        let frac = _mm256_and_pd(_mm256_sub_pd(x, trunc), abs_mask);
        let ge_half = _mm256_cmp_pd::<_CMP_GE_OQ>(frac, half);
        let signed_one = _mm256_or_pd(one, _mm256_and_pd(x, sign_mask));
        _mm256_add_pd(trunc, _mm256_and_pd(ge_half, signed_one))
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn filter_range_u64_avx2(
        values: &[u64],
        base_row: u32,
        lo: u64,
        hi: u64,
        out: &mut Vec<u32>,
    ) {
        let bias = _mm256_set1_epi64x(i64::MIN);
        let v_lo = _mm256_set1_epi64x((lo ^ 0x8000_0000_0000_0000) as i64);
        let v_hi = _mm256_set1_epi64x((hi ^ 0x8000_0000_0000_0000) as i64);
        let ptr = values.as_ptr().cast::<__m256i>();
        let len = values.len();
        let mut i = 0usize;
        while i + 4 <= len {
            let v = _mm256_xor_si256(unsafe { _mm256_loadu_si256(ptr.add(i / 4)) }, bias);
            // v >= lo  <=>  !(lo > v) ;  v <= hi  <=>  !(v > hi)
            let too_lo = _mm256_cmpgt_epi64(v_lo, v);
            let too_hi = _mm256_cmpgt_epi64(v, v_hi);
            let outside = _mm256_or_si256(too_lo, too_hi);
            let mut mask = (!_mm256_movemask_pd(_mm256_castsi256_pd(outside))) & 0xF;
            while mask != 0 {
                let bit = mask.trailing_zeros();
                out.push(base_row + (i as u32) + bit);
                mask &= mask - 1;
            }
            i += 4;
        }
        while i < len {
            let v = values[i];
            if v >= lo && v <= hi {
                out.push(base_row + i as u32);
            }
            i += 1;
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn filter_range_u32_avx2(
        values: &[u32],
        base_row: u32,
        lo: u32,
        hi: u32,
        out: &mut Vec<u32>,
    ) {
        let bias = _mm256_set1_epi32(i32::MIN);
        let v_lo = _mm256_set1_epi32((lo ^ 0x8000_0000) as i32);
        let v_hi = _mm256_set1_epi32((hi ^ 0x8000_0000) as i32);
        let ptr = values.as_ptr().cast::<__m256i>();
        let len = values.len();
        let mut i = 0usize;
        while i + 8 <= len {
            let v = _mm256_xor_si256(unsafe { _mm256_loadu_si256(ptr.add(i / 8)) }, bias);
            let outside = _mm256_or_si256(_mm256_cmpgt_epi32(v_lo, v), _mm256_cmpgt_epi32(v, v_hi));
            let mut mask = (!_mm256_movemask_ps(_mm256_castsi256_ps(outside))) & 0xFF;
            while mask != 0 {
                let bit = mask.trailing_zeros();
                out.push(base_row + (i as u32) + bit);
                mask &= mask - 1;
            }
            i += 8;
        }
        while i < len {
            let v = values[i];
            if v >= lo && v <= hi {
                out.push(base_row + i as u32);
            }
            i += 1;
        }
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn filter_range_u32_sse2(
        values: &[u32],
        base_row: u32,
        lo: u32,
        hi: u32,
        out: &mut Vec<u32>,
    ) {
        let bias = _mm_set1_epi32(i32::MIN);
        let v_lo = _mm_set1_epi32((lo ^ 0x8000_0000) as i32);
        let v_hi = _mm_set1_epi32((hi ^ 0x8000_0000) as i32);
        let ptr = values.as_ptr().cast::<__m128i>();
        let len = values.len();
        let mut i = 0usize;
        while i + 4 <= len {
            let v = _mm_xor_si128(unsafe { _mm_loadu_si128(ptr.add(i / 4)) }, bias);
            let outside = _mm_or_si128(_mm_cmpgt_epi32(v_lo, v), _mm_cmpgt_epi32(v, v_hi));
            let mut mask = (!_mm_movemask_ps(_mm_castsi128_ps(outside))) & 0xF;
            while mask != 0 {
                let bit = mask.trailing_zeros();
                out.push(base_row + (i as u32) + bit);
                mask &= mask - 1;
            }
            i += 4;
        }
        while i < len {
            let v = values[i];
            if v >= lo && v <= hi {
                out.push(base_row + i as u32);
            }
            i += 1;
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn fl_v2_unpack_tile_avx2(
        words: &[u64],
        bw: usize,
        base_add: u64,
        dst: &mut [u64; super::FL_TILE_LEN],
    ) {
        let mask_u64 = if bw == 64 { u64::MAX } else { (1u64 << bw) - 1 };
        let v_mask = _mm256_set1_epi64x(mask_u64 as i64);
        let v_base = _mm256_set1_epi64x(base_add as i64);
        let pw = words.as_ptr().cast::<__m256i>();
        let pd = dst.as_mut_ptr().cast::<__m256i>();

        let mut bit_pos = 0usize;
        for step in 0..256usize {
            let wg = bit_pos / 64;
            let bo = bit_pos % 64;
            let shift_r = _mm_cvtsi64_si128(bo as i64);
            let w0 = unsafe { _mm256_loadu_si256(pw.add(wg)) };
            let mut val = _mm256_srl_epi64(w0, shift_r);
            if bo + bw > 64 {
                let shift_l = _mm_cvtsi64_si128((64 - bo) as i64);
                let w1 = unsafe { _mm256_loadu_si256(pw.add(wg + 1)) };
                val = _mm256_or_si256(val, _mm256_sll_epi64(w1, shift_l));
            }
            val = _mm256_add_epi64(_mm256_and_si256(val, v_mask), v_base);
            unsafe { _mm256_storeu_si256(pd.add(step), val) };
            bit_pos += bw;
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn leco_decode_linear_avx2(
        residuals_zz: &[u64],
        base: u64,
        intercept_delta: f64,
        slope: f64,
        start_idx: usize,
        dst: &mut [u64],
    ) {
        let n = residuals_zz.len();
        let v_base = _mm256_set1_epi64x(base as i64);
        let v_intercept = _mm256_set1_pd(intercept_delta);
        let v_slope = _mm256_set1_pd(slope);
        let v_magic_pd = _mm256_set1_pd(MAGIC_F64);
        let v_magic_i = _mm256_castpd_si256(v_magic_pd);
        let v_one = _mm256_set1_epi64x(1);
        let v_zero = _mm256_setzero_si256();
        let v_step4 = _mm256_set1_pd(4.0);

        let s = start_idx as f64;
        let mut v_idx = _mm256_set_pd(s + 3.0, s + 2.0, s + 1.0, s);
        let pr = residuals_zz.as_ptr().cast::<__m256i>();
        let pd = dst.as_mut_ptr().cast::<__m256i>();

        let mut i = 0usize;
        while i + 4 <= n {
            // 1. Separate mul + add (no FMA) to match scalar `intercept_delta + slope * idx` bit-for-bit
            let est = _mm256_add_pd(v_intercept, _mm256_mul_pd(v_slope, v_idx));
            let rounded = unsafe { round_away_pd(est) };
            // 2. Branchless `f64 -> i64` conversion via `2^52 + 2^51` bias trick (|est| < 2^51)
            let est_i64 = _mm256_sub_epi64(
                _mm256_castpd_si256(_mm256_add_pd(rounded, v_magic_pd)),
                v_magic_i,
            );
            let pred = _mm256_add_epi64(v_base, est_i64);
            // 3. Vectorized ZigZag decode: (u >> 1) ^ -(u & 1)
            let u = unsafe { _mm256_loadu_si256(pr.add(i / 4)) };
            let half_u = _mm256_srli_epi64::<1>(u);
            let neg_lsb = _mm256_sub_epi64(v_zero, _mm256_and_si256(u, v_one));
            let diff = _mm256_xor_si256(half_u, neg_lsb);
            let out = _mm256_add_epi64(pred, diff);
            unsafe { _mm256_storeu_si256(pd.add(i / 4), out) };
            v_idx = _mm256_add_pd(v_idx, v_step4);
            i += 4;
        }
        while i < n {
            let est = (intercept_delta + slope * ((start_idx + i) as f64)).round() as i64;
            let pred = base.wrapping_add_signed(est);
            let u = residuals_zz[i];
            let diff = ((u >> 1) as i64) ^ -((u & 1) as i64);
            dst[i] = pred.wrapping_add_signed(diff);
            i += 1;
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn alp_decode_decimal_avx2(
        deltas: &[u64],
        min_encoded: i64,
        fac_mul: f64,
        exp_div: f64,
        dst: &mut [f64],
    ) {
        let n = deltas.len();
        let v_min = _mm256_set1_epi64x(min_encoded);
        let v_magic_pd = _mm256_set1_pd(MAGIC_F64);
        let v_magic_i = _mm256_castpd_si256(v_magic_pd);
        let v_fac = _mm256_set1_pd(fac_mul);
        let v_exp = _mm256_set1_pd(exp_div);
        let v_lim_hi = _mm256_set1_epi64x(BIAS_MAX_I64);
        let v_lim_lo = _mm256_set1_epi64x(-BIAS_MAX_I64);

        let p_in = deltas.as_ptr().cast::<__m256i>();
        let p_out = dst.as_mut_ptr();
        let mut i = 0usize;
        while i + 4 <= n {
            let d = unsafe { _mm256_loadu_si256(p_in.add(i / 4)) };
            let enc = _mm256_add_epi64(v_min, d);
            // Verify all 4 lanes satisfy `|enc| <= 2^51 - 1` for exact bias conversion.
            let out_of_range = _mm256_or_si256(
                _mm256_cmpgt_epi64(enc, v_lim_hi),
                _mm256_cmpgt_epi64(v_lim_lo, enc),
            );
            if _mm256_testz_si256(out_of_range, out_of_range) != 0 {
                let enc_f = _mm256_sub_pd(
                    _mm256_castsi256_pd(_mm256_add_epi64(enc, v_magic_i)),
                    v_magic_pd,
                );
                let val = _mm256_div_pd(_mm256_mul_pd(enc_f, v_fac), v_exp);
                unsafe { _mm256_storeu_pd(p_out.add(i), val) };
            } else {
                for lane in 0..4 {
                    let e = min_encoded.wrapping_add(deltas[i + lane] as i64);
                    dst[i + lane] = ((e as f64) * fac_mul) / exp_div;
                }
            }
            i += 4;
        }
        while i < n {
            let e = min_encoded.wrapping_add(deltas[i] as i64);
            dst[i] = ((e as f64) * fac_mul) / exp_div;
            i += 1;
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn alp_encode_decimal_avx2(
        values: &[f64],
        fac_div: f64,
        exp_mul: f64,
        fac_mul: f64,
        exp_div: f64,
        base_idx: u32,
        encoded_out: &mut [i64],
        exc_pos: &mut Vec<u32>,
        exc_vals: &mut Vec<u64>,
    ) -> (i64, i64, usize) {
        let n = values.len();
        let v_fac_div = _mm256_set1_pd(fac_div);
        let v_exp_mul = _mm256_set1_pd(exp_mul);
        let v_fac_mul = _mm256_set1_pd(fac_mul);
        let v_exp_div = _mm256_set1_pd(exp_div);
        let v_magic_pd = _mm256_set1_pd(MAGIC_F64);
        let v_magic_i = _mm256_castpd_si256(v_magic_pd);
        let v_abs_mask = _mm256_castsi256_pd(_mm256_set1_epi64x(0x7FFF_FFFF_FFFF_FFFF));
        let v_bias_lim = _mm256_set1_pd(super::BIAS_LIMIT);

        let mut min_i = i64::MAX;
        let mut max_i = i64::MIN;
        let mut valid = 0usize;
        let mut tmp = [0i64; 4];

        let mut i = 0usize;
        while i + 4 <= n {
            let v = unsafe { _mm256_loadu_pd(values.as_ptr().add(i)) };
            let scaled = _mm256_div_pd(_mm256_mul_pd(v, v_exp_mul), v_fac_div);
            let abs_scaled = _mm256_and_pd(scaled, v_abs_mask);
            let in_bounds = _mm256_cmp_pd::<_CMP_LT_OQ>(abs_scaled, v_bias_lim);
            if _mm256_movemask_pd(in_bounds) == 0xF {
                let rounded = unsafe { round_away_pd(scaled) };
                let decoded = _mm256_div_pd(_mm256_mul_pd(rounded, v_fac_mul), v_exp_div);
                let eq = _mm256_cmpeq_epi64(_mm256_castpd_si256(decoded), _mm256_castpd_si256(v));
                if _mm256_movemask_pd(_mm256_castsi256_pd(eq)) == 0xF {
                    let enc_i = _mm256_sub_epi64(
                        _mm256_castpd_si256(_mm256_add_pd(rounded, v_magic_pd)),
                        v_magic_i,
                    );
                    unsafe {
                        _mm256_storeu_si256(
                            encoded_out.as_mut_ptr().add(i).cast::<__m256i>(),
                            enc_i,
                        );
                        _mm256_storeu_si256(tmp.as_mut_ptr().cast::<__m256i>(), enc_i);
                    }
                    for &e in &tmp {
                        min_i = min_i.min(e);
                        max_i = max_i.max(e);
                    }
                    valid += 4;
                    i += 4;
                    continue;
                }
            }
            // Slow path for vectors containing an exception, `-0.0`, or `>= 2^51` magnitude.
            for lane in 0..4 {
                if let Some(enc) = super::alp_encode_one_scalar(
                    values[i + lane],
                    fac_div,
                    exp_mul,
                    fac_mul,
                    exp_div,
                ) {
                    encoded_out[i + lane] = enc;
                    min_i = min_i.min(enc);
                    max_i = max_i.max(enc);
                    valid += 1;
                } else {
                    encoded_out[i + lane] = 0;
                    exc_pos.push(base_idx + (i + lane) as u32);
                    exc_vals.push(values[i + lane].to_bits());
                }
            }
            i += 4;
        }
        while i < n {
            if let Some(enc) =
                super::alp_encode_one_scalar(values[i], fac_div, exp_mul, fac_mul, exp_div)
            {
                encoded_out[i] = enc;
                min_i = min_i.min(enc);
                max_i = max_i.max(enc);
                valid += 1;
            } else {
                encoded_out[i] = 0;
                exc_pos.push(base_idx + i as u32);
                exc_vals.push(values[i].to_bits());
            }
            i += 1;
        }
        (min_i, max_i, valid)
    }
}

#[cfg(target_arch = "aarch64")]
mod arm_impl {
    use core::arch::aarch64::*;

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn filter_range_u64_neon(
        values: &[u64],
        base_row: u32,
        lo: u64,
        hi: u64,
        out: &mut Vec<u32>,
    ) {
        let v_lo = vdupq_n_u64(lo);
        let v_hi = vdupq_n_u64(hi);
        let ptr = values.as_ptr();
        let len = values.len();
        let mut i = 0usize;
        while i + 2 <= len {
            let v = unsafe { vld1q_u64(ptr.add(i)) };
            let m = vandq_u64(vcgeq_u64(v, v_lo), vcleq_u64(v, v_hi));
            if vgetq_lane_u64::<0>(m) != 0 {
                out.push(base_row + i as u32);
            }
            if vgetq_lane_u64::<1>(m) != 0 {
                out.push(base_row + (i + 1) as u32);
            }
            i += 2;
        }
        if i < len && values[i] >= lo && values[i] <= hi {
            out.push(base_row + i as u32);
        }
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn filter_range_u32_neon(
        values: &[u32],
        base_row: u32,
        lo: u32,
        hi: u32,
        out: &mut Vec<u32>,
    ) {
        let v_lo = vdupq_n_u32(lo);
        let v_hi = vdupq_n_u32(hi);
        let ptr = values.as_ptr();
        let len = values.len();
        let mut i = 0usize;
        while i + 4 <= len {
            let v = unsafe { vld1q_u32(ptr.add(i)) };
            let m = vandq_u32(vcgeq_u32(v, v_lo), vcleq_u32(v, v_hi));
            if vmaxvq_u32(m) != 0 {
                let mut lanes = [0u32; 4];
                unsafe { vst1q_u32(lanes.as_mut_ptr(), m) };
                for lane in 0..4 {
                    if lanes[lane] != 0 {
                        out.push(base_row + (i + lane) as u32);
                    }
                }
            }
            i += 4;
        }
        while i < len {
            let v = values[i];
            if v >= lo && v <= hi {
                out.push(base_row + i as u32);
            }
            i += 1;
        }
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn fl_v2_unpack_tile_neon(
        words: &[u64],
        bw: usize,
        base_add: u64,
        dst: &mut [u64; super::FL_TILE_LEN],
    ) {
        let mask_u64 = if bw == 64 { u64::MAX } else { (1u64 << bw) - 1 };
        let v_mask = vdupq_n_u64(mask_u64);
        let v_base = vdupq_n_u64(base_add);
        let pw = words.as_ptr();
        let pd = dst.as_mut_ptr();

        let mut bit_pos = 0usize;
        for step in 0..256usize {
            let wi = (bit_pos / 64) * 4;
            let bo = bit_pos % 64;
            let rsh = vdupq_n_s64(-(bo as i64));
            let mut a = vshlq_u64(unsafe { vld1q_u64(pw.add(wi)) }, rsh);
            let mut b = vshlq_u64(unsafe { vld1q_u64(pw.add(wi + 2)) }, rsh);
            if bo + bw > 64 {
                let lsh = vdupq_n_s64((64 - bo) as i64);
                a = vorrq_u64(a, vshlq_u64(unsafe { vld1q_u64(pw.add(wi + 4)) }, lsh));
                b = vorrq_u64(b, vshlq_u64(unsafe { vld1q_u64(pw.add(wi + 6)) }, lsh));
            }
            let base = step * 4;
            unsafe {
                vst1q_u64(pd.add(base), vaddq_u64(vandq_u64(a, v_mask), v_base));
                vst1q_u64(pd.add(base + 2), vaddq_u64(vandq_u64(b, v_mask), v_base));
            }
            bit_pos += bw;
        }
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn leco_decode_linear_neon(
        residuals_zz: &[u64],
        base: u64,
        intercept_delta: f64,
        slope: f64,
        start_idx: usize,
        dst: &mut [u64],
    ) {
        let n = residuals_zz.len();
        let v_base = vdupq_n_u64(base);
        let v_intercept = vdupq_n_f64(intercept_delta);
        let v_slope = vdupq_n_f64(slope);
        let v_one = vdupq_n_u64(1);
        let v_zero = vdupq_n_s64(0);
        let v_step2 = vdupq_n_f64(2.0);

        let s = start_idx as f64;
        let idx_arr = [s, s + 1.0];
        let mut v_idx = unsafe { vld1q_f64(idx_arr.as_ptr()) };
        let pr = residuals_zz.as_ptr();
        let pd = dst.as_mut_ptr();

        let mut i = 0usize;
        while i + 2 <= n {
            // Separate mul + add (no FMA) + `vcvtaq_s64_f64` to match scalar `intercept_delta + slope * idx` bit-for-bit
            let est = vaddq_f64(v_intercept, vmulq_f64(v_slope, v_idx));
            let est_i = vcvtaq_s64_f64(est);
            let pred = vaddq_u64(v_base, vreinterpretq_u64_s64(est_i));

            let u = unsafe { vld1q_u64(pr.add(i)) };
            let half_u = vreinterpretq_s64_u64(vshrq_n_u64::<1>(u));
            let neg_lsb = vsubq_s64(v_zero, vreinterpretq_s64_u64(vandq_u64(u, v_one)));
            let diff = veorq_s64(half_u, neg_lsb);
            let out = vaddq_u64(pred, vreinterpretq_u64_s64(diff));
            unsafe { vst1q_u64(pd.add(i), out) };
            v_idx = vaddq_f64(v_idx, v_step2);
            i += 2;
        }
        if i < n {
            let est = (intercept_delta + slope * ((start_idx + i) as f64)).round() as i64;
            let pred = base.wrapping_add_signed(est);
            let u = residuals_zz[i];
            let diff = ((u >> 1) as i64) ^ -((u & 1) as i64);
            dst[i] = pred.wrapping_add_signed(diff);
        }
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn alp_decode_decimal_neon(
        deltas: &[u64],
        min_encoded: i64,
        fac_mul: f64,
        exp_div: f64,
        dst: &mut [f64],
    ) {
        let n = deltas.len();
        let v_min = vdupq_n_s64(min_encoded);
        let v_fac = vdupq_n_f64(fac_mul);
        let v_exp = vdupq_n_f64(exp_div);
        let p_in = deltas.as_ptr();
        let p_out = dst.as_mut_ptr();
        let mut i = 0usize;
        while i + 2 <= n {
            let d = vreinterpretq_s64_u64(unsafe { vld1q_u64(p_in.add(i)) });
            let enc = vaddq_s64(v_min, d);
            let enc_f = vcvtq_f64_s64(enc);
            let val = vdivq_f64(vmulq_f64(enc_f, v_fac), v_exp);
            unsafe { vst1q_f64(p_out.add(i), val) };
            i += 2;
        }
        if i < n {
            let e = min_encoded.wrapping_add(deltas[i] as i64);
            dst[i] = ((e as f64) * fac_mul) / exp_div;
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn alp_encode_decimal_neon(
        values: &[f64],
        fac_div: f64,
        exp_mul: f64,
        fac_mul: f64,
        exp_div: f64,
        base_idx: u32,
        encoded_out: &mut [i64],
        exc_pos: &mut Vec<u32>,
        exc_vals: &mut Vec<u64>,
    ) -> (i64, i64, usize) {
        let n = values.len();
        let v_fac_div = vdupq_n_f64(fac_div);
        let v_exp_mul = vdupq_n_f64(exp_mul);
        let v_fac_mul = vdupq_n_f64(fac_mul);
        let v_exp_div = vdupq_n_f64(exp_div);
        let v_lim = vdupq_n_f64(4.5e15);

        let mut min_i = i64::MAX;
        let mut max_i = i64::MIN;
        let mut valid = 0usize;
        let mut i = 0usize;
        while i + 2 <= n {
            let v = unsafe { vld1q_f64(values.as_ptr().add(i)) };
            let scaled = vdivq_f64(vmulq_f64(v, v_exp_mul), v_fac_div);
            let ok_range = vcleq_f64(vabsq_f64(scaled), v_lim);
            if vgetq_lane_u64::<0>(ok_range) != 0 && vgetq_lane_u64::<1>(ok_range) != 0 {
                let enc = vcvtaq_s64_f64(scaled);
                let dec = vdivq_f64(vmulq_f64(vcvtq_f64_s64(enc), v_fac_mul), v_exp_div);
                let eq = vceqq_u64(vreinterpretq_u64_f64(dec), vreinterpretq_u64_f64(v));
                if vgetq_lane_u64::<0>(eq) != 0 && vgetq_lane_u64::<1>(eq) != 0 {
                    let e0 = vgetq_lane_s64::<0>(enc);
                    let e1 = vgetq_lane_s64::<1>(enc);
                    encoded_out[i] = e0;
                    encoded_out[i + 1] = e1;
                    min_i = min_i.min(e0).min(e1);
                    max_i = max_i.max(e0).max(e1);
                    valid += 2;
                    i += 2;
                    continue;
                }
            }
            for lane in 0..2 {
                if let Some(enc) = super::alp_encode_one_scalar(
                    values[i + lane],
                    fac_div,
                    exp_mul,
                    fac_mul,
                    exp_div,
                ) {
                    encoded_out[i + lane] = enc;
                    min_i = min_i.min(enc);
                    max_i = max_i.max(enc);
                    valid += 1;
                } else {
                    encoded_out[i + lane] = 0;
                    exc_pos.push(base_idx + (i + lane) as u32);
                    exc_vals.push(values[i + lane].to_bits());
                }
            }
            i += 2;
        }
        if i < n {
            if let Some(enc) =
                super::alp_encode_one_scalar(values[i], fac_div, exp_mul, fac_mul, exp_div)
            {
                encoded_out[i] = enc;
                min_i = min_i.min(enc);
                max_i = max_i.max(enc);
                valid += 1;
            } else {
                encoded_out[i] = 0;
                exc_pos.push(base_idx + i as u32);
                exc_vals.push(values[i].to_bits());
            }
        }
        (min_i, max_i, valid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_range_u64_and_u32_match_scalar() {
        let vals64: Vec<u64> = vec![
            0,
            5,
            10,
            100,
            u64::MAX / 2,
            (u64::MAX / 2) + 1,
            u64::MAX - 1,
            u64::MAX,
            42,
            10,
            99,
        ];
        let mut simd = Vec::new();
        let mut scalar = Vec::new();
        filter_range_u64_indices(&vals64, 100, 10, u64::MAX / 2 + 1, &mut simd);
        filter_range_u64_scalar(&vals64, 100, 10, u64::MAX / 2 + 1, &mut scalar);
        assert_eq!(simd, scalar);

        let vals32: Vec<u32> = vec![
            0,
            5,
            10,
            0x7fff_ffff,
            0x8000_0000,
            u32::MAX,
            42,
            10,
            99,
            100,
        ];
        let mut simd32 = Vec::new();
        filter_range_u32_indices(&vals32, 7, 10, 0x8000_0000, &mut simd32);
        let exp32: Vec<u32> = vals32
            .iter()
            .enumerate()
            .filter(|&(_, &v)| (10..=0x8000_0000).contains(&v))
            .map(|(i, _)| 7 + i as u32)
            .collect();
        assert_eq!(simd32, exp32);
    }

    #[test]
    fn fastlanes_v2_roundtrips_all_bit_widths() {
        for bw in [1u8, 2, 3, 5, 7, 8, 11, 13, 16, 21, 31, 32, 33, 47, 63, 64] {
            let mask = if bw == 64 { u64::MAX } else { (1u64 << bw) - 1 };
            let mut src = [0u64; FL_TILE_LEN];
            for (i, slot) in src.iter_mut().enumerate() {
                *slot = (0x9e37_79b9_7f4a_7c15u64.wrapping_mul(i as u64 + 1)) & mask;
            }
            let mut words = vec![0u64; 16 * usize::from(bw)];
            fl_v2_pack_tile_u64(&src, bw, &mut words);
            let mut dst = [0u64; FL_TILE_LEN];
            fl_v2_unpack_tile_u64_add(&words, bw, 12345, &mut dst);
            for i in 0..FL_TILE_LEN {
                assert_eq!(dst[i], src[i].wrapping_add(12345), "bw={bw} i={i}");
            }
        }
    }

    #[test]
    fn leco_decode_linear_matches_exact_ties_away_scalar() {
        let base = 1_700_000_000_000u64;
        let intercept = -12.5;
        let slope = 1.5; // exercises exact .5 halfway values on both even and odd steps!
        let residuals: Vec<u64> = (0..131).map(|i| (i * 7) as u64).collect();
        let mut simd = vec![0u64; residuals.len()];
        let mut fallback = vec![0u64; residuals.len()];
        leco_decode_linear_u64(&residuals, base, intercept, slope, 0, &mut simd);
        leco_decode_linear_fallback(&residuals, base, intercept, slope, 0, &mut fallback);
        assert_eq!(simd, fallback);
    }

    #[test]
    fn alp_encode_and_decode_decimal_bit_exact() {
        let vals: Vec<f64> = vec![
            0.0,
            -0.0,
            1.25,
            -42.75,
            99999.99,
            123456.78,
            f64::NAN,
            f64::INFINITY,
            0.01,
            -0.01,
            3.25,
            2.75,
            100.5,
        ];
        let mut enc = vec![0i64; vals.len()];
        let mut exc_pos = Vec::new();
        let mut exc_vals = Vec::new();
        let (min_i, _max_i, valid) = alp_encode_decimal_f64(
            &vals,
            1.0,
            100.0,
            1.0,
            100.0,
            0,
            &mut enc,
            &mut exc_pos,
            &mut exc_vals,
        );
        // `-0.0`, `NAN`, `INFINITY` must become exceptions!
        assert_eq!(exc_pos, vec![1, 6, 7]);
        assert_eq!(valid, vals.len() - 3);

        let deltas: Vec<u64> = enc.iter().map(|&e| e.wrapping_sub(min_i) as u64).collect();
        let mut decoded = vec![0.0f64; vals.len()];
        alp_decode_decimal_f64(&deltas, min_i, 1.0, 100.0, &mut decoded);
        for (&pos, &bits) in exc_pos.iter().zip(exc_vals.iter()) {
            decoded[pos as usize] = f64::from_bits(bits);
        }
        for i in 0..vals.len() {
            assert_eq!(decoded[i].to_bits(), vals[i].to_bits(), "lane {i}");
        }
    }
}
