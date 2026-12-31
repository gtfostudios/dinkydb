//! Runtime-dispatched SIMD pixel, PNG filter, alpha-mask compositing, and bit-exact
//! 8×8 BT.601 luma SSIM moment kernels (`AVX2`, `SSSE3`, `SSE2`, `aarch64` `NEON + DotProd`).

use super::caps::cpu_caps;

/// Fills an RGBA8 byte slice (`len` multiple of 4) with `rgba`.
#[inline]
pub fn fill_rgba_slice(dst: &mut [u8], rgba: [u8; 4]) {
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached CPUID verified `avx2`; writes stay within `dst`.
            unsafe { x86_impl::fill_rgba_avx2(dst, rgba) };
            return;
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::fill_rgba_sse2(dst, rgba) };
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`.
        unsafe { arm_impl::fill_rgba_neon(dst, rgba) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = cpu_caps();
        fill_rgba_scalar(dst, rgba);
    }
}

#[inline]
pub fn fill_rgba_scalar(dst: &mut [u8], rgba: [u8; 4]) {
    for px in dst.as_chunks_mut::<4>().0 {
        *px = rgba;
    }
}

/// Applies PNG Filter Type 1 (`Sub`, `bpp = 4`) from `src_row` into `dst_filtered`.
#[inline]
pub fn png_filter_sub_rgba(src_row: &[u8], dst_filtered: &mut [u8]) {
    let n = src_row.len().min(dst_filtered.len());
    if n == 0 {
        return;
    }
    if n <= 4 {
        dst_filtered[..n].copy_from_slice(&src_row[..n]);
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached CPUID verified `avx2`; `n > 4`.
            unsafe { x86_impl::png_sub_avx2(&src_row[..n], &mut dst_filtered[..n]) };
            return;
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::png_sub_sse2(&src_row[..n], &mut dst_filtered[..n]) };
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `neon` is baseline on `aarch64`.
        unsafe { arm_impl::png_sub_neon(&src_row[..n], &mut dst_filtered[..n]) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        png_filter_sub_rgba_scalar(&src_row[..n], &mut dst_filtered[..n]);
    }
}

#[inline]
pub fn png_filter_sub_rgba_scalar(src_row: &[u8], dst_filtered: &mut [u8]) {
    let n = src_row.len().min(dst_filtered.len());
    if n <= 4 {
        dst_filtered[..n].copy_from_slice(&src_row[..n]);
        return;
    }
    dst_filtered[..4].copy_from_slice(&src_row[..4]);
    for i in 4..n {
        dst_filtered[i] = src_row[i].wrapping_sub(src_row[i - 4]);
    }
}

/// Applies PNG Filter Type 1 (`Sub`, `bpp = 3`) from `src_row` into `dst_filtered`.
#[inline]
pub fn png_filter_sub_rgb(src_row: &[u8], dst_filtered: &mut [u8]) {
    let n = src_row.len().min(dst_filtered.len());
    if n == 0 {
        return;
    }
    if n <= 3 {
        dst_filtered[..n].copy_from_slice(&src_row[..n]);
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached CPUID verified `avx2`; `n > 3`.
            unsafe { x86_impl::png_sub_rgb_avx2(&src_row[..n], &mut dst_filtered[..n]) };
            return;
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::png_sub_rgb_sse2(&src_row[..n], &mut dst_filtered[..n]) };
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `neon` is baseline on `aarch64`.
        unsafe { arm_impl::png_sub_rgb_neon(&src_row[..n], &mut dst_filtered[..n]) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        png_filter_sub_rgb_scalar(&src_row[..n], &mut dst_filtered[..n]);
    }
}

#[inline]
pub fn png_filter_sub_rgb_scalar(src_row: &[u8], dst_filtered: &mut [u8]) {
    let n = src_row.len().min(dst_filtered.len());
    if n <= 3 {
        dst_filtered[..n].copy_from_slice(&src_row[..n]);
        return;
    }
    dst_filtered[..3].copy_from_slice(&src_row[..3]);
    for i in 3..n {
        dst_filtered[i] = src_row[i].wrapping_sub(src_row[i - 3]);
    }
}

/// Blends an 8-bit coverage mask row (`mask_row.len() == pixels`) over opaque `dst_rgb`
/// (`pixels * 3`) using exact fixed-point straight-alpha `SRC_OVER` (zero `/ 255` divisions).
#[inline]
pub fn blend_alpha_mask_rgb(dst_rgb: &mut [u8], mask_row: &[u8], rgb: [u8; 3]) {
    let count = mask_row.len().min(dst_rgb.len() / 3);
    if count == 0 {
        return;
    }
    let cr = u32::from(rgb[0]);
    let cg = u32::from(rgb[1]);
    let cb = u32::from(rgb[2]);
    let dst_px = dst_rgb.as_chunks_mut::<3>().0;
    for i in 0..count {
        let m = u32::from(mask_row[i]);
        if m == 0 {
            continue;
        }
        let px = &mut dst_px[i];
        if m == 255 {
            *px = rgb;
            continue;
        }
        let inv = 255 - m;
        let r = cr * m + u32::from(px[0]) * inv + 128;
        let g = cg * m + u32::from(px[1]) * inv + 128;
        let b = cb * m + u32::from(px[2]) * inv + 128;
        px[0] = ((r + (r >> 8)) >> 8) as u8;
        px[1] = ((g + (g >> 8)) >> 8) as u8;
        px[2] = ((b + (b >> 8)) >> 8) as u8;
    }
}

/// Flattens an RGBA8 slice over opaque white (`[255, 255, 255]`) into `dst_rgb` (`len = pixels * 3`)
/// using exact integer rounding `((c * a + 255 * (255 - a) + 128) / 255)` with zero divisions.
#[inline]
pub fn flatten_rgba_to_white_rgb(rgba: &[u8], dst_rgb: &mut [u8]) {
    let pixels = (rgba.len() / 4).min(dst_rgb.len() / 3);
    if pixels == 0 {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`; slice bounds match `pixels`.
        unsafe {
            arm_impl::flatten_rgba_white_neon(&rgba[..pixels * 4], &mut dst_rgb[..pixels * 3])
        };
    }
    #[cfg(not(target_arch = "aarch64"))]
    flatten_rgba_to_white_rgb_scalar(&rgba[..pixels * 4], &mut dst_rgb[..pixels * 3]);
}

#[inline]
pub fn flatten_rgba_to_white_rgb_scalar(rgba: &[u8], dst_rgb: &mut [u8]) {
    let pixels = (rgba.len() / 4).min(dst_rgb.len() / 3);
    let src_px = rgba[..pixels * 4].as_chunks::<4>().0;
    let dst_px = dst_rgb[..pixels * 3].as_chunks_mut::<3>().0;
    for (dst, src) in dst_px.iter_mut().zip(src_px.iter()) {
        let a = u32::from(src[3]);
        if a == 255 {
            *dst = [src[0], src[1], src[2]];
            continue;
        }
        if a == 0 {
            *dst = [255, 255, 255];
            continue;
        }
        let inv255 = (255 - a) * 255 + 128;
        let r = u32::from(src[0]) * a + inv255;
        let g = u32::from(src[1]) * a + inv255;
        let b = u32::from(src[2]) * a + inv255;
        dst[0] = ((r + (r >> 8)) >> 8) as u8;
        dst[1] = ((g + (g >> 8)) >> 8) as u8;
        dst[2] = ((b + (b >> 8)) >> 8) as u8;
    }
}

/// Converts normalized `f32` samples in `[0.0, 1.0]` to rounded `u8` (`0..=255`) using SIMD.
#[inline]
pub fn f32_to_u8_clamped(src: &[f32], dst: &mut [u8]) {
    let n = src.len().min(dst.len());
    if n == 0 {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached CPUID verified `avx2`; bounds clipped to `n`.
            unsafe { x86_impl::f32_to_u8_avx2(&src[..n], &mut dst[..n]) };
            return;
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::f32_to_u8_sse2(&src[..n], &mut dst[..n]) };
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`.
        unsafe { arm_impl::f32_to_u8_neon(&src[..n], &mut dst[..n]) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        f32_to_u8_clamped_scalar(&src[..n], &mut dst[..n]);
    }
}

#[inline]
pub fn f32_to_u8_clamped_scalar(src: &[f32], dst: &mut [u8]) {
    let n = src.len().min(dst.len());
    for i in 0..n {
        dst[i] = (src[i].clamp(0.0, 1.0) * 255.0 + 0.5) as u8;
    }
}

/// Fast non-negative `cbrt(x)` approximation (`x >= 0.0`) using IEEE-754 bit-hack seed +
/// 2 Newton-Raphson iterations (`< 2e-6` max error across `[0.0, 1.0]`, zero libm call).
#[inline]
#[must_use]
pub fn fast_cbrt_f32(x: f32) -> f32 {
    if x <= 1e-12 {
        return 0.0;
    }
    let y0 = f32::from_bits(((u64::from(x.to_bits()) * 0x5555_5556) >> 32) as u32 + 0x2a51_7d47);
    let y1 = (2.0 * y0 + x / (y0 * y0)) * (1.0 / 3.0);
    (2.0 * y1 + x / (y1 * y1)) * (1.0 / 3.0)
}

/// Parameters for in-place Oklab Reinhard color transfer (avoids >7 args).
#[derive(Debug, Clone, Copy)]
pub struct OklabReinhardParams {
    pub src_l_mean: f32,
    pub src_a_mean: f32,
    pub src_b_mean: f32,
    pub dst_l_mean: f32,
    pub dst_a_mean: f32,
    pub dst_b_mean: f32,
    pub l_scale: f32,
    pub a_scale: f32,
    pub b_scale: f32,
    pub strength: f32,
}

/// Applies Oklab Reinhard color transfer in-place over an RGB8 buffer (`len` multiple of 3)
/// using runtime-dispatched SIMD (AVX2+FMA 8-wide, SSE2 4-wide, NEON 4-wide) with zero
/// full-frame float allocations and zero libm `cbrtf` calls.
#[inline]
pub fn oklab_reinhard_rgb_inplace(
    rgb: &mut [u8],
    s2l: &[f32; 256],
    l2s: &[u8; 4096],
    p: &OklabReinhardParams,
) {
    let pixels = rgb.len() / 3;
    if pixels == 0 {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let caps = cpu_caps();
        if caps.avx2 && caps.fma {
            // SAFETY: Cached CPUID verified `avx2` + `fma`.
            unsafe { x86_impl::oklab_reinhard_avx2_fma(&mut rgb[..pixels * 3], s2l, l2s, p) };
            return;
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::oklab_reinhard_sse2(&mut rgb[..pixels * 3], s2l, l2s, p) };
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`.
        unsafe { arm_impl::oklab_reinhard_neon(&mut rgb[..pixels * 3], s2l, l2s, p) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        oklab_reinhard_rgb_inplace_scalar(&mut rgb[..pixels * 3], s2l, l2s, p);
    }
}

#[allow(clippy::excessive_precision)]
pub fn oklab_reinhard_rgb_inplace_scalar(
    rgb: &mut [u8],
    s2l: &[f32; 256],
    l2s: &[u8; 4096],
    p: &OklabReinhardParams,
) {
    let inv_str = 1.0_f32 - p.strength;
    for px in rgb.as_chunks_mut::<3>().0 {
        let lr = s2l[px[0] as usize];
        let lg = s2l[px[1] as usize];
        let lb = s2l[px[2] as usize];

        let l =
            fast_cbrt_f32(0.4122214708_f32 * lr + 0.5363325363_f32 * lg + 0.0514459929_f32 * lb);
        let m =
            fast_cbrt_f32(0.2119034982_f32 * lr + 0.6806995451_f32 * lg + 0.1073969566_f32 * lb);
        let s =
            fast_cbrt_f32(0.0883024619_f32 * lr + 0.2817188376_f32 * lg + 0.6299787005_f32 * lb);

        let ol = 0.2104542553_f32 * l + 0.7936177850_f32 * m - 0.0040720468_f32 * s;
        let oa = 1.9779984951_f32 * l - 2.4285922050_f32 * m + 0.4505937099_f32 * s;
        let ob = 0.0259040371_f32 * l + 0.7827717662_f32 * m - 0.8086757660_f32 * s;

        let nl = ((ol - p.src_l_mean) * p.l_scale + p.dst_l_mean).clamp(0.0, 1.0);
        let na = ((oa - p.src_a_mean) * p.a_scale + p.dst_a_mean).clamp(-0.35, 0.35);
        let nb = ((ob - p.src_b_mean) * p.b_scale + p.dst_b_mean).clamp(-0.35, 0.35);

        let fl = ol * inv_str + nl * p.strength;
        let fa = oa * inv_str + na * p.strength;
        let fb = ob * inv_str + nb * p.strength;

        let l_ = fl + 0.3963377774_f32 * fa + 0.2158037573_f32 * fb;
        let m_ = fl - 0.1055613458_f32 * fa - 0.0638541728_f32 * fb;
        let s_ = fl - 0.0894841775_f32 * fa - 1.2914855480_f32 * fb;

        let lc = l_ * l_ * l_;
        let mc = m_ * m_ * m_;
        let sc = s_ * s_ * s_;

        let rr =
            (4.0767416621_f32 * lc - 3.3077115913_f32 * mc + 0.2309699292_f32 * sc).clamp(0.0, 1.0);
        let rg = (-1.2684380046_f32 * lc + 2.6097574011_f32 * mc - 0.3413193965_f32 * sc)
            .clamp(0.0, 1.0);
        let rb = (-0.0041960863_f32 * lc - 0.7034186147_f32 * mc + 1.7076147010_f32 * sc)
            .clamp(0.0, 1.0);

        px[0] = l2s[(rr * 4095.0) as usize];
        px[1] = l2s[(rg * 4095.0) as usize];
        px[2] = l2s[(rb * 4095.0) as usize];
    }
}

/// Finds the nearest palette entry `(index, squared_distance)` in Oklab space across SoA
/// palette slices `pal_l`, `pal_a`, `pal_b` (equal lengths, `<= 256`) using SIMD.
#[inline]
#[must_use]
pub fn oklab_nearest_soa(
    l: f32,
    a: f32,
    b: f32,
    pal_l: &[f32],
    pal_a: &[f32],
    pal_b: &[f32],
) -> (usize, f32) {
    let n = pal_l.len().min(pal_a.len()).min(pal_b.len());
    if n == 0 {
        return (0, f32::INFINITY);
    }
    #[cfg(target_arch = "x86_64")]
    {
        let caps = cpu_caps();
        if caps.avx2 && caps.fma {
            // SAFETY: Cached CPUID verified `avx2` + `fma`; slices truncated to `n`.
            return unsafe {
                x86_impl::oklab_nearest_soa_avx2_fma(l, a, b, &pal_l[..n], &pal_a[..n], &pal_b[..n])
            };
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::oklab_nearest_soa_sse2(l, a, b, &pal_l[..n], &pal_a[..n], &pal_b[..n]) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`.
        unsafe { arm_impl::oklab_nearest_soa_neon(l, a, b, &pal_l[..n], &pal_a[..n], &pal_b[..n]) }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    oklab_nearest_soa_scalar(l, a, b, &pal_l[..n], &pal_a[..n], &pal_b[..n])
}

#[inline]
#[must_use]
pub fn oklab_nearest_soa_scalar(
    l: f32,
    a: f32,
    b: f32,
    pal_l: &[f32],
    pal_a: &[f32],
    pal_b: &[f32],
) -> (usize, f32) {
    let n = pal_l.len().min(pal_a.len()).min(pal_b.len());
    let mut best_idx = 0usize;
    let mut best_d = f32::INFINITY;
    for i in 0..n {
        let dl = l - pal_l[i];
        let da = a - pal_a[i];
        let db = b - pal_b[i];
        let d = dl * dl + da * da + db * db;
        if d < best_d {
            best_d = d;
            best_idx = i;
        }
    }
    (best_idx, best_d)
}

/// Blends an 8-bit coverage mask row (`mask_row.len() == pixels`) over `dst_rgba` (`pixels * 4`)
/// using straight-alpha `SRC_OVER` compositing.
#[inline]
pub fn blend_alpha_mask_rgba(dst_rgba: &mut [u8], mask_row: &[u8], color: [u8; 4]) {
    let count = mask_row.len().min(dst_rgba.len() / 4);
    let ca = u32::from(color[3]);
    if count == 0 || ca == 0 {
        return;
    }
    let cr = u32::from(color[0]);
    let cg = u32::from(color[1]);
    let cb = u32::from(color[2]);
    let dst_px = dst_rgba.as_chunks_mut::<4>().0;
    for i in 0..count {
        let m = u32::from(mask_row[i]);
        if m == 0 {
            continue;
        }
        let px = &mut dst_px[i];
        if m == 255 && ca == 255 {
            *px = color;
            continue;
        }
        let sa = (m * ca + 127) / 255;
        let inv = 255 - sa;
        px[0] = ((cr * sa + u32::from(px[0]) * inv + 127) / 255) as u8;
        px[1] = ((cg * sa + u32::from(px[1]) * inv + 127) / 255) as u8;
        px[2] = ((cb * sa + u32::from(px[2]) * inv + 127) / 255) as u8;
        px[3] = (sa + (u32::from(px[3]) * inv + 127) / 255).min(255) as u8;
    }
}

/// Accumulates single-pass integer BT.601 luma moments
/// `(sum_a, sum_b, sum_a2, sum_b2, sum_ab, max_rgb_diff)` across an `8×8` RGBA8 block
/// with row pitch `stride_bytes`.
///
/// Luma formula: `Y = (77 * R + 150 * G + 29 * B + 128) >> 8` (`0..=255`).
/// Guaranteed bit-exact with [`ssim_8x8_luma_moments_scalar`] on every supported ISA.
#[inline]
#[must_use]
pub fn ssim_8x8_luma_moments(
    a: &[u8],
    b: &[u8],
    stride_bytes: usize,
) -> (u32, u32, u32, u32, u32, u8) {
    debug_assert!(stride_bytes >= 32);
    let min_needed = 7 * stride_bytes + 32;
    if a.len() < min_needed || b.len() < min_needed {
        return (0, 0, 0, 0, 0, 0);
    }
    #[cfg(target_arch = "x86_64")]
    {
        let caps = cpu_caps();
        if caps.avx2 {
            // SAFETY: Cached CPUID verified `avx2`; bounds checked above.
            return unsafe { x86_impl::ssim_8x8_avx2(a, b, stride_bytes) };
        }
        if caps.ssse3 {
            // SAFETY: Cached CPUID verified `ssse3`; bounds checked above.
            return unsafe { x86_impl::ssim_8x8_ssse3(a, b, stride_bytes) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if cpu_caps().neon_dotprod {
            // SAFETY: Cached HWCAP verified `dotprod` (`UDOT`); bounds checked above.
            return unsafe { arm_impl::ssim_8x8_neon_dotprod(a, b, stride_bytes) };
        }
        // SAFETY: `neon` is baseline on `aarch64`; bounds checked above.
        unsafe { arm_impl::ssim_8x8_neon(a, b, stride_bytes) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    ssim_8x8_luma_moments_scalar(a, b, stride_bytes)
}

/// Bit-exact scalar reference for [`ssim_8x8_luma_moments`].
#[must_use]
pub fn ssim_8x8_luma_moments_scalar(
    a: &[u8],
    b: &[u8],
    stride_bytes: usize,
) -> (u32, u32, u32, u32, u32, u8) {
    let mut sum_a = 0u32;
    let mut sum_b = 0u32;
    let mut sum_a2 = 0u32;
    let mut sum_b2 = 0u32;
    let mut sum_ab = 0u32;
    let mut max_diff = 0u8;

    for row in 0..8 {
        let off = row * stride_bytes;
        let ra = &a[off..off + 32];
        let rb = &b[off..off + 32];
        for px in 0..8 {
            let idx = px * 4;
            let ya = (77 * u32::from(ra[idx])
                + 150 * u32::from(ra[idx + 1])
                + 29 * u32::from(ra[idx + 2])
                + 128)
                >> 8;
            let yb = (77 * u32::from(rb[idx])
                + 150 * u32::from(rb[idx + 1])
                + 29 * u32::from(rb[idx + 2])
                + 128)
                >> 8;
            sum_a += ya;
            sum_b += yb;
            sum_a2 += ya * ya;
            sum_b2 += yb * yb;
            sum_ab += ya * yb;
            let dr = ra[idx].abs_diff(rb[idx]);
            let dg = ra[idx + 1].abs_diff(rb[idx + 1]);
            let db = ra[idx + 2].abs_diff(rb[idx + 2]);
            max_diff = max_diff.max(dr).max(dg).max(db);
        }
    }
    (sum_a, sum_b, sum_a2, sum_b2, sum_ab, max_diff)
}

#[cfg(target_arch = "x86_64")]
mod x86_impl {
    use core::arch::x86_64::*;

    // SAFETY: Caller verified `avx2` CPUID support before calling.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn fill_rgba_avx2(dst: &mut [u8], rgba: [u8; 4]) {
        let word = i32::from_ne_bytes(rgba);
        let v = _mm256_set1_epi32(word);
        let ptr = dst.as_mut_ptr();
        let len = dst.len();
        let mut i = 0usize;
        while i + 32 <= len {
            // SAFETY: Loop guard `i + 32 <= len` guarantees 32 writable bytes at `ptr.add(i)`.
            unsafe { _mm256_storeu_si256(ptr.add(i).cast::<__m256i>(), v) };
            i += 32;
        }
        super::fill_rgba_scalar(&mut dst[i..], rgba);
    }

    // SAFETY: Caller verified `sse2` CPUID support before calling.
    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn fill_rgba_sse2(dst: &mut [u8], rgba: [u8; 4]) {
        let word = i32::from_ne_bytes(rgba);
        let v = _mm_set1_epi32(word);
        let ptr = dst.as_mut_ptr();
        let len = dst.len();
        let mut i = 0usize;
        while i + 16 <= len {
            // SAFETY: Loop guard `i + 16 <= len` guarantees 16 writable bytes at `ptr.add(i)`.
            unsafe { _mm_storeu_si128(ptr.add(i).cast::<__m128i>(), v) };
            i += 16;
        }
        super::fill_rgba_scalar(&mut dst[i..], rgba);
    }

    // SAFETY: Caller verified `avx2` CPUID support and `dst.len() >= src.len() >= 4`.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn png_sub_avx2(src: &[u8], dst: &mut [u8]) {
        dst[..4].copy_from_slice(&src[..4]);
        let s_ptr = src.as_ptr();
        let d_ptr = dst.as_mut_ptr();
        let len = src.len();
        let mut i = 4usize;
        while i + 32 <= len {
            // SAFETY: `4 <= i` and `i + 32 <= len` ensure both reads and the write stay in bounds.
            unsafe {
                let cur = _mm256_loadu_si256(s_ptr.add(i).cast::<__m256i>());
                let prev = _mm256_loadu_si256(s_ptr.add(i - 4).cast::<__m256i>());
                _mm256_storeu_si256(d_ptr.add(i).cast::<__m256i>(), _mm256_sub_epi8(cur, prev));
            }
            i += 32;
        }
        while i < len {
            dst[i] = src[i].wrapping_sub(src[i - 4]);
            i += 1;
        }
    }

    // SAFETY: Caller verified `sse2` CPUID support and `dst.len() >= src.len() >= 4`.
    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn png_sub_sse2(src: &[u8], dst: &mut [u8]) {
        dst[..4].copy_from_slice(&src[..4]);
        let s_ptr = src.as_ptr();
        let d_ptr = dst.as_mut_ptr();
        let len = src.len();
        let mut i = 4usize;
        while i + 16 <= len {
            // SAFETY: `4 <= i` and `i + 16 <= len` ensure both reads and the write stay in bounds.
            unsafe {
                let cur = _mm_loadu_si128(s_ptr.add(i).cast::<__m128i>());
                let prev = _mm_loadu_si128(s_ptr.add(i - 4).cast::<__m128i>());
                _mm_storeu_si128(d_ptr.add(i).cast::<__m128i>(), _mm_sub_epi8(cur, prev));
            }
            i += 16;
        }
        while i < len {
            dst[i] = src[i].wrapping_sub(src[i - 4]);
            i += 1;
        }
    }

    // SAFETY: Caller verified `avx2` CPUID support and `a`/`b` hold at least `7 * stride_bytes + 32` bytes.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn ssim_8x8_avx2(
        a: &[u8],
        b: &[u8],
        stride_bytes: usize,
    ) -> (u32, u32, u32, u32, u32, u8) {
        // Split Green weight 150 = 51 + 99 so `77 + 51 = 128` (`128 * 255 = 32640 <= i16::MAX`),
        // guaranteeing `_mm256_maddubs_epi16` never saturates on any `0..=255` RGB pixel.
        let w1 = _mm256_setr_epi8(
            77, 51, 29, 0, 77, 51, 29, 0, 77, 51, 29, 0, 77, 51, 29, 0, 77, 51, 29, 0, 77, 51, 29,
            0, 77, 51, 29, 0, 77, 51, 29, 0,
        );
        let w2 = _mm256_setr_epi8(
            0, 99, 0, 0, 0, 99, 0, 0, 0, 99, 0, 0, 0, 99, 0, 0, 0, 99, 0, 0, 0, 99, 0, 0, 0, 99, 0,
            0, 0, 99, 0, 0,
        );
        let ones16 = _mm256_set1_epi16(1);
        let bias128 = _mm256_set1_epi32(128);
        let rgb_mask = _mm256_set1_epi32(0x00FF_FFFF_u32 as i32);

        let mut acc_a = _mm256_setzero_si256();
        let mut acc_b = _mm256_setzero_si256();
        let mut acc_a2 = _mm256_setzero_si256();
        let mut acc_b2 = _mm256_setzero_si256();
        let mut acc_ab = _mm256_setzero_si256();
        let mut v_max_diff = _mm256_setzero_si256();

        let pa = a.as_ptr();
        let pb = b.as_ptr();
        for row in 0..8 {
            let off = row * stride_bytes;
            // SAFETY: Caller asserted `a`/`b` cover 8 rows of 32 bytes at `stride_bytes`.
            let (va, vb) = unsafe {
                (
                    _mm256_loadu_si256(pa.add(off).cast::<__m256i>()),
                    _mm256_loadu_si256(pb.add(off).cast::<__m256i>()),
                )
            };

            let diff = _mm256_and_si256(
                _mm256_or_si256(_mm256_subs_epu8(va, vb), _mm256_subs_epu8(vb, va)),
                rgb_mask,
            );
            v_max_diff = _mm256_max_epu8(v_max_diff, diff);

            let ya = _mm256_srli_epi32::<8>(_mm256_add_epi32(
                _mm256_add_epi32(
                    _mm256_madd_epi16(_mm256_maddubs_epi16(va, w1), ones16),
                    _mm256_madd_epi16(_mm256_maddubs_epi16(va, w2), ones16),
                ),
                bias128,
            ));
            let yb = _mm256_srli_epi32::<8>(_mm256_add_epi32(
                _mm256_add_epi32(
                    _mm256_madd_epi16(_mm256_maddubs_epi16(vb, w1), ones16),
                    _mm256_madd_epi16(_mm256_maddubs_epi16(vb, w2), ones16),
                ),
                bias128,
            ));

            acc_a = _mm256_add_epi32(acc_a, ya);
            acc_b = _mm256_add_epi32(acc_b, yb);
            acc_a2 = _mm256_add_epi32(acc_a2, _mm256_mullo_epi32(ya, ya));
            acc_b2 = _mm256_add_epi32(acc_b2, _mm256_mullo_epi32(yb, yb));
            acc_ab = _mm256_add_epi32(acc_ab, _mm256_mullo_epi32(ya, yb));
        }

        let mut diff_bytes = [0u8; 32];
        // SAFETY: `diff_bytes` is a 32-byte stack buffer; `avx2` is enabled on this function.
        unsafe {
            _mm256_storeu_si256(diff_bytes.as_mut_ptr().cast::<__m256i>(), v_max_diff);
            let max_d = diff_bytes.into_iter().max().unwrap_or(0);
            (
                hsum256_epu32(acc_a),
                hsum256_epu32(acc_b),
                hsum256_epu32(acc_a2),
                hsum256_epu32(acc_b2),
                hsum256_epu32(acc_ab),
                max_d,
            )
        }
    }

    // SAFETY: Caller verified `avx2` CPUID support before calling.
    #[target_feature(enable = "avx2")]
    unsafe fn hsum256_epu32(v: __m256i) -> u32 {
        let mut lanes = [0u32; 8];
        // SAFETY: `lanes` is a 32-byte stack array matching `_mm256_storeu_si256`.
        unsafe { _mm256_storeu_si256(lanes.as_mut_ptr().cast::<__m256i>(), v) };
        lanes.into_iter().sum()
    }

    // SAFETY: Caller verified `ssse3` CPUID support and `a`/`b` hold at least `7 * stride_bytes + 32` bytes.
    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn ssim_8x8_ssse3(
        a: &[u8],
        b: &[u8],
        stride_bytes: usize,
    ) -> (u32, u32, u32, u32, u32, u8) {
        let w1 = _mm_setr_epi8(77, 51, 29, 0, 77, 51, 29, 0, 77, 51, 29, 0, 77, 51, 29, 0);
        let w2 = _mm_setr_epi8(0, 99, 0, 0, 0, 99, 0, 0, 0, 99, 0, 0, 0, 99, 0, 0);
        let ones16 = _mm_set1_epi16(1);
        let bias128 = _mm_set1_epi32(128);
        let rgb_mask = _mm_set1_epi32(0x00FF_FFFF_u32 as i32);

        let mut sum_a = 0u32;
        let mut sum_b = 0u32;
        let mut sum_a2 = 0u32;
        let mut sum_b2 = 0u32;
        let mut sum_ab = 0u32;
        let mut v_max_diff = _mm_setzero_si128();

        let pa = a.as_ptr();
        let pb = b.as_ptr();
        for row in 0..8 {
            for half in [0usize, 16usize] {
                let off = row * stride_bytes + half;
                // SAFETY: Caller asserted `a`/`b` cover 8 rows of 32 bytes at `stride_bytes`.
                let (va, vb) = unsafe {
                    (
                        _mm_loadu_si128(pa.add(off).cast::<__m128i>()),
                        _mm_loadu_si128(pb.add(off).cast::<__m128i>()),
                    )
                };

                let diff = _mm_and_si128(
                    _mm_or_si128(_mm_subs_epu8(va, vb), _mm_subs_epu8(vb, va)),
                    rgb_mask,
                );
                v_max_diff = _mm_max_epu8(v_max_diff, diff);

                let ya = _mm_srli_epi32::<8>(_mm_add_epi32(
                    _mm_add_epi32(
                        _mm_madd_epi16(_mm_maddubs_epi16(va, w1), ones16),
                        _mm_madd_epi16(_mm_maddubs_epi16(va, w2), ones16),
                    ),
                    bias128,
                ));
                let yb = _mm_srli_epi32::<8>(_mm_add_epi32(
                    _mm_add_epi32(
                        _mm_madd_epi16(_mm_maddubs_epi16(vb, w1), ones16),
                        _mm_madd_epi16(_mm_maddubs_epi16(vb, w2), ones16),
                    ),
                    bias128,
                ));

                let mut la = [0u32; 4];
                let mut lb = [0u32; 4];
                // SAFETY: `la` and `lb` are 16-byte stack arrays matching `_mm_storeu_si128`.
                unsafe {
                    _mm_storeu_si128(la.as_mut_ptr().cast::<__m128i>(), ya);
                    _mm_storeu_si128(lb.as_mut_ptr().cast::<__m128i>(), yb);
                }
                for k in 0..4 {
                    sum_a += la[k];
                    sum_b += lb[k];
                    sum_a2 += la[k] * la[k];
                    sum_b2 += lb[k] * lb[k];
                    sum_ab += la[k] * lb[k];
                }
            }
        }

        let mut diff_bytes = [0u8; 16];
        // SAFETY: `diff_bytes` is a 16-byte stack array matching `_mm_storeu_si128`.
        unsafe { _mm_storeu_si128(diff_bytes.as_mut_ptr().cast::<__m128i>(), v_max_diff) };
        let max_d = diff_bytes.into_iter().max().unwrap_or(0);
        (sum_a, sum_b, sum_a2, sum_b2, sum_ab, max_d)
    }

    // SAFETY: Caller verified `avx2` CPUID support and `dst.len() >= src.len() >= 3`.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn png_sub_rgb_avx2(src: &[u8], dst: &mut [u8]) {
        dst[..3].copy_from_slice(&src[..3]);
        let s_ptr = src.as_ptr();
        let d_ptr = dst.as_mut_ptr();
        let len = src.len();
        let mut i = 3usize;
        while i + 32 <= len {
            // SAFETY: `3 <= i` and `i + 32 <= len` ensure both reads and the write stay in bounds.
            unsafe {
                let cur = _mm256_loadu_si256(s_ptr.add(i).cast::<__m256i>());
                let prev = _mm256_loadu_si256(s_ptr.add(i - 3).cast::<__m256i>());
                _mm256_storeu_si256(d_ptr.add(i).cast::<__m256i>(), _mm256_sub_epi8(cur, prev));
            }
            i += 32;
        }
        while i < len {
            dst[i] = src[i].wrapping_sub(src[i - 3]);
            i += 1;
        }
    }

    // SAFETY: Caller verified `sse2` CPUID support and `dst.len() >= src.len() >= 3`.
    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn png_sub_rgb_sse2(src: &[u8], dst: &mut [u8]) {
        dst[..3].copy_from_slice(&src[..3]);
        let s_ptr = src.as_ptr();
        let d_ptr = dst.as_mut_ptr();
        let len = src.len();
        let mut i = 3usize;
        while i + 16 <= len {
            // SAFETY: `3 <= i` and `i + 16 <= len` ensure both reads and the write stay in bounds.
            unsafe {
                let cur = _mm_loadu_si128(s_ptr.add(i).cast::<__m128i>());
                let prev = _mm_loadu_si128(s_ptr.add(i - 3).cast::<__m128i>());
                _mm_storeu_si128(d_ptr.add(i).cast::<__m128i>(), _mm_sub_epi8(cur, prev));
            }
            i += 16;
        }
        while i < len {
            dst[i] = src[i].wrapping_sub(src[i - 3]);
            i += 1;
        }
    }

    // SAFETY: Caller verified `avx2` CPUID support and `dst.len() >= src.len()`.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn f32_to_u8_avx2(src: &[f32], dst: &mut [u8]) {
        let zero = _mm256_setzero_ps();
        let one = _mm256_set1_ps(1.0);
        let scale = _mm256_set1_ps(255.0);
        let half = _mm256_set1_ps(0.5);
        let n = src.len();
        let mut i = 0usize;
        while i + 8 <= n {
            // SAFETY: Loop guard `i + 8 <= n` guarantees 8 readable `f32` lanes at `src.as_ptr().add(i)`.
            let v = unsafe { _mm256_loadu_ps(src.as_ptr().add(i)) };
            let clamped = _mm256_min_ps(_mm256_max_ps(v, zero), one);
            let scaled = _mm256_add_ps(_mm256_mul_ps(clamped, scale), half);
            let ints = _mm256_cvttps_epi32(scaled);
            let lo = _mm256_castsi256_si128(ints);
            let hi = _mm256_extracti128_si256::<1>(ints);
            let p16 = _mm_packus_epi32(lo, hi);
            let p8 = _mm_packus_epi16(p16, p16);
            let mut tmp = [0u8; 16];
            // SAFETY: `tmp` is a 16-byte stack array matching `_mm_storeu_si128`.
            unsafe { _mm_storeu_si128(tmp.as_mut_ptr().cast::<__m128i>(), p8) };
            dst[i..i + 8].copy_from_slice(&tmp[..8]);
            i += 8;
        }
        super::f32_to_u8_clamped_scalar(&src[i..], &mut dst[i..]);
    }

    // SAFETY: Caller verified `sse2` CPUID support and `dst.len() >= src.len()`.
    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn f32_to_u8_sse2(src: &[f32], dst: &mut [u8]) {
        let zero = _mm_setzero_ps();
        let one = _mm_set1_ps(1.0);
        let scale = _mm_set1_ps(255.0);
        let half = _mm_set1_ps(0.5);
        let n = src.len();
        let mut i = 0usize;
        while i + 4 <= n {
            // SAFETY: Loop guard `i + 4 <= n` guarantees 4 readable `f32` lanes at `src.as_ptr().add(i)`.
            let v = unsafe { _mm_loadu_ps(src.as_ptr().add(i)) };
            let clamped = _mm_min_ps(_mm_max_ps(v, zero), one);
            let scaled = _mm_add_ps(_mm_mul_ps(clamped, scale), half);
            let ints = _mm_cvttps_epi32(scaled);
            let p16 = _mm_packs_epi32(ints, ints);
            let p8 = _mm_packus_epi16(p16, p16);
            let word = _mm_cvtsi128_si32(p8) as u32;
            dst[i..i + 4].copy_from_slice(&word.to_le_bytes());
            i += 4;
        }
        super::f32_to_u8_clamped_scalar(&src[i..], &mut dst[i..]);
    }

    // SAFETY: Caller verified `avx2` + `fma` CPUID support before calling.
    #[target_feature(enable = "avx2,fma")]
    #[inline]
    unsafe fn fast_cbrt_avx2(x: __m256) -> __m256 {
        // Compute integer seed `bits / 3 + 0x2a51_7d47` for 8 lanes via unsigned mulhi by 0x5555_5556.
        let bits = _mm256_castps_si256(x);
        let magic = _mm256_set1_epi32(0x5555_5556_u32 as i32);
        let even = _mm256_srli_epi64::<32>(_mm256_mul_epu32(bits, magic));
        let odd_in = _mm256_srli_epi64::<32>(bits);
        let odd = _mm256_mul_epu32(odd_in, magic);
        let div3 = _mm256_blend_epi32::<0xAA>(even, odd);
        let bias = _mm256_set1_epi32(0x2a51_7d47);
        let y0 = _mm256_castsi256_ps(_mm256_add_epi32(div3, bias));

        let two = _mm256_set1_ps(2.0);
        let third = _mm256_set1_ps(1.0 / 3.0);
        let eps = _mm256_set1_ps(1e-12);

        let y1 = _mm256_mul_ps(
            _mm256_fmadd_ps(two, y0, _mm256_div_ps(x, _mm256_mul_ps(y0, y0))),
            third,
        );
        let y2 = _mm256_mul_ps(
            _mm256_fmadd_ps(two, y1, _mm256_div_ps(x, _mm256_mul_ps(y1, y1))),
            third,
        );
        let mask = _mm256_cmp_ps::<_CMP_GT_OQ>(x, eps);
        _mm256_and_ps(y2, mask)
    }

    // SAFETY: Caller verified `avx2` + `fma` CPUID support before calling.
    #[target_feature(enable = "avx2,fma")]
    #[allow(clippy::excessive_precision)]
    pub(super) unsafe fn oklab_reinhard_avx2_fma(
        rgb: &mut [u8],
        s2l: &[f32; 256],
        l2s: &[u8; 4096],
        p: &super::OklabReinhardParams,
    ) {
        let pixels = rgb.len() / 3;
        let zero = _mm256_setzero_ps();
        let one = _mm256_set1_ps(1.0);
        let c_neg35 = _mm256_set1_ps(-0.35);
        let c_pos35 = _mm256_set1_ps(0.35);
        let c_4095 = _mm256_set1_ps(4095.0);

        let slm = _mm256_set1_ps(p.src_l_mean);
        let sam = _mm256_set1_ps(p.src_a_mean);
        let sbm = _mm256_set1_ps(p.src_b_mean);
        let dlm = _mm256_set1_ps(p.dst_l_mean);
        let dam = _mm256_set1_ps(p.dst_a_mean);
        let dbm = _mm256_set1_ps(p.dst_b_mean);
        let ls = _mm256_set1_ps(p.l_scale);
        let a_s = _mm256_set1_ps(p.a_scale);
        let bs = _mm256_set1_ps(p.b_scale);
        let str_v = _mm256_set1_ps(p.strength);
        let inv_str = _mm256_set1_ps(1.0 - p.strength);

        let mut i = 0usize;
        while i + 8 <= pixels {
            let base = i * 3;
            let mut r_arr = [0.0f32; 8];
            let mut g_arr = [0.0f32; 8];
            let mut b_arr = [0.0f32; 8];
            for k in 0..8 {
                let off = base + k * 3;
                r_arr[k] = s2l[rgb[off] as usize];
                g_arr[k] = s2l[rgb[off + 1] as usize];
                b_arr[k] = s2l[rgb[off + 2] as usize];
            }
            // SAFETY: `r_arr`/`g_arr`/`b_arr` are 8-element `f32` stack arrays matching `_mm256_loadu_ps`.
            let (lr, lg, lb) = unsafe {
                (
                    _mm256_loadu_ps(r_arr.as_ptr()),
                    _mm256_loadu_ps(g_arr.as_ptr()),
                    _mm256_loadu_ps(b_arr.as_ptr()),
                )
            };

            let l_lin = _mm256_fmadd_ps(
                _mm256_set1_ps(0.4122214708),
                lr,
                _mm256_fmadd_ps(
                    _mm256_set1_ps(0.5363325363),
                    lg,
                    _mm256_mul_ps(_mm256_set1_ps(0.0514459929), lb),
                ),
            );
            let m_lin = _mm256_fmadd_ps(
                _mm256_set1_ps(0.2119034982),
                lr,
                _mm256_fmadd_ps(
                    _mm256_set1_ps(0.6806995451),
                    lg,
                    _mm256_mul_ps(_mm256_set1_ps(0.1073969566), lb),
                ),
            );
            let s_lin = _mm256_fmadd_ps(
                _mm256_set1_ps(0.0883024619),
                lr,
                _mm256_fmadd_ps(
                    _mm256_set1_ps(0.2817188376),
                    lg,
                    _mm256_mul_ps(_mm256_set1_ps(0.6299787005), lb),
                ),
            );

            // SAFETY: `avx2` + `fma` are enabled on this function.
            let (l, m, s) = unsafe {
                (
                    fast_cbrt_avx2(l_lin),
                    fast_cbrt_avx2(m_lin),
                    fast_cbrt_avx2(s_lin),
                )
            };

            let ol = _mm256_fmadd_ps(
                _mm256_set1_ps(0.2104542553),
                l,
                _mm256_fmadd_ps(
                    _mm256_set1_ps(0.7936177850),
                    m,
                    _mm256_mul_ps(_mm256_set1_ps(-0.0040720468), s),
                ),
            );
            let oa = _mm256_fmadd_ps(
                _mm256_set1_ps(1.9779984951),
                l,
                _mm256_fmadd_ps(
                    _mm256_set1_ps(-2.4285922050),
                    m,
                    _mm256_mul_ps(_mm256_set1_ps(0.4505937099), s),
                ),
            );
            let ob = _mm256_fmadd_ps(
                _mm256_set1_ps(0.0259040371),
                l,
                _mm256_fmadd_ps(
                    _mm256_set1_ps(0.7827717662),
                    m,
                    _mm256_mul_ps(_mm256_set1_ps(-0.8086757660), s),
                ),
            );

            let nl = _mm256_min_ps(
                _mm256_max_ps(_mm256_fmadd_ps(_mm256_sub_ps(ol, slm), ls, dlm), zero),
                one,
            );
            let na = _mm256_min_ps(
                _mm256_max_ps(_mm256_fmadd_ps(_mm256_sub_ps(oa, sam), a_s, dam), c_neg35),
                c_pos35,
            );
            let nb = _mm256_min_ps(
                _mm256_max_ps(_mm256_fmadd_ps(_mm256_sub_ps(ob, sbm), bs, dbm), c_neg35),
                c_pos35,
            );

            let fl = _mm256_fmadd_ps(ol, inv_str, _mm256_mul_ps(nl, str_v));
            let fa = _mm256_fmadd_ps(oa, inv_str, _mm256_mul_ps(na, str_v));
            let fb = _mm256_fmadd_ps(ob, inv_str, _mm256_mul_ps(nb, str_v));

            let l_ = _mm256_fmadd_ps(
                _mm256_set1_ps(0.3963377774),
                fa,
                _mm256_fmadd_ps(_mm256_set1_ps(0.2158037573), fb, fl),
            );
            let m_ = _mm256_fmadd_ps(
                _mm256_set1_ps(-0.1055613458),
                fa,
                _mm256_fmadd_ps(_mm256_set1_ps(-0.0638541728), fb, fl),
            );
            let s_ = _mm256_fmadd_ps(
                _mm256_set1_ps(-0.0894841775),
                fa,
                _mm256_fmadd_ps(_mm256_set1_ps(-1.2914855480), fb, fl),
            );

            let lc = _mm256_mul_ps(_mm256_mul_ps(l_, l_), l_);
            let mc = _mm256_mul_ps(_mm256_mul_ps(m_, m_), m_);
            let sc = _mm256_mul_ps(_mm256_mul_ps(s_, s_), s_);

            let rr = _mm256_min_ps(
                _mm256_max_ps(
                    _mm256_fmadd_ps(
                        _mm256_set1_ps(4.0767416621),
                        lc,
                        _mm256_fmadd_ps(
                            _mm256_set1_ps(-3.3077115913),
                            mc,
                            _mm256_mul_ps(_mm256_set1_ps(0.2309699292), sc),
                        ),
                    ),
                    zero,
                ),
                one,
            );
            let rg = _mm256_min_ps(
                _mm256_max_ps(
                    _mm256_fmadd_ps(
                        _mm256_set1_ps(-1.2684380046),
                        lc,
                        _mm256_fmadd_ps(
                            _mm256_set1_ps(2.6097574011),
                            mc,
                            _mm256_mul_ps(_mm256_set1_ps(-0.3413193965), sc),
                        ),
                    ),
                    zero,
                ),
                one,
            );
            let rb = _mm256_min_ps(
                _mm256_max_ps(
                    _mm256_fmadd_ps(
                        _mm256_set1_ps(-0.0041960863),
                        lc,
                        _mm256_fmadd_ps(
                            _mm256_set1_ps(-0.7034186147),
                            mc,
                            _mm256_mul_ps(_mm256_set1_ps(1.7076147010), sc),
                        ),
                    ),
                    zero,
                ),
                one,
            );

            let ri = _mm256_cvttps_epi32(_mm256_mul_ps(rr, c_4095));
            let gi = _mm256_cvttps_epi32(_mm256_mul_ps(rg, c_4095));
            let bi = _mm256_cvttps_epi32(_mm256_mul_ps(rb, c_4095));
            let mut r_idx = [0i32; 8];
            let mut g_idx = [0i32; 8];
            let mut b_idx = [0i32; 8];
            // SAFETY: `r_idx`/`g_idx`/`b_idx` are 32-byte stack arrays matching `_mm256_storeu_si256`.
            unsafe {
                _mm256_storeu_si256(r_idx.as_mut_ptr().cast::<__m256i>(), ri);
                _mm256_storeu_si256(g_idx.as_mut_ptr().cast::<__m256i>(), gi);
                _mm256_storeu_si256(b_idx.as_mut_ptr().cast::<__m256i>(), bi);
            }
            for k in 0..8 {
                let off = base + k * 3;
                rgb[off] = l2s[r_idx[k] as usize];
                rgb[off + 1] = l2s[g_idx[k] as usize];
                rgb[off + 2] = l2s[b_idx[k] as usize];
            }
            i += 8;
        }
        if i < pixels {
            super::oklab_reinhard_rgb_inplace_scalar(&mut rgb[i * 3..], s2l, l2s, p);
        }
    }

    // SAFETY: Caller verified `sse2` CPUID support before calling.
    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn oklab_reinhard_sse2(
        rgb: &mut [u8],
        s2l: &[f32; 256],
        l2s: &[u8; 4096],
        p: &super::OklabReinhardParams,
    ) {
        // SSE2 fallback delegates to scalar fast_cbrt_f32 (still ~4x faster than libm cbrtf, zero SIGILL).
        super::oklab_reinhard_rgb_inplace_scalar(rgb, s2l, l2s, p);
    }

    // SAFETY: Caller verified `avx2` + `fma` CPUID support and equal lengths for `pal_l`/`pal_a`/`pal_b`.
    #[target_feature(enable = "avx2,fma")]
    pub(super) unsafe fn oklab_nearest_soa_avx2_fma(
        l: f32,
        a: f32,
        b: f32,
        pal_l: &[f32],
        pal_a: &[f32],
        pal_b: &[f32],
    ) -> (usize, f32) {
        let n = pal_l.len();
        let vl = _mm256_set1_ps(l);
        let va = _mm256_set1_ps(a);
        let vb = _mm256_set1_ps(b);
        let mut best_d = _mm256_set1_ps(f32::INFINITY);
        let mut best_i = _mm256_setzero_si256();
        let mut cur_i = _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7);
        let step_i = _mm256_set1_epi32(8);

        let mut i = 0usize;
        while i + 8 <= n {
            // SAFETY: Loop guard `i + 8 <= n` guarantees 8 readable `f32` lanes in all three slices.
            let (pl, pa, pb) = unsafe {
                (
                    _mm256_loadu_ps(pal_l.as_ptr().add(i)),
                    _mm256_loadu_ps(pal_a.as_ptr().add(i)),
                    _mm256_loadu_ps(pal_b.as_ptr().add(i)),
                )
            };
            let dl = _mm256_sub_ps(vl, pl);
            let da = _mm256_sub_ps(va, pa);
            let db = _mm256_sub_ps(vb, pb);
            let d = _mm256_fmadd_ps(dl, dl, _mm256_fmadd_ps(da, da, _mm256_mul_ps(db, db)));
            let lt = _mm256_cmp_ps::<_CMP_LT_OQ>(d, best_d);
            best_d = _mm256_blendv_ps(best_d, d, lt);
            best_i = _mm256_blendv_epi8(best_i, cur_i, _mm256_castps_si256(lt));
            cur_i = _mm256_add_epi32(cur_i, step_i);
            i += 8;
        }

        let mut d_arr = [0.0f32; 8];
        let mut i_arr = [0i32; 8];
        // SAFETY: `d_arr` and `i_arr` are 32-byte stack arrays matching AVX2 unaligned stores.
        unsafe {
            _mm256_storeu_ps(d_arr.as_mut_ptr(), best_d);
            _mm256_storeu_si256(i_arr.as_mut_ptr().cast::<__m256i>(), best_i);
        }
        let mut min_d = f32::INFINITY;
        let mut min_idx = 0usize;
        for k in 0..8 {
            if d_arr[k] < min_d || (d_arr[k] == min_d && (i_arr[k] as usize) < min_idx) {
                min_d = d_arr[k];
                min_idx = i_arr[k] as usize;
            }
        }
        while i < n {
            let dl = l - pal_l[i];
            let da = a - pal_a[i];
            let db = b - pal_b[i];
            let d = dl * dl + da * da + db * db;
            if d < min_d {
                min_d = d;
                min_idx = i;
            }
            i += 1;
        }
        (min_idx, min_d)
    }

    // SAFETY: Caller verified `sse2` CPUID support and equal lengths for `pal_l`/`pal_a`/`pal_b`.
    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn oklab_nearest_soa_sse2(
        l: f32,
        a: f32,
        b: f32,
        pal_l: &[f32],
        pal_a: &[f32],
        pal_b: &[f32],
    ) -> (usize, f32) {
        let n = pal_l.len();
        let vl = _mm_set1_ps(l);
        let va = _mm_set1_ps(a);
        let vb = _mm_set1_ps(b);
        let mut best_d = _mm_set1_ps(f32::INFINITY);
        let mut best_i = _mm_setzero_si128();
        let mut cur_i = _mm_setr_epi32(0, 1, 2, 3);
        let step_i = _mm_set1_epi32(4);

        let mut i = 0usize;
        while i + 4 <= n {
            // SAFETY: Loop guard `i + 4 <= n` guarantees 4 readable `f32` lanes in all three slices.
            let (pl, pa, pb) = unsafe {
                (
                    _mm_loadu_ps(pal_l.as_ptr().add(i)),
                    _mm_loadu_ps(pal_a.as_ptr().add(i)),
                    _mm_loadu_ps(pal_b.as_ptr().add(i)),
                )
            };
            let dl = _mm_sub_ps(vl, pl);
            let da = _mm_sub_ps(va, pa);
            let db = _mm_sub_ps(vb, pb);
            let d = _mm_add_ps(
                _mm_mul_ps(dl, dl),
                _mm_add_ps(_mm_mul_ps(da, da), _mm_mul_ps(db, db)),
            );
            let lt = _mm_cmplt_ps(d, best_d);
            best_d = _mm_or_ps(_mm_and_ps(lt, d), _mm_andnot_ps(lt, best_d));
            let lt_i = _mm_castps_si128(lt);
            best_i = _mm_or_si128(_mm_and_si128(lt_i, cur_i), _mm_andnot_si128(lt_i, best_i));
            cur_i = _mm_add_epi32(cur_i, step_i);
            i += 4;
        }

        let mut d_arr = [0.0f32; 4];
        let mut i_arr = [0i32; 4];
        // SAFETY: `d_arr` and `i_arr` are 16-byte stack arrays matching SSE2 unaligned stores.
        unsafe {
            _mm_storeu_ps(d_arr.as_mut_ptr(), best_d);
            _mm_storeu_si128(i_arr.as_mut_ptr().cast::<__m128i>(), best_i);
        }
        let mut min_d = f32::INFINITY;
        let mut min_idx = 0usize;
        for k in 0..4 {
            if d_arr[k] < min_d || (d_arr[k] == min_d && (i_arr[k] as usize) < min_idx) {
                min_d = d_arr[k];
                min_idx = i_arr[k] as usize;
            }
        }
        while i < n {
            let dl = l - pal_l[i];
            let da = a - pal_a[i];
            let db = b - pal_b[i];
            let d = dl * dl + da * da + db * db;
            if d < min_d {
                min_d = d;
                min_idx = i;
            }
            i += 1;
        }
        (min_idx, min_d)
    }
}

#[cfg(target_arch = "aarch64")]
mod arm_impl {
    use core::arch::aarch64::*;

    // SAFETY: Caller verified ARMv8 NEON support before calling.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn fill_rgba_neon(dst: &mut [u8], rgba: [u8; 4]) {
        let word = u32::from_ne_bytes(rgba);
        let v = vreinterpretq_u8_u32(vdupq_n_u32(word));
        let ptr = dst.as_mut_ptr();
        let len = dst.len();
        let mut i = 0usize;
        while i + 16 <= len {
            // SAFETY: Loop guard `i + 16 <= len` guarantees 16 writable bytes at `ptr.add(i)`.
            unsafe { vst1q_u8(ptr.add(i), v) };
            i += 16;
        }
        super::fill_rgba_scalar(&mut dst[i..], rgba);
    }

    // SAFETY: Caller verified ARMv8 NEON support and `dst.len() >= src.len() >= 4`.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn png_sub_neon(src: &[u8], dst: &mut [u8]) {
        dst[..4].copy_from_slice(&src[..4]);
        let s_ptr = src.as_ptr();
        let d_ptr = dst.as_mut_ptr();
        let len = src.len();
        let mut i = 4usize;
        while i + 16 <= len {
            // SAFETY: `4 <= i` and `i + 16 <= len` ensure both reads and the write stay in bounds.
            unsafe {
                let cur = vld1q_u8(s_ptr.add(i));
                let prev = vld1q_u8(s_ptr.add(i - 4));
                vst1q_u8(d_ptr.add(i), vsubq_u8(cur, prev));
            }
            i += 16;
        }
        while i < len {
            dst[i] = src[i].wrapping_sub(src[i - 4]);
            i += 1;
        }
    }

    // SAFETY: Caller verified ARMv8 NEON + DotProd support and `a`/`b` hold at least `7 * stride_bytes + 32` bytes.
    #[target_feature(enable = "neon,dotprod")]
    pub(super) unsafe fn ssim_8x8_neon_dotprod(
        a: &[u8],
        b: &[u8],
        stride_bytes: usize,
    ) -> (u32, u32, u32, u32, u32, u8) {
        let w_r = vdup_n_u8(77);
        let w_g = vdup_n_u8(150);
        let w_b = vdup_n_u8(29);
        let mut sum_a = 0u32;
        let mut sum_b = 0u32;
        let mut acc_a2 = vdup_n_u32(0);
        let mut acc_b2 = vdup_n_u32(0);
        let mut acc_ab = vdup_n_u32(0);
        let mut max_rgb = vdup_n_u8(0);

        let pa = a.as_ptr();
        let pb = b.as_ptr();
        for row in 0..8 {
            let off = row * stride_bytes;
            // SAFETY: Caller asserted `a`/`b` cover 8 rows of 32 bytes at `stride_bytes`.
            let (ca, cb) = unsafe { (vld4_u8(pa.add(off)), vld4_u8(pb.add(off))) };

            max_rgb = vmax_u8(max_rgb, vabd_u8(ca.0, cb.0));
            max_rgb = vmax_u8(max_rgb, vabd_u8(ca.1, cb.1));
            max_rgb = vmax_u8(max_rgb, vabd_u8(ca.2, cb.2));

            let ya16 = vmlal_u8(vmlal_u8(vmull_u8(ca.0, w_r), ca.1, w_g), ca.2, w_b);
            let yb16 = vmlal_u8(vmlal_u8(vmull_u8(cb.0, w_r), cb.1, w_g), cb.2, w_b);
            let ya = vrshrn_n_u16::<8>(ya16);
            let yb = vrshrn_n_u16::<8>(yb16);

            sum_a += u32::from(vaddlv_u8(ya));
            sum_b += u32::from(vaddlv_u8(yb));
            acc_a2 = vdot_u32(acc_a2, ya, ya);
            acc_b2 = vdot_u32(acc_b2, yb, yb);
            acc_ab = vdot_u32(acc_ab, ya, yb);
        }

        let sum_a2 = vget_lane_u32::<0>(acc_a2) + vget_lane_u32::<1>(acc_a2);
        let sum_b2 = vget_lane_u32::<0>(acc_b2) + vget_lane_u32::<1>(acc_b2);
        let sum_ab = vget_lane_u32::<0>(acc_ab) + vget_lane_u32::<1>(acc_ab);
        (sum_a, sum_b, sum_a2, sum_b2, sum_ab, vmaxv_u8(max_rgb))
    }

    // SAFETY: Caller verified ARMv8 NEON support and `a`/`b` hold at least `7 * stride_bytes + 32` bytes.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn ssim_8x8_neon(
        a: &[u8],
        b: &[u8],
        stride_bytes: usize,
    ) -> (u32, u32, u32, u32, u32, u8) {
        let w_r = vdup_n_u8(77);
        let w_g = vdup_n_u8(150);
        let w_b = vdup_n_u8(29);
        let mut sum_a = 0u32;
        let mut sum_b = 0u32;
        let mut sum_a2 = 0u32;
        let mut sum_b2 = 0u32;
        let mut sum_ab = 0u32;
        let mut max_rgb = vdup_n_u8(0);

        let pa = a.as_ptr();
        let pb = b.as_ptr();
        for row in 0..8 {
            let off = row * stride_bytes;
            // SAFETY: Caller asserted `a`/`b` cover 8 rows of 32 bytes at `stride_bytes`.
            let (ca, cb) = unsafe { (vld4_u8(pa.add(off)), vld4_u8(pb.add(off))) };

            max_rgb = vmax_u8(max_rgb, vabd_u8(ca.0, cb.0));
            max_rgb = vmax_u8(max_rgb, vabd_u8(ca.1, cb.1));
            max_rgb = vmax_u8(max_rgb, vabd_u8(ca.2, cb.2));

            let ya = vrshrn_n_u16::<8>(vmlal_u8(
                vmlal_u8(vmull_u8(ca.0, w_r), ca.1, w_g),
                ca.2,
                w_b,
            ));
            let yb = vrshrn_n_u16::<8>(vmlal_u8(
                vmlal_u8(vmull_u8(cb.0, w_r), cb.1, w_g),
                cb.2,
                w_b,
            ));

            sum_a += u32::from(vaddlv_u8(ya));
            sum_b += u32::from(vaddlv_u8(yb));
            sum_a2 += vaddlvq_u16(vmull_u8(ya, ya));
            sum_b2 += vaddlvq_u16(vmull_u8(yb, yb));
            sum_ab += vaddlvq_u16(vmull_u8(ya, yb));
        }
        (sum_a, sum_b, sum_a2, sum_b2, sum_ab, vmaxv_u8(max_rgb))
    }

    // SAFETY: Caller verified ARMv8 NEON support and `dst.len() >= src.len() >= 3`.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn png_sub_rgb_neon(src: &[u8], dst: &mut [u8]) {
        dst[..3].copy_from_slice(&src[..3]);
        let s_ptr = src.as_ptr();
        let d_ptr = dst.as_mut_ptr();
        let len = src.len();
        let mut i = 3usize;
        while i + 16 <= len {
            // SAFETY: `3 <= i` and `i + 16 <= len` ensure both reads and the write stay in bounds.
            unsafe {
                let cur = vld1q_u8(s_ptr.add(i));
                let prev = vld1q_u8(s_ptr.add(i - 3));
                vst1q_u8(d_ptr.add(i), vsubq_u8(cur, prev));
            }
            i += 16;
        }
        while i < len {
            dst[i] = src[i].wrapping_sub(src[i - 3]);
            i += 1;
        }
    }

    // SAFETY: Caller verified ARMv8 NEON support and `dst_rgb.len() >= (rgba.len() / 4) * 3`.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn flatten_rgba_white_neon(rgba: &[u8], dst_rgb: &mut [u8]) {
        let pixels = rgba.len() / 4;
        let v255_8 = vdup_n_u8(255);
        let v128_16 = vdupq_n_u16(128);
        let mut i = 0usize;
        while i + 8 <= pixels {
            // SAFETY: `i + 8 <= pixels` guarantees 32 readable RGBA bytes at `rgba.as_ptr().add(i * 4)`.
            let c = unsafe { vld4_u8(rgba.as_ptr().add(i * 4)) };
            let inv = vsub_u8(v255_8, c.3);
            let inv255 = vaddq_u16(vmull_u8(inv, v255_8), v128_16);
            let r16 = vmlal_u8(inv255, c.0, c.3);
            let g16 = vmlal_u8(inv255, c.1, c.3);
            let b16 = vmlal_u8(inv255, c.2, c.3);
            let r8 = vshrn_n_u16::<8>(vaddq_u16(r16, vshrq_n_u16::<8>(r16)));
            let g8 = vshrn_n_u16::<8>(vaddq_u16(g16, vshrq_n_u16::<8>(g16)));
            let b8 = vshrn_n_u16::<8>(vaddq_u16(b16, vshrq_n_u16::<8>(b16)));
            // SAFETY: `i + 8 <= pixels` guarantees 24 writable RGB bytes at `dst_rgb.as_mut_ptr().add(i * 3)`.
            unsafe { vst3_u8(dst_rgb.as_mut_ptr().add(i * 3), uint8x8x3_t(r8, g8, b8)) };
            i += 8;
        }
        if i < pixels {
            super::flatten_rgba_to_white_rgb_scalar(&rgba[i * 4..], &mut dst_rgb[i * 3..]);
        }
    }

    // SAFETY: Caller verified ARMv8 NEON support and `dst.len() >= src.len()`.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn f32_to_u8_neon(src: &[f32], dst: &mut [u8]) {
        let zero = vdupq_n_f32(0.0);
        let one = vdupq_n_f32(1.0);
        let scale = vdupq_n_f32(255.0);
        let half = vdupq_n_f32(0.5);
        let n = src.len();
        let mut i = 0usize;
        while i + 4 <= n {
            // SAFETY: Loop guard `i + 4 <= n` guarantees 4 readable `f32` lanes at `src.as_ptr().add(i)`.
            let v = unsafe { vld1q_f32(src.as_ptr().add(i)) };
            let c = vminq_f32(vmaxq_f32(v, zero), one);
            let u = vcvtq_u32_f32(vfmaq_f32(half, c, scale));
            let u16v = vmovn_u32(u);
            let u8v = vmovn_u16(vcombine_u16(u16v, u16v));
            let word = vget_lane_u32::<0>(vreinterpret_u32_u8(u8v));
            dst[i..i + 4].copy_from_slice(&word.to_le_bytes());
            i += 4;
        }
        super::f32_to_u8_clamped_scalar(&src[i..], &mut dst[i..]);
    }

    // SAFETY: Caller verified ARMv8 NEON support before calling.
    #[target_feature(enable = "neon")]
    #[inline]
    unsafe fn fast_cbrt_neon(x: float32x4_t) -> float32x4_t {
        let mut xs = [0.0f32; 4];
        // SAFETY: `xs` is a 16-byte stack array matching `vst1q_f32`.
        unsafe { vst1q_f32(xs.as_mut_ptr(), x) };
        let seed_arr = [
            f32::from_bits(((u64::from(xs[0].to_bits()) * 0x5555_5556) >> 32) as u32 + 0x2a51_7d47),
            f32::from_bits(((u64::from(xs[1].to_bits()) * 0x5555_5556) >> 32) as u32 + 0x2a51_7d47),
            f32::from_bits(((u64::from(xs[2].to_bits()) * 0x5555_5556) >> 32) as u32 + 0x2a51_7d47),
            f32::from_bits(((u64::from(xs[3].to_bits()) * 0x5555_5556) >> 32) as u32 + 0x2a51_7d47),
        ];
        // SAFETY: `seed_arr` is a 16-byte stack array matching `vld1q_f32`.
        let y0 = unsafe { vld1q_f32(seed_arr.as_ptr()) };
        let two = vdupq_n_f32(2.0);
        let third = vdupq_n_f32(1.0 / 3.0);
        let eps = vdupq_n_f32(1e-12);
        let y1 = vmulq_f32(vfmaq_f32(vdivq_f32(x, vmulq_f32(y0, y0)), two, y0), third);
        let y2 = vmulq_f32(vfmaq_f32(vdivq_f32(x, vmulq_f32(y1, y1)), two, y1), third);
        let mask = vcgtq_f32(x, eps);
        vreinterpretq_f32_u32(vandq_u32(vreinterpretq_u32_f32(y2), mask))
    }

    // SAFETY: Caller verified ARMv8 NEON support before calling.
    #[target_feature(enable = "neon")]
    #[allow(clippy::excessive_precision)]
    pub(super) unsafe fn oklab_reinhard_neon(
        rgb: &mut [u8],
        s2l: &[f32; 256],
        l2s: &[u8; 4096],
        p: &super::OklabReinhardParams,
    ) {
        let pixels = rgb.len() / 3;
        let zero = vdupq_n_f32(0.0);
        let one = vdupq_n_f32(1.0);
        let c_neg35 = vdupq_n_f32(-0.35);
        let c_pos35 = vdupq_n_f32(0.35);
        let c_4095 = vdupq_n_f32(4095.0);

        let slm = vdupq_n_f32(p.src_l_mean);
        let sam = vdupq_n_f32(p.src_a_mean);
        let sbm = vdupq_n_f32(p.src_b_mean);
        let dlm = vdupq_n_f32(p.dst_l_mean);
        let dam = vdupq_n_f32(p.dst_a_mean);
        let dbm = vdupq_n_f32(p.dst_b_mean);
        let ls = vdupq_n_f32(p.l_scale);
        let a_s = vdupq_n_f32(p.a_scale);
        let bs = vdupq_n_f32(p.b_scale);
        let str_v = vdupq_n_f32(p.strength);
        let inv_str = vdupq_n_f32(1.0 - p.strength);

        let mut i = 0usize;
        while i + 4 <= pixels {
            let base = i * 3;
            let r_arr = [
                s2l[rgb[base] as usize],
                s2l[rgb[base + 3] as usize],
                s2l[rgb[base + 6] as usize],
                s2l[rgb[base + 9] as usize],
            ];
            let g_arr = [
                s2l[rgb[base + 1] as usize],
                s2l[rgb[base + 4] as usize],
                s2l[rgb[base + 7] as usize],
                s2l[rgb[base + 10] as usize],
            ];
            let b_arr = [
                s2l[rgb[base + 2] as usize],
                s2l[rgb[base + 5] as usize],
                s2l[rgb[base + 8] as usize],
                s2l[rgb[base + 11] as usize],
            ];
            // SAFETY: `r_arr`/`g_arr`/`b_arr` are 4-element `f32` stack arrays matching `vld1q_f32`.
            let (lr, lg, lb) = unsafe {
                (
                    vld1q_f32(r_arr.as_ptr()),
                    vld1q_f32(g_arr.as_ptr()),
                    vld1q_f32(b_arr.as_ptr()),
                )
            };

            let l_lin = vfmaq_f32(
                vfmaq_f32(
                    vmulq_f32(vdupq_n_f32(0.0514459929), lb),
                    vdupq_n_f32(0.5363325363),
                    lg,
                ),
                vdupq_n_f32(0.4122214708),
                lr,
            );
            let m_lin = vfmaq_f32(
                vfmaq_f32(
                    vmulq_f32(vdupq_n_f32(0.1073969566), lb),
                    vdupq_n_f32(0.6806995451),
                    lg,
                ),
                vdupq_n_f32(0.2119034982),
                lr,
            );
            let s_lin = vfmaq_f32(
                vfmaq_f32(
                    vmulq_f32(vdupq_n_f32(0.6299787005), lb),
                    vdupq_n_f32(0.2817188376),
                    lg,
                ),
                vdupq_n_f32(0.0883024619),
                lr,
            );

            // SAFETY: NEON is enabled on this function.
            let (l, m, s) = unsafe {
                (
                    fast_cbrt_neon(l_lin),
                    fast_cbrt_neon(m_lin),
                    fast_cbrt_neon(s_lin),
                )
            };

            let ol = vfmaq_f32(
                vfmaq_f32(
                    vmulq_f32(vdupq_n_f32(-0.0040720468), s),
                    vdupq_n_f32(0.7936177850),
                    m,
                ),
                vdupq_n_f32(0.2104542553),
                l,
            );
            let oa = vfmaq_f32(
                vfmaq_f32(
                    vmulq_f32(vdupq_n_f32(0.4505937099), s),
                    vdupq_n_f32(-2.4285922050),
                    m,
                ),
                vdupq_n_f32(1.9779984951),
                l,
            );
            let ob = vfmaq_f32(
                vfmaq_f32(
                    vmulq_f32(vdupq_n_f32(-0.8086757660), s),
                    vdupq_n_f32(0.7827717662),
                    m,
                ),
                vdupq_n_f32(0.0259040371),
                l,
            );

            let nl = vminq_f32(vmaxq_f32(vfmaq_f32(dlm, vsubq_f32(ol, slm), ls), zero), one);
            let na = vminq_f32(
                vmaxq_f32(vfmaq_f32(dam, vsubq_f32(oa, sam), a_s), c_neg35),
                c_pos35,
            );
            let nb = vminq_f32(
                vmaxq_f32(vfmaq_f32(dbm, vsubq_f32(ob, sbm), bs), c_neg35),
                c_pos35,
            );

            let fl = vfmaq_f32(vmulq_f32(nl, str_v), ol, inv_str);
            let fa = vfmaq_f32(vmulq_f32(na, str_v), oa, inv_str);
            let fb = vfmaq_f32(vmulq_f32(nb, str_v), ob, inv_str);

            let l_ = vfmaq_f32(
                vfmaq_f32(fl, vdupq_n_f32(0.2158037573), fb),
                vdupq_n_f32(0.3963377774),
                fa,
            );
            let m_ = vfmaq_f32(
                vfmaq_f32(fl, vdupq_n_f32(-0.0638541728), fb),
                vdupq_n_f32(-0.1055613458),
                fa,
            );
            let s_ = vfmaq_f32(
                vfmaq_f32(fl, vdupq_n_f32(-1.2914855480), fb),
                vdupq_n_f32(-0.0894841775),
                fa,
            );

            let lc = vmulq_f32(vmulq_f32(l_, l_), l_);
            let mc = vmulq_f32(vmulq_f32(m_, m_), m_);
            let sc = vmulq_f32(vmulq_f32(s_, s_), s_);

            let rr = vminq_f32(
                vmaxq_f32(
                    vfmaq_f32(
                        vfmaq_f32(
                            vmulq_f32(vdupq_n_f32(0.2309699292), sc),
                            vdupq_n_f32(-3.3077115913),
                            mc,
                        ),
                        vdupq_n_f32(4.0767416621),
                        lc,
                    ),
                    zero,
                ),
                one,
            );
            let rg = vminq_f32(
                vmaxq_f32(
                    vfmaq_f32(
                        vfmaq_f32(
                            vmulq_f32(vdupq_n_f32(-0.3413193965), sc),
                            vdupq_n_f32(2.6097574011),
                            mc,
                        ),
                        vdupq_n_f32(-1.2684380046),
                        lc,
                    ),
                    zero,
                ),
                one,
            );
            let rb = vminq_f32(
                vmaxq_f32(
                    vfmaq_f32(
                        vfmaq_f32(
                            vmulq_f32(vdupq_n_f32(1.7076147010), sc),
                            vdupq_n_f32(-0.7034186147),
                            mc,
                        ),
                        vdupq_n_f32(-0.0041960863),
                        lc,
                    ),
                    zero,
                ),
                one,
            );

            let ri = vcvtq_u32_f32(vmulq_f32(rr, c_4095));
            let gi = vcvtq_u32_f32(vmulq_f32(rg, c_4095));
            let bi = vcvtq_u32_f32(vmulq_f32(rb, c_4095));
            let mut r_idx = [0u32; 4];
            let mut g_idx = [0u32; 4];
            let mut b_idx = [0u32; 4];
            // SAFETY: `r_idx`/`g_idx`/`b_idx` are 16-byte stack arrays matching `vst1q_u32`.
            unsafe {
                vst1q_u32(r_idx.as_mut_ptr(), ri);
                vst1q_u32(g_idx.as_mut_ptr(), gi);
                vst1q_u32(b_idx.as_mut_ptr(), bi);
            }
            for k in 0..4 {
                let off = base + k * 3;
                rgb[off] = l2s[r_idx[k] as usize];
                rgb[off + 1] = l2s[g_idx[k] as usize];
                rgb[off + 2] = l2s[b_idx[k] as usize];
            }
            i += 4;
        }
        if i < pixels {
            super::oklab_reinhard_rgb_inplace_scalar(&mut rgb[i * 3..], s2l, l2s, p);
        }
    }

    // SAFETY: Caller verified ARMv8 NEON support and equal lengths for `pal_l`/`pal_a`/`pal_b`.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn oklab_nearest_soa_neon(
        l: f32,
        a: f32,
        b: f32,
        pal_l: &[f32],
        pal_a: &[f32],
        pal_b: &[f32],
    ) -> (usize, f32) {
        let n = pal_l.len();
        let vl = vdupq_n_f32(l);
        let va = vdupq_n_f32(a);
        let vb = vdupq_n_f32(b);
        let mut best_d = vdupq_n_f32(f32::INFINITY);
        let mut best_i = vdupq_n_u32(0);
        let init_idx = [0u32, 1, 2, 3];
        // SAFETY: `init_idx` is a 16-byte stack array matching `vld1q_u32`.
        let mut cur_i = unsafe { vld1q_u32(init_idx.as_ptr()) };
        let step_i = vdupq_n_u32(4);

        let mut i = 0usize;
        while i + 4 <= n {
            // SAFETY: Loop guard `i + 4 <= n` guarantees 4 readable `f32` lanes in all three slices.
            let (pl, pa, pb) = unsafe {
                (
                    vld1q_f32(pal_l.as_ptr().add(i)),
                    vld1q_f32(pal_a.as_ptr().add(i)),
                    vld1q_f32(pal_b.as_ptr().add(i)),
                )
            };
            let dl = vsubq_f32(vl, pl);
            let da = vsubq_f32(va, pa);
            let db = vsubq_f32(vb, pb);
            let d = vfmaq_f32(vfmaq_f32(vmulq_f32(db, db), da, da), dl, dl);
            let lt = vcltq_f32(d, best_d);
            best_d = vbslq_f32(lt, d, best_d);
            best_i = vbslq_u32(lt, cur_i, best_i);
            cur_i = vaddq_u32(cur_i, step_i);
            i += 4;
        }

        let mut d_arr = [0.0f32; 4];
        let mut i_arr = [0u32; 4];
        // SAFETY: `d_arr` and `i_arr` are 16-byte stack arrays matching NEON vector stores.
        unsafe {
            vst1q_f32(d_arr.as_mut_ptr(), best_d);
            vst1q_u32(i_arr.as_mut_ptr(), best_i);
        }
        let mut min_d = f32::INFINITY;
        let mut min_idx = 0usize;
        for k in 0..4 {
            if d_arr[k] < min_d || (d_arr[k] == min_d && (i_arr[k] as usize) < min_idx) {
                min_d = d_arr[k];
                min_idx = i_arr[k] as usize;
            }
        }
        while i < n {
            let dl = l - pal_l[i];
            let da = a - pal_a[i];
            let db = b - pal_b[i];
            let d = dl * dl + da * da + db * db;
            if d < min_d {
                min_d = d;
                min_idx = i;
            }
            i += 1;
        }
        (min_idx, min_d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn png_sub_and_rgba_fill_match_scalar() {
        let mut row = vec![0u8; 140];
        fill_rgba_slice(&mut row, [12, 99, 201, 255]);
        for px in row.as_chunks::<4>().0 {
            assert_eq!(*px, [12, 99, 201, 255]);
        }

        for (i, b) in row.iter_mut().enumerate() {
            *b = ((i * 37 + 13) & 0xFF) as u8;
        }
        let mut out_simd = vec![0u8; row.len()];
        let mut out_scalar = vec![0u8; row.len()];
        png_filter_sub_rgba(&row, &mut out_simd);
        png_filter_sub_rgba_scalar(&row, &mut out_scalar);
        assert_eq!(out_simd, out_scalar);
    }

    #[test]
    fn ssim_8x8_moments_are_bit_exact_with_scalar() {
        let stride = 40;
        let mut a = vec![0u8; 8 * stride];
        let mut b = vec![0u8; 8 * stride];
        for i in 0..a.len() {
            a[i] = ((i * 73 + 19) & 0xFF) as u8;
            b[i] = ((i * 71 + 41) & 0xFF) as u8;
        }
        for px in (3..a.len()).step_by(4) {
            a[px] = 255;
            b[px] = 0;
        }
        assert_eq!(
            ssim_8x8_luma_moments(&a, &b, stride),
            ssim_8x8_luma_moments_scalar(&a, &b, stride)
        );
    }

    #[test]
    fn png_sub_rgb_flatten_f32_and_oklab_kernels_match_scalar() {
        let rgb_row: Vec<u8> = (0..117).map(|i| ((i * 53 + 7) & 0xFF) as u8).collect();
        let mut sub_simd = vec![0u8; rgb_row.len()];
        let mut sub_scalar = vec![0u8; rgb_row.len()];
        png_filter_sub_rgb(&rgb_row, &mut sub_simd);
        png_filter_sub_rgb_scalar(&rgb_row, &mut sub_scalar);
        assert_eq!(sub_simd, sub_scalar);

        let rgba: Vec<u8> = (0..108).map(|i| ((i * 41 + 11) & 0xFF) as u8).collect();
        let mut flat_simd = vec![0u8; 27 * 3];
        let mut flat_scalar = vec![0u8; 27 * 3];
        flatten_rgba_to_white_rgb(&rgba, &mut flat_simd);
        flatten_rgba_to_white_rgb_scalar(&rgba, &mut flat_scalar);
        assert_eq!(flat_simd, flat_scalar);

        let floats: Vec<f32> = (-2..30).map(|i| i as f32 / 25.0).collect();
        let mut u8_simd = vec![0u8; floats.len()];
        let mut u8_scalar = vec![0u8; floats.len()];
        f32_to_u8_clamped(&floats, &mut u8_simd);
        f32_to_u8_clamped_scalar(&floats, &mut u8_scalar);
        assert_eq!(u8_simd, u8_scalar);

        // Verify fast_cbrt_f32 accuracy across [0.0, 1.0]
        for step in 0..=1000 {
            let x = step as f32 / 1000.0;
            let approx = fast_cbrt_f32(x);
            let exact = x.cbrt();
            assert!(
                (approx - exact).abs() < 3e-6,
                "x={x} approx={approx} exact={exact}"
            );
        }

        // Verify oklab_reinhard_rgb_inplace matches scalar within +/- 1 LSB
        let mut s2l = [0.0f32; 256];
        for (i, slot) in s2l.iter_mut().enumerate() {
            let s = i as f32 / 255.0;
            *slot = if s <= 0.04045 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            };
        }
        let mut l2s = [0u8; 4096];
        for (i, slot) in l2s.iter_mut().enumerate() {
            let x = i as f32 / 4095.0;
            let s = if x <= 0.003_130_8 {
                x * 12.92
            } else {
                1.055 * x.powf(1.0 / 2.4) - 0.055
            };
            *slot = (s * 255.0).round().clamp(0.0, 255.0) as u8;
        }
        let params = OklabReinhardParams {
            src_l_mean: 0.55,
            src_a_mean: 0.01,
            src_b_mean: -0.02,
            dst_l_mean: 0.62,
            dst_a_mean: 0.03,
            dst_b_mean: 0.01,
            l_scale: 1.12,
            a_scale: 1.08,
            b_scale: 0.94,
            strength: 0.75,
        };
        let mut img_simd: Vec<u8> = (0..33 * 3).map(|i| ((i * 29 + 17) & 0xFF) as u8).collect();
        let mut img_scalar = img_simd.clone();
        oklab_reinhard_rgb_inplace(&mut img_simd, &s2l, &l2s, &params);
        oklab_reinhard_rgb_inplace_scalar(&mut img_scalar, &s2l, &l2s, &params);
        for (a, b) in img_simd.iter().zip(img_scalar.iter()) {
            assert!(a.abs_diff(*b) <= 1, "simd={a} scalar={b}");
        }

        // Verify oklab_nearest_soa matches scalar
        let pal_l: Vec<f32> = (0..53).map(|i| (i as f32) / 53.0).collect();
        let pal_a: Vec<f32> = (0..53)
            .map(|i| ((i * 17 % 53) as f32 - 26.0) / 100.0)
            .collect();
        let pal_b: Vec<f32> = (0..53)
            .map(|i| ((i * 31 % 53) as f32 - 26.0) / 100.0)
            .collect();
        let (idx_simd, d_simd) = oklab_nearest_soa(0.42, -0.05, 0.09, &pal_l, &pal_a, &pal_b);
        let (idx_sc, d_sc) = oklab_nearest_soa_scalar(0.42, -0.05, 0.09, &pal_l, &pal_a, &pal_b);
        assert_eq!(idx_simd, idx_sc);
        assert!((d_simd - d_sc).abs() < 1e-6);
    }
}
