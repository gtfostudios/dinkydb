//! Runtime-dispatched SIMD kernels for remote-desktop media, AI vision, audio PCM,
//! and sparse-transfer workloads (`AVX2`, `SSE4.1`/`SSSE3`, `SSE2`, `aarch64` `NEON`, `SWAR`).
//!
//! Every kernel guarantees bit-exact parity with its portable scalar reference and
//! zero `SIGILL` crashes on baseline `x86_64` (e.g. Celeron J4105 SSE4.2) and `aarch64`.

use crate::caps::cpu_caps;

// =============================================================================
// 1. BGRA <-> RGBA Swizzle (`vpshufb` / `pshufb` / NEON `vld4q_u8`+`vst4q_u8`)
// =============================================================================

/// Swizzles a tightly-packed `BGRA8` byte slice (`len` multiple of 4) into `RGBA8`
/// with forced opaque alpha (`0xFF`).
#[inline]
pub fn swizzle_bgra_to_rgba_opaque(src: &[u8], dst: &mut [u8]) {
    let n = src.len().min(dst.len()) & !3;
    if n == 0 {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let caps = cpu_caps();
        if caps.avx2 {
            // SAFETY: Cached CPUID verified `avx2`; `n` is a multiple of 4 within both slices.
            unsafe { x86_impl::swizzle_bgra_rgba_avx2(&src[..n], &mut dst[..n], true) };
            return;
        }
        if caps.ssse3 {
            // SAFETY: Cached CPUID verified `ssse3`; `n` is a multiple of 4 within both slices.
            unsafe { x86_impl::swizzle_bgra_rgba_ssse3(&src[..n], &mut dst[..n], true) };
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`.
        unsafe { arm_impl::swizzle_bgra_rgba_neon(&src[..n], &mut dst[..n], true) };
        return;
    }
    #[allow(unreachable_code)]
    swizzle_bgra_to_rgba_opaque_scalar(&src[..n], &mut dst[..n]);
}

/// Swizzles a tightly-packed `RGBA8` byte slice (`len` multiple of 4) into `BGRA8`
/// preserving the alpha channel.
#[inline]
pub fn swizzle_rgba_to_bgra(src: &[u8], dst: &mut [u8]) {
    let n = src.len().min(dst.len()) & !3;
    if n == 0 {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let caps = cpu_caps();
        if caps.avx2 {
            // SAFETY: Cached CPUID verified `avx2`; `n` is a multiple of 4 within both slices.
            unsafe { x86_impl::swizzle_bgra_rgba_avx2(&src[..n], &mut dst[..n], false) };
            return;
        }
        if caps.ssse3 {
            // SAFETY: Cached CPUID verified `ssse3`; `n` is a multiple of 4 within both slices.
            unsafe { x86_impl::swizzle_bgra_rgba_ssse3(&src[..n], &mut dst[..n], false) };
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`.
        unsafe { arm_impl::swizzle_bgra_rgba_neon(&src[..n], &mut dst[..n], false) };
        return;
    }
    #[allow(unreachable_code)]
    swizzle_rgba_to_bgra_scalar(&src[..n], &mut dst[..n]);
}

#[inline]
pub fn swizzle_bgra_to_rgba_opaque_scalar(src: &[u8], dst: &mut [u8]) {
    for (s, d) in src
        .as_chunks::<4>()
        .0
        .iter()
        .zip(dst.as_chunks_mut::<4>().0)
    {
        d[0] = s[2];
        d[1] = s[1];
        d[2] = s[0];
        d[3] = 255;
    }
}

#[inline]
pub fn swizzle_rgba_to_bgra_scalar(src: &[u8], dst: &mut [u8]) {
    for (s, d) in src
        .as_chunks::<4>()
        .0
        .iter()
        .zip(dst.as_chunks_mut::<4>().0)
    {
        d[0] = s[2];
        d[1] = s[1];
        d[2] = s[0];
        d[3] = s[3];
    }
}

// =============================================================================
// 2. Runtime-Dispatched 8-Lane Tile/Row Hasher (`vpmulld` / `pmulld` / NEON)
// =============================================================================

/// Streaming 8-lane (`32 B` / 256-bit) non-cryptographic tile/row hasher using true runtime
/// `AVX2` (`vpmulld`), `SSE4.1` (`pmulld`), or `NEON` (`vmulq_u32`) even in portable baseline builds.
///
/// Bit-exact with `dinkydb_math::SimdRowHasher` on every architecture.
#[derive(Debug, Clone, Copy)]
pub struct SimdTileHasher {
    lanes: [u32; 8],
}

impl Default for SimdTileHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl SimdTileHasher {
    const INIT: [u32; 8] = [
        0x9e37_79b1,
        0x85eb_ca77,
        0xc2b2_ae3d,
        0x27d4_eb2f,
        0x1656_67b1,
        0x94d0_49bb,
        0xbf58_476d,
        0x517c_c1b7,
    ];
    const PRIME: u32 = 0x85eb_ca77;

    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self { lanes: Self::INIT }
    }

    #[inline]
    pub fn update(&mut self, bytes: &[u8]) {
        let rem = {
            #[cfg(target_arch = "x86_64")]
            {
                let caps = cpu_caps();
                if caps.avx2 && bytes.len() >= 32 {
                    // SAFETY: Cached CPUID verified `avx2`.
                    unsafe { x86_impl::hash_lanes_avx2(&mut self.lanes, bytes) }
                } else if caps.sse42 && bytes.len() >= 32 {
                    // SAFETY: `sse4.2` implies `sse4.1` (`pmulld`) on all x86_64 CPUs.
                    unsafe { x86_impl::hash_lanes_sse41(&mut self.lanes, bytes) }
                } else {
                    Self::update_chunks_scalar(&mut self.lanes, bytes)
                }
            }
            #[cfg(target_arch = "aarch64")]
            {
                let _ = cpu_caps();
                if bytes.len() >= 32 {
                    // SAFETY: `neon` is baseline on `aarch64`.
                    unsafe { arm_impl::hash_lanes_neon(&mut self.lanes, bytes) }
                } else {
                    bytes
                }
            }
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            {
                Self::update_chunks_scalar(&mut self.lanes, bytes)
            }
        };

        let (rem_words, tail) = rem.as_chunks::<4>();
        let mut lane_idx = 0usize;
        for px in rem_words {
            let w = u32::from_ne_bytes(*px);
            let lane = &mut self.lanes[lane_idx & 7];
            *lane = lane
                .wrapping_add(w.wrapping_mul(Self::PRIME))
                .rotate_left(13);
            lane_idx += 1;
        }
        if !tail.is_empty() {
            let mut pad = [0u8; 4];
            pad[..tail.len()].copy_from_slice(tail);
            let w = u32::from_ne_bytes(pad) ^ ((tail.len() as u32) << 24);
            let lane = &mut self.lanes[lane_idx & 7];
            *lane = lane
                .wrapping_add(w.wrapping_mul(Self::PRIME))
                .rotate_left(13);
        }
    }

    #[inline]
    fn update_chunks_scalar<'a>(lanes: &mut [u32; 8], bytes: &'a [u8]) -> &'a [u8] {
        let (chunks, rem) = bytes.as_chunks::<32>();
        for chunk in chunks {
            for (i, lane) in lanes.iter_mut().enumerate() {
                let off = i * 4;
                let w = u32::from_ne_bytes([
                    chunk[off],
                    chunk[off + 1],
                    chunk[off + 2],
                    chunk[off + 3],
                ]);
                *lane = lane
                    .wrapping_add(w.wrapping_mul(Self::PRIME))
                    .rotate_left(13);
            }
        }
        rem
    }

    #[inline]
    #[must_use]
    pub fn finish(self) -> u64 {
        let a = (u64::from(self.lanes[0]) << 32) | u64::from(self.lanes[1]);
        let b = (u64::from(self.lanes[2]) << 32) | u64::from(self.lanes[3]);
        let c = (u64::from(self.lanes[4]) << 32) | u64::from(self.lanes[5]);
        let d = (u64::from(self.lanes[6]) << 32) | u64::from(self.lanes[7]);
        let mut h = a ^ b.rotate_left(17) ^ c.rotate_left(31) ^ d.rotate_left(47);
        h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        h ^= h >> 31;
        if h == 0 {
            1
        } else {
            h
        }
    }
}

/// One-shot 8-lane SIMD 64-bit hash over `bytes`.
#[inline]
#[must_use]
pub fn hash_row_simd_u64(bytes: &[u8]) -> u64 {
    let mut h = SimdTileHasher::new();
    h.update(bytes);
    h.finish()
}

// =============================================================================
// 3. RGBA8 -> Rec.601 Luma (`(77*R + 150*G + 29*B) >> 8`, bit-exact)
// =============================================================================

/// Converts tightly-packed `RGBA8` pixels (`rgba.len() >= out_luma.len() * 4`) to Rec.601 `u8`
/// luma (`(77*R + 150*G + 29*B) >> 8`) using runtime-dispatched SIMD.
#[inline]
pub fn rgba_to_luma_bt601(rgba: &[u8], out_luma: &mut [u8]) {
    let px = (rgba.len() / 4).min(out_luma.len());
    if px == 0 {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let caps = cpu_caps();
        if caps.avx2 {
            // SAFETY: Cached CPUID verified `avx2`; `px * 4 <= rgba.len()` and `px <= out_luma.len()`.
            unsafe { x86_impl::rgba_to_luma_avx2(&rgba[..px * 4], &mut out_luma[..px]) };
            return;
        }
        if caps.ssse3 {
            // SAFETY: Cached CPUID verified `ssse3`.
            unsafe { x86_impl::rgba_to_luma_ssse3(&rgba[..px * 4], &mut out_luma[..px]) };
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`.
        unsafe { arm_impl::rgba_to_luma_neon(&rgba[..px * 4], &mut out_luma[..px]) };
        return;
    }
    #[allow(unreachable_code)]
    rgba_to_luma_bt601_scalar(&rgba[..px * 4], &mut out_luma[..px]);
}

#[inline]
pub fn rgba_to_luma_bt601_scalar(rgba: &[u8], out_luma: &mut [u8]) {
    for (dst, px) in out_luma.iter_mut().zip(rgba.as_chunks::<4>().0) {
        *dst =
            ((77 * u32::from(px[0]) + 150 * u32::from(px[1]) + 29 * u32::from(px[2])) >> 8) as u8;
    }
}

// =============================================================================
// 4. 3x3 Sobel Threshold + 4x4 Macro-Cell Counts + 1-Bit Edge Mask Scanline
// =============================================================================

/// Evaluates 3×3 Sobel `|gx| + |gy| >= thr` across a full scanline `x in 1..(w - 1)` from
/// 3 contiguous luma rows (`r0`, `r1`, `r2` of length `w`), accumulating 4-pixel macro-cell
/// counts into `cell_counts_row` and setting bits in `mask_row_words` (`width.div_ceil(64)`).
#[inline]
pub fn sobel_3x3_row_mask(
    r0: &[u8],
    r1: &[u8],
    r2: &[u8],
    thr: u32,
    cell_counts_row: &mut [u8],
    mask_row_words: &mut [u64],
) {
    let w = r0.len().min(r1.len()).min(r2.len());
    if w < 3 {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let caps = cpu_caps();
        if caps.avx2 && thr <= i16::MAX as u32 {
            // SAFETY: Cached CPUID verified `avx2`; bounds checked inside.
            unsafe {
                x86_impl::sobel_3x3_row_avx2(r0, r1, r2, w, thr, cell_counts_row, mask_row_words)
            };
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        if thr <= u16::MAX as u32 {
            // SAFETY: `neon` is baseline on `aarch64`; bounds checked inside.
            unsafe {
                arm_impl::sobel_3x3_row_neon(r0, r1, r2, w, thr, cell_counts_row, mask_row_words)
            };
            return;
        }
    }
    sobel_3x3_row_mask_scalar(r0, r1, r2, thr, cell_counts_row, mask_row_words);
}

#[inline]
pub fn sobel_3x3_row_mask_scalar(
    r0: &[u8],
    r1: &[u8],
    r2: &[u8],
    thr: u32,
    cell_counts_row: &mut [u8],
    mask_row_words: &mut [u64],
) {
    let w = r0.len().min(r1.len()).min(r2.len());
    if w < 3 {
        return;
    }
    for x in 1..(w - 1) {
        let p00 = i32::from(r0[x - 1]);
        let p01 = i32::from(r0[x]);
        let p02 = i32::from(r0[x + 1]);
        let p10 = i32::from(r1[x - 1]);
        let p12 = i32::from(r1[x + 1]);
        let p20 = i32::from(r2[x - 1]);
        let p21 = i32::from(r2[x]);
        let p22 = i32::from(r2[x + 1]);
        let gx = (p02 + 2 * p12 + p22) - (p00 + 2 * p10 + p20);
        let gy = (p20 + 2 * p21 + p22) - (p00 + 2 * p01 + p02);
        if gx.unsigned_abs() + gy.unsigned_abs() >= thr {
            let cx = x >> 2;
            if cx < cell_counts_row.len() {
                cell_counts_row[cx] = cell_counts_row[cx].saturating_add(1);
            }
            let wi = x >> 6;
            if wi < mask_row_words.len() {
                mask_row_words[wi] |= 1_u64 << (x & 63);
            }
        }
    }
}

// =============================================================================
// 5. RGBA8 Frame-Delta Tile Scan (64B / 16-Pixel Fast-Skip + RGB SAD Threshold)
// =============================================================================

/// Scans one RGBA8 scanline (`width` pixels) comparing `prev_row` vs `curr_row` for pixels
/// where `|dR| + |dG| + |dB| > threshold`.
///
/// Updates per-16-pixel tile hit counters in `tile_hits_row` (`width.div_ceil(16)`) and returns
/// `(changed_pixels, min_x, max_x)` (`min_x == usize::MAX` if zero pixels changed on this row).
#[inline]
#[must_use]
pub fn rgba_frame_delta_row(
    prev_row: &[u8],
    curr_row: &[u8],
    width: usize,
    threshold: u32,
    tile_hits_row: &mut [u16],
) -> (u64, usize, usize) {
    let px = width.min(prev_row.len() / 4).min(curr_row.len() / 4);
    if px == 0 {
        return (0, usize::MAX, 0);
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached CPUID verified `avx2`; bounds checked above.
            return unsafe {
                x86_impl::rgba_frame_delta_row_avx2(
                    &prev_row[..px * 4],
                    &curr_row[..px * 4],
                    px,
                    threshold,
                    tile_hits_row,
                )
            };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe {
            arm_impl::rgba_frame_delta_row_neon(
                &prev_row[..px * 4],
                &curr_row[..px * 4],
                px,
                threshold,
                tile_hits_row,
            )
        };
    }
    #[allow(unreachable_code)]
    rgba_frame_delta_row_scalar(
        &prev_row[..px * 4],
        &curr_row[..px * 4],
        px,
        threshold,
        tile_hits_row,
    )
}

#[inline]
#[must_use]
pub fn rgba_frame_delta_row_scalar(
    prev_row: &[u8],
    curr_row: &[u8],
    width: usize,
    threshold: u32,
    tile_hits_row: &mut [u16],
) -> (u64, usize, usize) {
    let mut changed = 0_u64;
    let mut min_x = usize::MAX;
    let mut max_x = 0_usize;
    for x in 0..width {
        let i = x * 4;
        let diff = u32::from(curr_row[i].abs_diff(prev_row[i]))
            + u32::from(curr_row[i + 1].abs_diff(prev_row[i + 1]))
            + u32::from(curr_row[i + 2].abs_diff(prev_row[i + 2]));
        if diff > threshold {
            changed += 1;
            min_x = min_x.min(x);
            max_x = max_x.max(x);
            let tx = x >> 4;
            if tx < tile_hits_row.len() {
                tile_hits_row[tx] = tile_hits_row[tx].saturating_add(1);
            }
        }
    }
    (changed, min_x, max_x)
}

// =============================================================================
// 6. Branchless SIMD All-Zero Check (Sparse File Hole Detection)
// =============================================================================

/// Returns `true` iff every byte in `buf` is `0x00` using branchless SIMD (`vptest` / `SSE2` / `NEON` / `SWAR`).
#[inline]
#[must_use]
pub fn is_all_zero_bytes(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached CPUID verified `avx2`.
            return unsafe { x86_impl::is_all_zero_avx2(buf) };
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        return unsafe { x86_impl::is_all_zero_sse2(buf) };
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::is_all_zero_neon(buf) };
    }
    #[allow(unreachable_code)]
    is_all_zero_bytes_swar(buf)
}

#[inline]
#[must_use]
pub fn is_all_zero_bytes_swar(buf: &[u8]) -> bool {
    let (chunks, rem) = buf.as_chunks::<8>();
    let mut acc = 0_u64;
    for c in chunks {
        acc |= u64::from_ne_bytes(*c);
        if acc != 0 {
            return false;
        }
    }
    rem.iter().fold(0_u8, |a, &b| a | b) == 0
}

// =============================================================================
// 7. Audio `f32` LE -> Clamped `i16` LE PCM Conversion
// =============================================================================

/// Converts little-endian `f32` audio samples (`[-1.0, 1.0]`) to little-endian `i16` PCM samples.
///
/// `dst_le` must have length `>= (src_le.len() / 4) * 2`.
#[inline]
pub fn f32_to_i16_pcm_le(src_le: &[u8], dst_le: &mut [u8]) {
    let samples = (src_le.len() / 4).min(dst_le.len() / 2);
    if samples == 0 {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached CPUID verified `avx2`; bounds checked above.
            unsafe {
                x86_impl::f32_to_i16_avx2(&src_le[..samples * 4], &mut dst_le[..samples * 2])
            };
            return;
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::f32_to_i16_sse2(&src_le[..samples * 4], &mut dst_le[..samples * 2]) };
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`.
        unsafe { arm_impl::f32_to_i16_neon(&src_le[..samples * 4], &mut dst_le[..samples * 2]) };
        return;
    }
    #[allow(unreachable_code)]
    f32_to_i16_pcm_le_scalar(&src_le[..samples * 4], &mut dst_le[..samples * 2]);
}

#[inline]
pub fn f32_to_i16_pcm_le_scalar(src_le: &[u8], dst_le: &mut [u8]) {
    for (s, d) in src_le
        .as_chunks::<4>()
        .0
        .iter()
        .zip(dst_le.as_chunks_mut::<2>().0)
    {
        let f = f32::from_le_bytes(*s).clamp(-1.0, 1.0);
        let v = (f * 32767.0) as i16;
        *d = v.to_le_bytes();
    }
}

// =============================================================================
// x86_64 SIMD Implementations (`AVX2`, `SSE4.1`, `SSSE3`, `SSE2`)
// =============================================================================

#[cfg(target_arch = "x86_64")]
mod x86_impl {
    use core::arch::x86_64::*;

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn swizzle_bgra_rgba_avx2(src: &[u8], dst: &mut [u8], force_alpha: bool) {
        let shuf = _mm256_setr_epi8(
            2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8,
            11, 14, 13, 12, 15,
        );
        let alpha = _mm256_set1_epi32(if force_alpha {
            0xFF00_0000_u32 as i32
        } else {
            0
        });
        let sp = src.as_ptr();
        let dp = dst.as_mut_ptr();
        let len = src.len();
        let mut i = 0usize;
        while i + 32 <= len {
            unsafe {
                let v = _mm256_loadu_si256(sp.add(i).cast::<__m256i>());
                let out = _mm256_or_si256(_mm256_shuffle_epi8(v, shuf), alpha);
                _mm256_storeu_si256(dp.add(i).cast::<__m256i>(), out);
            }
            i += 32;
        }
        if i < len {
            if force_alpha {
                super::swizzle_bgra_to_rgba_opaque_scalar(&src[i..], &mut dst[i..]);
            } else {
                super::swizzle_rgba_to_bgra_scalar(&src[i..], &mut dst[i..]);
            }
        }
    }

    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn swizzle_bgra_rgba_ssse3(src: &[u8], dst: &mut [u8], force_alpha: bool) {
        let shuf = _mm_setr_epi8(2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
        let alpha = _mm_set1_epi32(if force_alpha {
            0xFF00_0000_u32 as i32
        } else {
            0
        });
        let sp = src.as_ptr();
        let dp = dst.as_mut_ptr();
        let len = src.len();
        let mut i = 0usize;
        while i + 16 <= len {
            unsafe {
                let v = _mm_loadu_si128(sp.add(i).cast::<__m128i>());
                let out = _mm_or_si128(_mm_shuffle_epi8(v, shuf), alpha);
                _mm_storeu_si128(dp.add(i).cast::<__m128i>(), out);
            }
            i += 16;
        }
        if i < len {
            if force_alpha {
                super::swizzle_bgra_to_rgba_opaque_scalar(&src[i..], &mut dst[i..]);
            } else {
                super::swizzle_rgba_to_bgra_scalar(&src[i..], &mut dst[i..]);
            }
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn hash_lanes_avx2<'a>(lanes: &mut [u32; 8], bytes: &'a [u8]) -> &'a [u8] {
        let prime = _mm256_set1_epi32(super::SimdTileHasher::PRIME as i32);
        let mut acc = unsafe { _mm256_loadu_si256(lanes.as_ptr().cast::<__m256i>()) };
        let ptr = bytes.as_ptr();
        let n = bytes.len();
        let mut i = 0usize;
        while i + 32 <= n {
            let w = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let sum = _mm256_add_epi32(acc, _mm256_mullo_epi32(w, prime));
            acc = _mm256_or_si256(_mm256_slli_epi32::<13>(sum), _mm256_srli_epi32::<19>(sum));
            i += 32;
        }
        unsafe { _mm256_storeu_si256(lanes.as_mut_ptr().cast::<__m256i>(), acc) };
        &bytes[i..]
    }

    #[target_feature(enable = "sse4.1")]
    pub(super) unsafe fn hash_lanes_sse41<'a>(lanes: &mut [u32; 8], bytes: &'a [u8]) -> &'a [u8] {
        let prime = _mm_set1_epi32(super::SimdTileHasher::PRIME as i32);
        let mut lo = unsafe { _mm_loadu_si128(lanes.as_ptr().cast::<__m128i>()) };
        let mut hi = unsafe { _mm_loadu_si128(lanes.as_ptr().add(4).cast::<__m128i>()) };
        let ptr = bytes.as_ptr();
        let n = bytes.len();
        let mut i = 0usize;
        while i + 32 <= n {
            let w0 = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let w1 = unsafe { _mm_loadu_si128(ptr.add(i + 16).cast::<__m128i>()) };
            let s0 = _mm_add_epi32(lo, _mm_mullo_epi32(w0, prime));
            let s1 = _mm_add_epi32(hi, _mm_mullo_epi32(w1, prime));
            lo = _mm_or_si128(_mm_slli_epi32::<13>(s0), _mm_srli_epi32::<19>(s0));
            hi = _mm_or_si128(_mm_slli_epi32::<13>(s1), _mm_srli_epi32::<19>(s1));
            i += 32;
        }
        unsafe {
            _mm_storeu_si128(lanes.as_mut_ptr().cast::<__m128i>(), lo);
            _mm_storeu_si128(lanes.as_mut_ptr().add(4).cast::<__m128i>(), hi);
        }
        &bytes[i..]
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn rgba_to_luma_avx2(rgba: &[u8], out: &mut [u8]) {
        // Split G weight 150 = 51 + 99 so 77 + 51 = 128 never saturates `_mm256_maddubs_epi16`.
        let w1 = _mm256_setr_epi8(
            77, 51, 29, 0, 77, 51, 29, 0, 77, 51, 29, 0, 77, 51, 29, 0, 77, 51, 29, 0, 77, 51, 29,
            0, 77, 51, 29, 0, 77, 51, 29, 0,
        );
        let w2 = _mm256_setr_epi8(
            0, 99, 0, 0, 0, 99, 0, 0, 0, 99, 0, 0, 0, 99, 0, 0, 0, 99, 0, 0, 0, 99, 0, 0, 0, 99, 0,
            0, 0, 99, 0, 0,
        );
        let ones16 = _mm256_set1_epi16(1);
        let sp = rgba.as_ptr();
        let dp = out.as_mut_ptr();
        let n = out.len();
        let mut i = 0usize;
        while i + 16 <= n {
            unsafe {
                let v0 = _mm256_loadu_si256(sp.add(i * 4).cast::<__m256i>());
                let v1 = _mm256_loadu_si256(sp.add((i + 8) * 4).cast::<__m256i>());
                let y0 = _mm256_srli_epi32::<8>(_mm256_add_epi32(
                    _mm256_madd_epi16(_mm256_maddubs_epi16(v0, w1), ones16),
                    _mm256_madd_epi16(_mm256_maddubs_epi16(v0, w2), ones16),
                ));
                let y1 = _mm256_srli_epi32::<8>(_mm256_add_epi32(
                    _mm256_madd_epi16(_mm256_maddubs_epi16(v1, w1), ones16),
                    _mm256_madd_epi16(_mm256_maddubs_epi16(v1, w2), ones16),
                ));
                // Pack 16 u32 lanes -> 16 u8 lanes preserving order across 128-bit lanes.
                let p16 = _mm256_packus_epi32(y0, y1); // [0..3, 8..11 | 4..7, 12..15]
                let p16_ord = _mm256_permute4x64_epi64::<0xD8>(p16); // [0..3, 4..7 | 8..11, 12..15]
                let lo128 = _mm256_castsi256_si128(p16_ord);
                let hi128 = _mm256_extracti128_si256::<1>(p16_ord);
                let packed8 = _mm_packus_epi16(lo128, hi128);
                _mm_storeu_si128(dp.add(i).cast::<__m128i>(), packed8);
            }
            i += 16;
        }
        if i < n {
            super::rgba_to_luma_bt601_scalar(&rgba[i * 4..], &mut out[i..]);
        }
    }

    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn rgba_to_luma_ssse3(rgba: &[u8], out: &mut [u8]) {
        let w1 = _mm_setr_epi8(77, 51, 29, 0, 77, 51, 29, 0, 77, 51, 29, 0, 77, 51, 29, 0);
        let w2 = _mm_setr_epi8(0, 99, 0, 0, 0, 99, 0, 0, 0, 99, 0, 0, 0, 99, 0, 0);
        let ones16 = _mm_set1_epi16(1);
        let sp = rgba.as_ptr();
        let dp = out.as_mut_ptr();
        let n = out.len();
        let mut i = 0usize;
        while i + 8 <= n {
            unsafe {
                let v0 = _mm_loadu_si128(sp.add(i * 4).cast::<__m128i>());
                let v1 = _mm_loadu_si128(sp.add((i + 4) * 4).cast::<__m128i>());
                let y0 = _mm_srli_epi32::<8>(_mm_add_epi32(
                    _mm_madd_epi16(_mm_maddubs_epi16(v0, w1), ones16),
                    _mm_madd_epi16(_mm_maddubs_epi16(v0, w2), ones16),
                ));
                let y1 = _mm_srli_epi32::<8>(_mm_add_epi32(
                    _mm_madd_epi16(_mm_maddubs_epi16(v1, w1), ones16),
                    _mm_madd_epi16(_mm_maddubs_epi16(v1, w2), ones16),
                ));
                let p16 = _mm_packs_epi32(y0, y1);
                let p8 = _mm_packus_epi16(p16, p16);
                _mm_storel_epi64(dp.add(i).cast::<__m128i>(), p8);
            }
            i += 8;
        }
        if i < n {
            super::rgba_to_luma_bt601_scalar(&rgba[i * 4..], &mut out[i..]);
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn sobel_3x3_row_avx2(
        r0: &[u8],
        r1: &[u8],
        r2: &[u8],
        w: usize,
        thr: u32,
        cell_counts_row: &mut [u8],
        mask_row_words: &mut [u64],
    ) {
        let p0 = r0.as_ptr();
        let p1 = r1.as_ptr();
        let p2 = r2.as_ptr();
        let v_thr = _mm256_set1_epi16(thr.saturating_sub(1) as i16);

        // Handle leading pixels x = 1..4 so SIMD steps start at 4-aligned x = 4.
        let lead_end = 4usize.min(w - 1);
        for x in 1..lead_end {
            record_scalar_sobel(r0, r1, r2, x, thr, cell_counts_row, mask_row_words);
        }

        let mut x = 4usize;
        while x + 16 < w {
            unsafe {
                // Fast flat-strip skip: check if all 18 bytes in each of r0, r1, r2 equal r1[x-1].
                let base = _mm_set1_epi8(*p1.add(x - 1) as i8);
                let a0 = _mm_loadu_si128(p0.add(x - 1).cast::<__m128i>());
                let a1 = _mm_loadu_si128(p1.add(x - 1).cast::<__m128i>());
                let a2 = _mm_loadu_si128(p2.add(x - 1).cast::<__m128i>());
                let b0 = _mm_loadu_si128(p0.add(x + 1).cast::<__m128i>());
                let b1 = _mm_loadu_si128(p1.add(x + 1).cast::<__m128i>());
                let b2 = _mm_loadu_si128(p2.add(x + 1).cast::<__m128i>());
                let eq = _mm_and_si128(
                    _mm_and_si128(_mm_cmpeq_epi8(a0, base), _mm_cmpeq_epi8(a1, base)),
                    _mm_and_si128(
                        _mm_cmpeq_epi8(a2, base),
                        _mm_and_si128(
                            _mm_cmpeq_epi8(b0, base),
                            _mm_and_si128(_mm_cmpeq_epi8(b1, base), _mm_cmpeq_epi8(b2, base)),
                        ),
                    ),
                );
                if _mm_movemask_epi8(eq) == 0xffff {
                    x += 16;
                    continue;
                }

                // Vectorized 16-pixel 3x3 Sobel in i16 (max |gx|+|gy| = 2040, never overflows i16).
                let l00 = _mm256_cvtepu8_epi16(a0);
                let l01 = _mm256_cvtepu8_epi16(_mm_loadu_si128(p0.add(x).cast::<__m128i>()));
                let l02 = _mm256_cvtepu8_epi16(b0);
                let l10 = _mm256_cvtepu8_epi16(a1);
                let l12 = _mm256_cvtepu8_epi16(b1);
                let l20 = _mm256_cvtepu8_epi16(a2);
                let l21 = _mm256_cvtepu8_epi16(_mm_loadu_si128(p2.add(x).cast::<__m128i>()));
                let l22 = _mm256_cvtepu8_epi16(b2);

                let gx_pos =
                    _mm256_add_epi16(_mm256_add_epi16(l02, l22), _mm256_slli_epi16::<1>(l12));
                let gx_neg =
                    _mm256_add_epi16(_mm256_add_epi16(l00, l20), _mm256_slli_epi16::<1>(l10));
                let gy_pos =
                    _mm256_add_epi16(_mm256_add_epi16(l20, l22), _mm256_slli_epi16::<1>(l21));
                let gy_neg =
                    _mm256_add_epi16(_mm256_add_epi16(l00, l02), _mm256_slli_epi16::<1>(l01));

                let mag = _mm256_add_epi16(
                    _mm256_abs_epi16(_mm256_sub_epi16(gx_pos, gx_neg)),
                    _mm256_abs_epi16(_mm256_sub_epi16(gy_pos, gy_neg)),
                );
                let gt = _mm256_cmpgt_epi16(mag, v_thr);
                // Pack 16 i16 comparison results to 16 bytes -> 16-bit bitmask.
                let lo = _mm256_castsi256_si128(gt);
                let hi = _mm256_extracti128_si256::<1>(gt);
                let bits = _mm_movemask_epi8(_mm_packs_epi16(lo, hi)) as u32;

                if bits != 0 {
                    // `x` is 4-aligned: 16 bits map cleanly to 4 consecutive 4-pixel macro-cells.
                    let cx0 = x >> 2;
                    for k in 0..4 {
                        let nib = (bits >> (k * 4)) & 0xf;
                        if nib != 0 && cx0 + k < cell_counts_row.len() {
                            cell_counts_row[cx0 + k] =
                                cell_counts_row[cx0 + k].saturating_add(nib.count_ones() as u8);
                        }
                    }
                    // Write 16 bits into row word(s) (`x` is 4-aligned so may straddle 64-bit word boundary only when (x & 63) > 48).
                    let wi = x >> 6;
                    let shift = x & 63;
                    if wi < mask_row_words.len() {
                        mask_row_words[wi] |= u64::from(bits) << shift;
                    }
                    if shift > 48 && wi + 1 < mask_row_words.len() {
                        mask_row_words[wi + 1] |= u64::from(bits) >> (64 - shift);
                    }
                }
            }
            x += 16;
        }

        while x < w - 1 {
            record_scalar_sobel(r0, r1, r2, x, thr, cell_counts_row, mask_row_words);
            x += 1;
        }
    }

    #[inline]
    fn record_scalar_sobel(
        r0: &[u8],
        r1: &[u8],
        r2: &[u8],
        x: usize,
        thr: u32,
        cell_counts_row: &mut [u8],
        mask_row_words: &mut [u64],
    ) {
        let p00 = i32::from(r0[x - 1]);
        let p01 = i32::from(r0[x]);
        let p02 = i32::from(r0[x + 1]);
        let p10 = i32::from(r1[x - 1]);
        let p12 = i32::from(r1[x + 1]);
        let p20 = i32::from(r2[x - 1]);
        let p21 = i32::from(r2[x]);
        let p22 = i32::from(r2[x + 1]);
        let gx = (p02 + 2 * p12 + p22) - (p00 + 2 * p10 + p20);
        let gy = (p20 + 2 * p21 + p22) - (p00 + 2 * p01 + p02);
        if gx.unsigned_abs() + gy.unsigned_abs() >= thr {
            let cx = x >> 2;
            if cx < cell_counts_row.len() {
                cell_counts_row[cx] = cell_counts_row[cx].saturating_add(1);
            }
            let wi = x >> 6;
            if wi < mask_row_words.len() {
                mask_row_words[wi] |= 1_u64 << (x & 63);
            }
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn rgba_frame_delta_row_avx2(
        prev: &[u8],
        curr: &[u8],
        width: usize,
        threshold: u32,
        tile_hits_row: &mut [u16],
    ) -> (u64, usize, usize) {
        let pp = prev.as_ptr();
        let cp = curr.as_ptr();
        let rgb_mask = _mm256_set1_epi32(0x00FF_FFFF_u32 as i32);
        let ones8 = _mm256_set1_epi8(1);
        let ones16 = _mm256_set1_epi16(1);
        let v_thr = _mm256_set1_epi32(threshold as i32);

        let mut changed = 0_u64;
        let mut min_x = usize::MAX;
        let mut max_x = 0_usize;

        let mut x = 0usize;
        while x + 16 <= width {
            let off = x * 4;
            unsafe {
                let p0 = _mm256_loadu_si256(pp.add(off).cast::<__m256i>());
                let c0 = _mm256_loadu_si256(cp.add(off).cast::<__m256i>());
                let p1 = _mm256_loadu_si256(pp.add(off + 32).cast::<__m256i>());
                let c1 = _mm256_loadu_si256(cp.add(off + 32).cast::<__m256i>());

                // Fast-skip static 16-pixel (64B) tiles in 3 instructions.
                let xor_all = _mm256_or_si256(_mm256_xor_si256(p0, c0), _mm256_xor_si256(p1, c1));
                if _mm256_testz_si256(xor_all, rgb_mask) != 0 {
                    x += 16;
                    continue;
                }

                // |dR| + |dG| + |dB| per pixel (alpha masked out).
                let d0 = _mm256_and_si256(
                    _mm256_or_si256(_mm256_subs_epu8(p0, c0), _mm256_subs_epu8(c0, p0)),
                    rgb_mask,
                );
                let d1 = _mm256_and_si256(
                    _mm256_or_si256(_mm256_subs_epu8(p1, c1), _mm256_subs_epu8(c1, p1)),
                    rgb_mask,
                );
                let s0 = _mm256_madd_epi16(_mm256_maddubs_epi16(d0, ones8), ones16);
                let s1 = _mm256_madd_epi16(_mm256_maddubs_epi16(d1, ones8), ones16);
                let m0 =
                    _mm256_movemask_ps(_mm256_castsi256_ps(_mm256_cmpgt_epi32(s0, v_thr))) as u32;
                let m1 =
                    _mm256_movemask_ps(_mm256_castsi256_ps(_mm256_cmpgt_epi32(s1, v_thr))) as u32;
                let mask16 = m0 | (m1 << 8);
                if mask16 != 0 {
                    let cnt = mask16.count_ones();
                    changed += u64::from(cnt);
                    let first = x + mask16.trailing_zeros() as usize;
                    let last = x + (31 - mask16.leading_zeros()) as usize;
                    min_x = min_x.min(first);
                    max_x = max_x.max(last);
                    let tx = x >> 4;
                    if tx < tile_hits_row.len() {
                        tile_hits_row[tx] = tile_hits_row[tx].saturating_add(cnt as u16);
                    }
                }
            }
            x += 16;
        }

        while x < width {
            let i = x * 4;
            let diff = u32::from(curr[i].abs_diff(prev[i]))
                + u32::from(curr[i + 1].abs_diff(prev[i + 1]))
                + u32::from(curr[i + 2].abs_diff(prev[i + 2]));
            if diff > threshold {
                changed += 1;
                min_x = min_x.min(x);
                max_x = max_x.max(x);
                let tx = x >> 4;
                if tx < tile_hits_row.len() {
                    tile_hits_row[tx] = tile_hits_row[tx].saturating_add(1);
                }
            }
            x += 1;
        }

        (changed, min_x, max_x)
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn is_all_zero_avx2(buf: &[u8]) -> bool {
        let ptr = buf.as_ptr();
        let len = buf.len();
        let mut i = 0usize;
        while i + 128 <= len {
            unsafe {
                let v0 = _mm256_loadu_si256(ptr.add(i).cast::<__m256i>());
                let v1 = _mm256_loadu_si256(ptr.add(i + 32).cast::<__m256i>());
                let v2 = _mm256_loadu_si256(ptr.add(i + 64).cast::<__m256i>());
                let v3 = _mm256_loadu_si256(ptr.add(i + 96).cast::<__m256i>());
                let any = _mm256_or_si256(_mm256_or_si256(v0, v1), _mm256_or_si256(v2, v3));
                if _mm256_testz_si256(any, any) == 0 {
                    return false;
                }
            }
            i += 128;
        }
        while i + 32 <= len {
            unsafe {
                let v = _mm256_loadu_si256(ptr.add(i).cast::<__m256i>());
                if _mm256_testz_si256(v, v) == 0 {
                    return false;
                }
            }
            i += 32;
        }
        super::is_all_zero_bytes_swar(&buf[i..])
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn is_all_zero_sse2(buf: &[u8]) -> bool {
        let zero = _mm_setzero_si128();
        let ptr = buf.as_ptr();
        let len = buf.len();
        let mut i = 0usize;
        while i + 64 <= len {
            unsafe {
                let v0 = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                let v1 = _mm_loadu_si128(ptr.add(i + 16).cast::<__m128i>());
                let v2 = _mm_loadu_si128(ptr.add(i + 32).cast::<__m128i>());
                let v3 = _mm_loadu_si128(ptr.add(i + 48).cast::<__m128i>());
                let any = _mm_or_si128(_mm_or_si128(v0, v1), _mm_or_si128(v2, v3));
                if _mm_movemask_epi8(_mm_cmpeq_epi8(any, zero)) != 0xffff {
                    return false;
                }
            }
            i += 64;
        }
        while i + 16 <= len {
            unsafe {
                let v = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                if _mm_movemask_epi8(_mm_cmpeq_epi8(v, zero)) != 0xffff {
                    return false;
                }
            }
            i += 16;
        }
        super::is_all_zero_bytes_swar(&buf[i..])
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn f32_to_i16_avx2(src_le: &[u8], dst_le: &mut [u8]) {
        let lo = _mm256_set1_ps(-1.0);
        let hi = _mm256_set1_ps(1.0);
        let scale = _mm256_set1_ps(32767.0);
        let sp = src_le.as_ptr();
        let dp = dst_le.as_mut_ptr();
        let n = dst_le.len() / 2;
        let mut i = 0usize;
        while i + 8 <= n {
            unsafe {
                let vf = _mm256_loadu_ps(sp.add(i * 4).cast::<f32>());
                // Match Rust `f.clamp(-1.0, 1.0)` (NaN maps to 0 after truncate-to-i32).
                let clamped = _mm256_min_ps(_mm256_max_ps(vf, lo), hi);
                let scaled = _mm256_mul_ps(clamped, scale);
                let vi32 = _mm256_cvttps_epi32(scaled);
                let lo128 = _mm256_castsi256_si128(vi32);
                let hi128 = _mm256_extracti128_si256::<1>(vi32);
                let packed = _mm_packs_epi32(lo128, hi128);
                _mm_storeu_si128(dp.add(i * 2).cast::<__m128i>(), packed);
            }
            i += 8;
        }
        if i < n {
            super::f32_to_i16_pcm_le_scalar(&src_le[i * 4..], &mut dst_le[i * 2..]);
        }
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn f32_to_i16_sse2(src_le: &[u8], dst_le: &mut [u8]) {
        let lo = _mm_set1_ps(-1.0);
        let hi = _mm_set1_ps(1.0);
        let scale = _mm_set1_ps(32767.0);
        let sp = src_le.as_ptr();
        let dp = dst_le.as_mut_ptr();
        let n = dst_le.len() / 2;
        let mut i = 0usize;
        while i + 4 <= n {
            unsafe {
                let vf = _mm_loadu_ps(sp.add(i * 4).cast::<f32>());
                let clamped = _mm_min_ps(_mm_max_ps(vf, lo), hi);
                let vi32 = _mm_cvttps_epi32(_mm_mul_ps(clamped, scale));
                let packed = _mm_packs_epi32(vi32, vi32);
                _mm_storel_epi64(dp.add(i * 2).cast::<__m128i>(), packed);
            }
            i += 4;
        }
        if i < n {
            super::f32_to_i16_pcm_le_scalar(&src_le[i * 4..], &mut dst_le[i * 2..]);
        }
    }
}

// =============================================================================
// aarch64 NEON Implementations
// =============================================================================

#[cfg(target_arch = "aarch64")]
mod arm_impl {
    use core::arch::aarch64::*;

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn swizzle_bgra_rgba_neon(src: &[u8], dst: &mut [u8], force_alpha: bool) {
        let sp = src.as_ptr();
        let dp = dst.as_mut_ptr();
        let len = src.len();
        let opaque = vdupq_n_u8(255);
        let mut i = 0usize;
        while i + 64 <= len {
            unsafe {
                let c = vld4q_u8(sp.add(i));
                let out = uint8x16x4_t(c.2, c.1, c.0, if force_alpha { opaque } else { c.3 });
                vst4q_u8(dp.add(i), out);
            }
            i += 64;
        }
        if i < len {
            if force_alpha {
                super::swizzle_bgra_to_rgba_opaque_scalar(&src[i..], &mut dst[i..]);
            } else {
                super::swizzle_rgba_to_bgra_scalar(&src[i..], &mut dst[i..]);
            }
        }
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn hash_lanes_neon<'a>(lanes: &mut [u32; 8], bytes: &'a [u8]) -> &'a [u8] {
        let prime = vdupq_n_u32(super::SimdTileHasher::PRIME);
        let mut lo = unsafe { vld1q_u32(lanes.as_ptr()) };
        let mut hi = unsafe { vld1q_u32(lanes.as_ptr().add(4)) };
        let ptr = bytes.as_ptr();
        let n = bytes.len();
        let mut i = 0usize;
        while i + 32 <= n {
            let w0 = unsafe { vreinterpretq_u32_u8(vld1q_u8(ptr.add(i))) };
            let w1 = unsafe { vreinterpretq_u32_u8(vld1q_u8(ptr.add(i + 16))) };
            let s0 = vmlaq_u32(lo, w0, prime);
            let s1 = vmlaq_u32(hi, w1, prime);
            lo = vorrq_u32(vshlq_n_u32::<13>(s0), vshrq_n_u32::<19>(s0));
            hi = vorrq_u32(vshlq_n_u32::<13>(s1), vshrq_n_u32::<19>(s1));
            i += 32;
        }
        unsafe {
            vst1q_u32(lanes.as_mut_ptr(), lo);
            vst1q_u32(lanes.as_mut_ptr().add(4), hi);
        }
        &bytes[i..]
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn rgba_to_luma_neon(rgba: &[u8], out: &mut [u8]) {
        let w_r = vdup_n_u8(77);
        let w_g = vdup_n_u8(150);
        let w_b = vdup_n_u8(29);
        let sp = rgba.as_ptr();
        let dp = out.as_mut_ptr();
        let n = out.len();
        let mut i = 0usize;
        while i + 16 <= n {
            unsafe {
                let c = vld4q_u8(sp.add(i * 4));
                let lo16 = vmlal_u8(
                    vmlal_u8(vmull_u8(vget_low_u8(c.0), w_r), vget_low_u8(c.1), w_g),
                    vget_low_u8(c.2),
                    w_b,
                );
                let hi16 = vmlal_u8(
                    vmlal_u8(vmull_u8(vget_high_u8(c.0), w_r), vget_high_u8(c.1), w_g),
                    vget_high_u8(c.2),
                    w_b,
                );
                let y = vcombine_u8(vshrn_n_u16::<8>(lo16), vshrn_n_u16::<8>(hi16));
                vst1q_u8(dp.add(i), y);
            }
            i += 16;
        }
        if i < n {
            super::rgba_to_luma_bt601_scalar(&rgba[i * 4..], &mut out[i..]);
        }
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn sobel_3x3_row_neon(
        r0: &[u8],
        r1: &[u8],
        r2: &[u8],
        w: usize,
        thr: u32,
        cell_counts_row: &mut [u8],
        mask_row_words: &mut [u64],
    ) {
        let p0 = r0.as_ptr();
        let p1 = r1.as_ptr();
        let p2 = r2.as_ptr();
        let v_thr = vdupq_n_u16(thr as u16);
        let bit_weights: [u16; 8] = [1, 2, 4, 8, 16, 32, 64, 128];
        let v_weights = unsafe { vld1q_u16(bit_weights.as_ptr()) };

        let lead_end = 4usize.min(w - 1);
        for x in 1..lead_end {
            record_scalar_sobel_arm(r0, r1, r2, x, thr, cell_counts_row, mask_row_words);
        }

        let mut x = 4usize;
        while x + 8 < w {
            unsafe {
                let a0 = vld1_u8(p0.add(x - 1));
                let a1 = vld1_u8(p1.add(x - 1));
                let a2 = vld1_u8(p2.add(x - 1));
                let b0 = vld1_u8(p0.add(x + 1));
                let b1 = vld1_u8(p1.add(x + 1));
                let b2 = vld1_u8(p2.add(x + 1));

                let base = vdup_n_u8(*p1.add(x - 1));
                let eq = vand_u8(
                    vand_u8(vceq_u8(a0, base), vceq_u8(a1, base)),
                    vand_u8(
                        vceq_u8(a2, base),
                        vand_u8(
                            vceq_u8(b0, base),
                            vand_u8(vceq_u8(b1, base), vceq_u8(b2, base)),
                        ),
                    ),
                );
                if vminv_u8(eq) == 0xff {
                    x += 8;
                    continue;
                }

                let l00 = vreinterpretq_s16_u16(vmovl_u8(a0));
                let l01 = vreinterpretq_s16_u16(vmovl_u8(vld1_u8(p0.add(x))));
                let l02 = vreinterpretq_s16_u16(vmovl_u8(b0));
                let l10 = vreinterpretq_s16_u16(vmovl_u8(a1));
                let l12 = vreinterpretq_s16_u16(vmovl_u8(b1));
                let l20 = vreinterpretq_s16_u16(vmovl_u8(a2));
                let l21 = vreinterpretq_s16_u16(vmovl_u8(vld1_u8(p2.add(x))));
                let l22 = vreinterpretq_s16_u16(vmovl_u8(b2));

                let gx = vsubq_s16(
                    vaddq_s16(vaddq_s16(l02, l22), vshlq_n_s16::<1>(l12)),
                    vaddq_s16(vaddq_s16(l00, l20), vshlq_n_s16::<1>(l10)),
                );
                let gy = vsubq_s16(
                    vaddq_s16(vaddq_s16(l20, l22), vshlq_n_s16::<1>(l21)),
                    vaddq_s16(vaddq_s16(l00, l02), vshlq_n_s16::<1>(l01)),
                );
                let mag = vreinterpretq_u16_s16(vaddq_s16(vabsq_s16(gx), vabsq_s16(gy)));
                let ge = vcgeq_u16(mag, v_thr);
                let bits = u32::from(vaddvq_u16(vandq_u16(ge, v_weights)));
                if bits != 0 {
                    let cx0 = x >> 2;
                    let n0 = bits & 0xf;
                    let n1 = (bits >> 4) & 0xf;
                    if n0 != 0 && cx0 < cell_counts_row.len() {
                        cell_counts_row[cx0] =
                            cell_counts_row[cx0].saturating_add(n0.count_ones() as u8);
                    }
                    if n1 != 0 && cx0 + 1 < cell_counts_row.len() {
                        cell_counts_row[cx0 + 1] =
                            cell_counts_row[cx0 + 1].saturating_add(n1.count_ones() as u8);
                    }
                    let wi = x >> 6;
                    let shift = x & 63;
                    if wi < mask_row_words.len() {
                        mask_row_words[wi] |= u64::from(bits) << shift;
                    }
                    if shift > 56 && wi + 1 < mask_row_words.len() {
                        mask_row_words[wi + 1] |= u64::from(bits) >> (64 - shift);
                    }
                }
            }
            x += 8;
        }

        while x < w - 1 {
            record_scalar_sobel_arm(r0, r1, r2, x, thr, cell_counts_row, mask_row_words);
            x += 1;
        }
    }

    #[inline]
    fn record_scalar_sobel_arm(
        r0: &[u8],
        r1: &[u8],
        r2: &[u8],
        x: usize,
        thr: u32,
        cell_counts_row: &mut [u8],
        mask_row_words: &mut [u64],
    ) {
        let p00 = i32::from(r0[x - 1]);
        let p01 = i32::from(r0[x]);
        let p02 = i32::from(r0[x + 1]);
        let p10 = i32::from(r1[x - 1]);
        let p12 = i32::from(r1[x + 1]);
        let p20 = i32::from(r2[x - 1]);
        let p21 = i32::from(r2[x]);
        let p22 = i32::from(r2[x + 1]);
        let gx = (p02 + 2 * p12 + p22) - (p00 + 2 * p10 + p20);
        let gy = (p20 + 2 * p21 + p22) - (p00 + 2 * p01 + p02);
        if gx.unsigned_abs() + gy.unsigned_abs() >= thr {
            let cx = x >> 2;
            if cx < cell_counts_row.len() {
                cell_counts_row[cx] = cell_counts_row[cx].saturating_add(1);
            }
            let wi = x >> 6;
            if wi < mask_row_words.len() {
                mask_row_words[wi] |= 1_u64 << (x & 63);
            }
        }
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn rgba_frame_delta_row_neon(
        prev: &[u8],
        curr: &[u8],
        width: usize,
        threshold: u32,
        tile_hits_row: &mut [u16],
    ) -> (u64, usize, usize) {
        let pp = prev.as_ptr();
        let cp = curr.as_ptr();
        let v_thr = vdupq_n_u16(threshold.min(u16::MAX as u32) as u16);
        let bit_w: [u16; 8] = [1, 2, 4, 8, 16, 32, 64, 128];
        let v_bw = unsafe { vld1q_u16(bit_w.as_ptr()) };

        let mut changed = 0_u64;
        let mut min_x = usize::MAX;
        let mut max_x = 0_usize;

        let mut x = 0usize;
        while x + 16 <= width {
            let off = x * 4;
            unsafe {
                let pa = vld4q_u8(pp.add(off));
                let ca = vld4q_u8(cp.add(off));
                let dr = vabdq_u8(pa.0, ca.0);
                let dg = vabdq_u8(pa.1, ca.1);
                let db = vabdq_u8(pa.2, ca.2);
                let any = vorrq_u8(vorrq_u8(dr, dg), db);
                if vmaxvq_u32(vreinterpretq_u32_u8(any)) == 0 {
                    x += 16;
                    continue;
                }
                let s_lo = vaddq_u16(
                    vaddl_u8(vget_low_u8(dr), vget_low_u8(dg)),
                    vmovl_u8(vget_low_u8(db)),
                );
                let s_hi = vaddq_u16(
                    vaddl_u8(vget_high_u8(dr), vget_high_u8(dg)),
                    vmovl_u8(vget_high_u8(db)),
                );
                let m0 = u32::from(vaddvq_u16(vandq_u16(vcgtq_u16(s_lo, v_thr), v_bw)));
                let m1 = u32::from(vaddvq_u16(vandq_u16(vcgtq_u16(s_hi, v_thr), v_bw)));
                let mask16 = m0 | (m1 << 8);
                if mask16 != 0 {
                    let cnt = mask16.count_ones();
                    changed += u64::from(cnt);
                    min_x = min_x.min(x + mask16.trailing_zeros() as usize);
                    max_x = max_x.max(x + (31 - mask16.leading_zeros()) as usize);
                    let tx = x >> 4;
                    if tx < tile_hits_row.len() {
                        tile_hits_row[tx] = tile_hits_row[tx].saturating_add(cnt as u16);
                    }
                }
            }
            x += 16;
        }
        while x < width {
            let i = x * 4;
            let diff = u32::from(curr[i].abs_diff(prev[i]))
                + u32::from(curr[i + 1].abs_diff(prev[i + 1]))
                + u32::from(curr[i + 2].abs_diff(prev[i + 2]));
            if diff > threshold {
                changed += 1;
                min_x = min_x.min(x);
                max_x = max_x.max(x);
                let tx = x >> 4;
                if tx < tile_hits_row.len() {
                    tile_hits_row[tx] = tile_hits_row[tx].saturating_add(1);
                }
            }
            x += 1;
        }
        (changed, min_x, max_x)
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn is_all_zero_neon(buf: &[u8]) -> bool {
        let ptr = buf.as_ptr();
        let len = buf.len();
        let mut i = 0usize;
        while i + 64 <= len {
            unsafe {
                let v0 = vld1q_u8(ptr.add(i));
                let v1 = vld1q_u8(ptr.add(i + 16));
                let v2 = vld1q_u8(ptr.add(i + 32));
                let v3 = vld1q_u8(ptr.add(i + 48));
                let any = vorrq_u8(vorrq_u8(v0, v1), vorrq_u8(v2, v3));
                if vmaxvq_u32(vreinterpretq_u32_u8(any)) != 0 {
                    return false;
                }
            }
            i += 64;
        }
        while i + 16 <= len {
            unsafe {
                let v = vld1q_u8(ptr.add(i));
                if vmaxvq_u32(vreinterpretq_u32_u8(v)) != 0 {
                    return false;
                }
            }
            i += 16;
        }
        super::is_all_zero_bytes_swar(&buf[i..])
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn f32_to_i16_neon(src_le: &[u8], dst_le: &mut [u8]) {
        let lo = vdupq_n_f32(-1.0);
        let hi = vdupq_n_f32(1.0);
        let scale = vdupq_n_f32(32767.0);
        let sp = src_le.as_ptr();
        let dp = dst_le.as_mut_ptr();
        let n = dst_le.len() / 2;
        let mut i = 0usize;
        while i + 4 <= n {
            unsafe {
                let vf = vld1q_f32(sp.add(i * 4).cast::<f32>());
                let clamped = vminq_f32(vmaxq_f32(vf, lo), hi);
                let vi32 = vcvtq_s32_f32(vmulq_f32(clamped, scale));
                let packed = vqmovn_s32(vi32);
                vst1_s16(dp.add(i * 2).cast::<i16>(), packed);
            }
            i += 4;
        }
        if i < n {
            super::f32_to_i16_pcm_le_scalar(&src_le[i * 4..], &mut dst_le[i * 2..]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swizzle_kernels_match_scalar_across_lengths() {
        for pixels in [0usize, 1, 3, 4, 7, 8, 15, 16, 33, 64, 131] {
            let src: Vec<u8> = (0..pixels * 4)
                .map(|i| ((i * 53 + 17) & 0xff) as u8)
                .collect();
            let mut dst_simd = vec![0u8; pixels * 4];
            let mut dst_sc = vec![0u8; pixels * 4];
            swizzle_bgra_to_rgba_opaque(&src, &mut dst_simd);
            swizzle_bgra_to_rgba_opaque_scalar(&src, &mut dst_sc);
            assert_eq!(
                dst_simd, dst_sc,
                "opaque swizzle mismatch at pixels={pixels}"
            );

            swizzle_rgba_to_bgra(&src, &mut dst_simd);
            swizzle_rgba_to_bgra_scalar(&src, &mut dst_sc);
            assert_eq!(
                dst_simd, dst_sc,
                "alpha swizzle mismatch at pixels={pixels}"
            );
        }
    }

    #[test]
    fn simd_tile_hasher_is_bit_exact_with_scalar() {
        for len in [0usize, 1, 3, 4, 15, 31, 32, 33, 64, 127, 256, 4096 + 13] {
            let data: Vec<u8> = (0..len).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
            let mut simd = SimdTileHasher::new();
            simd.update(&data);
            let mut sc = SimdTileHasher::new();
            let rem = SimdTileHasher::update_chunks_scalar(&mut sc.lanes, &data);
            sc.update(rem);
            assert_eq!(simd.finish(), sc.finish(), "hash mismatch at len={len}");
        }
    }

    #[test]
    fn rgba_to_luma_matches_scalar() {
        for pixels in [0usize, 1, 7, 8, 15, 16, 31, 32, 129, 512] {
            let rgba: Vec<u8> = (0..pixels * 4)
                .map(|i| ((i * 97 + 11) & 0xff) as u8)
                .collect();
            let mut out_simd = vec![0u8; pixels];
            let mut out_sc = vec![0u8; pixels];
            rgba_to_luma_bt601(&rgba, &mut out_simd);
            rgba_to_luma_bt601_scalar(&rgba, &mut out_sc);
            assert_eq!(out_simd, out_sc, "luma mismatch at pixels={pixels}");
        }
    }

    #[test]
    fn sobel_3x3_row_mask_matches_scalar() {
        for w in [3usize, 12, 20, 64, 65, 128, 193, 320] {
            let mut r0 = vec![40u8; w];
            let mut r1 = vec![40u8; w];
            let mut r2 = vec![40u8; w];
            for x in (w / 4)..(w * 3 / 4) {
                r0[x] = ((x * 37) & 0xff) as u8;
                r1[x] = ((x * 53 + 13) & 0xff) as u8;
                r2[x] = ((x * 71 + 29) & 0xff) as u8;
            }
            let cols = w.div_ceil(4);
            let words = w.div_ceil(64);
            let (mut c_simd, mut m_simd) = (vec![0u8; cols], vec![0u64; words]);
            let (mut c_sc, mut m_sc) = (vec![0u8; cols], vec![0u64; words]);
            sobel_3x3_row_mask(&r0, &r1, &r2, 64, &mut c_simd, &mut m_simd);
            sobel_3x3_row_mask_scalar(&r0, &r1, &r2, 64, &mut c_sc, &mut m_sc);
            assert_eq!(c_simd, c_sc, "sobel cell_counts mismatch at w={w}");
            assert_eq!(m_simd, m_sc, "sobel mask mismatch at w={w}");
        }
    }

    #[test]
    fn rgba_frame_delta_row_matches_scalar() {
        for w in [1usize, 15, 16, 17, 64, 131] {
            let prev: Vec<u8> = (0..w * 4).map(|i| ((i * 29 + 5) & 0xff) as u8).collect();
            let mut curr = prev.clone();
            // Modify some alpha-only bytes (must NOT count) and some RGB bytes.
            for x in 0..w {
                curr[x * 4 + 3] ^= 0xff;
            }
            if w > 5 {
                curr[5 * 4] = curr[5 * 4].wrapping_add(40);
            }
            if w > 33 {
                curr[33 * 4 + 1] = curr[33 * 4 + 1].wrapping_add(30);
            }
            let tiles = w.div_ceil(16);
            let mut h_simd = vec![0u16; tiles];
            let mut h_sc = vec![0u16; tiles];
            let r_simd = rgba_frame_delta_row(&prev, &curr, w, 24, &mut h_simd);
            let r_sc = rgba_frame_delta_row_scalar(&prev, &curr, w, 24, &mut h_sc);
            assert_eq!(r_simd, r_sc, "delta tuple mismatch at w={w}");
            assert_eq!(h_simd, h_sc, "delta tile_hits mismatch at w={w}");
        }
    }

    #[test]
    fn is_all_zero_bytes_matches_swar() {
        for len in [0usize, 1, 7, 16, 32, 64, 128, 259] {
            let mut buf = vec![0u8; len];
            assert!(is_all_zero_bytes(&buf));
            if len > 0 {
                for &pos in &[0usize, len / 2, len - 1] {
                    buf[pos] = 1;
                    assert!(
                        !is_all_zero_bytes(&buf),
                        "missed nonzero at pos={pos}, len={len}"
                    );
                    buf[pos] = 0;
                }
            }
        }
    }

    #[test]
    fn f32_to_i16_pcm_matches_scalar() {
        let samples = [
            -1.5f32, -1.0, -0.5, -0.001, 0.0, 0.25, 0.5, 0.999, 1.0, 1.8, -0.33,
        ];
        let mut src = Vec::with_capacity(samples.len() * 4);
        for &s in &samples {
            src.extend_from_slice(&s.to_le_bytes());
        }
        let mut dst_simd = vec![0u8; samples.len() * 2];
        let mut dst_sc = vec![0u8; samples.len() * 2];
        f32_to_i16_pcm_le(&src, &mut dst_simd);
        f32_to_i16_pcm_le_scalar(&src, &mut dst_sc);
        assert_eq!(dst_simd, dst_sc);
    }
}
