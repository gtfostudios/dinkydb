//! Runtime-dispatched SIMD `f32` vector kernels (`AVX2+FMA`, `SSE2`, `aarch64` `NEON`, scalar)
//! for embeddings, cosine similarity, and ANN search.
//!
//! Uses 4 independent SIMD accumulators to hide 4-cycle FMA pipeline latency on Cortex-A76,
//! Skylake, and Raptor Lake CPUs (up to 4x higher ILP than single-accumulator loops).

use crate::caps::cpu_caps;

/// Compute the dot product of `a` and `b` over `a.len().min(b.len())` elements.
#[inline]
#[must_use]
pub fn dot_f32(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    if n == 0 {
        return 0.0;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let caps = cpu_caps();
        if caps.avx2 && caps.fma {
            // SAFETY: Cached CPUID verified `avx2` + `fma`.
            return unsafe { x86_impl::dot_f32_avx2_fma(&a[..n], &b[..n]) };
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::dot_f32_sse2(&a[..n], &b[..n]) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::dot_f32_neon(&a[..n], &b[..n]) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = cpu_caps();
        dot_f32_scalar(&a[..n], &b[..n])
    }
}

/// Compute squared Euclidean (L2²) distance between `a` and `b`.
#[inline]
#[must_use]
pub fn l2_sq_f32(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    if n == 0 {
        return 0.0;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let caps = cpu_caps();
        if caps.avx2 && caps.fma {
            // SAFETY: Cached CPUID verified `avx2` + `fma`.
            return unsafe { x86_impl::l2_sq_f32_avx2_fma(&a[..n], &b[..n]) };
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::l2_sq_f32_sse2(&a[..n], &b[..n]) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::l2_sq_f32_neon(&a[..n], &b[..n]) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = cpu_caps();
        l2_sq_f32_scalar(&a[..n], &b[..n])
    }
}

/// Single-pass SIMD cosine similarity in `[-1.0, 1.0]` (returns `0.0` if either norm is zero).
#[inline]
#[must_use]
pub fn cosine_f32(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    if n == 0 {
        return 0.0;
    }
    let (dot, na, nb) = {
        #[cfg(target_arch = "x86_64")]
        {
            let caps = cpu_caps();
            if caps.avx2 && caps.fma {
                // SAFETY: Cached CPUID verified `avx2` + `fma`.
                unsafe { x86_impl::cosine_sums_avx2_fma(&a[..n], &b[..n]) }
            } else {
                // SAFETY: `sse2` is baseline on `x86_64`.
                unsafe { x86_impl::cosine_sums_sse2(&a[..n], &b[..n]) }
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            let _ = cpu_caps();
            // SAFETY: `neon` is baseline on `aarch64`.
            unsafe { arm_impl::cosine_sums_neon(&a[..n], &b[..n]) }
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            let _ = cpu_caps();
            cosine_sums_scalar(&a[..n], &b[..n])
        }
    };
    let denom = (f64::from(na) * f64::from(nb)).sqrt();
    if denom == 0.0 || !denom.is_finite() {
        0.0
    } else {
        ((f64::from(dot) / denom) as f32).clamp(-1.0, 1.0)
    }
}

#[inline]
#[must_use]
pub fn dot_f32_scalar(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let mut sum = 0.0f32;
    for i in 0..n {
        sum += a[i] * b[i];
    }
    sum
}

#[inline]
#[must_use]
pub fn l2_sq_f32_scalar(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let mut sum = 0.0f32;
    for i in 0..n {
        let d = a[i] - b[i];
        sum += d * d;
    }
    sum
}

#[inline]
#[must_use]
pub fn cosine_sums_scalar(a: &[f32], b: &[f32]) -> (f32, f32, f32) {
    let n = a.len().min(b.len());
    let (mut dot, mut na, mut nb) = (0.0f32, 0.0f32, 0.0f32);
    for i in 0..n {
        let x = a[i];
        let y = b[i];
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    (dot, na, nb)
}

#[inline]
#[must_use]
pub fn cosine_f32_scalar(a: &[f32], b: &[f32]) -> f32 {
    let (dot, na, nb) = cosine_sums_scalar(a, b);
    let denom = (f64::from(na) * f64::from(nb)).sqrt();
    if denom == 0.0 || !denom.is_finite() {
        0.0
    } else {
        ((f64::from(dot) / denom) as f32).clamp(-1.0, 1.0)
    }
}

#[cfg(target_arch = "x86_64")]
mod x86_impl {
    use core::arch::x86_64::*;

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn hsum256_ps(v: __m256) -> f32 {
        let lo = _mm256_castps256_ps128(v);
        let hi = _mm256_extractf128_ps(v, 1);
        let s = _mm_add_ps(lo, hi);
        let shuf = _mm_movehdup_ps(s);
        let sums = _mm_add_ps(s, shuf);
        let shuf2 = _mm_movehl_ps(shuf, sums);
        _mm_cvtss_f32(_mm_add_ss(sums, shuf2))
    }

    #[inline]
    #[target_feature(enable = "sse2")]
    unsafe fn hsum128_ps(v: __m128) -> f32 {
        let mut lanes = [0.0f32; 4];
        unsafe { _mm_storeu_ps(lanes.as_mut_ptr(), v) };
        (lanes[0] + lanes[1]) + (lanes[2] + lanes[3])
    }

    #[target_feature(enable = "avx2,fma")]
    pub(super) unsafe fn dot_f32_avx2_fma(a: &[f32], b: &[f32]) -> f32 {
        let mut acc0 = _mm256_setzero_ps();
        let mut acc1 = _mm256_setzero_ps();
        let mut acc2 = _mm256_setzero_ps();
        let mut acc3 = _mm256_setzero_ps();
        let pa = a.as_ptr();
        let pb = b.as_ptr();
        let n = a.len();
        let mut i = 0usize;
        while i + 32 <= n {
            unsafe {
                acc0 =
                    _mm256_fmadd_ps(_mm256_loadu_ps(pa.add(i)), _mm256_loadu_ps(pb.add(i)), acc0);
                acc1 = _mm256_fmadd_ps(
                    _mm256_loadu_ps(pa.add(i + 8)),
                    _mm256_loadu_ps(pb.add(i + 8)),
                    acc1,
                );
                acc2 = _mm256_fmadd_ps(
                    _mm256_loadu_ps(pa.add(i + 16)),
                    _mm256_loadu_ps(pb.add(i + 16)),
                    acc2,
                );
                acc3 = _mm256_fmadd_ps(
                    _mm256_loadu_ps(pa.add(i + 24)),
                    _mm256_loadu_ps(pb.add(i + 24)),
                    acc3,
                );
            }
            i += 32;
        }
        let mut acc = _mm256_add_ps(_mm256_add_ps(acc0, acc1), _mm256_add_ps(acc2, acc3));
        while i + 8 <= n {
            unsafe {
                acc = _mm256_fmadd_ps(_mm256_loadu_ps(pa.add(i)), _mm256_loadu_ps(pb.add(i)), acc);
            }
            i += 8;
        }
        let mut sum = unsafe { hsum256_ps(acc) };
        while i < n {
            sum += a[i] * b[i];
            i += 1;
        }
        sum
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn dot_f32_sse2(a: &[f32], b: &[f32]) -> f32 {
        let mut acc0 = _mm_setzero_ps();
        let mut acc1 = _mm_setzero_ps();
        let mut acc2 = _mm_setzero_ps();
        let mut acc3 = _mm_setzero_ps();
        let pa = a.as_ptr();
        let pb = b.as_ptr();
        let n = a.len();
        let mut i = 0usize;
        while i + 16 <= n {
            unsafe {
                acc0 = _mm_add_ps(
                    acc0,
                    _mm_mul_ps(_mm_loadu_ps(pa.add(i)), _mm_loadu_ps(pb.add(i))),
                );
                acc1 = _mm_add_ps(
                    acc1,
                    _mm_mul_ps(_mm_loadu_ps(pa.add(i + 4)), _mm_loadu_ps(pb.add(i + 4))),
                );
                acc2 = _mm_add_ps(
                    acc2,
                    _mm_mul_ps(_mm_loadu_ps(pa.add(i + 8)), _mm_loadu_ps(pb.add(i + 8))),
                );
                acc3 = _mm_add_ps(
                    acc3,
                    _mm_mul_ps(_mm_loadu_ps(pa.add(i + 12)), _mm_loadu_ps(pb.add(i + 12))),
                );
            }
            i += 16;
        }
        let mut acc = _mm_add_ps(_mm_add_ps(acc0, acc1), _mm_add_ps(acc2, acc3));
        while i + 4 <= n {
            unsafe {
                acc = _mm_add_ps(
                    acc,
                    _mm_mul_ps(_mm_loadu_ps(pa.add(i)), _mm_loadu_ps(pb.add(i))),
                );
            }
            i += 4;
        }
        let mut sum = unsafe { hsum128_ps(acc) };
        while i < n {
            sum += a[i] * b[i];
            i += 1;
        }
        sum
    }

    #[target_feature(enable = "avx2,fma")]
    pub(super) unsafe fn l2_sq_f32_avx2_fma(a: &[f32], b: &[f32]) -> f32 {
        let mut acc0 = _mm256_setzero_ps();
        let mut acc1 = _mm256_setzero_ps();
        let mut acc2 = _mm256_setzero_ps();
        let mut acc3 = _mm256_setzero_ps();
        let pa = a.as_ptr();
        let pb = b.as_ptr();
        let n = a.len();
        let mut i = 0usize;
        while i + 32 <= n {
            unsafe {
                let d0 = _mm256_sub_ps(_mm256_loadu_ps(pa.add(i)), _mm256_loadu_ps(pb.add(i)));
                let d1 = _mm256_sub_ps(
                    _mm256_loadu_ps(pa.add(i + 8)),
                    _mm256_loadu_ps(pb.add(i + 8)),
                );
                let d2 = _mm256_sub_ps(
                    _mm256_loadu_ps(pa.add(i + 16)),
                    _mm256_loadu_ps(pb.add(i + 16)),
                );
                let d3 = _mm256_sub_ps(
                    _mm256_loadu_ps(pa.add(i + 24)),
                    _mm256_loadu_ps(pb.add(i + 24)),
                );
                acc0 = _mm256_fmadd_ps(d0, d0, acc0);
                acc1 = _mm256_fmadd_ps(d1, d1, acc1);
                acc2 = _mm256_fmadd_ps(d2, d2, acc2);
                acc3 = _mm256_fmadd_ps(d3, d3, acc3);
            }
            i += 32;
        }
        let mut acc = _mm256_add_ps(_mm256_add_ps(acc0, acc1), _mm256_add_ps(acc2, acc3));
        while i + 8 <= n {
            unsafe {
                let d = _mm256_sub_ps(_mm256_loadu_ps(pa.add(i)), _mm256_loadu_ps(pb.add(i)));
                acc = _mm256_fmadd_ps(d, d, acc);
            }
            i += 8;
        }
        let mut sum = unsafe { hsum256_ps(acc) };
        while i < n {
            let d = a[i] - b[i];
            sum += d * d;
            i += 1;
        }
        sum
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn l2_sq_f32_sse2(a: &[f32], b: &[f32]) -> f32 {
        let mut acc0 = _mm_setzero_ps();
        let mut acc1 = _mm_setzero_ps();
        let mut acc2 = _mm_setzero_ps();
        let mut acc3 = _mm_setzero_ps();
        let pa = a.as_ptr();
        let pb = b.as_ptr();
        let n = a.len();
        let mut i = 0usize;
        while i + 16 <= n {
            unsafe {
                let d0 = _mm_sub_ps(_mm_loadu_ps(pa.add(i)), _mm_loadu_ps(pb.add(i)));
                let d1 = _mm_sub_ps(_mm_loadu_ps(pa.add(i + 4)), _mm_loadu_ps(pb.add(i + 4)));
                let d2 = _mm_sub_ps(_mm_loadu_ps(pa.add(i + 8)), _mm_loadu_ps(pb.add(i + 8)));
                let d3 = _mm_sub_ps(_mm_loadu_ps(pa.add(i + 12)), _mm_loadu_ps(pb.add(i + 12)));
                acc0 = _mm_add_ps(acc0, _mm_mul_ps(d0, d0));
                acc1 = _mm_add_ps(acc1, _mm_mul_ps(d1, d1));
                acc2 = _mm_add_ps(acc2, _mm_mul_ps(d2, d2));
                acc3 = _mm_add_ps(acc3, _mm_mul_ps(d3, d3));
            }
            i += 16;
        }
        let mut acc = _mm_add_ps(_mm_add_ps(acc0, acc1), _mm_add_ps(acc2, acc3));
        while i + 4 <= n {
            unsafe {
                let d = _mm_sub_ps(_mm_loadu_ps(pa.add(i)), _mm_loadu_ps(pb.add(i)));
                acc = _mm_add_ps(acc, _mm_mul_ps(d, d));
            }
            i += 4;
        }
        let mut sum = unsafe { hsum128_ps(acc) };
        while i < n {
            let d = a[i] - b[i];
            sum += d * d;
            i += 1;
        }
        sum
    }

    #[target_feature(enable = "avx2,fma")]
    pub(super) unsafe fn cosine_sums_avx2_fma(a: &[f32], b: &[f32]) -> (f32, f32, f32) {
        let (mut d0, mut d1) = (_mm256_setzero_ps(), _mm256_setzero_ps());
        let (mut a0, mut a1) = (_mm256_setzero_ps(), _mm256_setzero_ps());
        let (mut b0, mut b1) = (_mm256_setzero_ps(), _mm256_setzero_ps());
        let pa = a.as_ptr();
        let pb = b.as_ptr();
        let n = a.len();
        let mut i = 0usize;
        while i + 16 <= n {
            unsafe {
                let va0 = _mm256_loadu_ps(pa.add(i));
                let vb0 = _mm256_loadu_ps(pb.add(i));
                let va1 = _mm256_loadu_ps(pa.add(i + 8));
                let vb1 = _mm256_loadu_ps(pb.add(i + 8));
                d0 = _mm256_fmadd_ps(va0, vb0, d0);
                a0 = _mm256_fmadd_ps(va0, va0, a0);
                b0 = _mm256_fmadd_ps(vb0, vb0, b0);
                d1 = _mm256_fmadd_ps(va1, vb1, d1);
                a1 = _mm256_fmadd_ps(va1, va1, a1);
                b1 = _mm256_fmadd_ps(vb1, vb1, b1);
            }
            i += 16;
        }
        let mut vd = _mm256_add_ps(d0, d1);
        let mut va = _mm256_add_ps(a0, a1);
        let mut vb = _mm256_add_ps(b0, b1);
        while i + 8 <= n {
            unsafe {
                let x = _mm256_loadu_ps(pa.add(i));
                let y = _mm256_loadu_ps(pb.add(i));
                vd = _mm256_fmadd_ps(x, y, vd);
                va = _mm256_fmadd_ps(x, x, va);
                vb = _mm256_fmadd_ps(y, y, vb);
            }
            i += 8;
        }
        let (mut dot, mut na, mut nb) = unsafe { (hsum256_ps(vd), hsum256_ps(va), hsum256_ps(vb)) };
        while i < n {
            let x = a[i];
            let y = b[i];
            dot += x * y;
            na += x * x;
            nb += y * y;
            i += 1;
        }
        (dot, na, nb)
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn cosine_sums_sse2(a: &[f32], b: &[f32]) -> (f32, f32, f32) {
        let mut vd = _mm_setzero_ps();
        let mut va = _mm_setzero_ps();
        let mut vb = _mm_setzero_ps();
        let pa = a.as_ptr();
        let pb = b.as_ptr();
        let n = a.len();
        let mut i = 0usize;
        while i + 4 <= n {
            unsafe {
                let x = _mm_loadu_ps(pa.add(i));
                let y = _mm_loadu_ps(pb.add(i));
                vd = _mm_add_ps(vd, _mm_mul_ps(x, y));
                va = _mm_add_ps(va, _mm_mul_ps(x, x));
                vb = _mm_add_ps(vb, _mm_mul_ps(y, y));
            }
            i += 4;
        }
        let (mut dot, mut na, mut nb) = unsafe { (hsum128_ps(vd), hsum128_ps(va), hsum128_ps(vb)) };
        while i < n {
            let x = a[i];
            let y = b[i];
            dot += x * y;
            na += x * x;
            nb += y * y;
            i += 1;
        }
        (dot, na, nb)
    }
}

#[cfg(target_arch = "aarch64")]
mod arm_impl {
    use core::arch::aarch64::*;

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn dot_f32_neon(a: &[f32], b: &[f32]) -> f32 {
        let mut acc0 = vdupq_n_f32(0.0);
        let mut acc1 = vdupq_n_f32(0.0);
        let mut acc2 = vdupq_n_f32(0.0);
        let mut acc3 = vdupq_n_f32(0.0);
        let pa = a.as_ptr();
        let pb = b.as_ptr();
        let n = a.len();
        let mut i = 0usize;
        while i + 16 <= n {
            unsafe {
                acc0 = vfmaq_f32(acc0, vld1q_f32(pa.add(i)), vld1q_f32(pb.add(i)));
                acc1 = vfmaq_f32(acc1, vld1q_f32(pa.add(i + 4)), vld1q_f32(pb.add(i + 4)));
                acc2 = vfmaq_f32(acc2, vld1q_f32(pa.add(i + 8)), vld1q_f32(pb.add(i + 8)));
                acc3 = vfmaq_f32(acc3, vld1q_f32(pa.add(i + 12)), vld1q_f32(pb.add(i + 12)));
            }
            i += 16;
        }
        let mut acc = vaddq_f32(vaddq_f32(acc0, acc1), vaddq_f32(acc2, acc3));
        while i + 4 <= n {
            unsafe {
                acc = vfmaq_f32(acc, vld1q_f32(pa.add(i)), vld1q_f32(pb.add(i)));
            }
            i += 4;
        }
        let mut sum = vaddvq_f32(acc);
        while i < n {
            sum += a[i] * b[i];
            i += 1;
        }
        sum
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn l2_sq_f32_neon(a: &[f32], b: &[f32]) -> f32 {
        let mut acc0 = vdupq_n_f32(0.0);
        let mut acc1 = vdupq_n_f32(0.0);
        let mut acc2 = vdupq_n_f32(0.0);
        let mut acc3 = vdupq_n_f32(0.0);
        let pa = a.as_ptr();
        let pb = b.as_ptr();
        let n = a.len();
        let mut i = 0usize;
        while i + 16 <= n {
            unsafe {
                let d0 = vsubq_f32(vld1q_f32(pa.add(i)), vld1q_f32(pb.add(i)));
                let d1 = vsubq_f32(vld1q_f32(pa.add(i + 4)), vld1q_f32(pb.add(i + 4)));
                let d2 = vsubq_f32(vld1q_f32(pa.add(i + 8)), vld1q_f32(pb.add(i + 8)));
                let d3 = vsubq_f32(vld1q_f32(pa.add(i + 12)), vld1q_f32(pb.add(i + 12)));
                acc0 = vfmaq_f32(acc0, d0, d0);
                acc1 = vfmaq_f32(acc1, d1, d1);
                acc2 = vfmaq_f32(acc2, d2, d2);
                acc3 = vfmaq_f32(acc3, d3, d3);
            }
            i += 16;
        }
        let mut acc = vaddq_f32(vaddq_f32(acc0, acc1), vaddq_f32(acc2, acc3));
        while i + 4 <= n {
            unsafe {
                let d = vsubq_f32(vld1q_f32(pa.add(i)), vld1q_f32(pb.add(i)));
                acc = vfmaq_f32(acc, d, d);
            }
            i += 4;
        }
        let mut sum = vaddvq_f32(acc);
        while i < n {
            let d = a[i] - b[i];
            sum += d * d;
            i += 1;
        }
        sum
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn cosine_sums_neon(a: &[f32], b: &[f32]) -> (f32, f32, f32) {
        let (mut d0, mut d1) = (vdupq_n_f32(0.0), vdupq_n_f32(0.0));
        let (mut a0, mut a1) = (vdupq_n_f32(0.0), vdupq_n_f32(0.0));
        let (mut b0, mut b1) = (vdupq_n_f32(0.0), vdupq_n_f32(0.0));
        let pa = a.as_ptr();
        let pb = b.as_ptr();
        let n = a.len();
        let mut i = 0usize;
        while i + 8 <= n {
            unsafe {
                let va0 = vld1q_f32(pa.add(i));
                let vb0 = vld1q_f32(pb.add(i));
                let va1 = vld1q_f32(pa.add(i + 4));
                let vb1 = vld1q_f32(pb.add(i + 4));
                d0 = vfmaq_f32(d0, va0, vb0);
                a0 = vfmaq_f32(a0, va0, va0);
                b0 = vfmaq_f32(b0, vb0, vb0);
                d1 = vfmaq_f32(d1, va1, vb1);
                a1 = vfmaq_f32(a1, va1, va1);
                b1 = vfmaq_f32(b1, vb1, vb1);
            }
            i += 8;
        }
        let mut vd = vaddq_f32(d0, d1);
        let mut va = vaddq_f32(a0, a1);
        let mut vb = vaddq_f32(b0, b1);
        while i + 4 <= n {
            unsafe {
                let x = vld1q_f32(pa.add(i));
                let y = vld1q_f32(pb.add(i));
                vd = vfmaq_f32(vd, x, y);
                va = vfmaq_f32(va, x, x);
                vb = vfmaq_f32(vb, y, y);
            }
            i += 4;
        }
        let mut dot = vaddvq_f32(vd);
        let mut na = vaddvq_f32(va);
        let mut nb = vaddvq_f32(vb);
        while i < n {
            let x = a[i];
            let y = b[i];
            dot += x * y;
            na += x * x;
            nb += y * y;
            i += 1;
        }
        (dot, na, nb)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dot_l2_and_cosine_match_scalar_within_fp_tolerance() {
        for len in [0usize, 1, 3, 7, 15, 16, 31, 32, 64, 131, 768] {
            let a: Vec<f32> = (0..len).map(|i| ((i as f32) * 0.13).sin()).collect();
            let b: Vec<f32> = (0..len).map(|i| ((i as f32) * 0.19).cos()).collect();
            let d_simd = dot_f32(&a, &b);
            let d_ref = dot_f32_scalar(&a, &b);
            assert!(
                (d_simd - d_ref).abs() < 1e-3,
                "len={len} dot {d_simd} vs {d_ref}"
            );

            let l_simd = l2_sq_f32(&a, &b);
            let l_ref = l2_sq_f32_scalar(&a, &b);
            assert!(
                (l_simd - l_ref).abs() < 1e-3,
                "len={len} l2 {l_simd} vs {l_ref}"
            );

            let c_simd = cosine_f32(&a, &b);
            let c_ref = cosine_f32_scalar(&a, &b);
            assert!(
                (c_simd - c_ref).abs() < 1e-5,
                "len={len} cos {c_simd} vs {c_ref}"
            );
        }
    }
}
