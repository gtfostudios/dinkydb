//! Runtime-dispatched SIMD & hardware-silicon database kernels:
//! - Hardware IEEE 802.3 CRC-32 (`ARMv8 crc32`, slicing-by-8 portable fallback)
//! - Hardware Castagnoli CRC-32C (`x86_64 SSE4.2`, `ARMv8 crc32c`, slicing-by-8 fallback)
//! - Hardware population count (`x86_64 POPCNT`, `ARMv8 NEON vcntq_u8`, SWAR fallback)
//! - Fused 4-plane RaBitQ bit-vector inner product (`rabitq_dot_4plane`)
//! - Branchless 16-entry sorted `u32` hint search (`search_u32_16` for B+Tree leaves)
//! - Safe bounds-checked L1 read prefetch (`prefetch_read`)

use crate::caps::cpu_caps;

// =============================================================================
// 1. IEEE 802.3 CRC-32 & Castagnoli CRC-32C (Hardware + Slicing-by-8 Fallback)
// =============================================================================

const fn build_crc32_tables(poly: u32) -> [[u32; 256]; 8] {
    let mut t = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ poly
            } else {
                crc >> 1
            };
            bit += 1;
        }
        t[0][i] = crc;
        i += 1;
    }
    let mut k = 1usize;
    while k < 8 {
        let mut j = 0usize;
        while j < 256 {
            let prev = t[k - 1][j];
            t[k][j] = (prev >> 8) ^ t[0][(prev & 0xff) as usize];
            j += 1;
        }
        k += 1;
    }
    t
}

static CRC32_IEEE_TABLES: [[u32; 256]; 8] = build_crc32_tables(0xedb8_8320);
static CRC32C_TABLES: [[u32; 256]; 8] = build_crc32_tables(0x82f6_3b78);

#[inline]
fn crc32_slice8_update(mut crc: u32, bytes: &[u8], t: &[[u32; 256]; 8]) -> u32 {
    crc = !crc;
    let (chunks, rem) = bytes.as_chunks::<8>();
    for c in chunks {
        let lo = u32::from_le_bytes([c[0], c[1], c[2], c[3]]) ^ crc;
        let hi = u32::from_le_bytes([c[4], c[5], c[6], c[7]]);
        crc = t[7][(lo & 0xff) as usize]
            ^ t[6][((lo >> 8) & 0xff) as usize]
            ^ t[5][((lo >> 16) & 0xff) as usize]
            ^ t[4][((lo >> 24) & 0xff) as usize]
            ^ t[3][(hi & 0xff) as usize]
            ^ t[2][((hi >> 8) & 0xff) as usize]
            ^ t[1][((hi >> 16) & 0xff) as usize]
            ^ t[0][((hi >> 24) & 0xff) as usize];
    }
    for &b in rem {
        crc = (crc >> 8) ^ t[0][((crc ^ u32::from(b)) & 0xff) as usize];
    }
    !crc
}

/// Computes IEEE 802.3 CRC-32 (polynomial `0xEDB88320`) using ARMv8 hardware `CRC32`
/// when available, or zero-unsafe slicing-by-8 elsewhere.
#[inline]
#[must_use]
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    crc32_ieee_update(0, bytes)
}

/// Incrementally updates an IEEE 802.3 CRC-32 checksum with `bytes`.
#[inline]
#[must_use]
pub fn crc32_ieee_update(crc: u32, bytes: &[u8]) -> u32 {
    #[cfg(target_arch = "aarch64")]
    {
        if cpu_caps().arm_crc32 {
            // SAFETY: Runtime HWCAP verified ARMv8 `crc` extension.
            return unsafe { arm_impl::crc32_ieee_arm(crc, bytes) };
        }
    }
    let _ = cpu_caps();
    crc32_slice8_update(crc, bytes, &CRC32_IEEE_TABLES)
}

/// Computes Castagnoli CRC-32C (polynomial `0x82F63B78`) using hardware `SSE4.2` / `ARMv8 crc32c`,
/// falling back to slicing-by-8.
#[inline]
#[must_use]
pub fn crc32c(bytes: &[u8]) -> u32 {
    crc32c_update(0, bytes)
}

/// Incrementally updates a Castagnoli CRC-32C checksum with `bytes`.
#[inline]
#[must_use]
pub fn crc32c_update(crc: u32, bytes: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().sse42 {
            // SAFETY: Cached CPUID verified `sse4.2`.
            return unsafe { x86_impl::crc32c_sse42(crc, bytes) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if cpu_caps().arm_crc32 {
            // SAFETY: Runtime HWCAP verified ARMv8 `crc` extension.
            return unsafe { arm_impl::crc32c_arm(crc, bytes) };
        }
    }
    let _ = cpu_caps();
    crc32_slice8_update(crc, bytes, &CRC32C_TABLES)
}

// =============================================================================
// 2. Hardware Population Count & Fused 4-Plane RaBitQ Inner Product
// =============================================================================

/// Counts total set bits across a `u64` word slice using hardware `POPCNT` (x86_64) or
/// `NEON vcntq_u8` (aarch64), avoiding baseline `x86_64` SWAR fallback.
#[inline]
#[must_use]
pub fn popcnt_u64_slice(words: &[u64]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().popcnt {
            // SAFETY: Cached CPUID verified `popcnt`.
            return unsafe { x86_impl::popcnt_u64_slice_hw(words) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::popcnt_u64_slice_neon(words) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut total = 0u32;
        for &w in words {
            total += w.count_ones();
        }
        total
    }
}

/// Computes the weighted 4-bit-plane RaBitQ inner product:
/// `sum_w (popcnt(code[w] & p0[w]) + 2*popcnt(code[w] & p1[w]) + 4*popcnt(code[w] & p2[w]) + 8*popcnt(code[w] & p3[w]))`.
///
/// Uses hardware `POPCNT` on `x86_64` (even in portable baseline builds!) and `NEON vcntq_u8` on `aarch64`.
#[inline]
#[must_use]
pub fn rabitq_dot_4plane(code: &[u64], p0: &[u64], p1: &[u64], p2: &[u64], p3: &[u64]) -> u32 {
    let n = code
        .len()
        .min(p0.len())
        .min(p1.len())
        .min(p2.len())
        .min(p3.len());
    if n == 0 {
        return 0;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().popcnt {
            // SAFETY: Cached CPUID verified `popcnt`; all slices have len >= `n`.
            return unsafe {
                x86_impl::rabitq_dot_4plane_popcnt(
                    &code[..n],
                    &p0[..n],
                    &p1[..n],
                    &p2[..n],
                    &p3[..n],
                )
            };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`; all slices have len >= `n`.
        return unsafe {
            arm_impl::rabitq_dot_4plane_neon(&code[..n], &p0[..n], &p1[..n], &p2[..n], &p3[..n])
        };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        rabitq_dot_4plane_scalar(&code[..n], &p0[..n], &p1[..n], &p2[..n], &p3[..n])
    }
}

#[inline]
#[must_use]
pub fn rabitq_dot_4plane_scalar(
    code: &[u64],
    p0: &[u64],
    p1: &[u64],
    p2: &[u64],
    p3: &[u64],
) -> u32 {
    let n = code
        .len()
        .min(p0.len())
        .min(p1.len())
        .min(p2.len())
        .min(p3.len());
    let mut ip_u = 0u32;
    for w in 0..n {
        let bw = code[w];
        ip_u += (bw & p0[w]).count_ones();
        ip_u += (bw & p1[w]).count_ones() << 1;
        ip_u += (bw & p2[w]).count_ones() << 2;
        ip_u += (bw & p3[w]).count_ones() << 3;
    }
    ip_u
}

// =============================================================================
// 3. Branchless 16-Entry Sorted `u32` Hint Search (B+Tree Leaf Hints)
// =============================================================================

/// Counts `(lt_count, le_count)` across a sorted 16-entry `u32` hint array (`64 B` = 1 cache line):
/// - `lt_count`: number of entries strictly `< key` (`0..=16`)
/// - `le_count`: number of entries `<= key` (`0..=16`)
///
/// Branchless across `AVX2`, `SSE2`, and `NEON`.
#[inline]
#[must_use]
pub fn search_u32_16(hints: &[u32; 16], key: u32) -> (usize, usize) {
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached CPUID verified `avx2`.
            return unsafe { x86_impl::search_u32_16_avx2(hints, key) };
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::search_u32_16_sse2(hints, key) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::search_u32_16_neon(hints, key) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        search_u32_16_scalar(hints, key)
    }
}

#[inline]
#[must_use]
pub fn search_u32_16_scalar(hints: &[u32; 16], key: u32) -> (usize, usize) {
    let mut lt = 0usize;
    let mut le = 0usize;
    for &h in hints {
        lt += usize::from(h < key);
        le += usize::from(h <= key);
    }
    (lt, le)
}

// =============================================================================
// 4. Safe Bounds-Checked L1 Software Prefetch
// =============================================================================

/// Issues a non-faulting L1 cache read prefetch for `&slice[index]` if `index < slice.len()`.
/// Keeps upper DB crates `#![forbid(unsafe_code)]` while hiding DRAM latency on Vamana/B+Tree walks.
#[inline]
pub fn prefetch_read<T>(slice: &[T], index: usize) {
    if let Some(elem) = slice.get(index) {
        let ptr = (elem as *const T).cast::<i8>();
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: `_mm_prefetch` is a non-faulting hardware hint on a valid reference address.
            unsafe { core::arch::x86_64::_mm_prefetch(ptr, core::arch::x86_64::_MM_HINT_T0) };
        }
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: `prfm pldl1keep` is a non-faulting hardware hint on a valid reference address.
            unsafe {
                core::arch::asm!(
                    "prfm pldl1keep, [{ptr}]",
                    ptr = in(reg) ptr,
                    options(readonly, nostack, preserves_flags),
                );
            }
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            let _ = ptr;
        }
    }
}

// =============================================================================
// 5. Fused 1024-Word Roaring Bitmap Ops & Sorted `u16` SIMD Search / Intersection
// =============================================================================

/// Computes `dst[i] = a[i] & b[i]` across a 1024-word (8 KiB) Roaring bitmap and returns
/// the exact resulting population count in a single L1 pass.
#[inline]
#[must_use]
pub fn bitmap_and_u64_1024(a: &[u64; 1024], b: &[u64; 1024], dst: &mut [u64; 1024]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 && cpu_caps().popcnt {
            // SAFETY: Cached CPUID verified `avx2` + `popcnt`.
            return unsafe { x86_impl::bitmap_and_u64_1024_avx2_popcnt(a, b, dst) };
        }
        if cpu_caps().popcnt {
            // SAFETY: Cached CPUID verified `popcnt`.
            return unsafe { x86_impl::bitmap_and_u64_1024_popcnt(a, b, dst) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::bitmap_and_u64_1024_neon(a, b, dst) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut pop = 0u32;
        for i in 0..1024 {
            let w = a[i] & b[i];
            dst[i] = w;
            pop += w.count_ones();
        }
        pop
    }
}

/// Computes `dst[i] = a[i] | b[i]` across a 1024-word (8 KiB) Roaring bitmap and returns
/// the exact resulting population count in a single L1 pass.
#[inline]
#[must_use]
pub fn bitmap_or_u64_1024(a: &[u64; 1024], b: &[u64; 1024], dst: &mut [u64; 1024]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 && cpu_caps().popcnt {
            // SAFETY: Cached CPUID verified `avx2` + `popcnt`.
            return unsafe { x86_impl::bitmap_or_u64_1024_avx2_popcnt(a, b, dst) };
        }
        if cpu_caps().popcnt {
            // SAFETY: Cached CPUID verified `popcnt`.
            return unsafe { x86_impl::bitmap_or_u64_1024_popcnt(a, b, dst) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::bitmap_or_u64_1024_neon(a, b, dst) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut pop = 0u32;
        for i in 0..1024 {
            let w = a[i] | b[i];
            dst[i] = w;
            pop += w.count_ones();
        }
        pop
    }
}

/// Computes `dst[i] &= b[i]` in-place across a 1024-word Roaring bitmap and returns the
/// exact resulting population count in a single L1 pass.
#[inline]
#[must_use]
pub fn bitmap_and_inplace_u64_1024(dst: &mut [u64; 1024], b: &[u64; 1024]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().popcnt {
            // SAFETY: Cached CPUID verified `popcnt`.
            return unsafe { x86_impl::bitmap_and_inplace_u64_1024_popcnt(dst, b) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::bitmap_and_inplace_u64_1024_neon(dst, b) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut pop = 0u32;
        for i in 0..1024 {
            let w = dst[i] & b[i];
            dst[i] = w;
            pop += w.count_ones();
        }
        pop
    }
}

/// Computes `dst[i] |= b[i]` in-place across a 1024-word Roaring bitmap and returns the
/// exact resulting population count in a single L1 pass.
#[inline]
#[must_use]
pub fn bitmap_or_inplace_u64_1024(dst: &mut [u64; 1024], b: &[u64; 1024]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().popcnt {
            // SAFETY: Cached CPUID verified `popcnt`.
            return unsafe { x86_impl::bitmap_or_inplace_u64_1024_popcnt(dst, b) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::bitmap_or_inplace_u64_1024_neon(dst, b) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut pop = 0u32;
        for i in 0..1024 {
            let w = dst[i] | b[i];
            dst[i] = w;
            pop += w.count_ones();
        }
        pop
    }
}

/// SIMD-accelerated membership check / lower-bound lookup on a strictly sorted `u16` slice
/// (Roaring `Array` containers and container-key directories).
#[inline]
pub fn search_u16_sorted(slice: &[u16], key: u16) -> Result<usize, usize> {
    if slice.len() > 64 {
        return slice.binary_search(&key);
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 && slice.len() >= 16 {
            // SAFETY: Cached CPUID verified `avx2`.
            return unsafe { x86_impl::search_u16_sorted_avx2(slice, key) };
        }
        if slice.len() >= 8 {
            // SAFETY: `sse2` is baseline on `x86_64`.
            return unsafe { x86_impl::search_u16_sorted_sse2(slice, key) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if slice.len() >= 8 {
            // SAFETY: `neon` is baseline on `aarch64`.
            return unsafe { arm_impl::search_u16_sorted_neon(slice, key) };
        }
    }
    slice.binary_search(&key)
}

/// Intersects two strictly sorted `u16` slices (`a ∩ b`) into `out` without allocating
/// an 8 KiB bitmap, using galloping for skewed sizes and two-pointer SIMD/branchless merge
/// for balanced sizes.
pub fn intersect_sorted_u16(a: &[u16], b: &[u16], out: &mut Vec<u16>) {
    out.clear();
    if a.is_empty() || b.is_empty() {
        return;
    }
    let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    // Skewed ratio (>= 16x): gallop each element of `small` inside `large`.
    if small.len() * 16 <= large.len() {
        let mut lo = 0usize;
        for &v in small {
            if lo >= large.len() {
                break;
            }
            // Exponential gallop
            let mut step = 1usize;
            while lo + step < large.len() && large[lo + step] < v {
                lo += step;
                step <<= 1;
            }
            let hi = (lo + step + 1).min(large.len());
            match large[lo..hi].binary_search(&v) {
                Ok(rel) => {
                    out.push(v);
                    lo += rel + 1;
                }
                Err(rel) => {
                    lo += rel;
                }
            }
        }
        return;
    }
    // Balanced sizes: classic two-pointer merge with fast-path bounds rejection.
    if small[small.len() - 1] < large[0] || large[large.len() - 1] < small[0] {
        return;
    }
    let mut i = 0usize;
    let mut j = 0usize;
    while i < small.len() && j < large.len() {
        let va = small[i];
        let vb = large[j];
        if va == vb {
            out.push(va);
            i += 1;
            j += 1;
        } else if va < vb {
            i += 1;
        } else {
            j += 1;
        }
    }
}

// =============================================================================
// Architecture-Specific Leaf Implementations
// =============================================================================

#[cfg(target_arch = "x86_64")]
mod x86_impl {
    use core::arch::x86_64::*;

    #[target_feature(enable = "sse4.2")]
    pub(super) unsafe fn crc32c_sse42(crc: u32, bytes: &[u8]) -> u32 {
        let mut c = u64::from(!crc);
        let (chunks, rem) = bytes.as_chunks::<8>();
        for ch in chunks {
            c = _mm_crc32_u64(c, u64::from_le_bytes(*ch));
        }
        let mut c32 = c as u32;
        for &b in rem {
            c32 = _mm_crc32_u8(c32, b);
        }
        !c32
    }

    #[target_feature(enable = "popcnt")]
    pub(super) unsafe fn popcnt_u64_slice_hw(words: &[u64]) -> u32 {
        let mut total = 0u32;
        for &w in words {
            total += _popcnt64(w as i64) as u32;
        }
        total
    }

    #[target_feature(enable = "popcnt")]
    pub(super) unsafe fn rabitq_dot_4plane_popcnt(
        code: &[u64],
        p0: &[u64],
        p1: &[u64],
        p2: &[u64],
        p3: &[u64],
    ) -> u32 {
        let mut s0 = 0u32;
        let mut s1 = 0u32;
        let mut s2 = 0u32;
        let mut s3 = 0u32;
        for w in 0..code.len() {
            let bw = code[w];
            s0 += _popcnt64((bw & p0[w]) as i64) as u32;
            s1 += _popcnt64((bw & p1[w]) as i64) as u32;
            s2 += _popcnt64((bw & p2[w]) as i64) as u32;
            s3 += _popcnt64((bw & p3[w]) as i64) as u32;
        }
        s0 + (s1 << 1) + (s2 << 2) + (s3 << 3)
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn search_u32_16_avx2(hints: &[u32; 16], key: u32) -> (usize, usize) {
        // Flip sign bit to compare unsigned u32 using signed `_mm256_cmpgt_epi32`.
        let bias = _mm256_set1_epi32(i32::MIN);
        let vk = _mm256_set1_epi32((key ^ 0x8000_0000) as i32);
        let ptr = hints.as_ptr().cast::<__m256i>();
        let v0 = _mm256_xor_si256(unsafe { _mm256_loadu_si256(ptr) }, bias);
        let v1 = _mm256_xor_si256(unsafe { _mm256_loadu_si256(ptr.add(1)) }, bias);

        // h < key  <=>  key > h
        let lt0 = _mm256_movemask_ps(_mm256_castsi256_ps(_mm256_cmpgt_epi32(vk, v0))) as u32;
        let lt1 = _mm256_movemask_ps(_mm256_castsi256_ps(_mm256_cmpgt_epi32(vk, v1))) as u32;
        let lt = (lt0 | (lt1 << 8)).count_ones() as usize;

        // h > key  =>  le = 16 - gt
        let gt0 = _mm256_movemask_ps(_mm256_castsi256_ps(_mm256_cmpgt_epi32(v0, vk))) as u32;
        let gt1 = _mm256_movemask_ps(_mm256_castsi256_ps(_mm256_cmpgt_epi32(v1, vk))) as u32;
        let gt = (gt0 | (gt1 << 8)).count_ones() as usize;
        (lt, 16 - gt)
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn search_u32_16_sse2(hints: &[u32; 16], key: u32) -> (usize, usize) {
        let bias = _mm_set1_epi32(i32::MIN);
        let vk = _mm_set1_epi32((key ^ 0x8000_0000) as i32);
        let ptr = hints.as_ptr().cast::<__m128i>();
        let mut lt_mask = 0u32;
        let mut gt_mask = 0u32;
        for blk in 0..4 {
            let v = _mm_xor_si128(unsafe { _mm_loadu_si128(ptr.add(blk)) }, bias);
            let lt = _mm_movemask_ps(_mm_castsi128_ps(_mm_cmpgt_epi32(vk, v))) as u32;
            let gt = _mm_movemask_ps(_mm_castsi128_ps(_mm_cmpgt_epi32(v, vk))) as u32;
            lt_mask |= lt << (blk * 4);
            gt_mask |= gt << (blk * 4);
        }
        (
            lt_mask.count_ones() as usize,
            16 - gt_mask.count_ones() as usize,
        )
    }

    #[target_feature(enable = "avx2,popcnt")]
    pub(super) unsafe fn bitmap_and_u64_1024_avx2_popcnt(
        a: &[u64; 1024],
        b: &[u64; 1024],
        dst: &mut [u64; 1024],
    ) -> u32 {
        let pa = a.as_ptr().cast::<__m256i>();
        let pb = b.as_ptr().cast::<__m256i>();
        let pd = dst.as_mut_ptr().cast::<__m256i>();
        let mut pop = 0u32;
        for blk in 0..256 {
            unsafe {
                let v = _mm256_and_si256(
                    _mm256_loadu_si256(pa.add(blk)),
                    _mm256_loadu_si256(pb.add(blk)),
                );
                _mm256_storeu_si256(pd.add(blk), v);
                let base = blk * 4;
                pop += _popcnt64(dst[base] as i64) as u32;
                pop += _popcnt64(dst[base + 1] as i64) as u32;
                pop += _popcnt64(dst[base + 2] as i64) as u32;
                pop += _popcnt64(dst[base + 3] as i64) as u32;
            }
        }
        pop
    }

    #[target_feature(enable = "popcnt")]
    pub(super) unsafe fn bitmap_and_u64_1024_popcnt(
        a: &[u64; 1024],
        b: &[u64; 1024],
        dst: &mut [u64; 1024],
    ) -> u32 {
        let mut pop = 0u32;
        for i in 0..1024 {
            let w = a[i] & b[i];
            dst[i] = w;
            pop += _popcnt64(w as i64) as u32;
        }
        pop
    }

    #[target_feature(enable = "avx2,popcnt")]
    pub(super) unsafe fn bitmap_or_u64_1024_avx2_popcnt(
        a: &[u64; 1024],
        b: &[u64; 1024],
        dst: &mut [u64; 1024],
    ) -> u32 {
        let pa = a.as_ptr().cast::<__m256i>();
        let pb = b.as_ptr().cast::<__m256i>();
        let pd = dst.as_mut_ptr().cast::<__m256i>();
        let mut pop = 0u32;
        for blk in 0..256 {
            unsafe {
                let v = _mm256_or_si256(
                    _mm256_loadu_si256(pa.add(blk)),
                    _mm256_loadu_si256(pb.add(blk)),
                );
                _mm256_storeu_si256(pd.add(blk), v);
                let base = blk * 4;
                pop += _popcnt64(dst[base] as i64) as u32;
                pop += _popcnt64(dst[base + 1] as i64) as u32;
                pop += _popcnt64(dst[base + 2] as i64) as u32;
                pop += _popcnt64(dst[base + 3] as i64) as u32;
            }
        }
        pop
    }

    #[target_feature(enable = "popcnt")]
    pub(super) unsafe fn bitmap_or_u64_1024_popcnt(
        a: &[u64; 1024],
        b: &[u64; 1024],
        dst: &mut [u64; 1024],
    ) -> u32 {
        let mut pop = 0u32;
        for i in 0..1024 {
            let w = a[i] | b[i];
            dst[i] = w;
            pop += _popcnt64(w as i64) as u32;
        }
        pop
    }

    #[target_feature(enable = "popcnt")]
    pub(super) unsafe fn bitmap_and_inplace_u64_1024_popcnt(
        dst: &mut [u64; 1024],
        b: &[u64; 1024],
    ) -> u32 {
        let mut pop = 0u32;
        for i in 0..1024 {
            let w = dst[i] & b[i];
            dst[i] = w;
            pop += _popcnt64(w as i64) as u32;
        }
        pop
    }

    #[target_feature(enable = "popcnt")]
    pub(super) unsafe fn bitmap_or_inplace_u64_1024_popcnt(
        dst: &mut [u64; 1024],
        b: &[u64; 1024],
    ) -> u32 {
        let mut pop = 0u32;
        for i in 0..1024 {
            let w = dst[i] | b[i];
            dst[i] = w;
            pop += _popcnt64(w as i64) as u32;
        }
        pop
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn search_u16_sorted_avx2(slice: &[u16], key: u16) -> Result<usize, usize> {
        let bias = _mm256_set1_epi16(i16::MIN);
        let vk = _mm256_set1_epi16((key ^ 0x8000) as i16);
        let ptr = slice.as_ptr();
        let len = slice.len();
        let mut i = 0usize;
        while i + 16 <= len {
            let v = _mm256_xor_si256(
                unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) },
                bias,
            );
            let lt = _mm256_movemask_epi8(_mm256_cmpgt_epi16(vk, v)) as u32;
            if lt != 0xFFFF_FFFF {
                let idx = i + (lt.count_ones() as usize / 2);
                return if slice[idx] == key { Ok(idx) } else { Err(idx) };
            }
            i += 16;
        }
        match slice[i..].binary_search(&key) {
            Ok(rel) => Ok(i + rel),
            Err(rel) => Err(i + rel),
        }
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn search_u16_sorted_sse2(slice: &[u16], key: u16) -> Result<usize, usize> {
        let bias = _mm_set1_epi16(i16::MIN);
        let vk = _mm_set1_epi16((key ^ 0x8000) as i16);
        let ptr = slice.as_ptr();
        let len = slice.len();
        let mut i = 0usize;
        while i + 8 <= len {
            let v = _mm_xor_si128(
                unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) },
                bias,
            );
            let lt = _mm_movemask_epi8(_mm_cmpgt_epi16(vk, v)) as u32;
            if lt != 0xFFFF {
                let idx = i + (lt.count_ones() as usize / 2);
                return if slice[idx] == key { Ok(idx) } else { Err(idx) };
            }
            i += 8;
        }
        match slice[i..].binary_search(&key) {
            Ok(rel) => Ok(i + rel),
            Err(rel) => Err(i + rel),
        }
    }
}

#[cfg(target_arch = "aarch64")]
mod arm_impl {
    use core::arch::aarch64::*;

    #[target_feature(enable = "crc")]
    pub(super) unsafe fn crc32_ieee_arm(crc: u32, bytes: &[u8]) -> u32 {
        let mut c = !crc;
        let (chunks, rem) = bytes.as_chunks::<8>();
        for ch in chunks {
            c = __crc32d(c, u64::from_le_bytes(*ch));
        }
        let mut i = 0usize;
        if rem.len() >= 4 {
            c = __crc32w(c, u32::from_le_bytes([rem[0], rem[1], rem[2], rem[3]]));
            i = 4;
        }
        if rem.len() - i >= 2 {
            c = __crc32h(c, u16::from_le_bytes([rem[i], rem[i + 1]]));
            i += 2;
        }
        if i < rem.len() {
            c = __crc32b(c, rem[i]);
        }
        !c
    }

    #[target_feature(enable = "crc")]
    pub(super) unsafe fn crc32c_arm(crc: u32, bytes: &[u8]) -> u32 {
        let mut c = !crc;
        let (chunks, rem) = bytes.as_chunks::<8>();
        for ch in chunks {
            c = __crc32cd(c, u64::from_le_bytes(*ch));
        }
        let mut i = 0usize;
        if rem.len() >= 4 {
            c = __crc32cw(c, u32::from_le_bytes([rem[0], rem[1], rem[2], rem[3]]));
            i = 4;
        }
        if rem.len() - i >= 2 {
            c = __crc32ch(c, u16::from_le_bytes([rem[i], rem[i + 1]]));
            i += 2;
        }
        if i < rem.len() {
            c = __crc32cb(c, rem[i]);
        }
        !c
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn popcnt_u64_slice_neon(words: &[u64]) -> u32 {
        let ptr = words.as_ptr().cast::<u8>();
        let n = words.len();
        let mut i = 0usize;
        let mut acc = vdupq_n_u32(0);
        while i + 2 <= n {
            // SAFETY: `i + 2 <= n` guarantees 16 readable bytes.
            let v = unsafe { vld1q_u8(ptr.add(i * 8)) };
            let c8 = vcntq_u8(v);
            let c16 = vpaddlq_u8(c8);
            acc = vpadalq_u16(acc, c16);
            i += 2;
        }
        let mut total = vaddvq_u32(acc);
        if i < n {
            total += words[i].count_ones();
        }
        total
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn rabitq_dot_4plane_neon(
        code: &[u64],
        p0: &[u64],
        p1: &[u64],
        p2: &[u64],
        p3: &[u64],
    ) -> u32 {
        let n = code.len();
        let pc = code.as_ptr().cast::<u8>();
        let pp0 = p0.as_ptr().cast::<u8>();
        let pp1 = p1.as_ptr().cast::<u8>();
        let pp2 = p2.as_ptr().cast::<u8>();
        let pp3 = p3.as_ptr().cast::<u8>();

        let mut a0 = vdupq_n_u32(0);
        let mut a1 = vdupq_n_u32(0);
        let mut a2 = vdupq_n_u32(0);
        let mut a3 = vdupq_n_u32(0);
        let mut i = 0usize;
        while i + 2 <= n {
            let off = i * 8;
            // SAFETY: `i + 2 <= n` guarantees 16 readable bytes in all 5 slices.
            unsafe {
                let vc = vld1q_u8(pc.add(off));
                a0 = vpadalq_u16(
                    a0,
                    vpaddlq_u8(vcntq_u8(vandq_u8(vc, vld1q_u8(pp0.add(off))))),
                );
                a1 = vpadalq_u16(
                    a1,
                    vpaddlq_u8(vcntq_u8(vandq_u8(vc, vld1q_u8(pp1.add(off))))),
                );
                a2 = vpadalq_u16(
                    a2,
                    vpaddlq_u8(vcntq_u8(vandq_u8(vc, vld1q_u8(pp2.add(off))))),
                );
                a3 = vpadalq_u16(
                    a3,
                    vpaddlq_u8(vcntq_u8(vandq_u8(vc, vld1q_u8(pp3.add(off))))),
                );
            }
            i += 2;
        }
        let mut s0 = vaddvq_u32(a0);
        let mut s1 = vaddvq_u32(a1);
        let mut s2 = vaddvq_u32(a2);
        let mut s3 = vaddvq_u32(a3);
        if i < n {
            let bw = code[i];
            s0 += (bw & p0[i]).count_ones();
            s1 += (bw & p1[i]).count_ones();
            s2 += (bw & p2[i]).count_ones();
            s3 += (bw & p3[i]).count_ones();
        }
        s0 + (s1 << 1) + (s2 << 2) + (s3 << 3)
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn search_u32_16_neon(hints: &[u32; 16], key: u32) -> (usize, usize) {
        let vk = vdupq_n_u32(key);
        let ptr = hints.as_ptr();
        let mut lt_sum = vdupq_n_u32(0);
        let mut le_sum = vdupq_n_u32(0);
        for blk in 0..4 {
            // SAFETY: `hints` has exactly 16 `u32` elements (4 × 4 lanes).
            let v = unsafe { vld1q_u32(ptr.add(blk * 4)) };
            // NEON compare lanes produce `0xFFFF_FFFF` (-1) for true, `0` for false.
            lt_sum = vsubq_u32(lt_sum, vcltq_u32(v, vk));
            le_sum = vsubq_u32(le_sum, vcleq_u32(v, vk));
        }
        (vaddvq_u32(lt_sum) as usize, vaddvq_u32(le_sum) as usize)
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn bitmap_and_u64_1024_neon(
        a: &[u64; 1024],
        b: &[u64; 1024],
        dst: &mut [u64; 1024],
    ) -> u32 {
        let pa = a.as_ptr().cast::<u8>();
        let pb = b.as_ptr().cast::<u8>();
        let pd = dst.as_mut_ptr().cast::<u8>();
        let mut acc = vdupq_n_u32(0);
        for blk in 0..512 {
            let off = blk * 16;
            unsafe {
                let v = vandq_u8(vld1q_u8(pa.add(off)), vld1q_u8(pb.add(off)));
                vst1q_u8(pd.add(off), v);
                acc = vpadalq_u16(acc, vpaddlq_u8(vcntq_u8(v)));
            }
        }
        vaddvq_u32(acc)
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn bitmap_or_u64_1024_neon(
        a: &[u64; 1024],
        b: &[u64; 1024],
        dst: &mut [u64; 1024],
    ) -> u32 {
        let pa = a.as_ptr().cast::<u8>();
        let pb = b.as_ptr().cast::<u8>();
        let pd = dst.as_mut_ptr().cast::<u8>();
        let mut acc = vdupq_n_u32(0);
        for blk in 0..512 {
            let off = blk * 16;
            unsafe {
                let v = vorrq_u8(vld1q_u8(pa.add(off)), vld1q_u8(pb.add(off)));
                vst1q_u8(pd.add(off), v);
                acc = vpadalq_u16(acc, vpaddlq_u8(vcntq_u8(v)));
            }
        }
        vaddvq_u32(acc)
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn bitmap_and_inplace_u64_1024_neon(
        dst: &mut [u64; 1024],
        b: &[u64; 1024],
    ) -> u32 {
        let pd = dst.as_mut_ptr().cast::<u8>();
        let pb = b.as_ptr().cast::<u8>();
        let mut acc = vdupq_n_u32(0);
        for blk in 0..512 {
            let off = blk * 16;
            unsafe {
                let v = vandq_u8(vld1q_u8(pd.add(off)), vld1q_u8(pb.add(off)));
                vst1q_u8(pd.add(off), v);
                acc = vpadalq_u16(acc, vpaddlq_u8(vcntq_u8(v)));
            }
        }
        vaddvq_u32(acc)
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn bitmap_or_inplace_u64_1024_neon(
        dst: &mut [u64; 1024],
        b: &[u64; 1024],
    ) -> u32 {
        let pd = dst.as_mut_ptr().cast::<u8>();
        let pb = b.as_ptr().cast::<u8>();
        let mut acc = vdupq_n_u32(0);
        for blk in 0..512 {
            let off = blk * 16;
            unsafe {
                let v = vorrq_u8(vld1q_u8(pd.add(off)), vld1q_u8(pb.add(off)));
                vst1q_u8(pd.add(off), v);
                acc = vpadalq_u16(acc, vpaddlq_u8(vcntq_u8(v)));
            }
        }
        vaddvq_u32(acc)
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn search_u16_sorted_neon(slice: &[u16], key: u16) -> Result<usize, usize> {
        let vk = vdupq_n_u16(key);
        let ptr = slice.as_ptr();
        let len = slice.len();
        let mut i = 0usize;
        while i + 8 <= len {
            let v = unsafe { vld1q_u16(ptr.add(i)) };
            let lt = vcltq_u16(v, vk);
            // Each true lane is 0xFFFF; negating via `vsubq_u16(0, lt)` yields 1 per true lane.
            let cnt = vaddvq_u16(vsubq_u16(vdupq_n_u16(0), lt)) as usize;
            if cnt < 8 {
                let idx = i + cnt;
                return if slice[idx] == key { Ok(idx) } else { Err(idx) };
            }
            i += 8;
        }
        match slice[i..].binary_search(&key) {
            Ok(rel) => Ok(i + rel),
            Err(rel) => Err(i + rel),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_ieee_and_crc32c_match_known_test_vectors() {
        assert_eq!(crc32_ieee(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);

        let payload: Vec<u8> = (0..1031).map(|i| ((i * 37 + 13) & 0xff) as u8).collect();
        assert_eq!(
            crc32_ieee(&payload),
            crc32_slice8_update(0, &payload, &CRC32_IEEE_TABLES)
        );
        assert_eq!(
            crc32c(&payload),
            crc32_slice8_update(0, &payload, &CRC32C_TABLES)
        );
        // Incremental update parity
        let split = 317;
        let inc_ieee = crc32_ieee_update(crc32_ieee(&payload[..split]), &payload[split..]);
        assert_eq!(inc_ieee, crc32_ieee(&payload));
        let inc_c = crc32c_update(crc32c(&payload[..split]), &payload[split..]);
        assert_eq!(inc_c, crc32c(&payload));
    }

    #[test]
    fn popcnt_and_rabitq_4plane_match_scalar() {
        for n in [0usize, 1, 2, 3, 8, 12, 24, 33] {
            let code: Vec<u64> = (0..n)
                .map(|i| 0x9e37_79b9_7f4a_7c15u64.wrapping_mul(i as u64 + 1))
                .collect();
            let p0: Vec<u64> = (0..n)
                .map(|i| 0x5555_aaaa_1234_5678u64.rotate_left(i as u32))
                .collect();
            let p1: Vec<u64> = (0..n)
                .map(|i| 0xf0f0_0f0f_dead_beefu64.rotate_right(i as u32))
                .collect();
            let p2: Vec<u64> = (0..n)
                .map(|i| 0x1357_9bdf_2468_ace0u64.wrapping_add(i as u64))
                .collect();
            let p3: Vec<u64> = (0..n).map(|i| !code[i] ^ 0x0f0f_f0f0_1111_2222).collect();

            let expected_pop: u32 = code.iter().map(|w| w.count_ones()).sum();
            assert_eq!(popcnt_u64_slice(&code), expected_pop);
            assert_eq!(
                rabitq_dot_4plane(&code, &p0, &p1, &p2, &p3),
                rabitq_dot_4plane_scalar(&code, &p0, &p1, &p2, &p3)
            );
        }
    }

    #[test]
    fn search_u32_16_matches_scalar_including_high_bit_unsigned_values() {
        let hints: [u32; 16] = [
            0,
            10,
            10,
            42,
            100,
            1000,
            0x7fff_fffe,
            0x7fff_ffff,
            0x8000_0000,
            0x8000_0001,
            0x9000_0000,
            0xa000_0000,
            0xffff_fff0,
            0xffff_fff0,
            0xffff_fffe,
            u32::MAX,
        ];
        for key in [
            0u32,
            1,
            10,
            41,
            42,
            43,
            0x7fff_ffff,
            0x8000_0000,
            0x8000_0001,
            0xffff_fff0,
            u32::MAX,
        ] {
            assert_eq!(
                search_u32_16(&hints, key),
                search_u32_16_scalar(&hints, key),
                "mismatch for key={key:#x}"
            );
        }
        prefetch_read(&hints, 4);
        prefetch_read(&hints, 999);
    }

    #[test]
    fn roaring_bitmap_and_or_and_sorted_u16_match_scalar() {
        let mut a = [0u64; 1024];
        let mut b = [0u64; 1024];
        for i in 0..1024 {
            a[i] = 0x55aa_33cc_1234_5678u64.rotate_left((i & 63) as u32);
            b[i] = 0xf00f_0ff0_dead_beefu64.rotate_right((i & 63) as u32);
        }
        let mut out_and = [0u64; 1024];
        let mut out_or = [0u64; 1024];
        let pop_and = bitmap_and_u64_1024(&a, &b, &mut out_and);
        let pop_or = bitmap_or_u64_1024(&a, &b, &mut out_or);
        let exp_and: u32 = (0..1024).map(|i| (a[i] & b[i]).count_ones()).sum();
        let exp_or: u32 = (0..1024).map(|i| (a[i] | b[i]).count_ones()).sum();
        assert_eq!(pop_and, exp_and);
        assert_eq!(pop_or, exp_or);

        let mut in_and = a;
        assert_eq!(bitmap_and_inplace_u64_1024(&mut in_and, &b), exp_and);
        assert_eq!(in_and, out_and);

        let mut in_or = a;
        assert_eq!(bitmap_or_inplace_u64_1024(&mut in_or, &b), exp_or);
        assert_eq!(in_or, out_or);

        let sorted: Vec<u16> = (0..45).map(|i| (i * 1300 + 5) as u16).collect();
        for probe in [0u16, 5, 1305, 1306, 32768, 57205, 65535] {
            assert_eq!(
                search_u16_sorted(&sorted, probe),
                sorted.binary_search(&probe)
            );
        }

        let other: Vec<u16> = (0..400).map(|i| (i * 130 + 5) as u16).collect();
        let mut inter = Vec::new();
        intersect_sorted_u16(&sorted, &other, &mut inter);
        let exp_inter: Vec<u16> = sorted
            .iter()
            .copied()
            .filter(|v| other.binary_search(v).is_ok())
            .collect();
        assert_eq!(inter, exp_inter);
    }
}
