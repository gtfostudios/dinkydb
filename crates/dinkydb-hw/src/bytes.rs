//! Runtime-dispatched SIMD byte scanning, ASCII/control classification, text run extraction,
//! subslice search, UTF-8 char counting, hex, and RFC 4648 Base64 kernels
//! (`AVX2`, `SSSE3`/`SSE2`, `aarch64` `NEON`, and zero-unsafe 64-bit `SWAR`).

use crate::caps::cpu_caps;

/// Scans `bytes[start..]` for the next `<` (`0x3C`) byte, returning `bytes.len()` if absent.
#[inline]
#[must_use]
pub fn scan_next_lt(bytes: &[u8], start: usize) -> usize {
    scan_byte(bytes, b'<', start)
}

/// Scans `bytes[start..]` for `needle`, returning `bytes.len()` when absent.
#[inline]
#[must_use]
pub fn scan_byte(bytes: &[u8], needle: u8, start: usize) -> usize {
    if start >= bytes.len() {
        return bytes.len();
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached runtime CPUID verified `avx2`; bounds checked via slice lengths.
            return unsafe { x86_impl::scan_byte_avx2(bytes, needle, start) };
        }
        // SAFETY: `sse2` is baseline on all `x86_64` targets.
        unsafe { x86_impl::scan_byte_sse2(bytes, needle, start) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::scan_byte_neon(bytes, needle, start) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = cpu_caps();
        scan_byte_swar(bytes, needle, start)
    }
}

/// Scans `bytes` backward for the last occurrence of `needle`.
#[inline]
#[must_use]
pub fn rscan_byte(bytes: &[u8], needle: u8) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 && bytes.len() >= 32 {
            // SAFETY: Cached runtime CPUID verified `avx2`; bounds checked inside.
            return unsafe { x86_impl::rscan_byte_avx2(bytes, needle) };
        }
        if bytes.len() >= 16 {
            // SAFETY: `sse2` is baseline on `x86_64`; bounds checked inside.
            return unsafe { x86_impl::rscan_byte_sse2(bytes, needle) };
        }
        rscan_byte_scalar(bytes, needle)
    }
    #[cfg(target_arch = "aarch64")]
    {
        if bytes.len() >= 16 {
            // SAFETY: `neon` is baseline on `aarch64`; bounds checked inside.
            return unsafe { arm_impl::rscan_byte_neon(bytes, needle) };
        }
        rscan_byte_scalar(bytes, needle)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        rscan_byte_scalar(bytes, needle)
    }
}

/// Scans `bytes[start..]` for the earliest occurrence of either `a` or `b`, returning `bytes.len()` if neither exists.
#[inline]
#[must_use]
pub fn scan_any2(bytes: &[u8], a: u8, b: u8, start: usize) -> usize {
    if start >= bytes.len() {
        return bytes.len();
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached runtime CPUID verified `avx2`.
            return unsafe { x86_impl::scan_any2_avx2(bytes, a, b, start) };
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::scan_any2_sse2(bytes, a, b, start) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::scan_any2_neon(bytes, a, b, start) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        scan_any2_swar(bytes, a, b, start)
    }
}

/// Scans `bytes[start..]` for the earliest occurrence of `a`, `b`, or `c`, returning `bytes.len()` if absent.
#[inline]
#[must_use]
pub fn scan_any3(bytes: &[u8], a: u8, b: u8, c: u8, start: usize) -> usize {
    if start >= bytes.len() {
        return bytes.len();
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached runtime CPUID verified `avx2`.
            return unsafe { x86_impl::scan_any3_avx2(bytes, a, b, c, start) };
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::scan_any3_sse2(bytes, a, b, c, start) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::scan_any3_neon(bytes, a, b, c, start) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        scan_any3_swar(bytes, a, b, c, start)
    }
}

/// Scans `bytes[start..]` for the earliest occurrence of `a`, `b`, `c`, or `d`, returning `bytes.len()` if absent.
#[inline]
#[must_use]
pub fn scan_any4(bytes: &[u8], a: u8, b: u8, c: u8, d: u8, start: usize) -> usize {
    if start >= bytes.len() {
        return bytes.len();
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached runtime CPUID verified `avx2`.
            return unsafe { x86_impl::scan_any4_avx2(bytes, a, b, c, d, start) };
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::scan_any4_sse2(bytes, a, b, c, d, start) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::scan_any4_neon(bytes, a, b, c, d, start) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        scan_any4_swar(bytes, a, b, c, d, start)
    }
}

/// Scans `bytes[start..]` for the first byte where `(lo_lut[b & 0x0F] & hi_lut[b >> 4]) != 0`
/// using two-table SIMD nibble shuffle (`vpshufb` AVX2, `pshufb` SSSE3, `vqtbl1q_u8` NEON).
#[inline]
#[must_use]
pub fn scan_nibble_lut(bytes: &[u8], lo_lut: &[u8; 16], hi_lut: &[u8; 16], start: usize) -> usize {
    if start >= bytes.len() {
        return bytes.len();
    }
    #[cfg(target_arch = "x86_64")]
    {
        let caps = cpu_caps();
        if caps.avx2 {
            // SAFETY: Cached runtime CPUID verified `avx2`.
            return unsafe { x86_impl::scan_nibble_lut_avx2(bytes, lo_lut, hi_lut, start) };
        }
        if caps.ssse3 {
            // SAFETY: Cached runtime CPUID verified `ssse3`.
            return unsafe { x86_impl::scan_nibble_lut_ssse3(bytes, lo_lut, hi_lut, start) };
        }
        scan_nibble_lut_scalar(bytes, lo_lut, hi_lut, start)
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::scan_nibble_lut_neon(bytes, lo_lut, hi_lut, start) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        scan_nibble_lut_scalar(bytes, lo_lut, hi_lut, start)
    }
}

/// Exact two-table nibble LUT for `&`, `<`, `>`, `"`, `'`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const HTML5_LO_LUT: [u8; 16] = [
    0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x02, 0x00,
];
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const HTML5_HI_LUT: [u8; 16] = [
    0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Scans `bytes[start..]` for the next HTML escape byte (`&`, `<`, `>`, `"`, or `'`) in one SIMD pass.
#[inline]
#[must_use]
pub fn scan_html_escape5(bytes: &[u8], start: usize) -> usize {
    if start >= bytes.len() {
        return bytes.len();
    }
    #[cfg(target_arch = "x86_64")]
    {
        let caps = cpu_caps();
        if caps.avx2 {
            // SAFETY: Cached runtime CPUID verified `avx2`.
            return unsafe {
                x86_impl::scan_nibble_lut_avx2(bytes, &HTML5_LO_LUT, &HTML5_HI_LUT, start)
            };
        }
        if caps.ssse3 {
            // SAFETY: Cached runtime CPUID verified `ssse3`.
            return unsafe {
                x86_impl::scan_nibble_lut_ssse3(bytes, &HTML5_LO_LUT, &HTML5_HI_LUT, start)
            };
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::scan_html_escape5_sse2(bytes, start) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe {
            arm_impl::scan_nibble_lut_neon(bytes, &HTML5_LO_LUT, &HTML5_HI_LUT, start)
        };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        scan_html_escape5_scalar(bytes, start)
    }
}

/// Exact two-table nibble LUT for bytes NOT allowed verbatim in CommonMark `href="..."`.
const HREF_UNSAFE_LO_LUT: [u8; 16] = [
    0x13, 0x01, 0x03, 0x01, 0x01, 0x01, 0x03, 0x03, 0x01, 0x01, 0x01, 0x29, 0x2D, 0x29, 0x05, 0x21,
];
const HREF_UNSAFE_HI_LUT: [u8; 16] = [
    0x01, 0x01, 0x02, 0x04, 0x00, 0x08, 0x10, 0x20, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
];

/// Scans `bytes[start..]` for the first byte requiring percent-encoding or HTML escaping in `href`.
#[inline]
#[must_use]
pub fn scan_unsafe_href(bytes: &[u8], start: usize) -> usize {
    scan_nibble_lut(bytes, &HREF_UNSAFE_LO_LUT, &HREF_UNSAFE_HI_LUT, start)
}

/// Scans `bytes[start..]` for the first byte that is non-ASCII (`>= 0x80`) or equals `needle`.
#[inline]
#[must_use]
pub fn scan_non_ascii_or_byte(bytes: &[u8], needle: u8, start: usize) -> usize {
    if start >= bytes.len() {
        return bytes.len();
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached runtime CPUID verified `avx2`.
            return unsafe { x86_impl::scan_non_ascii_or_byte_avx2(bytes, needle, start) };
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::scan_non_ascii_or_byte_sse2(bytes, needle, start) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::scan_non_ascii_or_byte_neon(bytes, needle, start) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        scan_non_ascii_or_byte_swar(bytes, needle, start)
    }
}

/// Returns the index of the first non-ASCII byte (`>= 0x80`) in `bytes[start..]`,
/// or `bytes.len()` if all remaining bytes are 7-bit ASCII.
#[inline]
#[must_use]
pub fn find_non_ascii(bytes: &[u8], start: usize) -> usize {
    if start >= bytes.len() {
        return bytes.len();
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached runtime CPUID verified `avx2`.
            return unsafe { x86_impl::find_non_ascii_avx2(bytes, start) };
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::find_non_ascii_sse2(bytes, start) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::find_non_ascii_neon(bytes, start) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        find_non_ascii_swar(bytes, start)
    }
}

/// Returns `true` if every byte in `bytes` is 7-bit ASCII (`< 0x80`).
#[inline]
#[must_use]
pub fn is_all_ascii(bytes: &[u8]) -> bool {
    find_non_ascii(bytes, 0) == bytes.len()
}

/// Two-stage SIMD scanner (Lemire `arXiv:2503.01662` pattern) returning the exclusive end index
/// of the longest contiguous clean printable ASCII run starting at `start`:
/// - All bytes are in `0x20..=0x7F` excluding `<` (`0x3C`) and `&` (`0x26`).
/// - No two adjacent bytes are spaces (`"  "`).
/// - The run never starts or ends on a space (`' '`).
#[inline]
#[must_use]
pub fn scan_clean_ascii_text(bytes: &[u8], start: usize) -> usize {
    if start >= bytes.len() {
        return start;
    }
    let first = bytes[start];
    if first <= b' ' || first >= 0x80 || first == b'<' || first == b'&' {
        return start;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached runtime CPUID verified `avx2`.
            return unsafe { x86_impl::scan_clean_ascii_text_avx2(bytes, start) };
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::scan_clean_ascii_text_sse2(bytes, start) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::scan_clean_ascii_text_neon(bytes, start) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        scan_clean_ascii_text_scalar(bytes, start)
    }
}

/// Scans `bytes` for binary indicators used by MIME text sniffers:
/// returns `(has_nul, non_ws_ctrl_count)` where `non_ws_ctrl` counts bytes `< 0x20`
/// excluding `\t`, `\n`, `\x0C`, and `\r`. Early-exits `(true, 0)` on NUL.
#[inline]
#[must_use]
pub fn classify_text_control_bytes(bytes: &[u8]) -> (bool, usize) {
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached runtime CPUID verified `avx2`.
            return unsafe { x86_impl::classify_text_ctrl_avx2(bytes) };
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::classify_text_ctrl_sse2(bytes) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::classify_text_ctrl_neon(bytes) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        classify_text_control_bytes_scalar(bytes)
    }
}

/// Counts UTF-8 Unicode scalar values (`(b & 0xC0) != 0x80`) in a valid UTF-8 byte slice.
#[inline]
#[must_use]
pub fn count_utf8_chars(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached runtime CPUID verified `avx2`.
            return unsafe { x86_impl::count_utf8_chars_avx2(bytes) };
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::count_utf8_chars_sse2(bytes) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::count_utf8_chars_neon(bytes) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        count_utf8_chars_swar(bytes)
    }
}

/// Converts ASCII uppercase bytes (`A..=Z`) in `buf` to lowercase (`a..=z`) in-place
/// using runtime-dispatched SIMD (leaves UTF-8 multi-byte sequences completely untouched).
#[inline]
pub fn ascii_to_lowercase_in_place(buf: &mut [u8]) {
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached runtime CPUID verified `avx2`.
            unsafe { x86_impl::ascii_lower_avx2(buf) };
            return;
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::ascii_lower_sse2(buf) };
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `neon` is baseline on `aarch64`.
        unsafe { arm_impl::ascii_lower_neon(buf) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        buf.make_ascii_lowercase();
    }
}

/// Copies `src` into `dst` while lowercasing ASCII `A..=Z` in a single fused SIMD pass.
///
/// # Panics
/// Panics if `dst.len() < src.len()`.
#[inline]
pub fn ascii_to_lowercase_into(src: &[u8], dst: &mut [u8]) {
    assert!(dst.len() >= src.len(), "dst shorter than src");
    let dst = &mut dst[..src.len()];
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached runtime CPUID verified `avx2`; `src.len() == dst.len()`.
            unsafe { x86_impl::ascii_lower_into_avx2(src, dst) };
            return;
        }
        // SAFETY: `sse2` is baseline on `x86_64`; `src.len() == dst.len()`.
        unsafe { x86_impl::ascii_lower_into_sse2(src, dst) };
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`; `src.len() == dst.len()`.
        unsafe { arm_impl::ascii_lower_into_neon(src, dst) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        for (&b, out) in src.iter().zip(dst.iter_mut()) {
            let is_upper = u8::from(b.wrapping_sub(b'A') < 26);
            *out = b | (is_upper << 5);
        }
    }
}

/// Counts occurrences of `needle` in `bytes` using runtime-dispatched SIMD.
#[inline]
#[must_use]
pub fn count_byte(bytes: &[u8], needle: u8) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let caps = cpu_caps();
        if caps.avx2 && caps.popcnt {
            // SAFETY: Cached runtime CPUID verified `avx2` and `popcnt`.
            return unsafe { x86_impl::count_byte_avx2_popcnt(bytes, needle) };
        }
        if caps.avx2 {
            // SAFETY: Cached runtime CPUID verified `avx2`.
            return unsafe { x86_impl::count_byte_avx2(bytes, needle) };
        }
        if caps.popcnt {
            // SAFETY: `sse2` is baseline on `x86_64` and cached CPUID verified `popcnt`.
            return unsafe { x86_impl::count_byte_sse2_popcnt(bytes, needle) };
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::count_byte_sse2(bytes, needle) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::count_byte_neon(bytes, needle) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        count_byte_scalar(bytes, needle)
    }
}

/// Portable scalar fallback for [`count_byte`].
#[inline]
#[must_use]
pub fn count_byte_scalar(bytes: &[u8], needle: u8) -> usize {
    let mut n = 0usize;
    for &b in bytes {
        n += usize::from(b == needle);
    }
    n
}

/// Returns `true` iff every byte in `bytes` is printable ASCII (`0x20..=0x7E`) or `\t`/`\n`/`\r`.
#[inline]
#[must_use]
pub fn is_printable_ascii(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 && bytes.len() >= 32 {
            // SAFETY: Cached runtime CPUID verified `avx2`.
            return unsafe { x86_impl::is_printable_ascii_avx2(bytes) };
        }
        if bytes.len() >= 16 {
            // SAFETY: `sse2` is baseline on `x86_64`.
            return unsafe { x86_impl::is_printable_ascii_sse2(bytes) };
        }
        is_printable_ascii_scalar(bytes)
    }
    #[cfg(target_arch = "aarch64")]
    {
        if bytes.len() >= 16 {
            let _ = cpu_caps();
            // SAFETY: `neon` is baseline on `aarch64`.
            return unsafe { arm_impl::is_printable_ascii_neon(bytes) };
        }
        is_printable_ascii_scalar(bytes)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        is_printable_ascii_scalar(bytes)
    }
}

/// Portable scalar fallback for [`is_printable_ascii`].
#[inline]
#[must_use]
pub fn is_printable_ascii_scalar(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|&b| matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7E))
}

/// Nibble classification LUTs for [`scan_codec_candidate`]:
/// - Bits `0x1F` (`0..=4`): Base64 / Base64URL / hex alphabet (`A-Z`, `a-z`, `0-9`, `+`, `-`, `/`, `_`)
/// - Bits `0x60` (`5..=6`): Escape triggers (`%` = `0x25`, `+` = `0x2B` for `U+`, `\` = `0x5C`)
const CODEC_HI_LUT: [u8; 16] = [
    0x00, 0x00, 0x21, 0x02, 0x04, 0x48, 0x04, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
const CODEC_LO_LUT: [u8; 16] = [
    0x1A, 0x1E, 0x1E, 0x1E, 0x1E, 0x3E, 0x1E, 0x1E, 0x1E, 0x1E, 0x1C, 0x25, 0x44, 0x05, 0x04, 0x0D,
];
const B64_MIN_RUN: usize = 14;

/// Two-stage SIMD prescan for encoded spans in `bytes[start..]` (`%`, `\`, standalone `U+`,
/// or contiguous Base64/Base64URL/hex runs of length `>= 14`).
#[inline]
#[must_use]
pub fn scan_codec_candidate(bytes: &[u8], start: usize) -> usize {
    if start >= bytes.len() {
        return bytes.len();
    }
    #[cfg(target_arch = "x86_64")]
    {
        let caps = cpu_caps();
        if caps.avx2 && bytes.len() - start >= 32 {
            // SAFETY: Cached runtime CPUID verified `avx2`; bounds checked inside.
            return unsafe { x86_impl::scan_codec_candidate_avx2(bytes, start) };
        }
        if caps.ssse3 && bytes.len() - start >= 16 {
            // SAFETY: Cached runtime CPUID verified `ssse3`; bounds checked inside.
            return unsafe { x86_impl::scan_codec_candidate_ssse3(bytes, start) };
        }
        scan_codec_candidate_scalar(bytes, start)
    }
    #[cfg(target_arch = "aarch64")]
    {
        if bytes.len() - start >= 16 {
            let _ = cpu_caps();
            // SAFETY: `neon` is baseline on `aarch64`; bounds checked inside.
            return unsafe { arm_impl::scan_codec_candidate_neon(bytes, start) };
        }
        scan_codec_candidate_scalar(bytes, start)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        scan_codec_candidate_scalar(bytes, start)
    }
}

#[inline]
fn is_b64_char_scalar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_')
}

/// Portable scalar reference implementation for [`scan_codec_candidate`].
#[must_use]
pub fn scan_codec_candidate_scalar(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    let mut run_len = 0usize;
    let mut run_start = start;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' || b == b'\\' {
            return i;
        }
        if b == b'+'
            && i > start
            && bytes[i - 1] == b'U'
            && (i - 1 == start || !is_b64_char_scalar(bytes[i - 2]))
        {
            return i - 1;
        }
        if is_b64_char_scalar(b) {
            if run_len == 0 {
                run_start = i;
            }
            run_len += 1;
            if run_len >= B64_MIN_RUN {
                return run_start;
            }
        } else {
            run_len = 0;
        }
        i += 1;
    }
    bytes.len()
}

/// Resolves the earliest valid trigger inside a SIMD chunk for [`scan_codec_candidate`].
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
fn resolve_codec_hit(
    bytes: &[u8],
    start: usize,
    chunk_pos: usize,
    mut esc_mask: u32,
    r14_mask: u32,
) -> Option<usize> {
    let r14_pos = if r14_mask != 0 {
        chunk_pos + r14_mask.trailing_zeros() as usize
    } else {
        usize::MAX
    };
    let mut esc_pos = usize::MAX;
    while esc_mask != 0 {
        let bit = esc_mask.trailing_zeros() as usize;
        esc_mask &= esc_mask - 1;
        let pos = chunk_pos + bit;
        if pos >= r14_pos {
            break;
        }
        let b = bytes[pos];
        if b == b'%' || b == b'\\' {
            esc_pos = pos;
            break;
        }
        if pos > start
            && bytes[pos - 1] == b'U'
            && (pos - 1 == start || !is_b64_char_scalar(bytes[pos - 2]))
        {
            esc_pos = pos - 1;
            break;
        }
    }
    let best = r14_pos.min(esc_pos);
    (best != usize::MAX).then_some(best)
}

/// Decodes a leading pure-7-bit-ASCII UTF-16LE/BE prefix directly into `out`, returning the
/// number of input bytes consumed (always even). Stops at the first non-ASCII code unit.
#[inline]
pub fn decode_utf16_ascii_prefix(bytes: &[u8], little_endian: bool, out: &mut Vec<u8>) -> usize {
    let pairs = bytes.len() / 2;
    if pairs == 0 {
        return 0;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 && pairs >= 16 {
            // SAFETY: Cached runtime CPUID verified `avx2`.
            return unsafe { x86_impl::decode_utf16_ascii_avx2(bytes, little_endian, out) };
        }
        if pairs >= 8 {
            // SAFETY: `sse2` is baseline on `x86_64`.
            return unsafe { x86_impl::decode_utf16_ascii_sse2(bytes, little_endian, out) };
        }
        decode_utf16_ascii_prefix_scalar(bytes, little_endian, out)
    }
    #[cfg(target_arch = "aarch64")]
    {
        if pairs >= 16 {
            let _ = cpu_caps();
            // SAFETY: `neon` is baseline on `aarch64`.
            return unsafe { arm_impl::decode_utf16_ascii_neon(bytes, little_endian, out) };
        }
        decode_utf16_ascii_prefix_scalar(bytes, little_endian, out)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        decode_utf16_ascii_prefix_scalar(bytes, little_endian, out)
    }
}

/// Portable scalar fallback for [`decode_utf16_ascii_prefix`].
#[inline]
pub fn decode_utf16_ascii_prefix_scalar(
    bytes: &[u8],
    little_endian: bool,
    out: &mut Vec<u8>,
) -> usize {
    let mut i = 0usize;
    while i + 2 <= bytes.len() {
        let (lo, hi) = if little_endian {
            (bytes[i], bytes[i + 1])
        } else {
            (bytes[i + 1], bytes[i])
        };
        if hi != 0 || lo >= 0x80 {
            break;
        }
        out.push(lo);
        i += 2;
    }
    i
}

/// Finds the first occurrence of `needle` inside `haystack` using Mula's 2-byte
/// (first + last byte) SIMD pre-filter (`AVX2`, `SSE2`, `aarch64` `NEON`, or portable fallback).
#[inline]
#[must_use]
pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let nlen = needle.len();
    if nlen == 0 {
        return Some(0);
    }
    if nlen > haystack.len() {
        return None;
    }
    if nlen == 1 {
        let pos = scan_byte(haystack, needle[0], 0);
        return (pos < haystack.len()).then_some(pos);
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 && haystack.len() >= nlen + 32 {
            // SAFETY: Cached runtime CPUID verified `avx2`; bounds checked inside.
            return unsafe { x86_impl::find_subslice_avx2(haystack, needle) };
        }
        if haystack.len() >= nlen + 16 {
            // SAFETY: `sse2` is baseline on `x86_64`; bounds checked inside.
            return unsafe { x86_impl::find_subslice_sse2(haystack, needle) };
        }
        find_subslice_scalar(haystack, needle)
    }
    #[cfg(target_arch = "aarch64")]
    {
        if haystack.len() >= nlen + 16 {
            // SAFETY: `neon` is baseline on `aarch64`; bounds checked inside.
            return unsafe { arm_impl::find_subslice_neon(haystack, needle) };
        }
        find_subslice_scalar(haystack, needle)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        find_subslice_scalar(haystack, needle)
    }
}

/// Case-insensitive ASCII subslice search (`needle_lower` must already be ASCII lowercase).
#[inline]
#[must_use]
pub fn find_subslice_ci(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    let nlen = needle_lower.len();
    if nlen == 0 {
        return Some(0);
    }
    if nlen > haystack.len() {
        return None;
    }
    if nlen == 1 {
        let f = needle_lower[0];
        let pos = if f.is_ascii_lowercase() {
            scan_any2(haystack, f, f.to_ascii_uppercase(), 0)
        } else {
            scan_byte(haystack, f, 0)
        };
        return (pos < haystack.len()).then_some(pos);
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 && haystack.len() >= nlen + 32 {
            // SAFETY: Cached runtime CPUID verified `avx2`.
            return unsafe { x86_impl::find_subslice_ci_avx2(haystack, needle_lower) };
        }
        if haystack.len() >= nlen + 16 {
            // SAFETY: `sse2` is baseline on `x86_64`.
            return unsafe { x86_impl::find_subslice_ci_sse2(haystack, needle_lower) };
        }
        find_subslice_ci_scalar(haystack, needle_lower)
    }
    #[cfg(target_arch = "aarch64")]
    {
        if haystack.len() >= nlen + 16 {
            // SAFETY: `neon` is baseline on `aarch64`.
            return unsafe { arm_impl::find_subslice_ci_neon(haystack, needle_lower) };
        }
        find_subslice_ci_scalar(haystack, needle_lower)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        find_subslice_ci_scalar(haystack, needle_lower)
    }
}

/// Scans `data` for the HTTP header/body boundary (`\r\n\r\n` or `\n\n`), returning
/// `(end_of_headers, start_of_body)` using runtime-dispatched SIMD [`scan_byte`].
#[inline]
#[must_use]
pub fn find_header_split(data: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0usize;
    while i < data.len() {
        let nl = scan_byte(data, b'\n', i);
        if nl + 1 >= data.len() {
            return None;
        }
        if data[nl + 1] == b'\n' {
            return Some((nl, nl + 2));
        }
        if nl >= 1
            && data[nl - 1] == b'\r'
            && nl + 2 < data.len()
            && data[nl + 1] == b'\r'
            && data[nl + 2] == b'\n'
        {
            return Some((nl - 1, nl + 3));
        }
        i = nl + 1;
    }
    None
}

/// Returns `true` if `bytes` contains forbidden HTTP control bytes (`\r`, `\n`, `\0`),
/// or (when `forbid_upper` is true) any ASCII uppercase byte (`A..=Z`), in one SIMD pass.
#[inline]
#[must_use]
pub fn has_http_invalid_bytes(bytes: &[u8], forbid_upper: bool) -> bool {
    if bytes.is_empty() {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 && bytes.len() >= 32 {
            // SAFETY: Cached CPUID verified `avx2`; bounds checked inside.
            return unsafe { x86_impl::has_http_invalid_avx2(bytes, forbid_upper) };
        }
        if bytes.len() >= 16 {
            // SAFETY: `sse2` is baseline on `x86_64`; bounds checked inside.
            return unsafe { x86_impl::has_http_invalid_sse2(bytes, forbid_upper) };
        }
        has_http_invalid_bytes_scalar(bytes, forbid_upper)
    }
    #[cfg(target_arch = "aarch64")]
    {
        if bytes.len() >= 16 {
            // SAFETY: `neon` is baseline on `aarch64`; bounds checked inside.
            return unsafe { arm_impl::has_http_invalid_neon(bytes, forbid_upper) };
        }
        has_http_invalid_bytes_scalar(bytes, forbid_upper)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        has_http_invalid_bytes_scalar(bytes, forbid_upper)
    }
}

/// Computes a 256-bin byte histogram (`[u16; 256]`) and the exact sum of squared bin counts
/// `sum(c_i^2)` for slices up to `65,535` bytes using 4-way unrolled histograms and SIMD merge.
#[inline]
#[must_use]
pub fn byte_hist_4way_sum_sq(data: &[u8]) -> ([u16; 256], u32) {
    debug_assert!(data.len() <= u16::MAX as usize);
    let mut c0 = [0u16; 256];
    let mut c1 = [0u16; 256];
    let mut c2 = [0u16; 256];
    let mut c3 = [0u16; 256];

    let (chunks, rem) = data.as_chunks::<4>();
    for ch in chunks {
        c0[ch[0] as usize] += 1;
        c1[ch[1] as usize] += 1;
        c2[ch[2] as usize] += 1;
        c3[ch[3] as usize] += 1;
    }
    for &b in rem {
        c0[b as usize] += 1;
    }

    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached CPUID verified `avx2`; all arrays have fixed length 256.
            return unsafe { x86_impl::merge_hist_sum_sq_avx2(&c0, &c1, &c2, &c3) };
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::merge_hist_sum_sq_sse2(&c0, &c1, &c2, &c3) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::merge_hist_sum_sq_neon(&c0, &c1, &c2, &c3) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        merge_hist_sum_sq_scalar(&c0, &c1, &c2, &c3)
    }
}

/// Encodes `src` as uppercase hexadecimal into `dst` (`dst.len() == src.len() * 2`).
#[inline]
pub fn hex_encode_upper(src: &[u8], dst: &mut [u8]) {
    assert_eq!(dst.len(), src.len() * 2);
    hex_encode_dispatch(src, dst, true);
}

/// Encodes `src` as lowercase hexadecimal into `dst` (`dst.len() == src.len() * 2`).
#[inline]
pub fn hex_encode_lower(src: &[u8], dst: &mut [u8]) {
    assert_eq!(dst.len(), src.len() * 2);
    hex_encode_dispatch(src, dst, false);
}

#[inline]
fn hex_encode_dispatch(src: &[u8], dst: &mut [u8], upper: bool) {
    #[cfg(target_arch = "x86_64")]
    {
        let caps = cpu_caps();
        if caps.avx2 && src.len() >= 16 {
            // SAFETY: Cached CPUID verified `avx2`; `dst.len() == src.len() * 2` asserted above.
            unsafe { x86_impl::hex_encode_avx2(src, dst, upper) };
            return;
        }
        if caps.ssse3 && src.len() >= 8 {
            // SAFETY: Cached CPUID verified `ssse3`; `dst.len() == src.len() * 2` asserted above.
            unsafe { x86_impl::hex_encode_ssse3(src, dst, upper) };
            return;
        }
        hex_encode_scalar(src, dst, upper);
    }
    #[cfg(target_arch = "aarch64")]
    {
        if src.len() >= 16 {
            // SAFETY: `neon` is baseline on `aarch64`; `dst.len() == src.len() * 2` asserted above.
            unsafe { arm_impl::hex_encode_neon(src, dst, upper) };
            return;
        }
        hex_encode_scalar(src, dst, upper);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        hex_encode_scalar(src, dst, upper);
    }
}

/// Encodes `src` as standard RFC 4648 Base64 with `=` padding into `dst`, returning bytes written.
#[inline]
pub fn base64_encode_bytes(src: &[u8], dst: &mut [u8]) -> usize {
    let needed = src.len().div_ceil(3) * 4;
    assert!(dst.len() >= needed);
    if src.is_empty() {
        return 0;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let caps = cpu_caps();
        if caps.avx2 && src.len() >= 28 {
            // SAFETY: Cached CPUID verified `avx2`; output capacity asserted above.
            return unsafe { x86_impl::base64_encode_avx2(src, dst) };
        }
        if caps.ssse3 && src.len() >= 16 {
            // SAFETY: Cached CPUID verified `ssse3`; output capacity asserted above.
            return unsafe { x86_impl::base64_encode_ssse3(src, dst) };
        }
        base64_encode_scalar(src, dst)
    }
    #[cfg(target_arch = "aarch64")]
    {
        if src.len() >= 48 {
            // SAFETY: `neon` is baseline on `aarch64`; output capacity asserted above.
            return unsafe { arm_impl::base64_encode_neon(src, dst) };
        }
        base64_encode_scalar(src, dst)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        base64_encode_scalar(src, dst)
    }
}

/// Decodes a prefix of clean (unpadded, whitespace-free) RFC 4648 Base64 bytes from `src` into `dst`.
#[inline]
#[must_use]
pub fn base64_decode_clean_prefix(src: &[u8], dst: &mut [u8]) -> (usize, usize) {
    assert!(dst.len() >= (src.len() / 4) * 3);
    #[cfg(target_arch = "x86_64")]
    {
        let caps = cpu_caps();
        if caps.avx2 && src.len() >= 32 {
            // SAFETY: Cached CPUID verified `avx2`; output capacity asserted above.
            return unsafe { x86_impl::base64_decode_avx2(src, dst) };
        }
        if caps.ssse3 && src.len() >= 16 {
            // SAFETY: Cached CPUID verified `ssse3`; output capacity asserted above.
            return unsafe { x86_impl::base64_decode_ssse3(src, dst) };
        }
        base64_decode_clean_prefix_scalar(src, dst)
    }
    #[cfg(target_arch = "aarch64")]
    {
        if src.len() >= 64 {
            // SAFETY: `neon` is baseline on `aarch64`; output capacity asserted above.
            return unsafe { arm_impl::base64_decode_neon(src, dst) };
        }
        base64_decode_clean_prefix_scalar(src, dst)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        base64_decode_clean_prefix_scalar(src, dst)
    }
}

// ============================================================================
// Portable 64-bit SWAR & scalar fallbacks (`0` unsafe)
// ============================================================================

#[inline]
#[must_use]
pub fn scan_byte_swar(bytes: &[u8], needle: u8, start: usize) -> usize {
    const LO_MAGIC: u64 = 0x0101_0101_0101_0101;
    const HI_MAGIC: u64 = 0x8080_8080_8080_8080;
    let broadcast = u64::from(needle) * LO_MAGIC;

    let mut i = start;
    while i + 8 <= bytes.len() {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&bytes[i..i + 8]);
        let word = u64::from_le_bytes(chunk) ^ broadcast;
        let has_zero = (word.wrapping_sub(LO_MAGIC)) & (!word) & HI_MAGIC;
        if has_zero != 0 {
            return i + (has_zero.trailing_zeros() / 8) as usize;
        }
        i += 8;
    }
    while i < bytes.len() {
        if bytes[i] == needle {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

/// Portable scalar fallback for [`rscan_byte`].
#[inline]
#[must_use]
pub fn rscan_byte_scalar(bytes: &[u8], needle: u8) -> Option<usize> {
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        if bytes[i] == needle {
            return Some(i);
        }
    }
    None
}

#[inline]
#[must_use]
pub fn scan_any2_scalar(bytes: &[u8], a: u8, b: u8, start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == a || ch == b {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

#[inline]
#[must_use]
pub fn scan_any2_swar(bytes: &[u8], a: u8, b: u8, start: usize) -> usize {
    const LO_MAGIC: u64 = 0x0101_0101_0101_0101;
    const HI_MAGIC: u64 = 0x8080_8080_8080_8080;
    let ba = u64::from(a) * LO_MAGIC;
    let bb = u64::from(b) * LO_MAGIC;
    let mut i = start;
    while i + 8 <= bytes.len() {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&bytes[i..i + 8]);
        let word = u64::from_le_bytes(chunk);
        let xa = word ^ ba;
        let xb = word ^ bb;
        let hit =
            ((xa.wrapping_sub(LO_MAGIC) & !xa) | (xb.wrapping_sub(LO_MAGIC) & !xb)) & HI_MAGIC;
        if hit != 0 {
            return i + (hit.trailing_zeros() / 8) as usize;
        }
        i += 8;
    }
    scan_any2_scalar(bytes, a, b, i)
}

#[inline]
#[must_use]
pub fn scan_any3_scalar(bytes: &[u8], a: u8, b: u8, c: u8, start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == a || ch == b || ch == c {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

#[inline]
#[must_use]
pub fn scan_any3_swar(bytes: &[u8], a: u8, b: u8, c: u8, start: usize) -> usize {
    const LO_MAGIC: u64 = 0x0101_0101_0101_0101;
    const HI_MAGIC: u64 = 0x8080_8080_8080_8080;
    let ba = u64::from(a) * LO_MAGIC;
    let bb = u64::from(b) * LO_MAGIC;
    let bc = u64::from(c) * LO_MAGIC;
    let mut i = start;
    while i + 8 <= bytes.len() {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&bytes[i..i + 8]);
        let word = u64::from_le_bytes(chunk);
        let xa = word ^ ba;
        let xb = word ^ bb;
        let xc = word ^ bc;
        let hit = ((xa.wrapping_sub(LO_MAGIC) & !xa)
            | (xb.wrapping_sub(LO_MAGIC) & !xb)
            | (xc.wrapping_sub(LO_MAGIC) & !xc))
            & HI_MAGIC;
        if hit != 0 {
            return i + (hit.trailing_zeros() / 8) as usize;
        }
        i += 8;
    }
    scan_any3_scalar(bytes, a, b, c, i)
}

#[inline]
#[must_use]
pub fn scan_any4_scalar(bytes: &[u8], a: u8, b: u8, c: u8, d: u8, start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == a || ch == b || ch == c || ch == d {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

#[inline]
#[must_use]
pub fn scan_any4_swar(bytes: &[u8], a: u8, b: u8, c: u8, d: u8, start: usize) -> usize {
    const LO_MAGIC: u64 = 0x0101_0101_0101_0101;
    const HI_MAGIC: u64 = 0x8080_8080_8080_8080;
    let ba = u64::from(a) * LO_MAGIC;
    let bb = u64::from(b) * LO_MAGIC;
    let bc = u64::from(c) * LO_MAGIC;
    let bd = u64::from(d) * LO_MAGIC;
    let mut i = start;
    while i + 8 <= bytes.len() {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&bytes[i..i + 8]);
        let word = u64::from_le_bytes(chunk);
        let xa = word ^ ba;
        let xb = word ^ bb;
        let xc = word ^ bc;
        let xd = word ^ bd;
        let hit = ((xa.wrapping_sub(LO_MAGIC) & !xa)
            | (xb.wrapping_sub(LO_MAGIC) & !xb)
            | (xc.wrapping_sub(LO_MAGIC) & !xc)
            | (xd.wrapping_sub(LO_MAGIC) & !xd))
            & HI_MAGIC;
        if hit != 0 {
            return i + (hit.trailing_zeros() / 8) as usize;
        }
        i += 8;
    }
    scan_any4_scalar(bytes, a, b, c, d, i)
}

#[inline]
#[must_use]
pub fn scan_nibble_lut_scalar(
    bytes: &[u8],
    lo_lut: &[u8; 16],
    hi_lut: &[u8; 16],
    start: usize,
) -> usize {
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if (lo_lut[(b & 0x0F) as usize] & hi_lut[(b >> 4) as usize]) != 0 {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

#[inline]
#[must_use]
pub fn scan_html_escape5_scalar(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() {
        if matches!(bytes[i], b'&' | b'<' | b'>' | b'"' | b'\'') {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

#[inline]
#[must_use]
pub fn scan_non_ascii_or_byte_swar(bytes: &[u8], needle: u8, start: usize) -> usize {
    const LO_MAGIC: u64 = 0x0101_0101_0101_0101;
    const HI_MAGIC: u64 = 0x8080_8080_8080_8080;
    let broadcast = u64::from(needle) * LO_MAGIC;

    let mut i = start;
    while i + 8 <= bytes.len() {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&bytes[i..i + 8]);
        let word = u64::from_le_bytes(chunk);
        let xored = word ^ broadcast;
        let hit = (word & HI_MAGIC) | (xored.wrapping_sub(LO_MAGIC) & !xored & HI_MAGIC);
        if hit != 0 {
            return i + (hit.trailing_zeros() / 8) as usize;
        }
        i += 8;
    }
    while i < bytes.len() {
        let b = bytes[i];
        if b >= 0x80 || b == needle {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

#[inline]
#[must_use]
pub fn find_non_ascii_swar(bytes: &[u8], start: usize) -> usize {
    const HI_MAGIC: u64 = 0x8080_8080_8080_8080;
    let mut i = start;
    while i + 8 <= bytes.len() {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&bytes[i..i + 8]);
        let masked = u64::from_le_bytes(chunk) & HI_MAGIC;
        if masked != 0 {
            return i + (masked.trailing_zeros() / 8) as usize;
        }
        i += 8;
    }
    while i < bytes.len() {
        if bytes[i] >= 0x80 {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

#[inline]
#[must_use]
pub fn scan_clean_ascii_text_scalar(bytes: &[u8], start: usize) -> usize {
    if start >= bytes.len() {
        return start;
    }
    let first = bytes[start];
    if first <= b' ' || first >= 0x80 || first == b'<' || first == b'&' {
        return start;
    }
    let mut i = start + 1;
    let mut prev_space = false;
    while i < bytes.len() {
        let b = bytes[i];
        if !(0x20..0x80).contains(&b) || b == b'<' || b == b'&' {
            break;
        }
        if b == b' ' {
            if prev_space {
                return i - 1;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
        i += 1;
    }
    if i > start && bytes[i - 1] == b' ' {
        i - 1
    } else {
        i
    }
}

#[inline]
#[must_use]
pub fn classify_text_control_bytes_scalar(bytes: &[u8]) -> (bool, usize) {
    let mut ctrl = 0usize;
    for &b in bytes {
        if b == 0 {
            return (true, 0);
        }
        if b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0C) {
            ctrl += 1;
        }
    }
    (false, ctrl)
}

#[inline]
#[must_use]
pub fn count_utf8_chars_swar(bytes: &[u8]) -> usize {
    const HI_MAGIC: u64 = 0x8080_8080_8080_8080;
    let mut i = 0usize;
    let mut count = 0usize;
    while i + 8 <= bytes.len() {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&bytes[i..i + 8]);
        let word = u64::from_le_bytes(chunk);
        let cont = (word & HI_MAGIC) & !(word << 1);
        count += 8 - cont.count_ones() as usize;
        i += 8;
    }
    while i < bytes.len() {
        count += usize::from((bytes[i] as i8) >= -64);
        i += 1;
    }
    count
}

#[inline]
#[must_use]
pub fn find_subslice_scalar(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let nlen = needle.len();
    if nlen == 0 {
        return Some(0);
    }
    if nlen > haystack.len() {
        return None;
    }
    let first = needle[0];
    let last = needle[nlen - 1];
    let max_start = haystack.len() - nlen;
    let mut i = 0usize;
    while i <= max_start {
        let pos = scan_byte_swar(&haystack[..=max_start], first, i);
        if pos > max_start {
            return None;
        }
        if haystack[pos + nlen - 1] == last && haystack[pos..pos + nlen] == *needle {
            return Some(pos);
        }
        i = pos + 1;
    }
    None
}

#[inline]
#[must_use]
pub fn find_subslice_ci_scalar(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    let nlen = needle_lower.len();
    if nlen == 0 {
        return Some(0);
    }
    if nlen > haystack.len() {
        return None;
    }
    let f_lo = needle_lower[0];
    let f_hi = f_lo.to_ascii_uppercase();
    let max_start = haystack.len() - nlen;
    let mut i = 0usize;
    while i <= max_start {
        let pos = if f_lo != f_hi {
            scan_any2_scalar(&haystack[..=max_start], f_lo, f_hi, i)
        } else {
            scan_byte_swar(&haystack[..=max_start], f_lo, i)
        };
        if pos > max_start {
            return None;
        }
        if haystack[pos..pos + nlen].eq_ignore_ascii_case(needle_lower) {
            return Some(pos);
        }
        i = pos + 1;
    }
    None
}

#[inline]
#[must_use]
pub fn has_http_invalid_bytes_scalar(bytes: &[u8], forbid_upper: bool) -> bool {
    if forbid_upper {
        bytes
            .iter()
            .any(|&b| matches!(b, b'\r' | b'\n' | b'\0') || b.is_ascii_uppercase())
    } else {
        bytes.iter().any(|&b| matches!(b, b'\r' | b'\n' | b'\0'))
    }
}

#[inline]
#[must_use]
pub fn merge_hist_sum_sq_scalar(
    c0: &[u16; 256],
    c1: &[u16; 256],
    c2: &[u16; 256],
    c3: &[u16; 256],
) -> ([u16; 256], u32) {
    let mut out = [0u16; 256];
    let mut sum_sq = 0u32;
    for i in 0..256 {
        let v = c0[i] + c1[i] + c2[i] + c3[i];
        out[i] = v;
        let vu = u32::from(v);
        sum_sq = sum_sq.wrapping_add(vu * vu);
    }
    (out, sum_sq)
}

pub fn hex_encode_scalar(src: &[u8], dst: &mut [u8], upper: bool) {
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    let lut = if upper { UPPER } else { LOWER };
    for (i, &b) in src.iter().enumerate() {
        dst[i * 2] = lut[(b >> 4) as usize];
        dst[i * 2 + 1] = lut[(b & 0x0f) as usize];
    }
}

pub fn base64_encode_scalar(src: &[u8], dst: &mut [u8]) -> usize {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (chunks, rem) = src.as_chunks::<3>();
    let mut o = 0usize;
    for &[b0, b1, b2] in chunks {
        let t = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        dst[o] = B64[((t >> 18) & 0x3f) as usize];
        dst[o + 1] = B64[((t >> 12) & 0x3f) as usize];
        dst[o + 2] = B64[((t >> 6) & 0x3f) as usize];
        dst[o + 3] = B64[(t & 0x3f) as usize];
        o += 4;
    }
    if !rem.is_empty() {
        let b0 = u32::from(rem[0]);
        let b1 = if rem.len() > 1 { u32::from(rem[1]) } else { 0 };
        let t = (b0 << 16) | (b1 << 8);
        dst[o] = B64[((t >> 18) & 0x3f) as usize];
        dst[o + 1] = B64[((t >> 12) & 0x3f) as usize];
        dst[o + 2] = if rem.len() > 1 {
            B64[((t >> 6) & 0x3f) as usize]
        } else {
            b'='
        };
        dst[o + 3] = b'=';
        o += 4;
    }
    o
}

const B64_DEC_LUT: [u8; 256] = {
    let mut lut = [0xFFu8; 256];
    let mut i = 0usize;
    while i < 26 {
        lut[(b'A' as usize) + i] = i as u8;
        lut[(b'a' as usize) + i] = (i + 26) as u8;
        i += 1;
    }
    let mut d = 0usize;
    while d < 10 {
        lut[(b'0' as usize) + d] = (d + 52) as u8;
        d += 1;
    }
    lut[b'+' as usize] = 62;
    lut[b'/' as usize] = 63;
    lut
};

#[inline]
#[must_use]
pub fn base64_decode_clean_prefix_scalar(src: &[u8], dst: &mut [u8]) -> (usize, usize) {
    let mut si = 0usize;
    let mut di = 0usize;
    while si + 4 <= src.len() {
        let v0 = B64_DEC_LUT[src[si] as usize];
        let v1 = B64_DEC_LUT[src[si + 1] as usize];
        let v2 = B64_DEC_LUT[src[si + 2] as usize];
        let v3 = B64_DEC_LUT[src[si + 3] as usize];
        if (v0 | v1 | v2 | v3) & 0x80 != 0 {
            break;
        }
        let triple =
            (u32::from(v0) << 18) | (u32::from(v1) << 12) | (u32::from(v2) << 6) | u32::from(v3);
        dst[di] = (triple >> 16) as u8;
        dst[di + 1] = (triple >> 8) as u8;
        dst[di + 2] = triple as u8;
        si += 4;
        di += 3;
    }
    (si, di)
}

// ============================================================================
// x86_64 AVX2 / SSSE3 / SSE2 kernels
// ============================================================================

#[cfg(target_arch = "x86_64")]
mod x86_impl {
    use core::arch::x86_64::*;

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn scan_byte_avx2(bytes: &[u8], needle: u8, start: usize) -> usize {
        let v_needle = _mm256_set1_epi8(needle as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 128 <= len {
            let eq0 = _mm256_cmpeq_epi8(
                unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) },
                v_needle,
            );
            let eq1 = _mm256_cmpeq_epi8(
                unsafe { _mm256_loadu_si256(ptr.add(i + 32).cast::<__m256i>()) },
                v_needle,
            );
            let eq2 = _mm256_cmpeq_epi8(
                unsafe { _mm256_loadu_si256(ptr.add(i + 64).cast::<__m256i>()) },
                v_needle,
            );
            let eq3 = _mm256_cmpeq_epi8(
                unsafe { _mm256_loadu_si256(ptr.add(i + 96).cast::<__m256i>()) },
                v_needle,
            );
            let any = _mm256_or_si256(_mm256_or_si256(eq0, eq1), _mm256_or_si256(eq2, eq3));
            if _mm256_movemask_epi8(any) != 0 {
                let m0 = _mm256_movemask_epi8(eq0) as u32;
                if m0 != 0 {
                    return i + m0.trailing_zeros() as usize;
                }
                let m1 = _mm256_movemask_epi8(eq1) as u32;
                if m1 != 0 {
                    return i + 32 + m1.trailing_zeros() as usize;
                }
                let m2 = _mm256_movemask_epi8(eq2) as u32;
                if m2 != 0 {
                    return i + 64 + m2.trailing_zeros() as usize;
                }
                let m3 = _mm256_movemask_epi8(eq3) as u32;
                return i + 96 + m3.trailing_zeros() as usize;
            }
            i += 128;
        }
        while i + 32 <= len {
            let chunk = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let eq = _mm256_cmpeq_epi8(chunk, v_needle);
            let mask = _mm256_movemask_epi8(eq) as u32;
            if mask != 0 {
                return i + mask.trailing_zeros() as usize;
            }
            i += 32;
        }
        unsafe { scan_byte_sse2(bytes, needle, i) }
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn scan_byte_sse2(bytes: &[u8], needle: u8, start: usize) -> usize {
        let v_needle = _mm_set1_epi8(needle as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 16 <= len {
            let chunk = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let eq = _mm_cmpeq_epi8(chunk, v_needle);
            let mask = _mm_movemask_epi8(eq) as u32;
            if mask != 0 {
                return i + mask.trailing_zeros() as usize;
            }
            i += 16;
        }
        while i < len {
            if bytes[i] == needle {
                return i;
            }
            i += 1;
        }
        len
    }

    // SAFETY: Caller verified `avx2` via `cpu_caps()`; `end >= 32` checked per step.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn rscan_byte_avx2(bytes: &[u8], needle: u8) -> Option<usize> {
        let v_needle = _mm256_set1_epi8(needle as i8);
        let ptr = bytes.as_ptr();
        let mut end = bytes.len();
        while end >= 32 {
            end -= 32;
            // SAFETY: `end + 32 <= bytes.len()` guarantees 32 readable bytes at `ptr.add(end)`.
            let chunk = unsafe { _mm256_loadu_si256(ptr.add(end).cast::<__m256i>()) };
            let mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, v_needle)) as u32;
            if mask != 0 {
                return Some(end + (31 - mask.leading_zeros() as usize));
            }
        }
        if end >= 16 {
            // SAFETY: `sse2` is baseline on `x86_64`; `end <= bytes.len()`.
            return unsafe { rscan_byte_sse2(&bytes[..end], needle) };
        }
        super::rscan_byte_scalar(&bytes[..end], needle)
    }

    // SAFETY: `sse2` is baseline on `x86_64`; `end >= 16` checked per step.
    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn rscan_byte_sse2(bytes: &[u8], needle: u8) -> Option<usize> {
        let v_needle = _mm_set1_epi8(needle as i8);
        let ptr = bytes.as_ptr();
        let mut end = bytes.len();
        while end >= 16 {
            end -= 16;
            // SAFETY: `end + 16 <= bytes.len()` guarantees 16 readable bytes at `ptr.add(end)`.
            let chunk = unsafe { _mm_loadu_si128(ptr.add(end).cast::<__m128i>()) };
            let mask = (_mm_movemask_epi8(_mm_cmpeq_epi8(chunk, v_needle)) as u32) & 0xFFFF;
            if mask != 0 {
                return Some(end + (31 - mask.leading_zeros() as usize));
            }
        }
        super::rscan_byte_scalar(&bytes[..end], needle)
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn scan_any2_avx2(bytes: &[u8], a: u8, b: u8, start: usize) -> usize {
        let va = _mm256_set1_epi8(a as i8);
        let vb = _mm256_set1_epi8(b as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 64 <= len {
            let c0 = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let c1 = unsafe { _mm256_loadu_si256(ptr.add(i + 32).cast::<__m256i>()) };
            let eq0 = _mm256_or_si256(_mm256_cmpeq_epi8(c0, va), _mm256_cmpeq_epi8(c0, vb));
            let eq1 = _mm256_or_si256(_mm256_cmpeq_epi8(c1, va), _mm256_cmpeq_epi8(c1, vb));
            if _mm256_movemask_epi8(_mm256_or_si256(eq0, eq1)) != 0 {
                let m0 = _mm256_movemask_epi8(eq0) as u32;
                if m0 != 0 {
                    return i + m0.trailing_zeros() as usize;
                }
                let m1 = _mm256_movemask_epi8(eq1) as u32;
                return i + 32 + m1.trailing_zeros() as usize;
            }
            i += 64;
        }
        while i + 32 <= len {
            let chunk = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let eq = _mm256_or_si256(_mm256_cmpeq_epi8(chunk, va), _mm256_cmpeq_epi8(chunk, vb));
            let mask = _mm256_movemask_epi8(eq) as u32;
            if mask != 0 {
                return i + mask.trailing_zeros() as usize;
            }
            i += 32;
        }
        unsafe { scan_any2_sse2(bytes, a, b, i) }
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn scan_any2_sse2(bytes: &[u8], a: u8, b: u8, start: usize) -> usize {
        let va = _mm_set1_epi8(a as i8);
        let vb = _mm_set1_epi8(b as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 16 <= len {
            let chunk = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let eq = _mm_or_si128(_mm_cmpeq_epi8(chunk, va), _mm_cmpeq_epi8(chunk, vb));
            let mask = _mm_movemask_epi8(eq) as u32;
            if mask != 0 {
                return i + mask.trailing_zeros() as usize;
            }
            i += 16;
        }
        super::scan_any2_scalar(bytes, a, b, i)
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn scan_any3_avx2(bytes: &[u8], a: u8, b: u8, c: u8, start: usize) -> usize {
        let va = _mm256_set1_epi8(a as i8);
        let vb = _mm256_set1_epi8(b as i8);
        let vc = _mm256_set1_epi8(c as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 64 <= len {
            let v0 = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let v1 = unsafe { _mm256_loadu_si256(ptr.add(i + 32).cast::<__m256i>()) };
            let eq0 = _mm256_or_si256(
                _mm256_or_si256(_mm256_cmpeq_epi8(v0, va), _mm256_cmpeq_epi8(v0, vb)),
                _mm256_cmpeq_epi8(v0, vc),
            );
            let eq1 = _mm256_or_si256(
                _mm256_or_si256(_mm256_cmpeq_epi8(v1, va), _mm256_cmpeq_epi8(v1, vb)),
                _mm256_cmpeq_epi8(v1, vc),
            );
            if _mm256_movemask_epi8(_mm256_or_si256(eq0, eq1)) != 0 {
                let m0 = _mm256_movemask_epi8(eq0) as u32;
                if m0 != 0 {
                    return i + m0.trailing_zeros() as usize;
                }
                let m1 = _mm256_movemask_epi8(eq1) as u32;
                return i + 32 + m1.trailing_zeros() as usize;
            }
            i += 64;
        }
        while i + 32 <= len {
            let v = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let eq = _mm256_or_si256(
                _mm256_or_si256(_mm256_cmpeq_epi8(v, va), _mm256_cmpeq_epi8(v, vb)),
                _mm256_cmpeq_epi8(v, vc),
            );
            let mask = _mm256_movemask_epi8(eq) as u32;
            if mask != 0 {
                return i + mask.trailing_zeros() as usize;
            }
            i += 32;
        }
        unsafe { scan_any3_sse2(bytes, a, b, c, i) }
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn scan_any3_sse2(bytes: &[u8], a: u8, b: u8, c: u8, start: usize) -> usize {
        let va = _mm_set1_epi8(a as i8);
        let vb = _mm_set1_epi8(b as i8);
        let vc = _mm_set1_epi8(c as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 16 <= len {
            let v = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let eq = _mm_or_si128(
                _mm_or_si128(_mm_cmpeq_epi8(v, va), _mm_cmpeq_epi8(v, vb)),
                _mm_cmpeq_epi8(v, vc),
            );
            let mask = _mm_movemask_epi8(eq) as u32;
            if mask != 0 {
                return i + mask.trailing_zeros() as usize;
            }
            i += 16;
        }
        super::scan_any3_scalar(bytes, a, b, c, i)
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn scan_any4_avx2(
        bytes: &[u8],
        a: u8,
        b: u8,
        c: u8,
        d: u8,
        start: usize,
    ) -> usize {
        let va = _mm256_set1_epi8(a as i8);
        let vb = _mm256_set1_epi8(b as i8);
        let vc = _mm256_set1_epi8(c as i8);
        let vd = _mm256_set1_epi8(d as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 32 <= len {
            let chunk = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let eq_ab = _mm256_or_si256(_mm256_cmpeq_epi8(chunk, va), _mm256_cmpeq_epi8(chunk, vb));
            let eq_cd = _mm256_or_si256(_mm256_cmpeq_epi8(chunk, vc), _mm256_cmpeq_epi8(chunk, vd));
            let mask = _mm256_movemask_epi8(_mm256_or_si256(eq_ab, eq_cd)) as u32;
            if mask != 0 {
                return i + mask.trailing_zeros() as usize;
            }
            i += 32;
        }
        unsafe { scan_any4_sse2(bytes, a, b, c, d, i) }
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn scan_any4_sse2(
        bytes: &[u8],
        a: u8,
        b: u8,
        c: u8,
        d: u8,
        start: usize,
    ) -> usize {
        let va = _mm_set1_epi8(a as i8);
        let vb = _mm_set1_epi8(b as i8);
        let vc = _mm_set1_epi8(c as i8);
        let vd = _mm_set1_epi8(d as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 16 <= len {
            let chunk = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let eq_ab = _mm_or_si128(_mm_cmpeq_epi8(chunk, va), _mm_cmpeq_epi8(chunk, vb));
            let eq_cd = _mm_or_si128(_mm_cmpeq_epi8(chunk, vc), _mm_cmpeq_epi8(chunk, vd));
            let mask = _mm_movemask_epi8(_mm_or_si128(eq_ab, eq_cd)) as u32;
            if mask != 0 {
                return i + mask.trailing_zeros() as usize;
            }
            i += 16;
        }
        super::scan_any4_scalar(bytes, a, b, c, d, i)
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn scan_nibble_lut_avx2(
        bytes: &[u8],
        lo_lut: &[u8; 16],
        hi_lut: &[u8; 16],
        start: usize,
    ) -> usize {
        let lo128 = unsafe { _mm_loadu_si128(lo_lut.as_ptr().cast::<__m128i>()) };
        let hi128 = unsafe { _mm_loadu_si128(hi_lut.as_ptr().cast::<__m128i>()) };
        let v_lo_tbl = _mm256_broadcastsi128_si256(lo128);
        let v_hi_tbl = _mm256_broadcastsi128_si256(hi128);
        let v_0f = _mm256_set1_epi8(0x0F);
        let v_zero = _mm256_setzero_si256();
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 32 <= len {
            let chunk = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let lo = _mm256_and_si256(chunk, v_0f);
            let hi = _mm256_and_si256(_mm256_srli_epi16(chunk, 4), v_0f);
            let bits = _mm256_and_si256(
                _mm256_shuffle_epi8(v_lo_tbl, lo),
                _mm256_shuffle_epi8(v_hi_tbl, hi),
            );
            let eq_zero = _mm256_cmpeq_epi8(bits, v_zero);
            let mask = !(_mm256_movemask_epi8(eq_zero) as u32);
            if mask != 0 {
                return i + mask.trailing_zeros() as usize;
            }
            i += 32;
        }
        unsafe { scan_nibble_lut_ssse3(bytes, lo_lut, hi_lut, i) }
    }

    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn scan_nibble_lut_ssse3(
        bytes: &[u8],
        lo_lut: &[u8; 16],
        hi_lut: &[u8; 16],
        start: usize,
    ) -> usize {
        let v_lo_tbl = unsafe { _mm_loadu_si128(lo_lut.as_ptr().cast::<__m128i>()) };
        let v_hi_tbl = unsafe { _mm_loadu_si128(hi_lut.as_ptr().cast::<__m128i>()) };
        let v_0f = _mm_set1_epi8(0x0F);
        let v_zero = _mm_setzero_si128();
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 16 <= len {
            let chunk = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let lo = _mm_and_si128(chunk, v_0f);
            let hi = _mm_and_si128(_mm_srli_epi16(chunk, 4), v_0f);
            let bits = _mm_and_si128(
                _mm_shuffle_epi8(v_lo_tbl, lo),
                _mm_shuffle_epi8(v_hi_tbl, hi),
            );
            let eq_zero = _mm_cmpeq_epi8(bits, v_zero);
            let mask = (!(_mm_movemask_epi8(eq_zero) as u32)) & 0xFFFF;
            if mask != 0 {
                return i + mask.trailing_zeros() as usize;
            }
            i += 16;
        }
        super::scan_nibble_lut_scalar(bytes, lo_lut, hi_lut, i)
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn scan_html_escape5_sse2(bytes: &[u8], start: usize) -> usize {
        let v_amp = _mm_set1_epi8(b'&' as i8);
        let v_lt = _mm_set1_epi8(b'<' as i8);
        let v_gt = _mm_set1_epi8(b'>' as i8);
        let v_quot = _mm_set1_epi8(b'"' as i8);
        let v_apos = _mm_set1_epi8(b'\'' as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 16 <= len {
            let chunk = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let m0 = _mm_or_si128(_mm_cmpeq_epi8(chunk, v_amp), _mm_cmpeq_epi8(chunk, v_lt));
            let m1 = _mm_or_si128(_mm_cmpeq_epi8(chunk, v_gt), _mm_cmpeq_epi8(chunk, v_quot));
            let eq = _mm_or_si128(_mm_or_si128(m0, m1), _mm_cmpeq_epi8(chunk, v_apos));
            let mask = _mm_movemask_epi8(eq) as u32;
            if mask != 0 {
                return i + mask.trailing_zeros() as usize;
            }
            i += 16;
        }
        super::scan_html_escape5_scalar(bytes, i)
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn scan_non_ascii_or_byte_avx2(
        bytes: &[u8],
        needle: u8,
        start: usize,
    ) -> usize {
        let v_needle = _mm256_set1_epi8(needle as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 32 <= len {
            let chunk = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let hit = _mm256_or_si256(chunk, _mm256_cmpeq_epi8(chunk, v_needle));
            let mask = _mm256_movemask_epi8(hit) as u32;
            if mask != 0 {
                return i + mask.trailing_zeros() as usize;
            }
            i += 32;
        }
        unsafe { scan_non_ascii_or_byte_sse2(bytes, needle, i) }
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn scan_non_ascii_or_byte_sse2(
        bytes: &[u8],
        needle: u8,
        start: usize,
    ) -> usize {
        let v_needle = _mm_set1_epi8(needle as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 16 <= len {
            let chunk = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let hit = _mm_or_si128(chunk, _mm_cmpeq_epi8(chunk, v_needle));
            let mask = _mm_movemask_epi8(hit) as u32;
            if mask != 0 {
                return i + mask.trailing_zeros() as usize;
            }
            i += 16;
        }
        while i < len {
            let b = bytes[i];
            if b >= 0x80 || b == needle {
                return i;
            }
            i += 1;
        }
        len
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn find_non_ascii_avx2(bytes: &[u8], start: usize) -> usize {
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 128 <= len {
            let v0 = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let v1 = unsafe { _mm256_loadu_si256(ptr.add(i + 32).cast::<__m256i>()) };
            let v2 = unsafe { _mm256_loadu_si256(ptr.add(i + 64).cast::<__m256i>()) };
            let v3 = unsafe { _mm256_loadu_si256(ptr.add(i + 96).cast::<__m256i>()) };
            let any = _mm256_or_si256(_mm256_or_si256(v0, v1), _mm256_or_si256(v2, v3));
            if _mm256_movemask_epi8(any) != 0 {
                let m0 = _mm256_movemask_epi8(v0) as u32;
                if m0 != 0 {
                    return i + m0.trailing_zeros() as usize;
                }
                let m1 = _mm256_movemask_epi8(v1) as u32;
                if m1 != 0 {
                    return i + 32 + m1.trailing_zeros() as usize;
                }
                let m2 = _mm256_movemask_epi8(v2) as u32;
                if m2 != 0 {
                    return i + 64 + m2.trailing_zeros() as usize;
                }
                let m3 = _mm256_movemask_epi8(v3) as u32;
                return i + 96 + m3.trailing_zeros() as usize;
            }
            i += 128;
        }
        while i + 32 <= len {
            let v = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let mask = _mm256_movemask_epi8(v) as u32;
            if mask != 0 {
                return i + mask.trailing_zeros() as usize;
            }
            i += 32;
        }
        unsafe { find_non_ascii_sse2(bytes, i) }
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn find_non_ascii_sse2(bytes: &[u8], start: usize) -> usize {
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 16 <= len {
            let v = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let mask = _mm_movemask_epi8(v) as u32;
            if mask != 0 {
                return i + mask.trailing_zeros() as usize;
            }
            i += 16;
        }
        super::find_non_ascii_swar(bytes, i)
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn scan_clean_ascii_text_avx2(bytes: &[u8], start: usize) -> usize {
        let v_sp = _mm256_set1_epi8(b' ' as i8);
        let v_lt = _mm256_set1_epi8(b'<' as i8);
        let v_amp = _mm256_set1_epi8(b'&' as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        let mut prev_sp = 0u32;

        while i + 32 <= len {
            let v = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let bad = _mm256_or_si256(
                _mm256_cmpgt_epi8(v_sp, v),
                _mm256_or_si256(_mm256_cmpeq_epi8(v, v_lt), _mm256_cmpeq_epi8(v, v_amp)),
            );
            let bad_mask = _mm256_movemask_epi8(bad) as u32;
            let sp_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_sp)) as u32;
            let dbl_sp = sp_mask & ((sp_mask << 1) | prev_sp);
            let stop = bad_mask | dbl_sp;
            if stop != 0 {
                let end = i + stop.trailing_zeros() as usize;
                return if end > start && bytes[end - 1] == b' ' {
                    end - 1
                } else {
                    end
                };
            }
            prev_sp = sp_mask >> 31;
            i += 32;
        }
        unsafe { scan_clean_ascii_text_sse2_cont(bytes, start, i, prev_sp) }
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn scan_clean_ascii_text_sse2(bytes: &[u8], start: usize) -> usize {
        unsafe { scan_clean_ascii_text_sse2_cont(bytes, start, start, 0) }
    }

    #[target_feature(enable = "sse2")]
    unsafe fn scan_clean_ascii_text_sse2_cont(
        bytes: &[u8],
        start: usize,
        mut i: usize,
        mut prev_sp: u32,
    ) -> usize {
        let v_sp = _mm_set1_epi8(b' ' as i8);
        let v_lt = _mm_set1_epi8(b'<' as i8);
        let v_amp = _mm_set1_epi8(b'&' as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();

        while i + 16 <= len {
            let v = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let bad = _mm_or_si128(
                _mm_cmpgt_epi8(v_sp, v),
                _mm_or_si128(_mm_cmpeq_epi8(v, v_lt), _mm_cmpeq_epi8(v, v_amp)),
            );
            let bad_mask = _mm_movemask_epi8(bad) as u32;
            let sp_mask = _mm_movemask_epi8(_mm_cmpeq_epi8(v, v_sp)) as u32;
            let dbl_sp = sp_mask & ((sp_mask << 1) | prev_sp);
            let stop = bad_mask | dbl_sp;
            if stop != 0 {
                let end = i + stop.trailing_zeros() as usize;
                return if end > start && bytes[end - 1] == b' ' {
                    end - 1
                } else {
                    end
                };
            }
            prev_sp = (sp_mask >> 15) & 1;
            i += 16;
        }
        let mut prev_space = prev_sp != 0;
        while i < len {
            let b = bytes[i];
            if !(0x20..0x80).contains(&b) || b == b'<' || b == b'&' {
                break;
            }
            if b == b' ' {
                if prev_space {
                    return i - 1;
                }
                prev_space = true;
            } else {
                prev_space = false;
            }
            i += 1;
        }
        if i > start && bytes[i - 1] == b' ' {
            i - 1
        } else {
            i
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn classify_text_ctrl_avx2(bytes: &[u8]) -> (bool, usize) {
        let zero = _mm256_setzero_si256();
        let hi3 = _mm256_set1_epi8(0xE0u8 as i8);
        let v_tab = _mm256_set1_epi8(b'\t' as i8);
        let v_lf = _mm256_set1_epi8(b'\n' as i8);
        let v_ff = _mm256_set1_epi8(0x0C);
        let v_cr = _mm256_set1_epi8(b'\r' as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = 0usize;
        let mut ctrl = 0usize;

        while i + 32 <= len {
            let v = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let is_ctrl = _mm256_cmpeq_epi8(_mm256_and_si256(v, hi3), zero);
            let ctrl_mask = _mm256_movemask_epi8(is_ctrl) as u32;
            if ctrl_mask != 0 {
                if _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, zero)) != 0 {
                    return (true, 0);
                }
                let ws = _mm256_or_si256(
                    _mm256_or_si256(_mm256_cmpeq_epi8(v, v_tab), _mm256_cmpeq_epi8(v, v_lf)),
                    _mm256_or_si256(_mm256_cmpeq_epi8(v, v_ff), _mm256_cmpeq_epi8(v, v_cr)),
                );
                let bad_mask = ctrl_mask & !(_mm256_movemask_epi8(ws) as u32);
                ctrl += bad_mask.count_ones() as usize;
            }
            i += 32;
        }
        let (has_nul, tail_ctrl) = unsafe { classify_text_ctrl_sse2(&bytes[i..]) };
        if has_nul {
            (true, 0)
        } else {
            (false, ctrl + tail_ctrl)
        }
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn classify_text_ctrl_sse2(bytes: &[u8]) -> (bool, usize) {
        let zero = _mm_setzero_si128();
        let hi3 = _mm_set1_epi8(0xE0u8 as i8);
        let v_tab = _mm_set1_epi8(b'\t' as i8);
        let v_lf = _mm_set1_epi8(b'\n' as i8);
        let v_ff = _mm_set1_epi8(0x0C);
        let v_cr = _mm_set1_epi8(b'\r' as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = 0usize;
        let mut ctrl = 0usize;

        while i + 16 <= len {
            let v = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let is_ctrl = _mm_cmpeq_epi8(_mm_and_si128(v, hi3), zero);
            let ctrl_mask = _mm_movemask_epi8(is_ctrl) as u32;
            if ctrl_mask != 0 {
                if _mm_movemask_epi8(_mm_cmpeq_epi8(v, zero)) != 0 {
                    return (true, 0);
                }
                let ws = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(v, v_tab), _mm_cmpeq_epi8(v, v_lf)),
                    _mm_or_si128(_mm_cmpeq_epi8(v, v_ff), _mm_cmpeq_epi8(v, v_cr)),
                );
                let bad_mask = ctrl_mask & !(_mm_movemask_epi8(ws) as u32);
                ctrl += bad_mask.count_ones() as usize;
            }
            i += 16;
        }
        let (has_nul, tail_ctrl) = super::classify_text_control_bytes_scalar(&bytes[i..]);
        if has_nul {
            (true, 0)
        } else {
            (false, ctrl + tail_ctrl)
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn count_utf8_chars_avx2(bytes: &[u8]) -> usize {
        let v_thresh = _mm256_set1_epi8(-65);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = 0usize;
        let mut count = 0usize;
        while i + 32 <= len {
            let chunk = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let is_start = _mm256_cmpgt_epi8(chunk, v_thresh);
            count += (_mm256_movemask_epi8(is_start) as u32).count_ones() as usize;
            i += 32;
        }
        count + unsafe { count_utf8_chars_sse2(&bytes[i..]) }
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn count_utf8_chars_sse2(bytes: &[u8]) -> usize {
        let v_thresh = _mm_set1_epi8(-65);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = 0usize;
        let mut count = 0usize;
        while i + 16 <= len {
            let chunk = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let is_start = _mm_cmpgt_epi8(chunk, v_thresh);
            count += (_mm_movemask_epi8(is_start) as u32).count_ones() as usize;
            i += 16;
        }
        while i < len {
            count += usize::from((bytes[i] as i8) >= -64);
            i += 1;
        }
        count
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn ascii_lower_avx2(buf: &mut [u8]) {
        let lo = _mm256_set1_epi8(64);
        let hi = _mm256_set1_epi8(91);
        let bit = _mm256_set1_epi8(0x20);
        let ptr = buf.as_mut_ptr();
        let len = buf.len();
        let mut i = 0usize;
        while i + 32 <= len {
            unsafe {
                let v = _mm256_loadu_si256(ptr.add(i).cast::<__m256i>());
                let is_upper = _mm256_and_si256(_mm256_cmpgt_epi8(v, lo), _mm256_cmpgt_epi8(hi, v));
                let lowered = _mm256_or_si256(v, _mm256_and_si256(is_upper, bit));
                _mm256_storeu_si256(ptr.add(i).cast::<__m256i>(), lowered);
            }
            i += 32;
        }
        unsafe { ascii_lower_sse2(&mut buf[i..]) };
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn ascii_lower_sse2(buf: &mut [u8]) {
        let lo = _mm_set1_epi8(64);
        let hi = _mm_set1_epi8(91);
        let bit = _mm_set1_epi8(0x20);
        let ptr = buf.as_mut_ptr();
        let len = buf.len();
        let mut i = 0usize;
        while i + 16 <= len {
            unsafe {
                let v = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                let is_upper = _mm_and_si128(_mm_cmpgt_epi8(v, lo), _mm_cmpgt_epi8(hi, v));
                let lowered = _mm_or_si128(v, _mm_and_si128(is_upper, bit));
                _mm_storeu_si128(ptr.add(i).cast::<__m128i>(), lowered);
            }
            i += 16;
        }
        buf[i..].make_ascii_lowercase();
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn find_subslice_avx2(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        let nlen = needle.len();
        let last_off = nlen - 1;
        let v_first = _mm256_set1_epi8(needle[0] as i8);
        let v_last = _mm256_set1_epi8(needle[last_off] as i8);
        let ptr = haystack.as_ptr();
        let limit = haystack.len() - nlen + 1;
        let mut i = 0usize;
        while i + 32 <= limit {
            let b_first = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let b_last = unsafe { _mm256_loadu_si256(ptr.add(i + last_off).cast::<__m256i>()) };
            let eq = _mm256_and_si256(
                _mm256_cmpeq_epi8(b_first, v_first),
                _mm256_cmpeq_epi8(b_last, v_last),
            );
            let mut mask = _mm256_movemask_epi8(eq) as u32;
            while mask != 0 {
                let bit = mask.trailing_zeros() as usize;
                let pos = i + bit;
                if nlen <= 2 || haystack[pos + 1..pos + last_off] == needle[1..last_off] {
                    return Some(pos);
                }
                mask &= mask - 1;
            }
            i += 32;
        }
        if i < limit {
            if let Some(rel) = unsafe { find_subslice_sse2(&haystack[i..], needle) } {
                return Some(i + rel);
            }
        }
        None
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn find_subslice_sse2(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        let nlen = needle.len();
        if nlen > haystack.len() {
            return None;
        }
        let last_off = nlen - 1;
        let v_first = _mm_set1_epi8(needle[0] as i8);
        let v_last = _mm_set1_epi8(needle[last_off] as i8);
        let ptr = haystack.as_ptr();
        let limit = haystack.len() - nlen + 1;
        let mut i = 0usize;
        while i + 16 <= limit {
            let b_first = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let b_last = unsafe { _mm_loadu_si128(ptr.add(i + last_off).cast::<__m128i>()) };
            let eq = _mm_and_si128(
                _mm_cmpeq_epi8(b_first, v_first),
                _mm_cmpeq_epi8(b_last, v_last),
            );
            let mut mask = _mm_movemask_epi8(eq) as u32;
            while mask != 0 {
                let bit = mask.trailing_zeros() as usize;
                let pos = i + bit;
                if nlen <= 2 || haystack[pos + 1..pos + last_off] == needle[1..last_off] {
                    return Some(pos);
                }
                mask &= mask - 1;
            }
            i += 16;
        }
        while i < limit {
            if haystack[i] == needle[0]
                && haystack[i + last_off] == needle[last_off]
                && haystack[i..i + nlen] == *needle
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn find_subslice_ci_avx2(
        haystack: &[u8],
        needle_lower: &[u8],
    ) -> Option<usize> {
        let nlen = needle_lower.len();
        let last_off = nlen - 1;
        let v_fmask = _mm256_set1_epi8(if needle_lower[0].is_ascii_lowercase() {
            0x20
        } else {
            0
        });
        let v_lmask = _mm256_set1_epi8(if needle_lower[last_off].is_ascii_lowercase() {
            0x20
        } else {
            0
        });
        let v_first = _mm256_set1_epi8(needle_lower[0] as i8);
        let v_last = _mm256_set1_epi8(needle_lower[last_off] as i8);
        let ptr = haystack.as_ptr();
        let limit = haystack.len() - nlen + 1;
        let mut i = 0usize;
        while i + 32 <= limit {
            let b_first = _mm256_or_si256(
                unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) },
                v_fmask,
            );
            let b_last = _mm256_or_si256(
                unsafe { _mm256_loadu_si256(ptr.add(i + last_off).cast::<__m256i>()) },
                v_lmask,
            );
            let eq = _mm256_and_si256(
                _mm256_cmpeq_epi8(b_first, v_first),
                _mm256_cmpeq_epi8(b_last, v_last),
            );
            let mut mask = _mm256_movemask_epi8(eq) as u32;
            while mask != 0 {
                let pos = i + mask.trailing_zeros() as usize;
                if haystack[pos..pos + nlen].eq_ignore_ascii_case(needle_lower) {
                    return Some(pos);
                }
                mask &= mask - 1;
            }
            i += 32;
        }
        if i < limit {
            if let Some(rel) = unsafe { find_subslice_ci_sse2(&haystack[i..], needle_lower) } {
                return Some(i + rel);
            }
        }
        None
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn find_subslice_ci_sse2(
        haystack: &[u8],
        needle_lower: &[u8],
    ) -> Option<usize> {
        let nlen = needle_lower.len();
        if nlen > haystack.len() {
            return None;
        }
        let last_off = nlen - 1;
        let v_fmask = _mm_set1_epi8(if needle_lower[0].is_ascii_lowercase() {
            0x20
        } else {
            0
        });
        let v_lmask = _mm_set1_epi8(if needle_lower[last_off].is_ascii_lowercase() {
            0x20
        } else {
            0
        });
        let v_first = _mm_set1_epi8(needle_lower[0] as i8);
        let v_last = _mm_set1_epi8(needle_lower[last_off] as i8);
        let ptr = haystack.as_ptr();
        let limit = haystack.len() - nlen + 1;
        let mut i = 0usize;
        while i + 16 <= limit {
            let b_first = _mm_or_si128(
                unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) },
                v_fmask,
            );
            let b_last = _mm_or_si128(
                unsafe { _mm_loadu_si128(ptr.add(i + last_off).cast::<__m128i>()) },
                v_lmask,
            );
            let eq = _mm_and_si128(
                _mm_cmpeq_epi8(b_first, v_first),
                _mm_cmpeq_epi8(b_last, v_last),
            );
            let mut mask = _mm_movemask_epi8(eq) as u32;
            while mask != 0 {
                let pos = i + mask.trailing_zeros() as usize;
                if haystack[pos..pos + nlen].eq_ignore_ascii_case(needle_lower) {
                    return Some(pos);
                }
                mask &= mask - 1;
            }
            i += 16;
        }
        if i < limit {
            if let Some(rel) = super::find_subslice_ci_scalar(&haystack[i..], needle_lower) {
                return Some(i + rel);
            }
        }
        None
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn merge_hist_sum_sq_avx2(
        c0: &[u16; 256],
        c1: &[u16; 256],
        c2: &[u16; 256],
        c3: &[u16; 256],
    ) -> ([u16; 256], u32) {
        let mut out = [0u16; 256];
        let mut acc = _mm256_setzero_si256();
        let zero = _mm256_setzero_si256();
        let p0 = c0.as_ptr().cast::<__m256i>();
        let p1 = c1.as_ptr().cast::<__m256i>();
        let p2 = c2.as_ptr().cast::<__m256i>();
        let p3 = c3.as_ptr().cast::<__m256i>();
        let po = out.as_mut_ptr().cast::<__m256i>();
        for i in 0..16 {
            unsafe {
                let s01 =
                    _mm256_add_epi16(_mm256_loadu_si256(p0.add(i)), _mm256_loadu_si256(p1.add(i)));
                let s23 =
                    _mm256_add_epi16(_mm256_loadu_si256(p2.add(i)), _mm256_loadu_si256(p3.add(i)));
                let v = _mm256_add_epi16(s01, s23);
                _mm256_storeu_si256(po.add(i), v);
                let lo = _mm256_unpacklo_epi16(v, zero);
                let hi = _mm256_unpackhi_epi16(v, zero);
                acc = _mm256_add_epi32(
                    acc,
                    _mm256_add_epi32(_mm256_mullo_epi32(lo, lo), _mm256_mullo_epi32(hi, hi)),
                );
            }
        }
        let mut lanes = [0u32; 8];
        unsafe { _mm256_storeu_si256(lanes.as_mut_ptr().cast::<__m256i>(), acc) };
        let sum_sq = lanes.iter().copied().fold(0u32, u32::wrapping_add);
        (out, sum_sq)
    }

    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn merge_hist_sum_sq_sse2(
        c0: &[u16; 256],
        c1: &[u16; 256],
        c2: &[u16; 256],
        c3: &[u16; 256],
    ) -> ([u16; 256], u32) {
        let mut out = [0u16; 256];
        let p0 = c0.as_ptr().cast::<__m128i>();
        let p1 = c1.as_ptr().cast::<__m128i>();
        let p2 = c2.as_ptr().cast::<__m128i>();
        let p3 = c3.as_ptr().cast::<__m128i>();
        let po = out.as_mut_ptr().cast::<__m128i>();
        for i in 0..32 {
            unsafe {
                let s01 = _mm_add_epi16(_mm_loadu_si128(p0.add(i)), _mm_loadu_si128(p1.add(i)));
                let s23 = _mm_add_epi16(_mm_loadu_si128(p2.add(i)), _mm_loadu_si128(p3.add(i)));
                _mm_storeu_si128(po.add(i), _mm_add_epi16(s01, s23));
            }
        }
        let mut sum_sq = 0u32;
        for &v in &out {
            let vu = u32::from(v);
            sum_sq = sum_sq.wrapping_add(vu * vu);
        }
        (out, sum_sq)
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn hex_encode_avx2(src: &[u8], dst: &mut [u8], upper: bool) {
        let lut_bytes: &[u8; 16] = if upper {
            b"0123456789ABCDEF"
        } else {
            b"0123456789abcdef"
        };
        let lut128 = unsafe { _mm_loadu_si128(lut_bytes.as_ptr().cast::<__m128i>()) };
        let lut = _mm256_broadcastsi128_si256(lut128);
        let mask_0f = _mm_set1_epi8(0x0f);
        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut i = 0usize;
        while i + 16 <= src.len() {
            unsafe {
                let v = _mm_loadu_si128(sptr.add(i).cast::<__m128i>());
                let hi = _mm_and_si128(_mm_srli_epi16(v, 4), mask_0f);
                let lo = _mm_and_si128(v, mask_0f);
                let inter_lo = _mm_unpacklo_epi8(hi, lo);
                let inter_hi = _mm_unpackhi_epi8(hi, lo);
                let packed = _mm256_set_m128i(inter_hi, inter_lo);
                let encoded = _mm256_shuffle_epi8(lut, packed);
                _mm256_storeu_si256(dptr.add(i * 2).cast::<__m256i>(), encoded);
            }
            i += 16;
        }
        if i < src.len() {
            super::hex_encode_scalar(&src[i..], &mut dst[i * 2..], upper);
        }
    }

    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn hex_encode_ssse3(src: &[u8], dst: &mut [u8], upper: bool) {
        let lut_bytes: &[u8; 16] = if upper {
            b"0123456789ABCDEF"
        } else {
            b"0123456789abcdef"
        };
        let lut = unsafe { _mm_loadu_si128(lut_bytes.as_ptr().cast::<__m128i>()) };
        let mask_0f = _mm_set1_epi8(0x0f);
        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut i = 0usize;
        while i + 16 <= src.len() {
            unsafe {
                let v = _mm_loadu_si128(sptr.add(i).cast::<__m128i>());
                let hi = _mm_and_si128(_mm_srli_epi16(v, 4), mask_0f);
                let lo = _mm_and_si128(v, mask_0f);
                let enc_lo = _mm_shuffle_epi8(lut, _mm_unpacklo_epi8(hi, lo));
                let enc_hi = _mm_shuffle_epi8(lut, _mm_unpackhi_epi8(hi, lo));
                _mm_storeu_si128(dptr.add(i * 2).cast::<__m128i>(), enc_lo);
                _mm_storeu_si128(dptr.add(i * 2 + 16).cast::<__m128i>(), enc_hi);
            }
            i += 16;
        }
        while i + 8 <= src.len() {
            unsafe {
                let v = _mm_loadl_epi64(sptr.add(i).cast::<__m128i>());
                let hi = _mm_and_si128(_mm_srli_epi16(v, 4), mask_0f);
                let lo = _mm_and_si128(v, mask_0f);
                let enc = _mm_shuffle_epi8(lut, _mm_unpacklo_epi8(hi, lo));
                _mm_storeu_si128(dptr.add(i * 2).cast::<__m128i>(), enc);
            }
            i += 8;
        }
        if i < src.len() {
            super::hex_encode_scalar(&src[i..], &mut dst[i * 2..], upper);
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn base64_encode_avx2(src: &[u8], dst: &mut [u8]) -> usize {
        let shuf128 = _mm_setr_epi8(1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10);
        let shuf = _mm256_broadcastsi128_si256(shuf128);
        let mask_0 = _mm256_set1_epi32(0x0fc0_fc00);
        let mul_0 = _mm256_set1_epi32(0x0400_0040);
        let mask_1 = _mm256_set1_epi32(0x003f_03f0);
        let mul_1 = _mm256_set1_epi32(0x0100_0010);
        let v51 = _mm256_set1_epi8(51);
        let v26 = _mm256_set1_epi8(26);
        let v13 = _mm256_set1_epi8(13);
        let lut128 = _mm_setr_epi8(
            71, -4, -4, -4, -4, -4, -4, -4, -4, -4, -4, -19, -16, 65, 0, 0,
        );
        let lut = _mm256_broadcastsi128_si256(lut128);

        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut i = 0usize;
        let mut o = 0usize;
        while i + 28 <= src.len() {
            unsafe {
                let lo = _mm_loadu_si128(sptr.add(i).cast::<__m128i>());
                let hi = _mm_loadu_si128(sptr.add(i + 12).cast::<__m128i>());
                let v = _mm256_shuffle_epi8(_mm256_set_m128i(hi, lo), shuf);
                let t0 = _mm256_and_si256(v, mask_0);
                let t1 = _mm256_mulhi_epu16(t0, mul_0);
                let t2 = _mm256_and_si256(v, mask_1);
                let t3 = _mm256_mullo_epi16(t2, mul_1);
                let indices = _mm256_or_si256(t1, t3);

                let sub = _mm256_subs_epu8(indices, v51);
                let less = _mm256_cmpgt_epi8(v26, indices);
                let key = _mm256_or_si256(sub, _mm256_and_si256(less, v13));
                let offsets = _mm256_shuffle_epi8(lut, key);
                let out = _mm256_add_epi8(indices, offsets);
                _mm256_storeu_si256(dptr.add(o).cast::<__m256i>(), out);
            }
            i += 24;
            o += 32;
        }
        o + super::base64_encode_scalar(&src[i..], &mut dst[o..])
    }

    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn base64_encode_ssse3(src: &[u8], dst: &mut [u8]) -> usize {
        let shuf = _mm_setr_epi8(1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10);
        let mask_0 = _mm_set1_epi32(0x0fc0_fc00);
        let mul_0 = _mm_set1_epi32(0x0400_0040);
        let mask_1 = _mm_set1_epi32(0x003f_03f0);
        let mul_1 = _mm_set1_epi32(0x0100_0010);
        let v51 = _mm_set1_epi8(51);
        let v26 = _mm_set1_epi8(26);
        let v13 = _mm_set1_epi8(13);
        let lut = _mm_setr_epi8(
            71, -4, -4, -4, -4, -4, -4, -4, -4, -4, -4, -19, -16, 65, 0, 0,
        );

        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut i = 0usize;
        let mut o = 0usize;
        while i + 16 <= src.len() {
            unsafe {
                let v = _mm_shuffle_epi8(_mm_loadu_si128(sptr.add(i).cast::<__m128i>()), shuf);
                let t0 = _mm_and_si128(v, mask_0);
                let t1 = _mm_mulhi_epu16(t0, mul_0);
                let t2 = _mm_and_si128(v, mask_1);
                let t3 = _mm_mullo_epi16(t2, mul_1);
                let indices = _mm_or_si128(t1, t3);

                let sub = _mm_subs_epu8(indices, v51);
                let less = _mm_cmpgt_epi8(v26, indices);
                let key = _mm_or_si128(sub, _mm_and_si128(less, v13));
                let offsets = _mm_shuffle_epi8(lut, key);
                let out = _mm_add_epi8(indices, offsets);
                _mm_storeu_si128(dptr.add(o).cast::<__m128i>(), out);
            }
            i += 12;
            o += 16;
        }
        o + super::base64_encode_scalar(&src[i..], &mut dst[o..])
    }

    // SAFETY: Caller verified `avx2` via `cpu_caps()`.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn has_http_invalid_avx2(bytes: &[u8], forbid_upper: bool) -> bool {
        let v_cr = _mm256_set1_epi8(b'\r' as i8);
        let v_lf = _mm256_set1_epi8(b'\n' as i8);
        let v_nul = _mm256_setzero_si256();
        let v_a = _mm256_set1_epi8(b'A' as i8);
        let v_flip = _mm256_set1_epi8(-128i8);
        let v_26_signed = _mm256_set1_epi8((26u8.wrapping_sub(128)) as i8);
        let ptr = bytes.as_ptr();
        let mut i = 0usize;
        while i + 32 <= bytes.len() {
            // SAFETY: Loop guard `i + 32 <= bytes.len()` keeps 32-byte unaligned load in-bounds.
            let v = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let mut bad = _mm256_or_si256(
                _mm256_cmpeq_epi8(v, v_cr),
                _mm256_or_si256(_mm256_cmpeq_epi8(v, v_lf), _mm256_cmpeq_epi8(v, v_nul)),
            );
            if forbid_upper {
                let sub_a = _mm256_sub_epi8(v, v_a);
                let is_upper = _mm256_cmpgt_epi8(v_26_signed, _mm256_sub_epi8(sub_a, v_flip));
                bad = _mm256_or_si256(bad, is_upper);
            }
            if _mm256_movemask_epi8(bad) != 0 {
                return true;
            }
            i += 32;
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { has_http_invalid_sse2(&bytes[i..], forbid_upper) }
    }

    // SAFETY: `sse2` is baseline on `x86_64`.
    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn has_http_invalid_sse2(bytes: &[u8], forbid_upper: bool) -> bool {
        let v_cr = _mm_set1_epi8(b'\r' as i8);
        let v_lf = _mm_set1_epi8(b'\n' as i8);
        let v_nul = _mm_setzero_si128();
        let v_a = _mm_set1_epi8(b'A' as i8);
        let v_flip = _mm_set1_epi8(-128i8);
        let v_26_signed = _mm_set1_epi8((26u8.wrapping_sub(128)) as i8);
        let ptr = bytes.as_ptr();
        let mut i = 0usize;
        while i + 16 <= bytes.len() {
            // SAFETY: Loop guard `i + 16 <= bytes.len()` keeps 16-byte unaligned load in-bounds.
            let v = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let mut bad = _mm_or_si128(
                _mm_cmpeq_epi8(v, v_cr),
                _mm_or_si128(_mm_cmpeq_epi8(v, v_lf), _mm_cmpeq_epi8(v, v_nul)),
            );
            if forbid_upper {
                let sub_a = _mm_sub_epi8(v, v_a);
                let is_upper = _mm_cmpgt_epi8(v_26_signed, _mm_sub_epi8(sub_a, v_flip));
                bad = _mm_or_si128(bad, is_upper);
            }
            if _mm_movemask_epi8(bad) != 0 {
                return true;
            }
            i += 16;
        }
        super::has_http_invalid_bytes_scalar(&bytes[i..], forbid_upper)
    }

    // SAFETY: Caller verified `avx2` via `cpu_caps()` and output buffer capacity.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn base64_decode_avx2(src: &[u8], dst: &mut [u8]) -> (usize, usize) {
        let lut_lo = _mm256_broadcastsi128_si256(_mm_setr_epi8(
            0x15, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x13, 0x1a, 0x1b, 0x1b,
            0x1b, 0x1a,
        ));
        let lut_hi = _mm256_broadcastsi128_si256(_mm_setr_epi8(
            0x10, 0x10, 0x01, 0x02, 0x04, 0x08, 0x04, 0x08, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
            0x10, 0x10,
        ));
        let lut_roll = _mm256_broadcastsi128_si256(_mm_setr_epi8(
            0, 16, 19, 4, -65, -65, -71, -71, 0, 0, 0, 0, 0, 0, 0, 0,
        ));
        let pack_shuf = _mm256_broadcastsi128_si256(_mm_setr_epi8(
            2, 1, 0, 6, 5, 4, 10, 9, 8, 14, 13, 12, -1, -1, -1, -1,
        ));
        let mask_0f = _mm256_set1_epi8(0x0f);
        let v_slash = _mm256_set1_epi8(b'/' as i8);
        let mul_64 = _mm256_set1_epi32(0x0140_0140);
        let mul_4096 = _mm256_set1_epi32(0x0001_1000);

        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut si = 0usize;
        let mut di = 0usize;
        while si + 32 <= src.len() && di + 28 <= dst.len() {
            // SAFETY: Loop guard `si + 32 <= src.len()` and `di + 28 <= dst.len()` keeps 32B load and both 16B stores in-bounds.
            unsafe {
                let v = _mm256_loadu_si256(sptr.add(si).cast::<__m256i>());
                let hi_nib = _mm256_and_si256(_mm256_srli_epi32(v, 4), mask_0f);
                let lo_nib = _mm256_and_si256(v, mask_0f);
                let err = _mm256_and_si256(
                    _mm256_shuffle_epi8(lut_lo, lo_nib),
                    _mm256_shuffle_epi8(lut_hi, hi_nib),
                );
                if _mm256_testz_si256(err, err) == 0 {
                    break;
                }
                let eq_2f = _mm256_cmpeq_epi8(v, v_slash);
                let roll = _mm256_shuffle_epi8(lut_roll, _mm256_add_epi8(hi_nib, eq_2f));
                let idx = _mm256_add_epi8(v, roll);
                let merged = _mm256_maddubs_epi16(idx, mul_64);
                let packed = _mm256_madd_epi16(merged, mul_4096);
                let out = _mm256_shuffle_epi8(packed, pack_shuf);
                let lo128 = _mm256_castsi256_si128(out);
                let hi128 = _mm256_extracti128_si256(out, 1);
                _mm_storeu_si128(dptr.add(di).cast::<__m128i>(), lo128);
                _mm_storeu_si128(dptr.add(di + 12).cast::<__m128i>(), hi128);
            }
            si += 32;
            di += 24;
        }
        // SAFETY: `avx2` implies `ssse3`; remaining slices preserve decoded output capacity.
        let (ts, td) = unsafe { base64_decode_ssse3(&src[si..], &mut dst[di..]) };
        (si + ts, di + td)
    }

    // SAFETY: Caller verified `ssse3` via `cpu_caps()` and output buffer capacity.
    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn base64_decode_ssse3(src: &[u8], dst: &mut [u8]) -> (usize, usize) {
        let lut_lo = _mm_setr_epi8(
            0x15, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x13, 0x1a, 0x1b, 0x1b,
            0x1b, 0x1a,
        );
        let lut_hi = _mm_setr_epi8(
            0x10, 0x10, 0x01, 0x02, 0x04, 0x08, 0x04, 0x08, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
            0x10, 0x10,
        );
        let lut_roll = _mm_setr_epi8(0, 16, 19, 4, -65, -65, -71, -71, 0, 0, 0, 0, 0, 0, 0, 0);
        let pack_shuf = _mm_setr_epi8(2, 1, 0, 6, 5, 4, 10, 9, 8, 14, 13, 12, -1, -1, -1, -1);
        let mask_0f = _mm_set1_epi8(0x0f);
        let v_slash = _mm_set1_epi8(b'/' as i8);
        let mul_64 = _mm_set1_epi32(0x0140_0140);
        let mul_4096 = _mm_set1_epi32(0x0001_1000);
        let zero = _mm_setzero_si128();

        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut si = 0usize;
        let mut di = 0usize;
        while si + 16 <= src.len() && di + 16 <= dst.len() {
            // SAFETY: Loop guard `si + 16 <= src.len()` and `di + 16 <= dst.len()` keeps 16B load and store in-bounds.
            unsafe {
                let v = _mm_loadu_si128(sptr.add(si).cast::<__m128i>());
                let hi_nib = _mm_and_si128(_mm_srli_epi32(v, 4), mask_0f);
                let lo_nib = _mm_and_si128(v, mask_0f);
                let err = _mm_and_si128(
                    _mm_shuffle_epi8(lut_lo, lo_nib),
                    _mm_shuffle_epi8(lut_hi, hi_nib),
                );
                if _mm_movemask_epi8(_mm_cmpeq_epi8(err, zero)) != 0xffff {
                    break;
                }
                let eq_2f = _mm_cmpeq_epi8(v, v_slash);
                let roll = _mm_shuffle_epi8(lut_roll, _mm_add_epi8(hi_nib, eq_2f));
                let idx = _mm_add_epi8(v, roll);
                let merged = _mm_maddubs_epi16(idx, mul_64);
                let packed = _mm_madd_epi16(merged, mul_4096);
                let out = _mm_shuffle_epi8(packed, pack_shuf);
                _mm_storeu_si128(dptr.add(di).cast::<__m128i>(), out);
            }
            si += 16;
            di += 12;
        }
        let (ts, td) = super::base64_decode_clean_prefix_scalar(&src[si..], &mut dst[di..]);
        (si + ts, di + td)
    }

    // SAFETY: Caller verified `cpu_caps().avx2` and `src.len() == dst.len()`.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn ascii_lower_into_avx2(src: &[u8], dst: &mut [u8]) {
        let lo = _mm256_set1_epi8(64);
        let hi = _mm256_set1_epi8(91);
        let bit = _mm256_set1_epi8(0x20);
        let sp = src.as_ptr();
        let dp = dst.as_mut_ptr();
        let len = src.len();
        let mut i = 0usize;
        while i + 32 <= len {
            // SAFETY: `src.len() == dst.len() == len` and `i + 32 <= len` guarantees valid 32B I/O.
            unsafe {
                let v = _mm256_loadu_si256(sp.add(i).cast::<__m256i>());
                let is_upper = _mm256_and_si256(_mm256_cmpgt_epi8(v, lo), _mm256_cmpgt_epi8(hi, v));
                let lowered = _mm256_or_si256(v, _mm256_and_si256(is_upper, bit));
                _mm256_storeu_si256(dp.add(i).cast::<__m256i>(), lowered);
            }
            i += 32;
        }
        // SAFETY: `sse2` is baseline on `x86_64` and tail slices have identical lengths.
        unsafe { ascii_lower_into_sse2(&src[i..], &mut dst[i..]) };
    }

    // SAFETY: `sse2` is baseline on `x86_64`; caller verified `src.len() == dst.len()`.
    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn ascii_lower_into_sse2(src: &[u8], dst: &mut [u8]) {
        let lo = _mm_set1_epi8(64);
        let hi = _mm_set1_epi8(91);
        let bit = _mm_set1_epi8(0x20);
        let sp = src.as_ptr();
        let dp = dst.as_mut_ptr();
        let len = src.len();
        let mut i = 0usize;
        while i + 16 <= len {
            // SAFETY: `src.len() == dst.len() == len` and `i + 16 <= len` guarantees valid 16B I/O.
            unsafe {
                let v = _mm_loadu_si128(sp.add(i).cast::<__m128i>());
                let is_upper = _mm_and_si128(_mm_cmpgt_epi8(v, lo), _mm_cmpgt_epi8(hi, v));
                let lowered = _mm_or_si128(v, _mm_and_si128(is_upper, bit));
                _mm_storeu_si128(dp.add(i).cast::<__m128i>(), lowered);
            }
            i += 16;
        }
        for (&b, out) in src[i..].iter().zip(dst[i..].iter_mut()) {
            let is_upper = u8::from(b.wrapping_sub(b'A') < 26);
            *out = b | (is_upper << 5);
        }
    }

    // SAFETY: Caller verified `cpu_caps().avx2 && cpu_caps().popcnt`.
    #[target_feature(enable = "avx2,popcnt")]
    pub(super) unsafe fn count_byte_avx2_popcnt(bytes: &[u8], needle: u8) -> usize {
        let v_needle = _mm256_set1_epi8(needle as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = 0usize;
        let mut total = 0usize;
        while i + 32 <= len {
            // SAFETY: Loop invariant `i + 32 <= len` guarantees 32 readable bytes at `ptr.add(i)`.
            let chunk = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, v_needle)) as u32;
            total += mask.count_ones() as usize;
            i += 32;
        }
        // SAFETY: Caller verified `popcnt` and `sse2` is baseline on `x86_64`.
        total + unsafe { count_byte_sse2_popcnt(&bytes[i..], needle) }
    }

    // SAFETY: Caller verified `cpu_caps().avx2`.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn count_byte_avx2(bytes: &[u8], needle: u8) -> usize {
        let v_needle = _mm256_set1_epi8(needle as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = 0usize;
        let mut total = 0usize;
        while i + 32 <= len {
            // SAFETY: Loop invariant `i + 32 <= len` guarantees 32 readable bytes at `ptr.add(i)`.
            let chunk = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, v_needle)) as u32;
            total += mask.count_ones() as usize;
            i += 32;
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        total + unsafe { count_byte_sse2(&bytes[i..], needle) }
    }

    // SAFETY: Caller verified `cpu_caps().popcnt`; `sse2` is baseline.
    #[target_feature(enable = "sse2,popcnt")]
    pub(super) unsafe fn count_byte_sse2_popcnt(bytes: &[u8], needle: u8) -> usize {
        let v_needle = _mm_set1_epi8(needle as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = 0usize;
        let mut total = 0usize;
        while i + 16 <= len {
            // SAFETY: Loop invariant `i + 16 <= len` guarantees 16 readable bytes at `ptr.add(i)`.
            let chunk = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let mask = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, v_needle)) as u32;
            total += mask.count_ones() as usize;
            i += 16;
        }
        total + super::count_byte_scalar(&bytes[i..], needle)
    }

    // SAFETY: `sse2` is baseline on `x86_64`.
    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn count_byte_sse2(bytes: &[u8], needle: u8) -> usize {
        let v_needle = _mm_set1_epi8(needle as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = 0usize;
        let mut total = 0usize;
        while i + 16 <= len {
            // SAFETY: Loop invariant `i + 16 <= len` guarantees 16 readable bytes at `ptr.add(i)`.
            let chunk = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let mask = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, v_needle)) as u32;
            total += mask.count_ones() as usize;
            i += 16;
        }
        total + super::count_byte_scalar(&bytes[i..], needle)
    }

    // SAFETY: Caller verified `cpu_caps().avx2`.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn is_printable_ascii_avx2(bytes: &[u8]) -> bool {
        let lo = _mm256_set1_epi8(0x1F);
        let hi = _mm256_set1_epi8(0x7F);
        let tab = _mm256_set1_epi8(b'\t' as i8);
        let lf = _mm256_set1_epi8(b'\n' as i8);
        let cr = _mm256_set1_epi8(b'\r' as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = 0usize;
        while i + 32 <= len {
            // SAFETY: Loop invariant `i + 32 <= len` guarantees 32 readable bytes at `ptr.add(i)`.
            let v = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let printable = _mm256_and_si256(_mm256_cmpgt_epi8(v, lo), _mm256_cmpgt_epi8(hi, v));
            let ws = _mm256_or_si256(
                _mm256_cmpeq_epi8(v, tab),
                _mm256_or_si256(_mm256_cmpeq_epi8(v, lf), _mm256_cmpeq_epi8(v, cr)),
            );
            let ok = _mm256_or_si256(printable, ws);
            if _mm256_movemask_epi8(ok) as u32 != u32::MAX {
                return false;
            }
            i += 32;
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { is_printable_ascii_sse2(&bytes[i..]) }
    }

    // SAFETY: `sse2` is baseline on `x86_64`.
    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn is_printable_ascii_sse2(bytes: &[u8]) -> bool {
        let lo = _mm_set1_epi8(0x1F);
        let hi = _mm_set1_epi8(0x7F);
        let tab = _mm_set1_epi8(b'\t' as i8);
        let lf = _mm_set1_epi8(b'\n' as i8);
        let cr = _mm_set1_epi8(b'\r' as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = 0usize;
        while i + 16 <= len {
            // SAFETY: Loop invariant `i + 16 <= len` guarantees 16 readable bytes at `ptr.add(i)`.
            let v = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let printable = _mm_and_si128(_mm_cmpgt_epi8(v, lo), _mm_cmpgt_epi8(hi, v));
            let ws = _mm_or_si128(
                _mm_cmpeq_epi8(v, tab),
                _mm_or_si128(_mm_cmpeq_epi8(v, lf), _mm_cmpeq_epi8(v, cr)),
            );
            let ok = _mm_or_si128(printable, ws);
            if _mm_movemask_epi8(ok) != 0xFFFF {
                return false;
            }
            i += 16;
        }
        super::is_printable_ascii_scalar(&bytes[i..])
    }

    // SAFETY: Caller verified `cpu_caps().avx2`.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn scan_codec_candidate_avx2(bytes: &[u8], start: usize) -> usize {
        // SAFETY: `CODEC_LO_LUT` is a 16-byte static array.
        let lo_lut_128 = unsafe { _mm_loadu_si128(super::CODEC_LO_LUT.as_ptr().cast::<__m128i>()) };
        // SAFETY: `CODEC_HI_LUT` is a 16-byte static array.
        let hi_lut_128 = unsafe { _mm_loadu_si128(super::CODEC_HI_LUT.as_ptr().cast::<__m128i>()) };
        let lo_lut = _mm256_broadcastsi128_si256(lo_lut_128);
        let hi_lut = _mm256_broadcastsi128_si256(hi_lut_128);
        let mask_0f = _mm256_set1_epi8(0x0F);
        let mask_b64 = _mm256_set1_epi8(0x1F);
        let mask_esc = _mm256_set1_epi8(0x60);
        let zero = _mm256_setzero_si256();

        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        let mut carry = 0usize;

        while i + 32 <= len {
            // SAFETY: Loop invariant `i + 32 <= len` guarantees 32 readable bytes at `ptr.add(i)`.
            let v = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let lo = _mm256_and_si256(v, mask_0f);
            let hi = _mm256_and_si256(_mm256_srli_epi16(v, 4), mask_0f);
            let cls = _mm256_and_si256(
                _mm256_shuffle_epi8(lo_lut, lo),
                _mm256_shuffle_epi8(hi_lut, hi),
            );
            let b64_mask =
                !(_mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(cls, mask_b64), zero))
                    as u32);
            let esc_mask =
                !(_mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(cls, mask_esc), zero))
                    as u32);

            let lead = (!b64_mask).trailing_zeros() as usize;
            if carry > 0 && carry + lead >= super::B64_MIN_RUN {
                return i - carry;
            }

            let r2 = b64_mask & (b64_mask >> 1);
            let r4 = r2 & (r2 >> 2);
            let r8 = r4 & (r4 >> 4);
            let r14 = r8 & (r4 >> 8) & (r2 >> 12);

            if (r14 | esc_mask) != 0 {
                if let Some(hit) = super::resolve_codec_hit(bytes, start, i, esc_mask, r14) {
                    return hit;
                }
            }

            carry = (!b64_mask).leading_zeros() as usize;
            i += 32;
        }
        super::scan_codec_candidate_scalar(bytes, i - carry)
    }

    // SAFETY: Caller verified `cpu_caps().ssse3`.
    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn scan_codec_candidate_ssse3(bytes: &[u8], start: usize) -> usize {
        // SAFETY: `CODEC_LO_LUT` is a 16-byte static array.
        let lo_lut = unsafe { _mm_loadu_si128(super::CODEC_LO_LUT.as_ptr().cast::<__m128i>()) };
        // SAFETY: `CODEC_HI_LUT` is a 16-byte static array.
        let hi_lut = unsafe { _mm_loadu_si128(super::CODEC_HI_LUT.as_ptr().cast::<__m128i>()) };
        let mask_0f = _mm_set1_epi8(0x0F);
        let mask_b64 = _mm_set1_epi8(0x1F);
        let mask_esc = _mm_set1_epi8(0x60);
        let zero = _mm_setzero_si128();

        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        let mut carry = 0usize;

        while i + 16 <= len {
            // SAFETY: Loop invariant `i + 16 <= len` guarantees 16 readable bytes at `ptr.add(i)`.
            let v = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let lo = _mm_and_si128(v, mask_0f);
            let hi = _mm_and_si128(_mm_srli_epi16(v, 4), mask_0f);
            let cls = _mm_and_si128(_mm_shuffle_epi8(lo_lut, lo), _mm_shuffle_epi8(hi_lut, hi));
            let b64_mask =
                !(_mm_movemask_epi8(_mm_cmpeq_epi8(_mm_and_si128(cls, mask_b64), zero)) as u16);
            let esc_mask =
                !(_mm_movemask_epi8(_mm_cmpeq_epi8(_mm_and_si128(cls, mask_esc), zero)) as u16);

            let lead = (!b64_mask).trailing_zeros() as usize;
            if carry > 0 && carry + lead >= super::B64_MIN_RUN {
                return i - carry;
            }

            let r2 = b64_mask & (b64_mask >> 1);
            let r4 = r2 & (r2 >> 2);
            let r8 = r4 & (r4 >> 4);
            let r14 = r8 & (r4 >> 8) & (r2 >> 12);

            if (r14 | esc_mask) != 0 {
                if let Some(hit) =
                    super::resolve_codec_hit(bytes, start, i, u32::from(esc_mask), u32::from(r14))
                {
                    return hit;
                }
            }

            carry = (!b64_mask).leading_zeros() as usize;
            i += 16;
        }
        super::scan_codec_candidate_scalar(bytes, i - carry)
    }

    // SAFETY: Caller verified `cpu_caps().avx2`.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn decode_utf16_ascii_avx2(
        bytes: &[u8],
        little_endian: bool,
        out: &mut Vec<u8>,
    ) -> usize {
        let bad_mask = if little_endian {
            _mm256_set1_epi16(0xFF80u16 as i16)
        } else {
            _mm256_set1_epi16(0x80FFu16 as i16)
        };
        let zero = _mm256_setzero_si256();
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = 0usize;
        let mut tmp = [0u8; 16];

        while i + 32 <= len {
            // SAFETY: Loop invariant `i + 32 <= len` guarantees 32 readable bytes at `ptr.add(i)`.
            let v = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let bad = _mm256_and_si256(v, bad_mask);
            if _mm256_movemask_epi8(_mm256_cmpeq_epi8(bad, zero)) as u32 != u32::MAX {
                break;
            }
            let norm = if little_endian {
                v
            } else {
                _mm256_srli_epi16(v, 8)
            };
            let packed = _mm256_packus_epi16(norm, zero);
            let merged = _mm256_permute4x64_epi64::<0b11_01_10_00>(packed);
            // SAFETY: `tmp` is a 16-byte stack array, matching `_mm_storeu_si128` width.
            unsafe {
                _mm_storeu_si128(
                    tmp.as_mut_ptr().cast::<__m128i>(),
                    _mm256_castsi256_si128(merged),
                );
            }
            out.extend_from_slice(&tmp);
            i += 32;
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        i + unsafe { decode_utf16_ascii_sse2(&bytes[i..], little_endian, out) }
    }

    // SAFETY: `sse2` is baseline on `x86_64`.
    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn decode_utf16_ascii_sse2(
        bytes: &[u8],
        little_endian: bool,
        out: &mut Vec<u8>,
    ) -> usize {
        let bad_mask = if little_endian {
            _mm_set1_epi16(0xFF80u16 as i16)
        } else {
            _mm_set1_epi16(0x80FFu16 as i16)
        };
        let zero = _mm_setzero_si128();
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = 0usize;
        let mut tmp = [0u8; 16];

        while i + 16 <= len {
            // SAFETY: Loop invariant `i + 16 <= len` guarantees 16 readable bytes at `ptr.add(i)`.
            let v = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let bad = _mm_and_si128(v, bad_mask);
            if _mm_movemask_epi8(_mm_cmpeq_epi8(bad, zero)) != 0xFFFF {
                break;
            }
            let norm = if little_endian {
                v
            } else {
                _mm_srli_epi16(v, 8)
            };
            let packed = _mm_packus_epi16(norm, zero);
            // SAFETY: `tmp` is a 16-byte stack array, matching `_mm_storeu_si128` width.
            unsafe { _mm_storeu_si128(tmp.as_mut_ptr().cast::<__m128i>(), packed) };
            out.extend_from_slice(&tmp[..8]);
            i += 16;
        }
        i + super::decode_utf16_ascii_prefix_scalar(&bytes[i..], little_endian, out)
    }
}

// ============================================================================
// aarch64 NEON kernels
// ============================================================================

#[cfg(target_arch = "aarch64")]
mod arm_impl {
    use core::arch::aarch64::*;

    #[inline(always)]
    unsafe fn first_nonzero_lane_neon(cmp: uint8x16_t) -> usize {
        let narrow = vshrn_n_u16::<4>(vreinterpretq_u16_u8(cmp));
        let mask = vget_lane_u64::<0>(vreinterpret_u64_u8(narrow));
        (mask.trailing_zeros() >> 2) as usize
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn scan_byte_neon(bytes: &[u8], needle: u8, start: usize) -> usize {
        let v_needle = vdupq_n_u8(needle);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 64 <= len {
            let c0 = vceqq_u8(unsafe { vld1q_u8(ptr.add(i)) }, v_needle);
            let c1 = vceqq_u8(unsafe { vld1q_u8(ptr.add(i + 16)) }, v_needle);
            let c2 = vceqq_u8(unsafe { vld1q_u8(ptr.add(i + 32)) }, v_needle);
            let c3 = vceqq_u8(unsafe { vld1q_u8(ptr.add(i + 48)) }, v_needle);
            let any = vorrq_u8(vorrq_u8(c0, c1), vorrq_u8(c2, c3));
            if vmaxvq_u8(any) != 0 {
                if vmaxvq_u8(c0) != 0 {
                    return i + unsafe { first_nonzero_lane_neon(c0) };
                }
                if vmaxvq_u8(c1) != 0 {
                    return i + 16 + unsafe { first_nonzero_lane_neon(c1) };
                }
                if vmaxvq_u8(c2) != 0 {
                    return i + 32 + unsafe { first_nonzero_lane_neon(c2) };
                }
                return i + 48 + unsafe { first_nonzero_lane_neon(c3) };
            }
            i += 64;
        }
        while i + 16 <= len {
            let chunk = unsafe { vld1q_u8(ptr.add(i)) };
            let cmp = vceqq_u8(chunk, v_needle);
            if vmaxvq_u8(cmp) != 0 {
                return i + unsafe { first_nonzero_lane_neon(cmp) };
            }
            i += 16;
        }
        while i < len {
            if bytes[i] == needle {
                return i;
            }
            i += 1;
        }
        len
    }

    // SAFETY: `neon` is baseline on `aarch64`; `end >= 16` checked per step.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn rscan_byte_neon(bytes: &[u8], needle: u8) -> Option<usize> {
        let v_needle = vdupq_n_u8(needle);
        let ptr = bytes.as_ptr();
        let mut end = bytes.len();
        while end >= 16 {
            end -= 16;
            // SAFETY: `end + 16 <= bytes.len()` guarantees 16 readable bytes at `ptr.add(end)`.
            let chunk = unsafe { vld1q_u8(ptr.add(end)) };
            let cmp = vceqq_u8(chunk, v_needle);
            let narrow = vshrn_n_u16::<4>(vreinterpretq_u16_u8(cmp));
            let mask = vget_lane_u64::<0>(vreinterpret_u64_u8(narrow));
            if mask != 0 {
                return Some(end + (15 - (mask.leading_zeros() >> 2) as usize));
            }
        }
        super::rscan_byte_scalar(&bytes[..end], needle)
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn scan_any2_neon(bytes: &[u8], a: u8, b: u8, start: usize) -> usize {
        let va = vdupq_n_u8(a);
        let vb = vdupq_n_u8(b);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 64 <= len {
            let v0 = unsafe { vld1q_u8(ptr.add(i)) };
            let v1 = unsafe { vld1q_u8(ptr.add(i + 16)) };
            let v2 = unsafe { vld1q_u8(ptr.add(i + 32)) };
            let v3 = unsafe { vld1q_u8(ptr.add(i + 48)) };
            let c0 = vorrq_u8(vceqq_u8(v0, va), vceqq_u8(v0, vb));
            let c1 = vorrq_u8(vceqq_u8(v1, va), vceqq_u8(v1, vb));
            let c2 = vorrq_u8(vceqq_u8(v2, va), vceqq_u8(v2, vb));
            let c3 = vorrq_u8(vceqq_u8(v3, va), vceqq_u8(v3, vb));
            if vmaxvq_u8(vorrq_u8(vorrq_u8(c0, c1), vorrq_u8(c2, c3))) != 0 {
                if vmaxvq_u8(c0) != 0 {
                    return i + unsafe { first_nonzero_lane_neon(c0) };
                }
                if vmaxvq_u8(c1) != 0 {
                    return i + 16 + unsafe { first_nonzero_lane_neon(c1) };
                }
                if vmaxvq_u8(c2) != 0 {
                    return i + 32 + unsafe { first_nonzero_lane_neon(c2) };
                }
                return i + 48 + unsafe { first_nonzero_lane_neon(c3) };
            }
            i += 64;
        }
        while i + 16 <= len {
            let chunk = unsafe { vld1q_u8(ptr.add(i)) };
            let cmp = vorrq_u8(vceqq_u8(chunk, va), vceqq_u8(chunk, vb));
            if vmaxvq_u8(cmp) != 0 {
                return i + unsafe { first_nonzero_lane_neon(cmp) };
            }
            i += 16;
        }
        super::scan_any2_scalar(bytes, a, b, i)
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn scan_any3_neon(bytes: &[u8], a: u8, b: u8, c: u8, start: usize) -> usize {
        let va = vdupq_n_u8(a);
        let vb = vdupq_n_u8(b);
        let vc = vdupq_n_u8(c);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 32 <= len {
            let v0 = unsafe { vld1q_u8(ptr.add(i)) };
            let v1 = unsafe { vld1q_u8(ptr.add(i + 16)) };
            let c0 = vorrq_u8(
                vorrq_u8(vceqq_u8(v0, va), vceqq_u8(v0, vb)),
                vceqq_u8(v0, vc),
            );
            let c1 = vorrq_u8(
                vorrq_u8(vceqq_u8(v1, va), vceqq_u8(v1, vb)),
                vceqq_u8(v1, vc),
            );
            if vmaxvq_u8(vorrq_u8(c0, c1)) != 0 {
                if vmaxvq_u8(c0) != 0 {
                    return i + unsafe { first_nonzero_lane_neon(c0) };
                }
                return i + 16 + unsafe { first_nonzero_lane_neon(c1) };
            }
            i += 32;
        }
        while i + 16 <= len {
            let chunk = unsafe { vld1q_u8(ptr.add(i)) };
            let cmp = vorrq_u8(
                vorrq_u8(vceqq_u8(chunk, va), vceqq_u8(chunk, vb)),
                vceqq_u8(chunk, vc),
            );
            if vmaxvq_u8(cmp) != 0 {
                return i + unsafe { first_nonzero_lane_neon(cmp) };
            }
            i += 16;
        }
        super::scan_any3_scalar(bytes, a, b, c, i)
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn scan_any4_neon(
        bytes: &[u8],
        a: u8,
        b: u8,
        c: u8,
        d: u8,
        start: usize,
    ) -> usize {
        let va = vdupq_n_u8(a);
        let vb = vdupq_n_u8(b);
        let vc = vdupq_n_u8(c);
        let vd = vdupq_n_u8(d);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 16 <= len {
            let chunk = unsafe { vld1q_u8(ptr.add(i)) };
            let cmp_ab = vorrq_u8(vceqq_u8(chunk, va), vceqq_u8(chunk, vb));
            let cmp_cd = vorrq_u8(vceqq_u8(chunk, vc), vceqq_u8(chunk, vd));
            let cmp = vorrq_u8(cmp_ab, cmp_cd);
            if vmaxvq_u8(cmp) != 0 {
                return i + unsafe { first_nonzero_lane_neon(cmp) };
            }
            i += 16;
        }
        super::scan_any4_scalar(bytes, a, b, c, d, i)
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn scan_nibble_lut_neon(
        bytes: &[u8],
        lo_lut: &[u8; 16],
        hi_lut: &[u8; 16],
        start: usize,
    ) -> usize {
        let v_lo_tbl = unsafe { vld1q_u8(lo_lut.as_ptr()) };
        let v_hi_tbl = unsafe { vld1q_u8(hi_lut.as_ptr()) };
        let v_0f = vdupq_n_u8(0x0F);
        let v_zero = vdupq_n_u8(0);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 16 <= len {
            let chunk = unsafe { vld1q_u8(ptr.add(i)) };
            let lo = vandq_u8(chunk, v_0f);
            let hi = vshrq_n_u8::<4>(chunk);
            let bits = vandq_u8(vqtbl1q_u8(v_lo_tbl, lo), vqtbl1q_u8(v_hi_tbl, hi));
            if vmaxvq_u8(bits) != 0 {
                return i + unsafe { first_nonzero_lane_neon(vcgtq_u8(bits, v_zero)) };
            }
            i += 16;
        }
        super::scan_nibble_lut_scalar(bytes, lo_lut, hi_lut, i)
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn scan_non_ascii_or_byte_neon(
        bytes: &[u8],
        needle: u8,
        start: usize,
    ) -> usize {
        let v_needle = vdupq_n_u8(needle);
        let v_80 = vdupq_n_u8(0x80);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 16 <= len {
            let chunk = unsafe { vld1q_u8(ptr.add(i)) };
            let cmp = vorrq_u8(vcgeq_u8(chunk, v_80), vceqq_u8(chunk, v_needle));
            if vmaxvq_u8(cmp) != 0 {
                return i + unsafe { first_nonzero_lane_neon(cmp) };
            }
            i += 16;
        }
        while i < len {
            let b = bytes[i];
            if b >= 0x80 || b == needle {
                return i;
            }
            i += 1;
        }
        len
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn find_non_ascii_neon(bytes: &[u8], start: usize) -> usize {
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 64 <= len {
            let v0 = unsafe { vld1q_u8(ptr.add(i)) };
            let v1 = unsafe { vld1q_u8(ptr.add(i + 16)) };
            let v2 = unsafe { vld1q_u8(ptr.add(i + 32)) };
            let v3 = unsafe { vld1q_u8(ptr.add(i + 48)) };
            let any = vorrq_u8(vorrq_u8(v0, v1), vorrq_u8(v2, v3));
            if vmaxvq_u8(any) >= 0x80 {
                if vmaxvq_u8(v0) >= 0x80 {
                    return i + unsafe {
                        first_nonzero_lane_neon(vcltzq_s8(vreinterpretq_s8_u8(v0)))
                    };
                }
                if vmaxvq_u8(v1) >= 0x80 {
                    return i
                        + 16
                        + unsafe { first_nonzero_lane_neon(vcltzq_s8(vreinterpretq_s8_u8(v1))) };
                }
                if vmaxvq_u8(v2) >= 0x80 {
                    return i
                        + 32
                        + unsafe { first_nonzero_lane_neon(vcltzq_s8(vreinterpretq_s8_u8(v2))) };
                }
                return i
                    + 48
                    + unsafe { first_nonzero_lane_neon(vcltzq_s8(vreinterpretq_s8_u8(v3))) };
            }
            i += 64;
        }
        while i + 16 <= len {
            let v = unsafe { vld1q_u8(ptr.add(i)) };
            if vmaxvq_u8(v) >= 0x80 {
                return i + unsafe { first_nonzero_lane_neon(vcltzq_s8(vreinterpretq_s8_u8(v))) };
            }
            i += 16;
        }
        super::find_non_ascii_swar(bytes, i)
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn scan_clean_ascii_text_neon(bytes: &[u8], start: usize) -> usize {
        let v_sp_s8 = vdupq_n_s8(b' ' as i8);
        let v_sp = vdupq_n_u8(b' ');
        let v_lt = vdupq_n_u8(b'<');
        let v_amp = vdupq_n_u8(b'&');
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        let mut prev_sp_vec = vdupq_n_u8(0);

        while i + 16 <= len {
            let v = unsafe { vld1q_u8(ptr.add(i)) };
            let bad = vorrq_u8(
                vcgtq_s8(v_sp_s8, vreinterpretq_s8_u8(v)),
                vorrq_u8(vceqq_u8(v, v_lt), vceqq_u8(v, v_amp)),
            );
            let sp = vceqq_u8(v, v_sp);
            let sp_prev = vextq_u8::<15>(prev_sp_vec, sp);
            let stop = vorrq_u8(bad, vandq_u8(sp, sp_prev));
            if vmaxvq_u8(stop) != 0 {
                let end = i + unsafe { first_nonzero_lane_neon(stop) };
                return if end > start && bytes[end - 1] == b' ' {
                    end - 1
                } else {
                    end
                };
            }
            prev_sp_vec = sp;
            i += 16;
        }
        let mut prev_space = i > start && bytes[i - 1] == b' ';
        while i < len {
            let b = bytes[i];
            if !(0x20..0x80).contains(&b) || b == b'<' || b == b'&' {
                break;
            }
            if b == b' ' {
                if prev_space {
                    return i - 1;
                }
                prev_space = true;
            } else {
                prev_space = false;
            }
            i += 1;
        }
        if i > start && bytes[i - 1] == b' ' {
            i - 1
        } else {
            i
        }
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn classify_text_ctrl_neon(bytes: &[u8]) -> (bool, usize) {
        let zero = vdupq_n_u8(0);
        let hi3 = vdupq_n_u8(0xE0);
        let one = vdupq_n_u8(1);
        let v_tab = vdupq_n_u8(b'\t');
        let v_lf = vdupq_n_u8(b'\n');
        let v_ff = vdupq_n_u8(0x0C);
        let v_cr = vdupq_n_u8(b'\r');
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = 0usize;
        let mut ctrl = 0usize;

        while i + 16 <= len {
            let v = unsafe { vld1q_u8(ptr.add(i)) };
            let is_ctrl = vceqq_u8(vandq_u8(v, hi3), zero);
            if vmaxvq_u8(is_ctrl) != 0 {
                if vmaxvq_u8(vceqq_u8(v, zero)) != 0 {
                    return (true, 0);
                }
                let ws = vorrq_u8(
                    vorrq_u8(vceqq_u8(v, v_tab), vceqq_u8(v, v_lf)),
                    vorrq_u8(vceqq_u8(v, v_ff), vceqq_u8(v, v_cr)),
                );
                let bad = vbicq_u8(is_ctrl, ws);
                ctrl += vaddvq_u8(vandq_u8(bad, one)) as usize;
            }
            i += 16;
        }
        let (has_nul, tail_ctrl) = super::classify_text_control_bytes_scalar(&bytes[i..]);
        if has_nul {
            (true, 0)
        } else {
            (false, ctrl + tail_ctrl)
        }
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn count_utf8_chars_neon(bytes: &[u8]) -> usize {
        let v_thresh = vdupq_n_s8(-65);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = 0usize;
        let mut total = 0usize;
        while i + 16 <= len {
            let mut acc = vdupq_n_u8(0);
            let mut batch = 0usize;
            while batch < 255 && i + 16 <= len {
                let chunk = unsafe { vld1q_u8(ptr.add(i)) };
                let is_start = vcgtq_s8(vreinterpretq_s8_u8(chunk), v_thresh);
                acc = vsubq_u8(acc, is_start);
                i += 16;
                batch += 1;
            }
            total += vaddlvq_u8(acc) as usize;
        }
        while i < len {
            total += usize::from((bytes[i] as i8) >= -64);
            i += 1;
        }
        total
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn ascii_lower_neon(buf: &mut [u8]) {
        let v_a = vdupq_n_u8(b'A');
        let v_z = vdupq_n_u8(b'Z');
        let v_bit = vdupq_n_u8(0x20);
        let ptr = buf.as_mut_ptr();
        let len = buf.len();
        let mut i = 0usize;
        while i + 16 <= len {
            unsafe {
                let v = vld1q_u8(ptr.add(i));
                let is_upper = vandq_u8(vcgeq_u8(v, v_a), vcleq_u8(v, v_z));
                let lowered = vorrq_u8(v, vandq_u8(is_upper, v_bit));
                vst1q_u8(ptr.add(i), lowered);
            }
            i += 16;
        }
        buf[i..].make_ascii_lowercase();
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn find_subslice_neon(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        let nlen = needle.len();
        let last_off = nlen - 1;
        let v_first = vdupq_n_u8(needle[0]);
        let v_last = vdupq_n_u8(needle[last_off]);
        let ptr = haystack.as_ptr();
        let limit = haystack.len() - nlen + 1;
        let mut i = 0usize;
        while i + 16 <= limit {
            let b_first = unsafe { vld1q_u8(ptr.add(i)) };
            let b_last = unsafe { vld1q_u8(ptr.add(i + last_off)) };
            let cmp = vandq_u8(vceqq_u8(b_first, v_first), vceqq_u8(b_last, v_last));
            if vmaxvq_u8(cmp) != 0 {
                let narrow = vshrn_n_u16::<4>(vreinterpretq_u16_u8(cmp));
                let mut mask = vget_lane_u64::<0>(vreinterpret_u64_u8(narrow));
                while mask != 0 {
                    let bit = (mask.trailing_zeros() >> 2) as usize;
                    let pos = i + bit;
                    if nlen <= 2 || haystack[pos + 1..pos + last_off] == needle[1..last_off] {
                        return Some(pos);
                    }
                    mask &= !(0xFu64 << (bit * 4));
                }
            }
            i += 16;
        }
        while i < limit {
            if haystack[i] == needle[0]
                && haystack[i + last_off] == needle[last_off]
                && haystack[i..i + nlen] == *needle
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn find_subslice_ci_neon(
        haystack: &[u8],
        needle_lower: &[u8],
    ) -> Option<usize> {
        let nlen = needle_lower.len();
        let last_off = nlen - 1;
        let v_fmask = vdupq_n_u8(if needle_lower[0].is_ascii_lowercase() {
            0x20
        } else {
            0
        });
        let v_lmask = vdupq_n_u8(if needle_lower[last_off].is_ascii_lowercase() {
            0x20
        } else {
            0
        });
        let v_first = vdupq_n_u8(needle_lower[0]);
        let v_last = vdupq_n_u8(needle_lower[last_off]);
        let ptr = haystack.as_ptr();
        let limit = haystack.len() - nlen + 1;
        let mut i = 0usize;
        while i + 16 <= limit {
            let b_first = vorrq_u8(unsafe { vld1q_u8(ptr.add(i)) }, v_fmask);
            let b_last = vorrq_u8(unsafe { vld1q_u8(ptr.add(i + last_off)) }, v_lmask);
            let cmp = vandq_u8(vceqq_u8(b_first, v_first), vceqq_u8(b_last, v_last));
            if vmaxvq_u8(cmp) != 0 {
                let narrow = vshrn_n_u16::<4>(vreinterpretq_u16_u8(cmp));
                let mut mask = vget_lane_u64::<0>(vreinterpret_u64_u8(narrow));
                while mask != 0 {
                    let bit = (mask.trailing_zeros() >> 2) as usize;
                    let pos = i + bit;
                    if haystack[pos..pos + nlen].eq_ignore_ascii_case(needle_lower) {
                        return Some(pos);
                    }
                    mask &= !(0xFu64 << (bit * 4));
                }
            }
            i += 16;
        }
        if i < limit {
            if let Some(rel) = super::find_subslice_ci_scalar(&haystack[i..], needle_lower) {
                return Some(i + rel);
            }
        }
        None
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn merge_hist_sum_sq_neon(
        c0: &[u16; 256],
        c1: &[u16; 256],
        c2: &[u16; 256],
        c3: &[u16; 256],
    ) -> ([u16; 256], u32) {
        let mut out = [0u16; 256];
        let mut acc = vdupq_n_u32(0);
        let p0 = c0.as_ptr();
        let p1 = c1.as_ptr();
        let p2 = c2.as_ptr();
        let p3 = c3.as_ptr();
        let po = out.as_mut_ptr();
        let mut i = 0usize;
        while i < 256 {
            unsafe {
                let s01 = vaddq_u16(vld1q_u16(p0.add(i)), vld1q_u16(p1.add(i)));
                let s23 = vaddq_u16(vld1q_u16(p2.add(i)), vld1q_u16(p3.add(i)));
                let v = vaddq_u16(s01, s23);
                vst1q_u16(po.add(i), v);
                let lo = vget_low_u16(v);
                let hi = vget_high_u16(v);
                acc = vmlal_u16(acc, lo, lo);
                acc = vmlal_u16(acc, hi, hi);
            }
            i += 8;
        }
        (out, vaddvq_u32(acc))
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn hex_encode_neon(src: &[u8], dst: &mut [u8], upper: bool) {
        let lut_bytes: &[u8; 16] = if upper {
            b"0123456789ABCDEF"
        } else {
            b"0123456789abcdef"
        };
        let lut = unsafe { vld1q_u8(lut_bytes.as_ptr()) };
        let mask_0f = vdupq_n_u8(0x0f);
        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut i = 0usize;
        while i + 16 <= src.len() {
            unsafe {
                let v = vld1q_u8(sptr.add(i));
                let hi = vqtbl1q_u8(lut, vshrq_n_u8::<4>(v));
                let lo = vqtbl1q_u8(lut, vandq_u8(v, mask_0f));
                vst2q_u8(dptr.add(i * 2), uint8x16x2_t(hi, lo));
            }
            i += 16;
        }
        if i < src.len() {
            super::hex_encode_scalar(&src[i..], &mut dst[i * 2..], upper);
        }
    }

    #[target_feature(enable = "neon")]
    pub(super) unsafe fn base64_encode_neon(src: &[u8], dst: &mut [u8]) -> usize {
        const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let tbl = unsafe {
            uint8x16x4_t(
                vld1q_u8(B64.as_ptr()),
                vld1q_u8(B64.as_ptr().add(16)),
                vld1q_u8(B64.as_ptr().add(32)),
                vld1q_u8(B64.as_ptr().add(48)),
            )
        };
        let mask_3f = vdupq_n_u8(0x3f);
        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut i = 0usize;
        let mut o = 0usize;
        while i + 48 <= src.len() {
            unsafe {
                let v = vld3q_u8(sptr.add(i));
                let idx0 = vshrq_n_u8::<2>(v.0);
                let idx1 = vandq_u8(
                    vorrq_u8(vshlq_n_u8::<4>(v.0), vshrq_n_u8::<4>(v.1)),
                    mask_3f,
                );
                let idx2 = vandq_u8(
                    vorrq_u8(vshlq_n_u8::<2>(v.1), vshrq_n_u8::<6>(v.2)),
                    mask_3f,
                );
                let idx3 = vandq_u8(v.2, mask_3f);
                let out = uint8x16x4_t(
                    vqtbl4q_u8(tbl, idx0),
                    vqtbl4q_u8(tbl, idx1),
                    vqtbl4q_u8(tbl, idx2),
                    vqtbl4q_u8(tbl, idx3),
                );
                vst4q_u8(dptr.add(o), out);
            }
            i += 48;
            o += 64;
        }
        o + super::base64_encode_scalar(&src[i..], &mut dst[o..])
    }

    // SAFETY: `neon` is baseline on `aarch64`.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn has_http_invalid_neon(bytes: &[u8], forbid_upper: bool) -> bool {
        let v_cr = vdupq_n_u8(b'\r');
        let v_lf = vdupq_n_u8(b'\n');
        let v_nul = vdupq_n_u8(0);
        let v_a = vdupq_n_u8(b'A');
        let v_z = vdupq_n_u8(b'Z');
        let ptr = bytes.as_ptr();
        let mut i = 0usize;
        while i + 16 <= bytes.len() {
            // SAFETY: Loop guard `i + 16 <= bytes.len()` keeps 16-byte load in-bounds.
            let v = unsafe { vld1q_u8(ptr.add(i)) };
            let mut bad = vorrq_u8(
                vceqq_u8(v, v_cr),
                vorrq_u8(vceqq_u8(v, v_lf), vceqq_u8(v, v_nul)),
            );
            if forbid_upper {
                let is_upper = vandq_u8(vcgeq_u8(v, v_a), vcleq_u8(v, v_z));
                bad = vorrq_u8(bad, is_upper);
            }
            if vmaxvq_u8(bad) != 0 {
                return true;
            }
            i += 16;
        }
        super::has_http_invalid_bytes_scalar(&bytes[i..], forbid_upper)
    }

    // SAFETY: `neon` is baseline on `aarch64`; caller asserted output capacity.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn base64_decode_neon(src: &[u8], dst: &mut [u8]) -> (usize, usize) {
        let lut_lo_arr: [u8; 16] = [
            0x15, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x13, 0x1a, 0x1b, 0x1b,
            0x1b, 0x1a,
        ];
        let lut_hi_arr: [u8; 16] = [
            0x10, 0x10, 0x01, 0x02, 0x04, 0x08, 0x04, 0x08, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
            0x10, 0x10,
        ];
        let lut_roll_arr: [u8; 16] = [
            0,
            16,
            19,
            4,
            (-65i8) as u8,
            (-65i8) as u8,
            (-71i8) as u8,
            (-71i8) as u8,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        // SAFETY: `lut_lo_arr` is a fixed 16-byte array matching `vld1q_u8`.
        let lut_lo = unsafe { vld1q_u8(lut_lo_arr.as_ptr()) };
        // SAFETY: `lut_hi_arr` is a fixed 16-byte array matching `vld1q_u8`.
        let lut_hi = unsafe { vld1q_u8(lut_hi_arr.as_ptr()) };
        // SAFETY: `lut_roll_arr` is a fixed 16-byte array matching `vld1q_u8`.
        let lut_roll = unsafe { vld1q_u8(lut_roll_arr.as_ptr()) };
        let mask_0f = vdupq_n_u8(0x0f);
        let v_slash = vdupq_n_u8(b'/');

        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut si = 0usize;
        let mut di = 0usize;
        while si + 64 <= src.len() {
            // SAFETY: `si + 64 <= src.len()` keeps 64B `vld4q_u8` in-bounds; caller asserted `dst.len() >= (src.len() / 4) * 3` covering 48B `vst3q_u8`.
            unsafe {
                let lanes = vld4q_u8(sptr.add(si));
                let mut err = vdupq_n_u8(0);
                let mut idx = [vdupq_n_u8(0); 4];
                let raw = [lanes.0, lanes.1, lanes.2, lanes.3];
                for k in 0..4 {
                    let v = raw[k];
                    let hi_nib = vshrq_n_u8::<4>(v);
                    let lo_nib = vandq_u8(v, mask_0f);
                    let e = vandq_u8(vqtbl1q_u8(lut_lo, lo_nib), vqtbl1q_u8(lut_hi, hi_nib));
                    err = vorrq_u8(err, e);
                    let eq_2f = vceqq_u8(v, v_slash);
                    let roll = vqtbl1q_u8(lut_roll, vaddq_u8(hi_nib, eq_2f));
                    idx[k] = vaddq_u8(v, roll);
                }
                if vmaxvq_u8(err) != 0 {
                    break;
                }
                let b0 = vorrq_u8(vshlq_n_u8::<2>(idx[0]), vshrq_n_u8::<4>(idx[1]));
                let b1 = vorrq_u8(vshlq_n_u8::<4>(idx[1]), vshrq_n_u8::<2>(idx[2]));
                let b2 = vorrq_u8(vshlq_n_u8::<6>(idx[2]), idx[3]);
                vst3q_u8(dptr.add(di), uint8x16x3_t(b0, b1, b2));
            }
            si += 64;
            di += 48;
        }
        let (ts, td) = super::base64_decode_clean_prefix_scalar(&src[si..], &mut dst[di..]);
        (si + ts, di + td)
    }

    // SAFETY: `neon` is baseline on `aarch64`; caller verified `src.len() == dst.len()`.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn ascii_lower_into_neon(src: &[u8], dst: &mut [u8]) {
        let v_a = vdupq_n_u8(b'A');
        let v_z = vdupq_n_u8(b'Z');
        let v_bit = vdupq_n_u8(0x20);
        let sp = src.as_ptr();
        let dp = dst.as_mut_ptr();
        let len = src.len();
        let mut i = 0usize;
        while i + 16 <= len {
            // SAFETY: `src.len() == dst.len() == len` and `i + 16 <= len` guarantees valid 16B I/O.
            unsafe {
                let v = vld1q_u8(sp.add(i));
                let is_upper = vandq_u8(vcgeq_u8(v, v_a), vcleq_u8(v, v_z));
                let lowered = vorrq_u8(v, vandq_u8(is_upper, v_bit));
                vst1q_u8(dp.add(i), lowered);
            }
            i += 16;
        }
        for (&b, out) in src[i..].iter().zip(dst[i..].iter_mut()) {
            let is_upper = u8::from(b.wrapping_sub(b'A') < 26);
            *out = b | (is_upper << 5);
        }
    }

    // SAFETY: `neon` is baseline on `aarch64`.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn count_byte_neon(bytes: &[u8], needle: u8) -> usize {
        let v_needle = vdupq_n_u8(needle);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = 0usize;
        let mut total = 0usize;
        while i + 16 <= len {
            let mut acc = vdupq_n_u8(0);
            let batch_end = (i + 255 * 16).min(len - (len - i) % 16);
            while i < batch_end {
                // SAFETY: `batch_end <= len` and `i + 16 <= batch_end` guarantees 16 readable bytes.
                let chunk = unsafe { vld1q_u8(ptr.add(i)) };
                acc = vsubq_u8(acc, vceqq_u8(chunk, v_needle));
                i += 16;
            }
            total += usize::from(vaddlvq_u8(acc));
        }
        total + super::count_byte_scalar(&bytes[i..], needle)
    }

    // SAFETY: `neon` is baseline on `aarch64`.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn is_printable_ascii_neon(bytes: &[u8]) -> bool {
        let v_lo = vdupq_n_u8(0x20);
        let v_hi = vdupq_n_u8(0x7E);
        let v_tab = vdupq_n_u8(b'\t');
        let v_lf = vdupq_n_u8(b'\n');
        let v_cr = vdupq_n_u8(b'\r');
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = 0usize;
        while i + 16 <= len {
            // SAFETY: Loop invariant `i + 16 <= len` guarantees 16 readable bytes at `ptr.add(i)`.
            let v = unsafe { vld1q_u8(ptr.add(i)) };
            let printable = vandq_u8(vcgeq_u8(v, v_lo), vcleq_u8(v, v_hi));
            let ws = vorrq_u8(
                vceqq_u8(v, v_tab),
                vorrq_u8(vceqq_u8(v, v_lf), vceqq_u8(v, v_cr)),
            );
            if vminvq_u8(vorrq_u8(printable, ws)) == 0 {
                return false;
            }
            i += 16;
        }
        super::is_printable_ascii_scalar(&bytes[i..])
    }

    // SAFETY: `neon` is baseline on `aarch64`.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn scan_codec_candidate_neon(bytes: &[u8], start: usize) -> usize {
        const BIT_WEIGHTS: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];
        // SAFETY: `CODEC_LO_LUT` is a 16-byte static array.
        let lo_lut = unsafe { vld1q_u8(super::CODEC_LO_LUT.as_ptr()) };
        // SAFETY: `CODEC_HI_LUT` is a 16-byte static array.
        let hi_lut = unsafe { vld1q_u8(super::CODEC_HI_LUT.as_ptr()) };
        // SAFETY: `BIT_WEIGHTS` is a 16-byte static array.
        let weights = unsafe { vld1q_u8(BIT_WEIGHTS.as_ptr()) };
        let mask_0f = vdupq_n_u8(0x0F);
        let mask_b64 = vdupq_n_u8(0x1F);
        let mask_esc = vdupq_n_u8(0x60);
        let zero = vdupq_n_u8(0);

        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        let mut carry = 0usize;

        while i + 16 <= len {
            // SAFETY: Loop invariant `i + 16 <= len` guarantees 16 readable bytes at `ptr.add(i)`.
            let v = unsafe { vld1q_u8(ptr.add(i)) };
            let lo = vandq_u8(v, mask_0f);
            let hi = vshrq_n_u8::<4>(v);
            let cls = vandq_u8(vqtbl1q_u8(lo_lut, lo), vqtbl1q_u8(hi_lut, hi));

            let b64_nz = vmvnq_u8(vceqq_u8(vandq_u8(cls, mask_b64), zero));
            let esc_nz = vmvnq_u8(vceqq_u8(vandq_u8(cls, mask_esc), zero));

            let b64_w = vandq_u8(b64_nz, weights);
            let b64_mask = u16::from(vaddv_u8(vget_low_u8(b64_w)))
                | (u16::from(vaddv_u8(vget_high_u8(b64_w))) << 8);
            let esc_w = vandq_u8(esc_nz, weights);
            let esc_mask = u16::from(vaddv_u8(vget_low_u8(esc_w)))
                | (u16::from(vaddv_u8(vget_high_u8(esc_w))) << 8);

            let lead = (!b64_mask).trailing_zeros() as usize;
            if carry > 0 && carry + lead >= super::B64_MIN_RUN {
                return i - carry;
            }

            let r2 = b64_mask & (b64_mask >> 1);
            let r4 = r2 & (r2 >> 2);
            let r8 = r4 & (r4 >> 4);
            let r14 = r8 & (r4 >> 8) & (r2 >> 12);

            if (r14 | esc_mask) != 0 {
                if let Some(hit) =
                    super::resolve_codec_hit(bytes, start, i, u32::from(esc_mask), u32::from(r14))
                {
                    return hit;
                }
            }

            carry = (!b64_mask).leading_zeros() as usize;
            i += 16;
        }
        super::scan_codec_candidate_scalar(bytes, i - carry)
    }

    // SAFETY: `neon` is baseline on `aarch64`.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn decode_utf16_ascii_neon(
        bytes: &[u8],
        little_endian: bool,
        out: &mut Vec<u8>,
    ) -> usize {
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = 0usize;
        let mut tmp = [0u8; 16];
        while i + 32 <= len {
            // SAFETY: Loop invariant `i + 32 <= len` guarantees 32 readable bytes at `ptr.add(i)`.
            let pair = unsafe { vld2q_u8(ptr.add(i)) };
            let (lo, hi) = if little_endian {
                (pair.0, pair.1)
            } else {
                (pair.1, pair.0)
            };
            if vmaxvq_u8(hi) != 0 || vmaxvq_u8(lo) >= 0x80 {
                break;
            }
            // SAFETY: `tmp` is a 16-byte stack array, matching `vst1q_u8` width.
            unsafe { vst1q_u8(tmp.as_mut_ptr(), lo) };
            out.extend_from_slice(&tmp);
            i += 32;
        }
        i + super::decode_utf16_ascii_prefix_scalar(&bytes[i..], little_endian, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_scanners_match_scalar_across_alignments() {
        let mut buf = vec![b'x'; 311];
        for &pos in &[
            0usize, 1, 7, 15, 16, 31, 32, 63, 64, 127, 128, 129, 255, 310,
        ] {
            buf.fill(b'x');
            buf[pos] = b'<';
            for start in [0usize, 1, pos.saturating_sub(1), pos] {
                if start > pos {
                    continue;
                }
                assert_eq!(scan_next_lt(&buf, start), pos);
                assert_eq!(scan_byte_swar(&buf, b'<', start), pos);
                assert_eq!(scan_any2(&buf, b'"', b'<', start), pos);
                assert_eq!(scan_any2_swar(&buf, b'"', b'<', start), pos);
                assert_eq!(scan_any3(&buf, b'"', b'&', b'<', start), pos);
                assert_eq!(scan_any3_swar(&buf, b'"', b'&', b'<', start), pos);
                assert_eq!(scan_any4(&buf, b'"', b'&', b'>', b'<', start), pos);
                assert_eq!(scan_any4_swar(&buf, b'"', b'&', b'>', b'<', start), pos);
                assert_eq!(scan_html_escape5(&buf, start), pos);
                assert_eq!(scan_non_ascii_or_byte(&buf, b'<', start), pos);
                assert_eq!(scan_non_ascii_or_byte_swar(&buf, b'<', start), pos);
            }
            assert_eq!(scan_next_lt(&buf, pos + 1), buf.len());
            assert_eq!(scan_any2(&buf, b'"', b'<', pos + 1), buf.len());
            assert_eq!(scan_any3(&buf, b'"', b'&', b'<', pos + 1), buf.len());
            assert_eq!(scan_any4(&buf, b'"', b'&', b'>', b'<', pos + 1), buf.len());
            assert_eq!(rscan_byte(&buf, b'<'), Some(pos));
            assert_eq!(rscan_byte_scalar(&buf, b'<'), Some(pos));
            assert_eq!(rscan_byte(&buf[..pos], b'<'), None);
        }
        assert_eq!(rscan_byte(b"", b'<'), None);
        // Verify rightmost match when multiple occurrences span SIMD lanes.
        buf.fill(b'x');
        buf[5] = b'"';
        buf[63] = b'"';
        buf[211] = b'"';
        assert_eq!(rscan_byte(&buf, b'"'), Some(211));
        assert_eq!(rscan_byte(&buf[..211], b'"'), Some(63));
        assert_eq!(rscan_byte(&buf[..63], b'"'), Some(5));
    }

    #[test]
    fn find_non_ascii_and_utf8_count_match_swar() {
        let mut buf = vec![b'a'; 300];
        assert!(is_all_ascii(&buf));
        assert_eq!(find_non_ascii(&buf, 0), buf.len());
        for &pos in &[0usize, 1, 7, 15, 16, 31, 32, 63, 64, 127, 128, 199, 299] {
            buf.fill(b'a');
            buf[pos] = 0xE9;
            assert!(!is_all_ascii(&buf));
            for start in [0usize, 1, pos.saturating_sub(1), pos] {
                if start > pos {
                    continue;
                }
                assert_eq!(
                    find_non_ascii(&buf, start),
                    find_non_ascii_swar(&buf, start)
                );
                assert_eq!(find_non_ascii(&buf, start), pos);
            }
        }
        let sample = "Hello 🌍 Café naïve résumé 日本語 1234567890!".repeat(7);
        assert_eq!(count_utf8_chars(sample.as_bytes()), sample.chars().count());
        assert_eq!(
            count_utf8_chars_swar(sample.as_bytes()),
            sample.chars().count()
        );
    }

    #[test]
    fn scan_clean_ascii_text_matches_scalar_edge_cases() {
        let cases: &[&[u8]] = &[
            b"Hello world from clean ASCII text across more than 64 consecutive bytes without any markup!",
            b"Double  space in middle",
            b"Trailing space ",
            b"Thirty-one chars before space!!  next",
            b"Exactly thirty-two chars then a  double space right across the 32B boundary!",
            b"Hit<tag>early",
            b"Entity &amp; here",
            b"Newline\nhere",
            b"Caf\xC3\xA9 UTF-8",
            b" Leading space",
            b"",
        ];
        for &c in cases {
            for start in 0..=c.len().min(40) {
                assert_eq!(
                    scan_clean_ascii_text(c, start),
                    scan_clean_ascii_text_scalar(c, start),
                    "mismatch for case={:?} start={start}",
                    String::from_utf8_lossy(c)
                );
            }
        }
    }

    #[test]
    fn classify_text_control_bytes_matches_scalar() {
        let clean = b"Hello\tWorld\r\nLine2\x0CPage2 ".repeat(20);
        assert_eq!(
            classify_text_control_bytes(&clean),
            classify_text_control_bytes_scalar(&clean)
        );
        assert_eq!(classify_text_control_bytes(&clean), (false, 0));

        let mut with_ctrl = clean.clone();
        with_ctrl[17] = 0x07;
        with_ctrl[64] = 0x1B;
        with_ctrl[201] = 0x01;
        assert_eq!(
            classify_text_control_bytes(&with_ctrl),
            classify_text_control_bytes_scalar(&with_ctrl)
        );
        assert_eq!(classify_text_control_bytes(&with_ctrl), (false, 3));

        let mut with_nul = with_ctrl.clone();
        with_nul[150] = 0x00;
        assert_eq!(classify_text_control_bytes(&with_nul), (true, 0));
    }

    #[test]
    fn ascii_lowercase_preserves_utf8_and_matches_std() {
        let mut simd =
            "HTTP/2 Content-Type: TEXT/HTML; CHARSET=UTF-8 — Café 12345 [ABCDEFGHIJKLMNOPQRSTUVWXYZ]!"
                .as_bytes()
                .to_vec();
        let mut expected = simd.clone();
        ascii_to_lowercase_in_place(&mut simd);
        expected.make_ascii_lowercase();
        assert_eq!(simd, expected);
    }

    #[test]
    fn find_subslice_and_ci_match_scalar() {
        let mut hay = vec![b'a'; 197];
        hay[13] = b'x';
        hay[77..83].copy_from_slice(b"NeEdLe");
        hay[191..197].copy_from_slice(b"tail!!");
        for needle in [
            &b""[..],
            &b"x"[..],
            &b"ne"[..],
            &b"needle"[..],
            &b"tail!!"[..],
            &b"missing"[..],
        ] {
            assert_eq!(
                find_subslice(&hay, needle),
                find_subslice_scalar(&hay, needle),
                "exact mismatch for needle={needle:?}"
            );
            assert_eq!(
                find_subslice_ci(&hay, needle),
                find_subslice_ci_scalar(&hay, needle),
                "ci mismatch for needle={needle:?}"
            );
        }
    }

    #[test]
    fn byte_hist_4way_sum_sq_matches_scalar() {
        let data: Vec<u8> = (0..8192)
            .map(|i| ((i * 31 + (i >> 4)) & 0xff) as u8)
            .collect();
        let (hist, sum_sq) = byte_hist_4way_sum_sq(&data);
        let mut expected = [0u16; 256];
        for &b in &data {
            expected[b as usize] += 1;
        }
        let exp_sq: u32 = expected.iter().map(|&c| u32::from(c) * u32::from(c)).sum();
        assert_eq!(hist, expected);
        assert_eq!(sum_sq, exp_sq);
    }

    #[test]
    fn hex_base64_and_http_helpers_match_scalar() {
        for len in 0..=260 {
            let data: Vec<u8> = (0..len).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
            let mut h_up_simd = vec![0u8; len * 2];
            let mut h_up_sc = vec![0u8; len * 2];
            hex_encode_upper(&data, &mut h_up_simd);
            hex_encode_scalar(&data, &mut h_up_sc, true);
            assert_eq!(h_up_simd, h_up_sc);

            let mut h_lo_simd = vec![0u8; len * 2];
            let mut h_lo_sc = vec![0u8; len * 2];
            hex_encode_lower(&data, &mut h_lo_simd);
            hex_encode_scalar(&data, &mut h_lo_sc, false);
            assert_eq!(h_lo_simd, h_lo_sc);

            let b64_len = len.div_ceil(3) * 4;
            let mut b64_simd = vec![0u8; b64_len];
            let mut b64_sc = vec![0u8; b64_len];
            assert_eq!(
                base64_encode_bytes(&data, &mut b64_simd),
                base64_encode_scalar(&data, &mut b64_sc)
            );
            assert_eq!(b64_simd, b64_sc);
        }

        let req = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody";
        assert_eq!(find_header_split(req), Some((41, 45)));
        assert!(has_http_invalid_bytes(b"foo\r\nbar", false));
        assert!(!has_http_invalid_bytes(b"lowercase-header", true));
        assert!(has_http_invalid_bytes(b"Mixed-Header", true));

        let raw: Vec<u8> = (0..192).map(|i| ((i * 53 + 7) & 0xff) as u8).collect();
        let mut enc = vec![0u8; 256];
        base64_encode_bytes(&raw, &mut enc);
        let mut dec = vec![0u8; 192];
        assert_eq!(base64_decode_clean_prefix(&enc, &mut dec), (256, 192));
        assert_eq!(dec, raw);
    }

    #[test]
    fn dobber_backported_byte_kernels_match_scalar() {
        // 1. ascii_to_lowercase_into
        let raw: Vec<u8> = (0u8..=255)
            .chain(
                b"Hello WORLD_12345! \xC3\xA9 ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                    .iter()
                    .copied(),
            )
            .collect();
        for len in [0, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, raw.len()] {
            let src = &raw[..len];
            let mut dst = vec![0u8; len];
            ascii_to_lowercase_into(src, &mut dst);
            let mut exp = src.to_vec();
            exp.make_ascii_lowercase();
            assert_eq!(dst, exp, "len={len}");
        }

        // 2. count_byte
        let text = b"line1\nline2\n".repeat(47);
        assert_eq!(count_byte(&text, b'\n'), count_byte_scalar(&text, b'\n'));
        assert_eq!(count_byte(&text, b'z'), 0);

        // 3. is_printable_ascii
        let good = b"Hello, world!\t\r\n 0123456789 ~!@#$%^&*()_+-=[]{}|;':\",./<>?".repeat(4);
        assert!(is_printable_ascii(&good));
        for bad_byte in [0u8, 1, 7, 8, 11, 12, 14, 31, 127, 128, 255] {
            for pos in [0, 1, 15, 16, 31, 32, 63, 64, good.len() - 1] {
                let mut mutated = good.clone();
                mutated[pos] = bad_byte;
                assert!(!is_printable_ascii(&mutated), "bad={bad_byte} pos={pos}");
            }
        }

        // 4. scan_codec_candidate
        for b in 0u8..=255 {
            let cls = CODEC_LO_LUT[(b & 0x0F) as usize] & CODEC_HI_LUT[(b >> 4) as usize];
            assert_eq!((cls & 0x1F) != 0, is_b64_char_scalar(b), "b64 {b:#04x}");
            assert_eq!(
                (cls & 0x60) != 0,
                matches!(b, b'%' | b'\\' | b'+'),
                "esc {b:#04x}"
            );
        }
        let cases: Vec<Vec<u8>> = vec![
            b"short words only, no escapes or long tokens here at all!!".repeat(4),
            [vec![b' '; 25], b"0123456789abcd".to_vec(), vec![b' '; 40]].concat(),
            [vec![b' '; 10], b"0123456789abcd".to_vec(), vec![b' '; 40]].concat(),
            [
                vec![b' '; 20],
                b"let x = a + b; fooU+0067 U+0067".to_vec(),
                vec![b' '; 20],
            ]
            .concat(),
            [vec![b' '; 31], br"\u0067".to_vec(), vec![b' '; 32]].concat(),
        ];
        for (idx, buf) in cases.iter().enumerate() {
            for start in 0..buf.len().min(70) {
                assert_eq!(
                    scan_codec_candidate(buf, start),
                    scan_codec_candidate_scalar(buf, start),
                    "case={idx} start={start}"
                );
            }
        }

        // 5. decode_utf16_ascii_prefix
        let msg = "secret=ghp_1234567890abcdefghijklmnopqrstuvwxyz\n";
        for le in [true, false] {
            let mut u16_bytes = Vec::new();
            for u in msg.encode_utf16() {
                u16_bytes.extend_from_slice(&if le { u.to_le_bytes() } else { u.to_be_bytes() });
            }
            u16_bytes.extend_from_slice(&if le {
                0x00E9u16.to_le_bytes()
            } else {
                0x00E9u16.to_be_bytes()
            });
            let mut out_simd = Vec::new();
            let mut out_scalar = Vec::new();
            assert_eq!(
                decode_utf16_ascii_prefix(&u16_bytes, le, &mut out_simd),
                decode_utf16_ascii_prefix_scalar(&u16_bytes, le, &mut out_scalar)
            );
            assert_eq!(out_simd, out_scalar);
            assert_eq!(out_simd, msg.as_bytes());
        }
    }
}
