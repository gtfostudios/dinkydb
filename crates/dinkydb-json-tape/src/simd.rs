//! Portable SIMD/SWAR primitives for JSON string and structural scanning.
//!
//! Runtime dispatch selects:
//! - x86_64: AVX2 (32-byte lanes) when detected at runtime, SSE2 (16-byte lanes) otherwise.
//! - aarch64 (little-endian): NEON (16-byte lanes).
//! - All other targets: portable zero-`unsafe` 64-bit SWAR (8-byte lanes).
//!
//! Crate root keeps `#![deny(unsafe_code)]`; all `unsafe` SIMD intrinsics are isolated here
//! with explicit `// SAFETY:` invariants and verified differentially against SWAR.

const LO_BITS: u64 = 0x0101_0101_0101_0101;
const HI_BITS: u64 = 0x8080_8080_8080_8080;
const QUOTE_WORD: u64 = 0x2222_2222_2222_2222;
const BACKSLASH_WORD: u64 = 0x5C5C_5C5C_5C5C_5C5C;
const SPACE_WORD: u64 = 0x2020_2020_2020_2020;

const ODD_BITS: u64 = 0xAAAA_AAAA_AAAA_AAAA;
const EVEN_BITS: u64 = 0x5555_5555_5555_5555;

/// 64-bit classification masks covering up to 64 consecutive input bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StructuralBlock {
    /// Bit `k` is set when byte `k` is `"` (`0x22`).
    pub quotes: u64,
    /// Bit `k` is set when byte `k` is `\` (`0x5C`).
    pub backslashes: u64,
    /// Bit `k` is set when byte `k` is one of `{`, `}`, `[`, `]`, `:`, `,`.
    pub structural: u64,
}

/// Return the name of the SIMD backend selected at runtime on this host.
pub fn simd_backend_name() -> &'static str {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        #[cfg(target_arch = "x86_64")]
        {
            if std::is_x86_feature_detected!("avx2") {
                return "avx2";
            }
            return "sse2";
        }
        #[cfg(target_arch = "x86")]
        {
            if std::is_x86_feature_detected!("avx2") {
                return "avx2";
            }
            if std::is_x86_feature_detected!("sse2") {
                return "sse2";
            }
        }
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        return "neon";
    }
    #[allow(unreachable_code)]
    "swar"
}

/// Compute which positions in a 64-byte block are preceded by an odd number of backslashes.
///
/// `prev_escaped` is `1` if the byte immediately before bit 0 was an unescaped `\`, else `0`.
/// Returns `(escaped_mask, next_prev_escaped)`.
#[inline]
pub fn compute_escaped_mask(bs: u64, prev_escaped: u64) -> (u64, u64) {
    // A carry-in escape neutralizes a backslash at bit 0.
    let bs_eff = bs & !prev_escaped;
    let starts = bs_eff & !(bs_eff << 1);
    let even_starts = starts & EVEN_BITS;
    let odd_starts = starts & ODD_BITS;

    // Adding run-start bits propagates carries strictly across each run to the byte after it.
    // Runs are separated by at least one 0 bit, so carries never collide across runs.
    let even_sum = bs_eff.wrapping_add(even_starts);
    let (odd_sum, odd_ovf) = bs_eff.overflowing_add(odd_starts);

    let even_xor = even_sum ^ bs_eff;
    let odd_xor = odd_sum ^ bs_eff;

    let escaped = (even_xor & ODD_BITS) | (odd_xor & EVEN_BITS) | prev_escaped;
    (escaped, odd_ovf as u64)
}

/// Inclusive prefix-XOR over 64 bits (turns unescaped quote bits into in-string spans).
#[inline]
pub fn prefix_xor(mut x: u64) -> u64 {
    x ^= x << 1;
    x ^= x << 2;
    x ^= x << 4;
    x ^= x << 8;
    x ^= x << 16;
    x ^= x << 32;
    x
}

/// Find the first byte index `>= start` where `b == b'"' || b == b'\\' || b < 0x20`.
#[inline]
pub fn find_string_special(bytes: &[u8], start: usize) -> Option<usize> {
    if start >= bytes.len() {
        return None;
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx2") {
            // SAFETY: runtime check above confirmed CPU supports AVX2.
            return unsafe { find_string_special_avx2(bytes, start) };
        }
        // SAFETY: SSE2 is architecturally mandatory on x86_64.
        return unsafe { find_string_special_sse2(bytes, start) };
    }

    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        // SAFETY: NEON is architecturally mandatory on little-endian AArch64.
        return unsafe { find_string_special_neon(bytes, start) };
    }

    #[allow(unreachable_code)]
    find_string_special_swar(bytes, start)
}

/// Classify up to 64 bytes starting at `offset` into quote, backslash, and JSON structural masks.
/// Bits beyond `bytes.len() - offset` are guaranteed zero.
#[inline]
pub fn scan_structural_block64(bytes: &[u8], offset: usize) -> StructuralBlock {
    let slice = match bytes.get(offset..) {
        Some(s) if !s.is_empty() => &s[..s.len().min(64)],
        _ => return StructuralBlock::default(),
    };

    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx2") {
            // SAFETY: runtime check above confirmed CPU supports AVX2.
            return unsafe { scan_structural_block64_avx2(slice) };
        }
        // SAFETY: SSE2 is architecturally mandatory on x86_64.
        return unsafe { scan_structural_block64_sse2(slice) };
    }

    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        // SAFETY: NEON is architecturally mandatory on little-endian AArch64.
        return unsafe { scan_structural_block64_neon(slice) };
    }

    #[allow(unreachable_code)]
    scan_structural_block64_swar(slice)
}

// ---------------------------------------------------------------------------
// Portable 64-bit SWAR fallback (zero unsafe)
// ---------------------------------------------------------------------------

#[inline]
fn has_zero_byte(w: u64) -> bool {
    (w.wrapping_sub(LO_BITS) & !w & HI_BITS) != 0
}

#[inline]
fn has_lt_0x20(w: u64) -> bool {
    (w.wrapping_sub(SPACE_WORD) & !w & HI_BITS) != 0
}

/// Portable zero-`unsafe` 64-bit SWAR implementation of `find_string_special`.
#[inline]
pub fn find_string_special_swar(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    while i + 8 <= bytes.len() {
        let word = u64::from_ne_bytes([
            bytes[i],
            bytes[i + 1],
            bytes[i + 2],
            bytes[i + 3],
            bytes[i + 4],
            bytes[i + 5],
            bytes[i + 6],
            bytes[i + 7],
        ]);
        if !has_zero_byte(word ^ QUOTE_WORD)
            && !has_zero_byte(word ^ BACKSLASH_WORD)
            && !has_lt_0x20(word)
        {
            i += 8;
            continue;
        }
        break;
    }
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\\' || b < 0x20 {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline]
fn is_structural_byte(b: u8) -> bool {
    matches!(b, b'{' | b'}' | b'[' | b']' | b':' | b',')
}

/// Portable zero-`unsafe` implementation of `scan_structural_block64`.
pub fn scan_structural_block64_swar(slice: &[u8]) -> StructuralBlock {
    let mut out = StructuralBlock::default();
    let len = slice.len().min(64);
    for (i, &b) in slice[..len].iter().enumerate() {
        let bit = 1u64 << i;
        if b == b'"' {
            out.quotes |= bit;
        } else if b == b'\\' {
            out.backslashes |= bit;
        } else if is_structural_byte(b) {
            out.structural |= bit;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Little-endian AArch64 NEON backend
// ---------------------------------------------------------------------------

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[inline]
// SAFETY: Caller runs on little-endian aarch64 where NEON is baseline.
unsafe fn neon_movemask_16(mask: std::arch::aarch64::uint8x16_t) -> u16 {
    use std::arch::aarch64::*;
    // Narrow 16 byte masks (0x00 / 0xFF) into 16 4-bit nibbles (0x0 / 0xF) in one u64 lane.
    let nibbles = vshrn_n_u16(vreinterpretq_u16_u8(mask), 4);
    let packed = vget_lane_u64(vreinterpret_u64_u8(nibbles), 0);
    // Extract the LSB of each 4-bit nibble using parallel bit math.
    let mut bits = packed & 0x1111_1111_1111_1111;
    bits = (bits | (bits >> 3)) & 0x0303_0303_0303_0303;
    bits = (bits | (bits >> 6)) & 0x000F_000F_000F_000F;
    bits = (bits | (bits >> 12)) & 0x0000_00FF_0000_00FF;
    bits = (bits | (bits >> 24)) & 0x0000_0000_0000_FFFF;
    bits as u16
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
// SAFETY: Caller runs on little-endian aarch64 with NEON enabled; loads stay within `bytes.len()`.
unsafe fn find_string_special_neon(bytes: &[u8], start: usize) -> Option<usize> {
    use std::arch::aarch64::*;
    let v_quote = vdupq_n_u8(b'"');
    let v_bs = vdupq_n_u8(b'\\');
    let v_space = vdupq_n_u8(0x20);

    let mut i = start;
    while i + 16 <= bytes.len() {
        // SAFETY: `i + 16 <= bytes.len()` ensures 16 readable bytes.
        let chunk = vld1q_u8(bytes.as_ptr().add(i));
        let m_quote = vceqq_u8(chunk, v_quote);
        let m_bs = vceqq_u8(chunk, v_bs);
        let m_ctrl = vcltq_u8(chunk, v_space);
        let hits = vorrq_u8(vorrq_u8(m_quote, m_bs), m_ctrl);
        let nibbles = vshrn_n_u16(vreinterpretq_u16_u8(hits), 4);
        let packed = vget_lane_u64(vreinterpret_u64_u8(nibbles), 0);
        if packed != 0 {
            return Some(i + (packed.trailing_zeros() >> 2) as usize);
        }
        i += 16;
    }

    find_string_special_swar(bytes, i)
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
// SAFETY: Caller runs on little-endian aarch64 with NEON enabled; loads stay within `slice.len()` or stack buffer.
pub(crate) unsafe fn scan_structural_block64_neon(slice: &[u8]) -> StructuralBlock {
    use std::arch::aarch64::*;

    // Low/high nibble lookup tables with zero false positives across all 256 bytes:
    //   ',' (0x2C): lo=0x01 & hi=0x01
    //   ':' (0x3A): lo=0x02 & hi=0x02
    //   '[' (0x5B), '{' (0x7B): lo=0x04 & hi=0x0C
    //   ']' (0x5D), '}' (0x7D): lo=0x08 & hi=0x0C
    const LO_TBL: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x04, 0x01, 0x08, 0, 0];
    const HI_TBL: [u8; 16] = [0, 0, 0x01, 0x02, 0, 0x0C, 0, 0x0C, 0, 0, 0, 0, 0, 0, 0, 0];

    let v_quote = vdupq_n_u8(b'"');
    let v_bs = vdupq_n_u8(b'\\');
    let v_lo_tbl = vld1q_u8(LO_TBL.as_ptr());
    let v_hi_tbl = vld1q_u8(HI_TBL.as_ptr());
    let v_0f = vdupq_n_u8(0x0F);
    let v_zero = vdupq_n_u8(0);

    let len = slice.len().min(64);
    let mut out = StructuralBlock::default();
    let mut off = 0usize;
    while off + 16 <= len {
        // SAFETY: `off + 16 <= len <= slice.len()` ensures 16 readable bytes.
        let chunk = vld1q_u8(slice.as_ptr().add(off));
        let mq = neon_movemask_16(vceqq_u8(chunk, v_quote)) as u64;
        let mb = neon_movemask_16(vceqq_u8(chunk, v_bs)) as u64;

        let lo_nib = vandq_u8(chunk, v_0f);
        let hi_nib = vshrq_n_u8(chunk, 4);
        let struct_bits = vandq_u8(vqtbl1q_u8(v_lo_tbl, lo_nib), vqtbl1q_u8(v_hi_tbl, hi_nib));
        let ms = neon_movemask_16(vcgtq_u8(struct_bits, v_zero)) as u64;

        out.quotes |= mq << off;
        out.backslashes |= mb << off;
        out.structural |= ms << off;
        off += 16;
    }
    if off < len {
        let tail = scan_structural_block64_swar(&slice[off..len]);
        out.quotes |= tail.quotes << off;
        out.backslashes |= tail.backslashes << off;
        out.structural |= tail.structural << off;
    }
    out
}

// ---------------------------------------------------------------------------
// x86_64 AVX2 & SSE2 backends
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
// SAFETY: Caller verified `is_x86_feature_detected!("avx2")`; unaligned loads stay within `bytes.len()`.
unsafe fn find_string_special_avx2(bytes: &[u8], start: usize) -> Option<usize> {
    use std::arch::x86_64::*;
    let v_quote = _mm256_set1_epi8(b'"' as i8);
    let v_bs = _mm256_set1_epi8(b'\\' as i8);
    let v_1f = _mm256_set1_epi8(0x1F);

    let mut i = start;
    while i + 32 <= bytes.len() {
        // SAFETY: `i + 32 <= bytes.len()` ensures 32 readable bytes.
        let chunk = _mm256_loadu_si256(bytes.as_ptr().add(i) as *const __m256i);
        let m_quote = _mm256_cmpeq_epi8(chunk, v_quote);
        let m_bs = _mm256_cmpeq_epi8(chunk, v_bs);
        // Unsigned byte <= 0x1F iff max_epu8(chunk, 0x1F) == 0x1F.
        let m_ctrl = _mm256_cmpeq_epi8(_mm256_max_epu8(chunk, v_1f), v_1f);
        let hits = _mm256_or_si256(_mm256_or_si256(m_quote, m_bs), m_ctrl);
        let mask = _mm256_movemask_epi8(hits) as u32;
        if mask != 0 {
            return Some(i + mask.trailing_zeros() as usize);
        }
        i += 32;
    }
    find_string_special_sse2(bytes, i)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
// SAFETY: SSE2 is baseline on all x86_64 CPUs; unaligned loads stay within `bytes.len()`.
unsafe fn find_string_special_sse2(bytes: &[u8], start: usize) -> Option<usize> {
    use std::arch::x86_64::*;
    let v_quote = _mm_set1_epi8(b'"' as i8);
    let v_bs = _mm_set1_epi8(b'\\' as i8);
    let v_1f = _mm_set1_epi8(0x1F);

    let mut i = start;
    while i + 16 <= bytes.len() {
        // SAFETY: `i + 16 <= bytes.len()` ensures 16 readable bytes.
        let chunk = _mm_loadu_si128(bytes.as_ptr().add(i) as *const __m128i);
        let m_quote = _mm_cmpeq_epi8(chunk, v_quote);
        let m_bs = _mm_cmpeq_epi8(chunk, v_bs);
        let m_ctrl = _mm_cmpeq_epi8(_mm_max_epu8(chunk, v_1f), v_1f);
        let hits = _mm_or_si128(_mm_or_si128(m_quote, m_bs), m_ctrl);
        let mask = _mm_movemask_epi8(hits) as u32;
        if mask != 0 {
            return Some(i + mask.trailing_zeros() as usize);
        }
        i += 16;
    }
    find_string_special_swar(bytes, i)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
// SAFETY: Caller verified `is_x86_feature_detected!("avx2")`; unaligned loads stay within `slice.len()` or stack buffer.
pub(crate) unsafe fn scan_structural_block64_avx2(slice: &[u8]) -> StructuralBlock {
    use std::arch::x86_64::*;

    const LO_TBL: [i8; 32] = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x04, 0x01, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0x02, 0x04, 0x01, 0x08, 0, 0,
    ];
    const HI_TBL: [i8; 32] = [
        0, 0, 0x01, 0x02, 0, 0x0C, 0, 0x0C, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x02, 0, 0x0C, 0,
        0x0C, 0, 0, 0, 0, 0, 0, 0, 0,
    ];

    let v_quote = _mm256_set1_epi8(b'"' as i8);
    let v_bs = _mm256_set1_epi8(b'\\' as i8);
    let v_lo_tbl = _mm256_loadu_si256(LO_TBL.as_ptr() as *const __m256i);
    let v_hi_tbl = _mm256_loadu_si256(HI_TBL.as_ptr() as *const __m256i);
    let v_0f = _mm256_set1_epi8(0x0F);
    let v_zero = _mm256_setzero_si256();

    let len = slice.len().min(64);
    let mut out = StructuralBlock::default();
    let mut off = 0usize;
    while off + 32 <= len {
        // SAFETY: `off + 32 <= len <= slice.len()` ensures 32 readable bytes.
        let chunk = _mm256_loadu_si256(slice.as_ptr().add(off) as *const __m256i);
        let mq = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, v_quote)) as u32) as u64;
        let mb = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, v_bs)) as u32) as u64;

        let lo_nib = _mm256_and_si256(chunk, v_0f);
        let hi_nib = _mm256_and_si256(_mm256_srli_epi16(chunk, 4), v_0f);
        let struct_bits = _mm256_and_si256(
            _mm256_shuffle_epi8(v_lo_tbl, lo_nib),
            _mm256_shuffle_epi8(v_hi_tbl, hi_nib),
        );
        // Non-zero bytes become structural hits.
        let is_zero = _mm256_cmpeq_epi8(struct_bits, v_zero);
        let ms = (!(_mm256_movemask_epi8(is_zero) as u32)) as u64;

        out.quotes |= mq << off;
        out.backslashes |= mb << off;
        out.structural |= ms << off;
        off += 32;
    }
    if off < len {
        let tail = scan_structural_block64_sse2(&slice[off..len]);
        out.quotes |= tail.quotes << off;
        out.backslashes |= tail.backslashes << off;
        out.structural |= tail.structural << off;
    }
    out
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
// SAFETY: SSE2 is baseline on all x86_64 CPUs; unaligned loads stay within `slice.len()` or stack buffer.
pub(crate) unsafe fn scan_structural_block64_sse2(slice: &[u8]) -> StructuralBlock {
    use std::arch::x86_64::*;

    let v_quote = _mm_set1_epi8(b'"' as i8);
    let v_bs = _mm_set1_epi8(b'\\' as i8);
    let v_lb = _mm_set1_epi8(b'{' as i8);
    let v_rb = _mm_set1_epi8(b'}' as i8);
    let v_ls = _mm_set1_epi8(b'[' as i8);
    let v_rs = _mm_set1_epi8(b']' as i8);
    let v_col = _mm_set1_epi8(b':' as i8);
    let v_com = _mm_set1_epi8(b',' as i8);

    let len = slice.len().min(64);
    let mut out = StructuralBlock::default();
    let mut off = 0usize;
    while off + 16 <= len {
        // SAFETY: `off + 16 <= len <= slice.len()` ensures 16 readable bytes.
        let chunk = _mm_loadu_si128(slice.as_ptr().add(off) as *const __m128i);
        let mq = (_mm_movemask_epi8(_mm_cmpeq_epi8(chunk, v_quote)) as u32) as u64;
        let mb = (_mm_movemask_epi8(_mm_cmpeq_epi8(chunk, v_bs)) as u32) as u64;

        let s1 = _mm_or_si128(_mm_cmpeq_epi8(chunk, v_lb), _mm_cmpeq_epi8(chunk, v_rb));
        let s2 = _mm_or_si128(_mm_cmpeq_epi8(chunk, v_ls), _mm_cmpeq_epi8(chunk, v_rs));
        let s3 = _mm_or_si128(_mm_cmpeq_epi8(chunk, v_col), _mm_cmpeq_epi8(chunk, v_com));
        let hits = _mm_or_si128(_mm_or_si128(s1, s2), s3);
        let ms = (_mm_movemask_epi8(hits) as u32) as u64;

        out.quotes |= mq << off;
        out.backslashes |= mb << off;
        out.structural |= ms << off;
        off += 16;
    }
    if off < len {
        let tail = scan_structural_block64_swar(&slice[off..len]);
        out.quotes |= tail.quotes << off;
        out.backslashes |= tail.backslashes << off;
        out.structural |= tail.structural << off;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scalar_escaped_mask(bs: u64, prev_escaped: u64) -> (u64, u64) {
        let mut esc = prev_escaped != 0;
        let mut out = 0u64;
        for i in 0..64 {
            if esc {
                out |= 1u64 << i;
                esc = false;
            } else if (bs >> i) & 1 != 0 {
                esc = true;
            }
        }
        (out, esc as u64)
    }

    #[test]
    fn escaped_mask_matches_scalar_reference() {
        let patterns: &[u64] = &[
            0,
            1,
            2,
            3,
            7,
            0xF,
            0xFF,
            0x8000_0000_0000_0000,
            0xC000_0000_0000_0000,
            0xE000_0000_0000_0000,
            0xFFFF_FFFF_FFFF_FFFF,
            0xAAAA_AAAA_AAAA_AAAA,
            0x5555_5555_5555_5555,
            0x0010_0111_1011_0101,
            0xFFFF_0000_FFFF_0001,
            0x0102_0408_1020_4080,
        ];
        for &p in patterns {
            for prev in [0u64, 1u64] {
                assert_eq!(
                    compute_escaped_mask(p, prev),
                    scalar_escaped_mask(p, prev),
                    "mismatch for bs={p:#x} prev={prev}"
                );
            }
        }
        // Simple deterministic xorshift fuzz across 5000 random 64-bit words
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..5000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let prev = state & 1;
            let word = state ^ (state >> 3);
            assert_eq!(
                compute_escaped_mask(word, prev),
                scalar_escaped_mask(word, prev)
            );
        }
    }

    #[test]
    fn simd_matches_swar_all_lengths_and_boundaries() {
        let alphabet: &[u8] = &[
            b'a', b'"', b'\\', b'{', b'}', b'[', b']', b':', b',', 0x00, 0x0A, 0x1F, 0x20, 0x7F,
            0xC3, 0xA9,
        ];
        for len in 0..=128 {
            let mut buf = vec![b'x'; len];
            for &ch in alphabet {
                for pos in 0..len {
                    buf[pos] = ch;
                    assert_eq!(
                        find_string_special(&buf, 0),
                        find_string_special_swar(&buf, 0),
                        "find_string_special mismatch len={len} pos={pos} ch={ch:#x}"
                    );
                    if len <= 64 {
                        assert_eq!(
                            scan_structural_block64(&buf, 0),
                            scan_structural_block64_swar(&buf),
                            "scan_structural_block64 mismatch len={len} pos={pos} ch={ch:#x}"
                        );
                        #[cfg(target_arch = "x86_64")]
                        {
                            // SAFETY: SSE2 is architecturally mandatory on x86_64.
                            let sse2_find = unsafe { find_string_special_sse2(&buf, 0) };
                            assert_eq!(sse2_find, find_string_special_swar(&buf, 0));
                            // SAFETY: SSE2 is architecturally mandatory on x86_64.
                            let sse2_blk = unsafe { scan_structural_block64_sse2(&buf) };
                            assert_eq!(sse2_blk, scan_structural_block64_swar(&buf));
                        }
                    }
                    buf[pos] = b'x';
                }
            }
            if len > 64 {
                for offset in [0, 1, 7, 15, 16, 31, 32, 63, 64, len - 1] {
                    if offset < len {
                        assert_eq!(
                            scan_structural_block64(&buf, offset),
                            scan_structural_block64_swar(&buf[offset..len.min(offset + 64)]),
                        );
                    }
                }
            }
        }
        // Escape and quote sequences spanning 16/32/64-byte SIMD boundaries
        for lead in [0, 1, 14, 15, 16, 30, 31, 32, 62, 63, 64] {
            let mut s = vec![b'a'; lead];
            s.extend_from_slice(br#"\"hello\\\\world\",{"k":[1,2]}"#);
            let mut prev_esc = 0u64;
            let mut off = 0usize;
            while off < s.len() {
                let end = s.len().min(off + 64);
                let got = scan_structural_block64(&s, off);
                let expected = scan_structural_block64_swar(&s[off..end]);
                assert_eq!(got, expected, "boundary mismatch lead={lead} off={off}");
                let (esc, next_esc) = compute_escaped_mask(got.backslashes, prev_esc);
                assert_eq!(
                    (esc, next_esc),
                    scalar_escaped_mask(got.backslashes, prev_esc)
                );
                prev_esc = next_esc;
                off += 64;
            }
        }
    }
}
