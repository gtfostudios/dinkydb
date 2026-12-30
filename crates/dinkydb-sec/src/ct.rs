//! Constant-time equality helpers backed by `subtle::ConstantTimeEq`.
//!
//! Prevents LLVM from introducing branch short-circuit timing leaks on bearer tokens,
//! API keys, HMAC tags, and webhook signatures.

use subtle::ConstantTimeEq;

/// Constant-time byte-slice equality.
///
/// Length mismatch returns `false` without comparing bytes; equal-length slices are
/// compared across every byte using `subtle`'s optimization-barrier primitive.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// Constant-time UTF-8 string equality.
#[inline]
pub fn ct_eq_str(a: &str, b: &str) -> bool {
    ct_eq(a.as_bytes(), b.as_bytes())
}

/// Constant-time fixed-length array equality (zero length-leak branch).
#[inline]
pub fn ct_eq_fixed<const N: usize>(a: &[u8; N], b: &[u8; N]) -> bool {
    bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_handles_matches_mismatches_and_lengths() {
        assert!(ct_eq(b"", b""));
        assert!(ct_eq(b"secret-token-123", b"secret-token-123"));
        assert!(!ct_eq(b"secret-token-123", b"secret-token-124"));
        assert!(!ct_eq(b"secret", b"secret-longer"));
        assert!(ct_eq_str("bearer_xyz", "bearer_xyz"));
        assert!(!ct_eq_str("bearer_xyz", "bearer_xyZ"));
        assert!(ct_eq_fixed(&[1u8; 32], &[1u8; 32]));
        assert!(!ct_eq_fixed(&[1u8; 32], &[2u8; 32]));
    }
}
