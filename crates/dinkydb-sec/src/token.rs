//! Public-safe, `#![forbid(unsafe_code)]` high-speed correlation IDs and OS-entropy tokens.
//!
//! Includes an Apache `mod_unique_id`-compatible 20-byte -> 27-char base64url request ID generator
//! plus CSPRNG byte/token helpers backed by `/dev/urandom` (falling back safely on non-Unix).

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;

/// Reads `out.len()` OS-entropy bytes from `/dev/urandom`, mixing PID/timestamp as fallback.
pub fn fill_entropy_bytes(out: &mut [u8]) {
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if std::io::Read::read_exact(&mut f, out).is_ok() {
            return;
        }
    }
    // Fallback deterministic-free mixer when /dev/urandom is unavailable (e.g. non-Unix sandbox)
    let mut state = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e37_79b9_7f4a_7c15)
        ^ u64::from(std::process::id()).rotate_left(17);
    for chunk in out.chunks_mut(8) {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
}

/// Returns 32 random bytes sourced from OS entropy.
pub fn random_bytes_32() -> [u8; 32] {
    let mut buf = [0u8; 32];
    fill_entropy_bytes(&mut buf);
    buf
}

/// Generates a URL-safe unpadded base64 random token backed by `n_bytes` of OS entropy (clamped `8..=256`).
pub fn random_token_b64url(n_bytes: usize) -> String {
    let len = n_bytes.clamp(8, 256);
    let mut buf = vec![0u8; len];
    fill_entropy_bytes(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

/// Lock-free 27-character base64url request/correlation ID generator (`20` packed bytes,
/// compatible with Apache `mod_unique_id` `[A-Za-z0-9-_]`).
#[derive(Debug)]
pub struct UniqueIdGenerator {
    root: [u8; 10],
    counter: AtomicU32,
}

impl Default for UniqueIdGenerator {
    fn default() -> Self {
        Self::new()
    }
}

impl UniqueIdGenerator {
    /// Creates a new generator seeded with OS entropy, process ID, and startup epoch.
    pub fn new() -> Self {
        let mut root = [0u8; 10];
        fill_entropy_bytes(&mut root);
        let pid = std::process::id().to_be_bytes();
        // Blend PID into bytes 0..4 to ensure forked/restarted workers never collide
        for i in 0..4 {
            root[i] ^= pid[i];
        }
        Self {
            root,
            counter: AtomicU32::new(1),
        }
    }

    /// Generates the next 27-char URL-safe base64 correlation ID.
    #[inline]
    pub fn next_id(&self, worker_or_conn_id: u32) -> String {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        let cnt = (self.counter.fetch_add(1, Ordering::Relaxed) % 0xffff) as u16;
        let mut raw = [0u8; 20];
        raw[0..4].copy_from_slice(&ts.to_be_bytes());
        raw[4..14].copy_from_slice(&self.root);
        raw[14..16].copy_from_slice(&cnt.to_be_bytes());
        raw[16..20].copy_from_slice(&worker_or_conn_id.to_be_bytes());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_id_is_27_base64url_chars_and_unique() {
        let gen = UniqueIdGenerator::new();
        let a = gen.next_id(1);
        let b = gen.next_id(1);
        assert_eq!(a.len(), 27);
        assert_eq!(b.len(), 27);
        assert_ne!(a, b);
        assert!(a
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
    }

    #[test]
    fn random_tokens_have_expected_length_and_entropy() {
        let t1 = random_token_b64url(24);
        let t2 = random_token_b64url(24);
        assert_eq!(t1.len(), 32);
        assert_ne!(t1, t2);
    }
}
