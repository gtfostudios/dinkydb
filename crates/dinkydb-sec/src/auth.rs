//! Public-safe, `#![forbid(unsafe_code)]` HTTP & password authentication crypto primitives:
//! - Constant-time Apache `.htpasswd` verification & generation (`$apr1$`, `{SHA}`, `{SHA256}`)
//! - RFC 7616 HTTP Digest (`MD5` & `SHA-256`) header parsing, `HA1`/response calculation,
//!   ephemeral HMAC-SHA256 signed nonces (`300s` TTL), and bounded `(nonce, nc)` anti-replay guard.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use md5::{Digest as _, Md5};

use crate::ct::ct_eq;
use crate::des_crypt::compute_unix_des_crypt;
use crate::hash::{hex_lower, hmac_sha256, md5_hex, sha1_bytes, sha256_bytes, sha256_hex};

const ITOA64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const MAX_DIGEST_HEADER_BYTES: usize = 4_096;
const DEFAULT_NONCE_TTL_SECS: u64 = 300;
const MAX_REPLAY_ENTRIES: usize = 4_096;

/// Supported RFC 7616 HTTP Digest hash algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DigestAlgorithm {
    #[default]
    Md5,
    Sha256,
}

impl DigestAlgorithm {
    pub fn as_rfc_str(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Sha256 => "SHA-256",
        }
    }

    pub fn from_directive(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "MD5" => Some(Self::Md5),
            "SHA-256" | "SHA256" => Some(Self::Sha256),
            _ => None,
        }
    }

    pub fn hex_len(self) -> usize {
        match self {
            Self::Md5 => 32,
            Self::Sha256 => 64,
        }
    }

    pub fn hash_hex(self, data: &[u8]) -> String {
        match self {
            Self::Md5 => md5_hex(data),
            Self::Sha256 => sha256_hex(data),
        }
    }
}

/// Parsed fields from an incoming RFC 7616 `Authorization: Digest ...` header.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DigestCredentials {
    pub username: String,
    pub realm: String,
    pub nonce: String,
    pub uri: String,
    pub response: String,
    pub qop: Option<String>,
    pub nc: Option<String>,
    pub cnonce: Option<String>,
    pub algorithm: Option<String>,
    pub opaque: Option<String>,
}

/// Stateful RFC 7616 HMAC-SHA256 signed nonce issuer and bounded `(nonce, nc)` anti-replay guard.
#[derive(Clone)]
pub struct SignedNonceGuard {
    secret: [u8; 32],
    seq: Arc<AtomicU64>,
    ttl_secs: u64,
    replay_nc: Arc<Mutex<HashMap<String, (u32, Instant)>>>,
}

impl Default for SignedNonceGuard {
    fn default() -> Self {
        Self::new(DEFAULT_NONCE_TTL_SECS)
    }
}

impl SignedNonceGuard {
    /// Creates a guard with an ephemeral OS-entropy-seeded 256-bit HMAC key.
    pub fn new(ttl_secs: u64) -> Self {
        let mut raw = [0u8; 44];
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            let _ = std::io::Read::read_exact(&mut f, &mut raw[..32]);
        }
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        raw[32..40].copy_from_slice(&now_ns.to_be_bytes());
        raw[40..44].copy_from_slice(&std::process::id().to_be_bytes());
        let secret = sha256_bytes(&raw);

        Self {
            secret,
            seq: Arc::new(AtomicU64::new(1)),
            ttl_secs: ttl_secs.max(1),
            replay_nc: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn sign_parts(&self, ts_hex: &str, seq_hex: &str, realm: &str) -> String {
        let msg = format!("{ts_hex}:{seq_hex}:{realm}");
        let mac = hmac_sha256(&self.secret, msg.as_bytes());
        hex_lower(&mac[..16])
    }

    /// Derives a realm-scoped opaque token (`32` hex chars).
    pub fn opaque_for_realm(&self, realm: &str) -> String {
        let msg = format!("opaque:{realm}");
        let mac = hmac_sha256(&self.secret, msg.as_bytes());
        hex_lower(&mac[..16])
    }

    /// Issues a signed nonce (`<ts_hex>.<seq_hex>.<mac_hex>`).
    pub fn issue(&self, realm: &str) -> String {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let ts_hex = format!("{ts:016x}");
        let seq_hex = format!("{seq:016x}");
        let sig_hex = self.sign_parts(&ts_hex, &seq_hex, realm);
        format!("{ts_hex}.{seq_hex}.{sig_hex}")
    }

    /// Verifies a signed nonce in constant time.
    /// Returns `None` if tampered/malformed, `Some(true)` if valid & fresh, `Some(false)` if expired (`stale=true`).
    pub fn verify(&self, nonce: &str, realm: &str) -> Option<bool> {
        let mut parts = nonce.split('.');
        let ts_hex = parts.next()?;
        let seq_hex = parts.next()?;
        let sig_hex = parts.next()?;
        if parts.next().is_some()
            || ts_hex.len() != 16
            || seq_hex.len() != 16
            || sig_hex.len() != 32
        {
            return None;
        }
        let expected_sig = self.sign_parts(ts_hex, seq_hex, realm);
        if !ct_eq(sig_hex.as_bytes(), expected_sig.as_bytes()) {
            return None;
        }
        let issued_ts = u64::from_str_radix(ts_hex, 16).ok()?;
        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Some(now_ts.saturating_sub(issued_ts) <= self.ttl_secs)
    }

    /// Records `nc_val` for `nonce`; returns `false` if replayed (`nc_val <= last_seen_nc`).
    pub fn check_and_record_nc(&self, nonce: &str, nc_val: u32) -> bool {
        let Ok(mut guard) = self.replay_nc.lock() else {
            return false;
        };
        let now = Instant::now();
        if guard.len() >= MAX_REPLAY_ENTRIES {
            guard.retain(|_, (_, seen)| {
                now.saturating_duration_since(*seen).as_secs() <= self.ttl_secs
            });
            if guard.len() >= MAX_REPLAY_ENTRIES {
                guard.clear();
            }
        }
        if let Some((last_nc, _)) = guard.get(nonce) {
            if nc_val <= *last_nc {
                return false;
            }
        }
        guard.insert(nonce.to_string(), (nc_val, now));
        true
    }
}

/// Computes an RFC 7616 / Apache `htdigest` `HA1` hex digest (`H(username:realm:password)`).
pub fn compute_htdigest_ha1(
    username: &str,
    realm: &str,
    password: &str,
    algorithm: DigestAlgorithm,
) -> String {
    algorithm.hash_hex(format!("{username}:{realm}:{password}").as_bytes())
}

/// Computes an RFC 7616 `qop=auth` Digest response hex string (`H(HA1:nonce:nc:cnonce:auth:HA2)`).
pub fn compute_digest_qop_auth_response(
    algorithm: DigestAlgorithm,
    ha1: &str,
    method: &str,
    digest_uri: &str,
    nonce: &str,
    nc_hex: &str,
    cnonce: &str,
) -> String {
    let ha2 = algorithm.hash_hex(format!("{method}:{digest_uri}").as_bytes());
    algorithm.hash_hex(format!("{ha1}:{nonce}:{nc_hex}:{cnonce}:auth:{ha2}").as_bytes())
}

/// Parses an RFC 7616 `Authorization: Digest ...` header safely (bounded, fuzz-safe, zero panics).
pub fn parse_digest_auth_header(raw: &str) -> Option<DigestCredentials> {
    if raw.len() > MAX_DIGEST_HEADER_BYTES || raw.contains('\0') {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.len() < 7 || !trimmed[..7].eq_ignore_ascii_case("digest ") {
        return None;
    }
    let rest = &trimmed[7..];
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    let mut out = DigestCredentials::default();
    let mut params_seen = 0usize;

    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        params_seen += 1;
        if params_seen > 16 {
            return None;
        }
        let k_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            return None;
        }
        let key = rest[k_start..i].trim().to_ascii_lowercase();
        i += 1;
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let val = if bytes[i] == b'"' {
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    let ch = rest[i + 1..].chars().next()?;
                    s.push(ch);
                    i += 1 + ch.len_utf8();
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                let ch = rest[i..].chars().next()?;
                s.push(ch);
                i += ch.len_utf8();
            }
            if !closed {
                return None;
            }
            s
        } else {
            let v_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            rest[v_start..i].trim().to_string()
        };

        match key.as_str() {
            "username" => out.username = val,
            "realm" => out.realm = val,
            "nonce" => out.nonce = val,
            "uri" => out.uri = val,
            "response" => out.response = val,
            "qop" => out.qop = Some(val),
            "nc" => out.nc = Some(val),
            "cnonce" => out.cnonce = Some(val),
            "algorithm" => out.algorithm = Some(val),
            "opaque" => out.opaque = Some(val),
            _ => {}
        }
    }

    if out.username.is_empty()
        || out.realm.is_empty()
        || out.nonce.is_empty()
        || out.uri.is_empty()
        || out.response.is_empty()
    {
        return None;
    }
    Some(out)
}

/// Formats an Apache `{SHA}` (base64 SHA-1) `.htpasswd` hash string.
pub fn hash_htpasswd_sha1(password: &str) -> String {
    format!(
        "{{SHA}}{}",
        base64::engine::general_purpose::STANDARD.encode(sha1_bytes(password.as_bytes()))
    )
}

/// Formats a `{SHA256}` (base64 SHA-256) `.htpasswd` hash string.
pub fn hash_htpasswd_sha256(password: &str) -> String {
    format!(
        "{{SHA256}}{}",
        base64::engine::general_purpose::STANDARD.encode(sha256_bytes(password.as_bytes()))
    )
}

/// Verifies `password` in constant time against an Apache `.htpasswd` hash (`$apr1$`, `{SHA}`, `{SHA256}`, or legacy 13-char Unix DES `crypt(3)`).
pub fn verify_htpasswd_hash(password: &str, stored: &str) -> bool {
    if let Some(expected_b64) = stored.strip_prefix("{SHA}") {
        let actual_b64 =
            base64::engine::general_purpose::STANDARD.encode(sha1_bytes(password.as_bytes()));
        return ct_eq(actual_b64.as_bytes(), expected_b64.as_bytes());
    }
    if let Some(expected_b64) = stored.strip_prefix("{SHA256}") {
        let actual_b64 =
            base64::engine::general_purpose::STANDARD.encode(sha256_bytes(password.as_bytes()));
        return ct_eq(actual_b64.as_bytes(), expected_b64.as_bytes());
    }
    if let Some(rest) = stored.strip_prefix("$apr1$") {
        let Some((salt, expected)) = rest.split_once('$') else {
            return false;
        };
        if salt.is_empty() || salt.len() > 8 || expected.len() != 22 {
            return false;
        }
        let computed = compute_apr1_md5(password.as_bytes(), salt.as_bytes());
        return ct_eq(computed.as_bytes(), stored.as_bytes());
    }
    if stored.len() == 13 && stored.is_ascii() {
        if let Some(computed) = compute_unix_des_crypt(password.as_bytes(), &stored.as_bytes()[..2])
        {
            return ct_eq(computed.as_bytes(), stored.as_bytes());
        }
    }
    false
}

/// Exact Apache APR `apr_md5_encode` (`$apr1$`) 1000-round salted MD5 implementation.
pub fn compute_apr1_md5(password: &[u8], salt: &[u8]) -> String {
    let salt = &salt[..salt.len().min(8)];

    let mut alt = Md5::new();
    alt.update(password);
    alt.update(salt);
    alt.update(password);
    let alt_sum = alt.finalize();

    let mut ctx = Md5::new();
    ctx.update(password);
    ctx.update(b"$apr1$");
    ctx.update(salt);

    let mut pl = password.len();
    while pl > 0 {
        ctx.update(&alt_sum[..pl.min(16)]);
        pl = pl.saturating_sub(16);
    }

    let mut n = password.len();
    while n > 0 {
        if (n & 1) != 0 {
            ctx.update([0u8]);
        } else if let Some(&first) = password.first() {
            ctx.update([first]);
        }
        n >>= 1;
    }

    let mut final_sum = ctx.finalize();
    for i in 0..1000 {
        let mut r = Md5::new();
        if (i & 1) != 0 {
            r.update(password);
        } else {
            r.update(final_sum);
        }
        if (i % 3) != 0 {
            r.update(salt);
        }
        if (i % 7) != 0 {
            r.update(password);
        }
        if (i & 1) != 0 {
            r.update(final_sum);
        } else {
            r.update(password);
        }
        final_sum = r.finalize();
    }

    let mut out = String::with_capacity(37);
    out.push_str("$apr1$");
    out.push_str(&String::from_utf8_lossy(salt));
    out.push('$');

    let groups: [(usize, usize, usize, usize); 5] = [
        (0, 6, 12, 4),
        (1, 7, 13, 4),
        (2, 8, 14, 4),
        (3, 9, 15, 4),
        (4, 10, 5, 4),
    ];
    for (a, b, c, count) in groups {
        let val = (u32::from(final_sum[a]) << 16)
            | (u32::from(final_sum[b]) << 8)
            | u32::from(final_sum[c]);
        encode_apr64(val, count, &mut out);
    }
    encode_apr64(u32::from(final_sum[11]), 2, &mut out);
    out
}

fn encode_apr64(mut val: u32, count: usize, out: &mut String) {
    for _ in 0..count {
        out.push(ITOA64[(val & 0x3f) as usize] as char);
        val >>= 6;
    }
}

/// Hashes `password` using OWASP-recommended Argon2id defaults (`m=19456, t=2, p=1`) with a fresh
/// 16-byte OS-entropy salt, returning a standard PHC string (`$argon2id$v=19$...`).
#[cfg(feature = "argon2")]
pub fn hash_argon2id(password: &str) -> Result<String, String> {
    use argon2::password_hash::{PasswordHasher, SaltString};
    use argon2::Argon2;

    let mut raw_salt = [0u8; 16];
    crate::token::fill_entropy_bytes(&mut raw_salt);
    let salt = SaltString::encode_b64(&raw_salt).map_err(|e| e.to_string())?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| e.to_string())
}

/// Verifies `password` against an Argon2id PHC string (`$argon2id$...`) in constant time.
#[cfg(feature = "argon2")]
pub fn verify_argon2id(password: &str, phc_hash: &str) -> bool {
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    use argon2::Argon2;

    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_apr1_sha1_sha256_and_digest_nonces() {
        let apr = compute_apr1_md5(b"gtfo-secret", b"Salt1234");
        assert!(verify_htpasswd_hash("gtfo-secret", &apr));
        assert!(!verify_htpasswd_hash("wrong", &apr));

        let s1 = hash_htpasswd_sha1("password");
        assert_eq!(s1, "{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=");
        assert!(verify_htpasswd_hash("password", &s1));

        #[cfg(feature = "argon2")]
        {
            let phc = hash_argon2id("fleet-super-secret").unwrap();
            assert!(phc.starts_with("$argon2id$"));
            assert!(verify_argon2id("fleet-super-secret", &phc));
            assert!(!verify_argon2id("wrong-password", &phc));
        }

        let s256 = hash_htpasswd_sha256("correct-horse");
        assert!(verify_htpasswd_hash("correct-horse", &s256));
        assert!(!verify_htpasswd_hash("wrong", &s256));

        let guard = SignedNonceGuard::default();
        let nonce = guard.issue("Vault");
        assert_eq!(guard.verify(&nonce, "Vault"), Some(true));
        assert_eq!(guard.verify(&nonce, "OtherRealm"), None);
        assert!(guard.check_and_record_nc(&nonce, 1));
        assert!(!guard.check_and_record_nc(&nonce, 1));
        assert!(guard.check_and_record_nc(&nonce, 2));

        let ha1 = compute_htdigest_ha1("alice", "Vault", "pass", DigestAlgorithm::Sha256);
        assert_eq!(ha1.len(), 64);
        let resp = compute_digest_qop_auth_response(
            DigestAlgorithm::Sha256,
            &ha1,
            "GET",
            "/v",
            &nonce,
            "00000001",
            "cn",
        );
        assert_eq!(resp.len(), 64);
    }
}
