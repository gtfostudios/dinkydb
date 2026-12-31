//! # `gtfo-sec` — `#![forbid(unsafe_code)]` Hardened Crypto, Auth, Path Jail & Redaction Primitives
//!
//! **Posture:** `#![forbid(unsafe_code)]`, zero host-specific constants, zero private paths,
//! zero network dependencies. Feature-gated (`ct`, `path`, `fs`, `redact`, `hash`, `blake3`,
//! `aead`, `auth`, `argon2`, `token`, `cli`) so callers compile only what they use.
//!
//! **Capabilities:**
//! - `ct`: Constant-time byte/string/fixed-array equality (`subtle`)
//! - `hash` / `blake3`: MD5, SHA-1, SHA-256, SHA-512, HMAC-SHA256, BLAKE3 (NEON on aarch64), Merkle trees
//! - `aead`: `SecretKey` zeroize-on-drop, HKDF-SHA256, XChaCha20-Poly1305 envelopes
//! - `auth` / `argon2`: `.htpasswd` (`$apr1$`, `{SHA}`, `{SHA256}`, DES-crypt, `$6$` SHA-512-CRYPT), RFC 7616 Digest, Argon2id
//! - `path` / `fs`: Relative-path validator, dangling-symlink-safe [`ensure_confined_output_path`], symlink-refusing [`atomic_write_file`]
//! - `redact`: Credential regex redaction, Trojan-Source bidi/ZW detection, and zero-regex [`scrub_untrusted_text`]
//!
//! **Anti-Patterns Avoided:**
//! - **NEVER** pull raw `md-5`/`sha1`/`sha2`/`hmac`/`subtle` when `gtfo-sec` is available.
//! - **ALWAYS** use [`ensure_confined_output_path`] for new output files (catches dangling symlink escapes).

#![forbid(unsafe_code)]

#[cfg(feature = "aead")]
pub mod aead;
#[cfg(feature = "auth")]
pub mod auth;
#[cfg(feature = "ct")]
pub mod ct;
#[cfg(feature = "auth")]
mod des_crypt;
#[cfg(feature = "fs")]
pub mod fs;
#[cfg(feature = "hash")]
pub mod hash;
#[cfg(feature = "blake3")]
pub mod merkle;
#[cfg(feature = "path")]
pub mod path;
#[cfg(feature = "redact")]
pub mod redact;
#[cfg(feature = "auth")]
pub mod sha512_crypt;
#[cfg(feature = "token")]
pub mod token;

#[cfg(feature = "aead")]
pub use aead::{
    hkdf_sha256_derive_key, open_envelope, open_envelope_aes256_gcm, open_xchacha20_poly1305,
    open_xchacha20_poly1305_in_place, seal_envelope, seal_envelope_aes256_gcm,
    seal_xchacha20_poly1305, seal_xchacha20_poly1305_in_place, AeadError, Aes256GcmCipher,
    SecretKey, AES_GCM_NONCE_LEN, AES_GCM_TAG_LEN, POLY1305_TAG_LEN, XCHACHA_NONCE_LEN,
};
#[cfg(feature = "auth")]
pub use auth::{
    compute_apr1_md5, compute_digest_qop_auth_response, compute_htdigest_ha1, hash_htpasswd_sha1,
    hash_htpasswd_sha256, parse_digest_auth_header, verify_htpasswd_hash, DigestAlgorithm,
    DigestCredentials, SignedNonceGuard,
};
#[cfg(feature = "argon2")]
pub use auth::{hash_argon2id, verify_argon2id};
#[cfg(feature = "ct")]
pub use ct::{ct_eq, ct_eq_fixed, ct_eq_str};
#[cfg(feature = "fs")]
pub use fs::{atomic_write_file, create_unique_temp, refuse_symlink};
#[cfg(feature = "hash")]
pub use hash::{
    hex_decode, hex_lower, hmac_sha256, hmac_sha256_hex, md5_bytes, md5_hex, sha1_bytes, sha1_hex,
    sha256_bytes, sha256_hex, sha512_bytes, sha512_hex, HashAlgorithm, HmacSha256,
};
#[cfg(feature = "blake3")]
pub use merkle::{
    blake3_bytes, blake3_derive_key, blake3_hex, blake3_keyed, blake3_page_checksum,
    merkle_branch_hash, merkle_leaf_hash, merkle_root, Blake3Hasher,
};
#[cfg(feature = "path")]
pub use path::{
    ensure_confined_output_path, ensure_confined_path, normalize_lex_path,
    strip_windows_verbatim_prefix, validate_relative_path, PathError,
};
#[cfg(feature = "redact")]
pub use redact::{
    contains_bidi_or_zw_attack, contains_bidi_or_zw_strict, redact_secrets, scrub_untrusted_text,
};
#[cfg(feature = "auth")]
pub use sha512_crypt::{compute_sha512_crypt, verify_sha512_crypt};
#[cfg(feature = "token")]
pub use token::{fill_entropy_bytes, random_bytes_32, random_token_b64url, UniqueIdGenerator};
