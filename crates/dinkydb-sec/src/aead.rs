//! `#![forbid(unsafe_code)]` authenticated encryption (hardware-accelerated AES-256-GCM via
//! AES-NI / ARMv8 AES + portable XChaCha20-Poly1305) & HKDF-SHA256 key derivation with
//! automatic zeroization on drop (`zeroize`) and zero-allocation in-place page APIs.

use aes_gcm::aead::AeadInPlace as AesAeadInPlace;
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// 256-bit symmetric key that automatically zeroes its backing memory on drop and redacts `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; 32]);

impl SecretKey {
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

/// Errors returned during AEAD encryption or decryption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AeadError {
    EncryptFailed,
    AuthFailed,
    EnvelopeTooShort,
    KeyDerivationFailed,
}

impl fmt::Display for AeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EncryptFailed => write!(f, "AEAD encryption failed"),
            Self::AuthFailed => write!(f, "AEAD authentication tag verification failed"),
            Self::EnvelopeTooShort => write!(f, "AEAD envelope shorter than nonce + tag overhead"),
            Self::KeyDerivationFailed => write!(f, "HKDF key derivation failed"),
        }
    }
}

impl std::error::Error for AeadError {}

/// Overhead of an XChaCha20-Poly1305 envelope (`24`-byte nonce + `16`-byte Poly1305 tag).
pub const XCHACHA_NONCE_LEN: usize = 24;
pub const POLY1305_TAG_LEN: usize = 16;

/// Overhead of a hardware-accelerated AES-256-GCM envelope (`12`-byte nonce + `16`-byte GHASH tag).
pub const AES_GCM_NONCE_LEN: usize = 12;
pub const AES_GCM_TAG_LEN: usize = 16;

/// Pre-expanded hardware-accelerated AES-256-GCM cipher (avoids per-page AES key schedule setup).
///
/// Automatically dispatches to Intel/AMD `AES-NI` + `PCLMULQDQ` on `x86_64` and `ARMv8 AES` +
/// `PMULL` on `aarch64` with zero `unsafe` in caller crates.
pub struct Aes256GcmCipher {
    inner: Aes256Gcm,
}

impl fmt::Debug for Aes256GcmCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Aes256GcmCipher([REDACTED])")
    }
}

impl Aes256GcmCipher {
    #[inline]
    pub fn new(key: &SecretKey) -> Self {
        Self {
            inner: <Aes256Gcm as KeyInit>::new(key.as_bytes().into()),
        }
    }

    /// Encrypts `buf` in place and returns the 16-byte authentication tag (zero heap allocations).
    #[inline]
    pub fn seal_in_place(
        &self,
        nonce: &[u8; AES_GCM_NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; AES_GCM_TAG_LEN], AeadError> {
        let tag = AesAeadInPlace::encrypt_in_place_detached(
            &self.inner,
            AesNonce::from_slice(nonce),
            aad,
            buf,
        )
        .map_err(|_| AeadError::EncryptFailed)?;
        let mut out = [0u8; AES_GCM_TAG_LEN];
        out.copy_from_slice(tag.as_slice());
        Ok(out)
    }

    /// Decrypts and authenticates `buf` in place against `tag` (zero heap allocations).
    #[inline]
    pub fn open_in_place(
        &self,
        nonce: &[u8; AES_GCM_NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; AES_GCM_TAG_LEN],
    ) -> Result<(), AeadError> {
        AesAeadInPlace::decrypt_in_place_detached(
            &self.inner,
            AesNonce::from_slice(nonce),
            aad,
            buf,
            tag.into(),
        )
        .map_err(|_| AeadError::AuthFailed)
    }
}

/// Derives a 256-bit [`SecretKey`] via RFC 5869 HKDF-SHA256.
pub fn hkdf_sha256_derive_key(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
) -> Result<SecretKey, AeadError> {
    let hk = Hkdf::<Sha256>::new(if salt.is_empty() { None } else { Some(salt) }, ikm);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .map_err(|_| AeadError::KeyDerivationFailed)?;
    Ok(SecretKey(okm))
}

/// Encrypts `plaintext` with XChaCha20-Poly1305 using explicit 24-byte `nonce` and associated data `aad`.
pub fn seal_xchacha20_poly1305(
    key: &SecretKey,
    nonce: &[u8; XCHACHA_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, AeadError> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| AeadError::EncryptFailed)
}

/// Encrypts `buf` in place with XChaCha20-Poly1305, returning the detached 16-byte tag (zero allocs).
#[inline]
pub fn seal_xchacha20_poly1305_in_place(
    key: &SecretKey,
    nonce: &[u8; XCHACHA_NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; POLY1305_TAG_LEN], AeadError> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let tag = cipher
        .encrypt_in_place_detached(XNonce::from_slice(nonce), aad, buf)
        .map_err(|_| AeadError::EncryptFailed)?;
    let mut out = [0u8; POLY1305_TAG_LEN];
    out.copy_from_slice(tag.as_slice());
    Ok(out)
}

/// Decrypts and authenticates ciphertext produced by [`seal_xchacha20_poly1305`].
pub fn open_xchacha20_poly1305(
    key: &SecretKey,
    nonce: &[u8; XCHACHA_NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, AeadError> {
    if ciphertext.len() < POLY1305_TAG_LEN {
        return Err(AeadError::EnvelopeTooShort);
    }
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| AeadError::AuthFailed)
}

/// Decrypts `buf` in place with XChaCha20-Poly1305 against detached 16-byte `tag` (zero allocs).
#[inline]
pub fn open_xchacha20_poly1305_in_place(
    key: &SecretKey,
    nonce: &[u8; XCHACHA_NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; POLY1305_TAG_LEN],
) -> Result<(), AeadError> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    cipher
        .decrypt_in_place_detached(XNonce::from_slice(nonce), aad, buf, tag.into())
        .map_err(|_| AeadError::AuthFailed)
}

/// Seals a self-contained `[24B random OS nonce][ciphertext + 16B Poly1305 tag]` envelope.
///
/// Always pass unique `aad` (e.g. `page_id || epoch || table_id`) so envelopes cannot be transplanted.
pub fn seal_envelope(key: &SecretKey, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, AeadError> {
    let mut out = vec![0u8; XCHACHA_NONCE_LEN + plaintext.len() + POLY1305_TAG_LEN];
    let (nonce_slot, rest) = out.split_at_mut(XCHACHA_NONCE_LEN);
    let (body, tag_slot) = rest.split_at_mut(plaintext.len());
    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    crate::token::fill_entropy_bytes(&mut nonce);
    nonce_slot.copy_from_slice(&nonce);
    body.copy_from_slice(plaintext);
    let tag = seal_xchacha20_poly1305_in_place(key, &nonce, aad, body)?;
    tag_slot.copy_from_slice(&tag);
    Ok(out)
}

/// Opens and authenticates an envelope created by [`seal_envelope`].
pub fn open_envelope(key: &SecretKey, aad: &[u8], envelope: &[u8]) -> Result<Vec<u8>, AeadError> {
    if envelope.len() < XCHACHA_NONCE_LEN + POLY1305_TAG_LEN {
        return Err(AeadError::EnvelopeTooShort);
    }
    let nonce: [u8; XCHACHA_NONCE_LEN] = envelope[..XCHACHA_NONCE_LEN]
        .try_into()
        .map_err(|_| AeadError::EnvelopeTooShort)?;
    let ct_end = envelope.len() - POLY1305_TAG_LEN;
    let tag: [u8; POLY1305_TAG_LEN] = envelope[ct_end..]
        .try_into()
        .map_err(|_| AeadError::EnvelopeTooShort)?;
    let mut plain = envelope[XCHACHA_NONCE_LEN..ct_end].to_vec();
    open_xchacha20_poly1305_in_place(key, &nonce, aad, &mut plain, &tag)?;
    Ok(plain)
}

/// Seals a self-contained hardware-accelerated `[12B random OS nonce][ciphertext + 16B AES-GCM tag]`
/// envelope (`28 B` overhead).
pub fn seal_envelope_aes256_gcm(
    key: &SecretKey,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, AeadError> {
    let cipher = Aes256GcmCipher::new(key);
    let mut out = vec![0u8; AES_GCM_NONCE_LEN + plaintext.len() + AES_GCM_TAG_LEN];
    let (nonce_slot, rest) = out.split_at_mut(AES_GCM_NONCE_LEN);
    let (body, tag_slot) = rest.split_at_mut(plaintext.len());
    let mut nonce = [0u8; AES_GCM_NONCE_LEN];
    crate::token::fill_entropy_bytes(&mut nonce);
    nonce_slot.copy_from_slice(&nonce);
    body.copy_from_slice(plaintext);
    let tag = cipher.seal_in_place(&nonce, aad, body)?;
    tag_slot.copy_from_slice(&tag);
    Ok(out)
}

/// Opens and authenticates an envelope created by [`seal_envelope_aes256_gcm`].
pub fn open_envelope_aes256_gcm(
    key: &SecretKey,
    aad: &[u8],
    envelope: &[u8],
) -> Result<Vec<u8>, AeadError> {
    if envelope.len() < AES_GCM_NONCE_LEN + AES_GCM_TAG_LEN {
        return Err(AeadError::EnvelopeTooShort);
    }
    let cipher = Aes256GcmCipher::new(key);
    let nonce: [u8; AES_GCM_NONCE_LEN] = envelope[..AES_GCM_NONCE_LEN]
        .try_into()
        .map_err(|_| AeadError::EnvelopeTooShort)?;
    let ct_end = envelope.len() - AES_GCM_TAG_LEN;
    let tag: [u8; AES_GCM_TAG_LEN] = envelope[ct_end..]
        .try_into()
        .map_err(|_| AeadError::EnvelopeTooShort)?;
    let mut plain = envelope[AES_GCM_NONCE_LEN..ct_end].to_vec();
    cipher.open_in_place(&nonce, aad, &mut plain, &tag)?;
    Ok(plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrip_and_aad_tamper_rejection() {
        let key = hkdf_sha256_derive_key(b"master-secret", b"salt-1", b"dinkydb:page:v1").unwrap();
        assert_eq!(format!("{key:?}"), "SecretKey([REDACTED])");

        let aad = 42u64.to_le_bytes();
        let plain = b"sensitive database page payload";
        let env = seal_envelope(&key, &aad, plain).unwrap();
        assert_eq!(open_envelope(&key, &aad, &env).unwrap(), plain);

        // Wrong AAD (e.g. transplanted page_id) must fail authentication.
        let wrong_aad = 43u64.to_le_bytes();
        assert_eq!(
            open_envelope(&key, &wrong_aad, &env),
            Err(AeadError::AuthFailed)
        );

        // Single bitflip in ciphertext must fail authentication.
        let mut tampered = env.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(
            open_envelope(&key, &aad, &tampered),
            Err(AeadError::AuthFailed)
        );
    }

    #[test]
    fn aes256_gcm_hardware_in_place_and_envelope_roundtrip() {
        let key = hkdf_sha256_derive_key(b"master-secret", b"salt-2", b"dinkydb:page:v2").unwrap();
        let aad = 77u64.to_le_bytes();
        let plain = vec![0x5au8; 16_384];

        let env = seal_envelope_aes256_gcm(&key, &aad, &plain).unwrap();
        assert_eq!(env.len(), AES_GCM_NONCE_LEN + plain.len() + AES_GCM_TAG_LEN);
        assert_eq!(open_envelope_aes256_gcm(&key, &aad, &env).unwrap(), plain);

        // In-place zero-alloc path
        let cipher = Aes256GcmCipher::new(&key);
        let nonce = [7u8; AES_GCM_NONCE_LEN];
        let mut buf = plain.clone();
        let tag = cipher.seal_in_place(&nonce, &aad, &mut buf).unwrap();
        assert_ne!(buf, plain);
        cipher.open_in_place(&nonce, &aad, &mut buf, &tag).unwrap();
        assert_eq!(buf, plain);

        // Tamper detection
        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        assert_eq!(
            cipher.open_in_place(&nonce, &aad, &mut buf, &bad_tag),
            Err(AeadError::AuthFailed)
        );
    }
}
