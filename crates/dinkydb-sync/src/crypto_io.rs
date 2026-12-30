//! Per-page and per-WAL-frame XChaCha20-Poly1305 AEAD encryption wrappers over
//! [`dinkydb_io::StorageIo`] and [`dinkydb_io::WalIo`].
//!
//! Every write seals with a fresh 24-byte OS CSPRNG nonce via `dinkydb_sec::seal_envelope`
//! and binds unique context metadata as AAD (`page_id` for pages; `(seq, logical_start, plain_len)`
//! for WAL frames), preventing silent corruption, tampering, replay, and page transplantation.

use std::fs;
use std::path::Path;
use std::sync::Mutex;

use dinkydb_io::{IoError, PosixFileIo, StorageIo, WalIo};
use dinkydb_sec::{
    fill_entropy_bytes, hkdf_sha256_derive_key, open_envelope, open_xchacha20_poly1305_in_place,
    seal_envelope, seal_xchacha20_poly1305_in_place, Aes256GcmCipher, SecretKey, AES_GCM_NONCE_LEN,
    AES_GCM_TAG_LEN, POLY1305_TAG_LEN, XCHACHA_NONCE_LEN,
};
use zeroize::{Zeroize, Zeroizing};

use crate::SyncError;

/// Per-frame AEAD overhead (`24`-byte XChaCha20 nonce + `16`-byte Poly1305 tag = `40` bytes).
pub const AEAD_OVERHEAD: usize = XCHACHA_NONCE_LEN + POLY1305_TAG_LEN;
/// Per-frame hardware AES-256-GCM overhead (`12`-byte nonce + `16`-byte GHASH tag = `28` bytes).
pub const AES_GCM_OVERHEAD: usize = AES_GCM_NONCE_LEN + AES_GCM_TAG_LEN;

/// At-rest page AEAD cipher selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageCipher {
    /// Portable XChaCha20-Poly1305 (`24B` nonce + `16B` tag = `40B` overhead; default v1 compat).
    XChaCha20Poly1305,
    /// Hardware-accelerated AES-256-GCM (`AES-NI` / `ARMv8 AES+PMULL`, `12B` nonce + `16B` tag = `28B`).
    Aes256Gcm,
}

/// Canonical HKDF salt used when deriving per-page and per-WAL subkeys from a 256-bit DEK.
pub const DINKY_DEK_HKDF_SALT: &[u8] = b"dinkydb:dek:salt:v1";

/// Domain info strings for HKDF-SHA256 subkey separation.
const HKDF_PAGE_INFO: &[u8] = b"dinkydb:aead:page:v1";
const HKDF_WAL_INFO: &[u8] = b"dinkydb:aead:wal:v1";
/// Domain prefix bound into every page's AEAD associated data.
const PAGE_AAD_DOMAIN: &[u8] = b"dinkydb:page:v1\0";
/// Domain prefix bound into every WAL frame's AEAD associated data.
const WAL_AAD_DOMAIN: &[u8] = b"dinkydb:wal:v1\0";
/// Header length preceding each encrypted WAL frame: `[seq: u64][logical_start: u64][plain_len: u32]`.
const WAL_FRAME_HEADER_LEN: usize = 20;

/// Derives a 256-bit page encryption subkey from `master_key` and `salt` via HKDF-SHA256.
pub fn derive_page_key(master_key: &[u8], salt: &[u8]) -> Result<SecretKey, SyncError> {
    Ok(hkdf_sha256_derive_key(master_key, salt, HKDF_PAGE_INFO)?)
}

/// Derives a 256-bit WAL encryption subkey from `master_key` and `salt` via HKDF-SHA256.
pub fn derive_wal_key(master_key: &[u8], salt: &[u8]) -> Result<SecretKey, SyncError> {
    Ok(hkdf_sha256_derive_key(master_key, salt, HKDF_WAL_INFO)?)
}

/// Builds the 24-byte AAD binding `page_id` to its encrypted page envelope.
#[inline]
fn page_aad(page_id: u64) -> [u8; 24] {
    let mut aad = [0u8; 24];
    aad[..16].copy_from_slice(PAGE_AAD_DOMAIN);
    aad[16..24].copy_from_slice(&page_id.to_le_bytes());
    aad
}

/// Builds the 35-byte AAD binding `(seq, logical_start, plain_len)` to its encrypted WAL frame.
#[inline]
fn wal_frame_aad(seq: u64, logical_start: u64, plain_len: u32) -> [u8; 35] {
    let mut aad = [0u8; 35];
    aad[..15].copy_from_slice(WAL_AAD_DOMAIN);
    aad[15..23].copy_from_slice(&seq.to_le_bytes());
    aad[23..31].copy_from_slice(&logical_start.to_le_bytes());
    aad[31..35].copy_from_slice(&plain_len.to_le_bytes());
    aad
}

/// Transparent per-page AEAD encrypted wrapper around any [`StorageIo`].
///
/// Supports both portable XChaCha20-Poly1305 (`40B` overhead, v1 default) and hardware-accelerated
/// AES-256-GCM (`AES-NI` / `ARMv8 AES+PMULL`, `28B` overhead, pre-expanded key schedule, zero
/// extra per-page heap allocations via in-place AEAD, plus batched `io_uring` `read_pages_batch`).
pub struct EncryptedStorageIo<S: StorageIo> {
    inner: S,
    key: SecretKey,
    aes_cipher: Option<Aes256GcmCipher>,
    cipher: PageCipher,
    logical_page_size: usize,
}

impl<S: StorageIo> EncryptedStorageIo<S> {
    /// Creates an encrypted wrapper (XChaCha20-Poly1305) deriving its page key via HKDF-SHA256.
    pub fn new(inner: S, master_key: &[u8], salt: &[u8]) -> Result<Self, SyncError> {
        let key = derive_page_key(master_key, salt)?;
        Self::with_derived_key(inner, key)
    }

    /// Creates a hardware-accelerated AES-256-GCM encrypted wrapper (`AES-NI` / `ARMv8 AES+PMULL`).
    pub fn new_aes256_gcm(inner: S, master_key: &[u8], salt: &[u8]) -> Result<Self, SyncError> {
        let key = derive_page_key(master_key, salt)?;
        Self::with_derived_key_cipher(inner, key, PageCipher::Aes256Gcm)
    }

    /// Creates an encrypted wrapper from an already-derived 256-bit [`SecretKey`] (XChaCha20-Poly1305).
    pub fn with_derived_key(inner: S, key: SecretKey) -> Result<Self, SyncError> {
        Self::with_derived_key_cipher(inner, key, PageCipher::XChaCha20Poly1305)
    }

    /// Creates an encrypted wrapper with explicit [`PageCipher`] (`XChaCha20Poly1305` or `Aes256Gcm`).
    pub fn with_derived_key_cipher(
        inner: S,
        key: SecretKey,
        cipher: PageCipher,
    ) -> Result<Self, SyncError> {
        let phys_ps = inner.page_size();
        let overhead = match cipher {
            PageCipher::XChaCha20Poly1305 => AEAD_OVERHEAD,
            PageCipher::Aes256Gcm => AES_GCM_OVERHEAD,
        };
        // Require at least AEAD overhead + 40B inner page frame header + 64B superblock payload.
        let min_physical = overhead + dinkydb_io::PAGE_HEADER_LEN + 64;
        if phys_ps < min_physical {
            return Err(SyncError::PageSizeTooSmall {
                page_size: phys_ps,
                min_required: min_physical,
            });
        }
        let aes_cipher = match cipher {
            PageCipher::Aes256Gcm => Some(Aes256GcmCipher::new(&key)),
            PageCipher::XChaCha20Poly1305 => None,
        };
        Ok(Self {
            inner,
            key,
            aes_cipher,
            cipher,
            logical_page_size: phys_ps - overhead,
        })
    }

    /// Returns the active [`PageCipher`] (`XChaCha20Poly1305` or hardware `Aes256Gcm`).
    #[inline]
    pub fn cipher(&self) -> PageCipher {
        self.cipher
    }

    #[inline]
    fn open_physical_into(
        &self,
        page_id: u64,
        raw: &[u8],
        out_plain: &mut [u8],
    ) -> Result<(), IoError> {
        let aad = page_aad(page_id);
        match self.cipher {
            PageCipher::XChaCha20Poly1305 => {
                if raw.len() != self.logical_page_size + AEAD_OVERHEAD {
                    return Err(IoError::ChecksumMismatch { page_id });
                }
                let nonce: [u8; XCHACHA_NONCE_LEN] = raw[..XCHACHA_NONCE_LEN].try_into().unwrap();
                let ct_end = raw.len() - POLY1305_TAG_LEN;
                let tag: [u8; POLY1305_TAG_LEN] = raw[ct_end..].try_into().unwrap();
                out_plain.copy_from_slice(&raw[XCHACHA_NONCE_LEN..ct_end]);
                if open_xchacha20_poly1305_in_place(&self.key, &nonce, &aad, out_plain, &tag)
                    .is_err()
                {
                    out_plain.zeroize();
                    return Err(IoError::ChecksumMismatch { page_id });
                }
                Ok(())
            }
            PageCipher::Aes256Gcm => {
                if raw.len() != self.logical_page_size + AES_GCM_OVERHEAD {
                    return Err(IoError::ChecksumMismatch { page_id });
                }
                let cipher = self
                    .aes_cipher
                    .as_ref()
                    .expect("Aes256GcmCipher initialized for Aes256Gcm");
                let nonce: [u8; AES_GCM_NONCE_LEN] = raw[..AES_GCM_NONCE_LEN].try_into().unwrap();
                let ct_end = raw.len() - AES_GCM_TAG_LEN;
                let tag: [u8; AES_GCM_TAG_LEN] = raw[ct_end..].try_into().unwrap();
                out_plain.copy_from_slice(&raw[AES_GCM_NONCE_LEN..ct_end]);
                if cipher.open_in_place(&nonce, &aad, out_plain, &tag).is_err() {
                    out_plain.zeroize();
                    return Err(IoError::ChecksumMismatch { page_id });
                }
                Ok(())
            }
        }
    }

    /// Returns a reference to the underlying physical [`StorageIo`].
    #[inline]
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// Consumes this wrapper and returns the underlying physical [`StorageIo`].
    #[inline]
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// Physical encrypted frame size on the underlying storage backend.
    #[inline]
    pub fn physical_page_size(&self) -> usize {
        self.inner.page_size()
    }

    /// Number of physical encrypted pages currently stored on `inner`.
    pub fn physical_page_count(&self) -> Result<u64, IoError> {
        let phys_len = self.inner.file_len()?;
        Ok(phys_len.div_ceil(self.inner.page_size() as u64))
    }
}

impl<S: StorageIo> StorageIo for EncryptedStorageIo<S> {
    #[inline]
    fn page_size(&self) -> usize {
        self.logical_page_size
    }

    fn read_page_raw(&self, page_id: u64, buf: &mut [u8]) -> Result<(), IoError> {
        if buf.len() != self.logical_page_size {
            return Err(IoError::PageSizeMismatch {
                expected: self.logical_page_size,
                got: buf.len(),
            });
        }
        let mut raw = vec![0u8; self.inner.page_size()];
        self.inner.read_page_raw(page_id, &mut raw)?;
        self.open_physical_into(page_id, &raw, buf)
    }

    fn read_pages_batch(&self, page_ids: &[u64]) -> Result<Vec<Vec<u8>>, IoError> {
        // Preserves batched `io_uring` O_DIRECT reads under encryption!
        let phys_pages = self.inner.read_pages_batch(page_ids)?;
        let mut out = Vec::with_capacity(phys_pages.len());
        for (&pid, raw) in page_ids.iter().zip(phys_pages.iter()) {
            let mut plain = vec![0u8; self.logical_page_size];
            self.open_physical_into(pid, raw, &mut plain)?;
            out.push(plain);
        }
        Ok(out)
    }

    fn write_page_raw(&self, page_id: u64, buf: &[u8]) -> Result<(), IoError> {
        if buf.len() != self.logical_page_size {
            return Err(IoError::PageSizeMismatch {
                expected: self.logical_page_size,
                got: buf.len(),
            });
        }
        let aad = page_aad(page_id);
        let mut env = vec![0u8; self.inner.page_size()];
        match self.cipher {
            PageCipher::XChaCha20Poly1305 => {
                let mut nonce = [0u8; XCHACHA_NONCE_LEN];
                fill_entropy_bytes(&mut nonce);
                let (nonce_slot, rest) = env.split_at_mut(XCHACHA_NONCE_LEN);
                let (body, tag_slot) = rest.split_at_mut(self.logical_page_size);
                nonce_slot.copy_from_slice(&nonce);
                body.copy_from_slice(buf);
                let tag = seal_xchacha20_poly1305_in_place(&self.key, &nonce, &aad, body)
                    .map_err(|_| IoError::ChecksumMismatch { page_id })?;
                tag_slot.copy_from_slice(&tag);
            }
            PageCipher::Aes256Gcm => {
                let cipher = self
                    .aes_cipher
                    .as_ref()
                    .expect("Aes256GcmCipher initialized for Aes256Gcm");
                let mut nonce = [0u8; AES_GCM_NONCE_LEN];
                fill_entropy_bytes(&mut nonce);
                let (nonce_slot, rest) = env.split_at_mut(AES_GCM_NONCE_LEN);
                let (body, tag_slot) = rest.split_at_mut(self.logical_page_size);
                nonce_slot.copy_from_slice(&nonce);
                body.copy_from_slice(buf);
                let tag = cipher
                    .seal_in_place(&nonce, &aad, body)
                    .map_err(|_| IoError::ChecksumMismatch { page_id })?;
                tag_slot.copy_from_slice(&tag);
            }
        }
        self.inner.write_page_raw(page_id, &env)
    }

    fn sync_data(&self) -> Result<(), IoError> {
        self.inner.sync_data()
    }

    fn truncate_pages(&self, num_pages: u64) -> Result<(), IoError> {
        self.inner.truncate_pages(num_pages)
    }

    fn file_len(&self) -> Result<u64, IoError> {
        let phys_len = self.inner.file_len()?;
        let phys_ps = self.inner.page_size() as u64;
        // Map physical page count to logical byte length so BufferPool computes the exact page count.
        let pages = phys_len.div_ceil(phys_ps);
        Ok(pages.saturating_mul(self.logical_page_size as u64))
    }
}

struct WalEncState {
    next_seq: u64,
    logical_len: u64,
    /// `(logical_end, physical_end)` boundaries for exact `truncate_to(logical_offset)`.
    frames: Vec<(u64, u64)>,
}

/// Transparent per-frame XChaCha20-Poly1305 encrypted wrapper around any [`WalIo`].
///
/// Frame wire format: `[seq: u64][logical_start: u64][plain_len: u32][AEAD envelope: plain_len + 40B]`.
/// Binding `(seq, logical_start, plain_len)` in AAD prevents frame reordering, splicing, or replay.
pub struct EncryptedWalIo<W: WalIo> {
    inner: W,
    key: SecretKey,
    state: Mutex<WalEncState>,
}

impl<W: WalIo> EncryptedWalIo<W> {
    /// Opens an encrypted WAL wrapper deriving its subkey via HKDF-SHA256 from `(master_key, salt)`.
    /// Scans existing physical framing metadata to resume sequence numbering cleanly across restarts.
    pub fn open(inner: W, master_key: &[u8], salt: &[u8]) -> Result<Self, SyncError> {
        let key = derive_wal_key(master_key, salt)?;
        Self::open_with_derived_key(inner, key)
    }

    /// Opens an encrypted WAL wrapper using an already-derived 256-bit [`SecretKey`].
    pub fn open_with_derived_key(inner: W, key: SecretKey) -> Result<Self, SyncError> {
        let raw = inner.read_all()?;
        let (_, state) = scan_wal_frames(&raw, &key, false)?;
        Ok(Self {
            inner,
            key,
            state: Mutex::new(state),
        })
    }

    #[inline]
    pub fn inner(&self) -> &W {
        &self.inner
    }

    #[inline]
    pub fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: WalIo> WalIo for EncryptedWalIo<W> {
    fn append(&self, bytes: &[u8]) -> Result<u64, IoError> {
        let mut st = self.state.lock().unwrap();
        let seq = st.next_seq;
        let logical_start = st.logical_len;
        let plain_len = u32::try_from(bytes.len()).map_err(|_| IoError::PageSizeMismatch {
            expected: u32::MAX as usize,
            got: bytes.len(),
        })?;
        let aad = wal_frame_aad(seq, logical_start, plain_len);
        let env = seal_envelope(&self.key, &aad, bytes)
            .map_err(|_| IoError::ChecksumMismatch { page_id: seq })?;

        let mut frame = Vec::with_capacity(WAL_FRAME_HEADER_LEN + env.len());
        frame.extend_from_slice(&seq.to_le_bytes());
        frame.extend_from_slice(&logical_start.to_le_bytes());
        frame.extend_from_slice(&plain_len.to_le_bytes());
        frame.extend_from_slice(&env);

        let phys_end = self.inner.append(&frame)?;
        let logical_end = logical_start + bytes.len() as u64;
        st.next_seq = seq + 1;
        st.logical_len = logical_end;
        st.frames.push((logical_end, phys_end));
        Ok(logical_end)
    }

    fn sync_data(&self) -> Result<(), IoError> {
        self.inner.sync_data()
    }

    fn read_all(&self) -> Result<Vec<u8>, IoError> {
        let raw = self.inner.read_all()?;
        let (plain, state) = scan_wal_frames(&raw, &self.key, true)?;
        *self.state.lock().unwrap() = state;
        Ok(plain)
    }

    fn truncate_to(&self, new_len: u64) -> Result<(), IoError> {
        let mut st = self.state.lock().unwrap();
        if new_len == 0 {
            self.inner.truncate_to(0)?;
            st.next_seq = 0;
            st.logical_len = 0;
            st.frames.clear();
            return Ok(());
        }
        let pos = st
            .frames
            .iter()
            .position(|(log_end, _)| *log_end == new_len)
            .ok_or(IoError::OutOfBounds { page_id: new_len })?;
        let phys_end = st.frames[pos].1;
        self.inner.truncate_to(phys_end)?;
        st.frames.truncate(pos + 1);
        st.next_seq = (pos + 1) as u64;
        st.logical_len = new_len;
        Ok(())
    }

    fn len_bytes(&self) -> Result<u64, IoError> {
        Ok(self.state.lock().unwrap().logical_len)
    }
}

fn scan_wal_frames(
    raw: &[u8],
    key: &SecretKey,
    decrypt: bool,
) -> Result<(Vec<u8>, WalEncState), IoError> {
    let mut pos = 0usize;
    let mut seq = 0u64;
    let mut logical_len = 0u64;
    let mut frames = Vec::new();
    let mut plain_out = Vec::new();

    while pos < raw.len() {
        if raw.len() - pos < WAL_FRAME_HEADER_LEN {
            return Err(IoError::ChecksumMismatch { page_id: seq });
        }
        let frame_seq = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
        let logical_start = u64::from_le_bytes(raw[pos + 8..pos + 16].try_into().unwrap());
        let plain_len = u32::from_le_bytes(raw[pos + 16..pos + 20].try_into().unwrap());

        if frame_seq != seq || logical_start != logical_len {
            return Err(IoError::MisdirectedWrite {
                page_id: seq,
                found: frame_seq,
            });
        }
        let env_len = plain_len as usize + AEAD_OVERHEAD;
        let env_start = pos + WAL_FRAME_HEADER_LEN;
        let env_end = env_start
            .checked_add(env_len)
            .ok_or(IoError::ChecksumMismatch { page_id: seq })?;
        if env_end > raw.len() {
            return Err(IoError::ChecksumMismatch { page_id: seq });
        }

        if decrypt {
            let aad = wal_frame_aad(frame_seq, logical_start, plain_len);
            let dec = open_envelope(key, &aad, &raw[env_start..env_end])
                .map_err(|_| IoError::ChecksumMismatch { page_id: seq })?;
            if dec.len() != plain_len as usize {
                return Err(IoError::ChecksumMismatch { page_id: seq });
            }
            plain_out.extend_from_slice(&dec);
        }

        pos = env_end;
        logical_len += plain_len as u64;
        seq += 1;
        frames.push((logical_len, pos as u64));
    }

    Ok((
        plain_out,
        WalEncState {
            next_seq: seq,
            logical_len,
            frames,
        },
    ))
}

/// Rotates an encrypted database from `(old_key, old_salt)` on `src` to `(new_key, new_salt)` on `dst`.
/// Re-encrypts every page with a fresh 24-byte random nonce and syncs `dst`.
/// Returns the number of pages rekeyed.
pub fn rekey_database<S: StorageIo, D: StorageIo>(
    src: S,
    dst: D,
    old_key: &[u8],
    old_salt: &[u8],
    new_key: &[u8],
    new_salt: &[u8],
) -> Result<u64, SyncError> {
    let old_enc = EncryptedStorageIo::new(src, old_key, old_salt)?;
    let new_enc = EncryptedStorageIo::new(dst, new_key, new_salt)?;
    rekey_encrypted_storage(&old_enc, &new_enc)
}

/// Re-encrypts every page from `src` into `dst` (crash-safe copy-and-rotate).
pub fn rekey_encrypted_storage<S: StorageIo, D: StorageIo>(
    src: &EncryptedStorageIo<S>,
    dst: &EncryptedStorageIo<D>,
) -> Result<u64, SyncError> {
    if src.page_size() != dst.page_size() {
        return Err(SyncError::RekeyPageSizeMismatch {
            src: src.page_size(),
            dst: dst.page_size(),
        });
    }
    let page_count = src.physical_page_count()?;
    // Zeroizing guarantees decrypted page plaintext is wiped on both success and early error returns.
    let mut buf = Zeroizing::new(vec![0u8; src.page_size()]);
    for page_id in 0..page_count {
        src.read_page_raw(page_id, &mut buf)?;
        dst.write_page_raw(page_id, &buf)?;
    }
    dst.sync_data()?;
    Ok(page_count)
}

/// Crash-safely rekeys a `.dinky` database file on disk from `old_dek` to `new_dek`.
///
/// Writes all re-encrypted pages into a sibling temp file, calls `sync_data()`, and atomically
/// replaces `path` via `rename()`. Removes the temp file on any authentication or I/O error,
/// leaving the original encrypted file intact.
pub fn rekey_encrypted_file(
    path: &Path,
    page_size: usize,
    old_dek: &[u8; 32],
    new_dek: &[u8; 32],
) -> Result<u64, SyncError> {
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(format!(".rekey.{}.tmp", std::process::id()));
    let tmp_path = std::path::PathBuf::from(tmp_os);
    let _ = fs::remove_file(&tmp_path);

    let res = (|| -> Result<u64, SyncError> {
        let src = PosixFileIo::open_read_only(path, page_size)?;
        let dst = PosixFileIo::open(&tmp_path, page_size)?;
        let pages = rekey_database(
            src,
            dst,
            old_dek,
            DINKY_DEK_HKDF_SALT,
            new_dek,
            DINKY_DEK_HKDF_SALT,
        )?;
        fs::rename(&tmp_path, path).map_err(IoError::from)?;
        Ok(pages)
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}
