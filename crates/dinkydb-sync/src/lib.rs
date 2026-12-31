#![forbid(unsafe_code)]
//! BLAKE3 Content-Addressed Prolly/Merkle branching, time-travel, O(diff) delta sync,
//! and per-page XChaCha20-Poly1305 AEAD encryption for `dinkydb`.
//!
//! All cryptographic hashing, Merkle digests, constant-time comparisons, HKDF key derivation,
//! and AEAD envelope sealing/opening delegate directly to `dinkydb_sec`.

pub mod branch;
pub mod crypto_io;
pub mod kms;
pub mod prolly;
pub mod tpm2;

use thiserror::Error;

pub use branch::{
    checkout_into_engine, commit_engine_table, restore_engine_table, snapshot_engine_table,
    BranchStore, CommitNode, MergeConflict, MergeReport, BRANCH_CHUNKS_TABLE, BRANCH_META_TABLE,
};
pub use crypto_io::{
    derive_page_key, derive_wal_key, rekey_database, rekey_encrypted_file, rekey_encrypted_storage,
    EncryptedStorageIo, EncryptedWalIo, PageCipher, AEAD_OVERHEAD, AES_GCM_OVERHEAD,
    DINKY_DEK_HKDF_SALT,
};
pub use kms::{
    key_envelope_path, zeroize_key, KeyEnvelope, KeyProvider, KeyResolver, PrimarySlot,
    RecoverySlot, ResolvedKey, DKMS_MAGIC, DKMS_VERSION,
};
pub use prolly::{
    decode_patch, encode_patch, ChunkStore, DiffOp, DiffResult, ProllyNode, ProllyTree, SyncPatch,
    DEFAULT_FANOUT_BITS, EMPTY_ROOT, MAX_CHUNK_LEN,
};
pub use tpm2::{
    default_ecc_p256_srk_template, mask_to_pcr_select, pcrs_to_mask, LinuxTpm2Transport,
    MockTpm2Transport, Tpm2Device, Tpm2SealedBlob, Tpm2Transport, DEFAULT_TPM_DEVICE,
};

/// Key-value pair stored in Prolly trees and table snapshots.
pub type KvEntry = (Vec<u8>, Vec<u8>);

/// Errors produced by Prolly sync, branching/merging, patch decoding, and AEAD storage wrappers.
#[derive(Debug, Error)]
pub enum SyncError {
    #[error("missing content-addressed Prolly chunk: {hash_hex}")]
    MissingChunk { hash_hex: String },
    #[error("corrupt Prolly chunk payload: {0}")]
    CorruptChunk(&'static str),
    #[error("branch '{0}' not found")]
    BranchNotFound(String),
    #[error("branch '{0}' already exists")]
    BranchAlreadyExists(String),
    #[error("commit or ref '{0}' not found")]
    RefNotFound(String),
    #[error("3-way merge conflict on {conflicts:?} key(s)")]
    MergeConflict { conflicts: Vec<MergeConflict> },
    #[error("invalid delta patch: {0}")]
    InvalidPatch(&'static str),
    #[error("delta patch base root mismatch")]
    PatchBaseMismatch,
    #[error("delta patch target root verification failed")]
    PatchRootMismatch,
    #[error("AEAD cryptographic error: {0}")]
    Crypto(#[from] dinkydb_sec::AeadError),
    #[error("physical page size {page_size} is too small for AEAD overhead ({min_required}+ bytes required)")]
    PageSizeTooSmall {
        page_size: usize,
        min_required: usize,
    },
    #[error("rekey source/destination page sizes differ (src={src}, dst={dst})")]
    RekeyPageSizeMismatch { src: usize, dst: usize },
    #[error("TPM 2.0 device unavailable: {0}")]
    Tpm2Unavailable(String),
    #[error("TPM 2.0 protocol error: {0}")]
    Tpm2Protocol(String),
    #[error(
        "TPM 2.0 command 0x{command_code:08x} failed with response code 0x{response_code:08x}"
    )]
    Tpm2CommandFailed {
        command_code: u32,
        response_code: u32,
    },
    #[error("KMS envelope format error: {0}")]
    KmsFormat(String),
    #[error("no configured KMS key provider available: {0}")]
    KmsNoProvider(String),
    #[error("failed to unlock KMS key envelope: {0}")]
    KmsUnlockFailed(String),
    #[error("invalid encryption key length: expected {expected} bytes, got {got}")]
    InvalidKeyLength { expected: usize, got: usize },
    #[error("storage I/O error: {0}")]
    Io(#[from] dinkydb_io::IoError),
    #[error("core storage error: {0}")]
    Core(#[from] dinkydb_core::CoreError),
    #[error("transaction error: {0}")]
    Tx(#[from] dinkydb_core::TxError),
}

/// Formats a 32-byte digest as lowercase 64-char hex without pulling in `gtfo-sec`'s `hash` feature.
pub(crate) fn hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
