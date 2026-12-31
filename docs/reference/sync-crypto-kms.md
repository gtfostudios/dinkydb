# sync-crypto-kms

BLAKE3 content-addressed Prolly/Merkle tree sync, Git-like branching with 3-way merge, per-page and per-WAL AEAD encryption (`XChaCha20-Poly1305` and hardware `AES-256-GCM`), 2-slot `DKMS` v1 key envelope KMS, pure-Rust TPM 2.0 sealing over `/dev/tpmrm0`, and crash-safe database rekeying.

- **Kind:** Sync
- **Status:** Built-in
- **AI Spec:** [docs/ai/reference/sync-crypto-kms.txt](../ai/reference/sync-crypto-kms.txt)

## Overview

`dinkydb-sync` provides content-addressed replication, branching, and encryption-at-rest primitives (`#![forbid(unsafe_code)]`), delegating hashing, HKDF, constant-time equality, and AEAD operations to `dinkydb_sec`. `ProllyTree` builds canonical, history-independent trees in `ChunkStore` so identical subtrees are skipped in `O(1)` during `diff` and transmitted via authenticated `DKPATCH1` patches. `BranchStore` maintains an immutable commit DAG with branch refs, time-travel checkout, and 3-way merge.

Encryption wrappers `EncryptedStorageIo` and `EncryptedWalIo` seal every page and WAL frame with fresh OS CSPRNG nonces and domain-separated AAD binding (`page_id` for pages; `(seq, logical_start, plain_len)` for WAL frames). Key management uses the 2-slot `DKMS` v1 envelope (`<db>.dinky.key`, mode `0600`) supporting Slot 0 auto-unlock (TPM 2.0 sealed DEK via `LinuxTpm2Transport`, systemd credential, local key file, or external hardware KEK) and Slot 1 offline recovery passphrase.

## Summary Table

| Item | Syntax | Context / Scope | Default | TOML / CLI Key |
| --- | --- | --- | --- | --- |
| `ProllyTree` | `ProllyTree::from_sorted_entries(store, entries)` | `dinkydb_sync::prolly` | `DEFAULT_FANOUT_BITS=5` | `dinky diff` |
| `EMPTY_ROOT` | `pub const EMPTY_ROOT: [u8; 32] = [0u8; 32]` | `dinkydb_sync::prolly` | `[0; 32]` | None |
| `DEFAULT_FANOUT_BITS` | `pub const DEFAULT_FANOUT_BITS: u32 = 5` | `dinkydb_sync::prolly` | `5` (avg fan-out 32) | None |
| `MAX_CHUNK_LEN` | `pub const MAX_CHUNK_LEN: usize = 256` | `dinkydb_sync::prolly` | `256` | None |
| `ProllyNode` | `pub enum ProllyNode { Leaf, Branch }` | `dinkydb_sync::prolly` | None | None |
| `BranchEntry` | `pub struct BranchEntry { min_key, max_key, hash, entry_count }` | `dinkydb_sync::prolly` | None | None |
| `ChunkStore` | `ChunkStore::new()` | `dinkydb_sync::prolly` | empty | None |
| `DiffOp` | `pub enum DiffOp { Insert, Update, Delete }` | `dinkydb_sync::prolly` | None | None |
| `DiffResult` | `pub struct DiffResult { ops, subtrees_skipped, entries_skipped, nodes_visited }` | `dinkydb_sync::prolly` | None | None |
| `SyncPatch` | `pub struct SyncPatch { base_root, target_root, ops }` | `dinkydb_sync::prolly` | None | None |
| `encode_patch` | `encode_patch(base_root, target_root, ops) -> Vec<u8>` | `dinkydb_sync::prolly` | `DKPATCH1` | None |
| `decode_patch` | `decode_patch(bytes) -> Result<SyncPatch, SyncError>` | `dinkydb_sync::prolly` | None | None |
| `BranchStore` | `BranchStore::new()` | `dinkydb_sync::branch` | empty | None |
| `CommitNode` | `pub struct CommitNode { id, parent, second_parent, table_roots, timestamp, message }` | `dinkydb_sync::branch` | None | None |
| `MergeConflict` | `pub struct MergeConflict { table, key, base, ours, theirs }` | `dinkydb_sync::branch` | None | None |
| `MergeReport` | `pub struct MergeReport { commit_id, base_commit, target_branch, source_branch, table, fast_forward, merged_root, applied_ops, subtrees_skipped }` | `dinkydb_sync::branch` | None | None |
| `snapshot_engine_table` | `snapshot_engine_table(engine, table) -> Result<Vec<KvEntry>, SyncError>` | `dinkydb_sync::branch` | None | None |
| `restore_engine_table` | `restore_engine_table(engine, table, entries)` | `dinkydb_sync::branch` | None | None |
| `commit_engine_table` | `commit_engine_table(store, engine, branch, table, msg)` | `dinkydb_sync::branch` | None | None |
| `checkout_into_engine` | `checkout_into_engine(store, engine, branch_or_commit, table)` | `dinkydb_sync::branch` | None | None |
| `EncryptedStorageIo` | `EncryptedStorageIo::new(inner, master_key, salt)` | `dinkydb_sync::crypto_io` | `XChaCha20Poly1305` | `encryption.enabled` |
| `EncryptedWalIo` | `EncryptedWalIo::open(inner, master_key, salt)` | `dinkydb_sync::crypto_io` | `XChaCha20Poly1305` | `encryption.enabled` |
| `PageCipher` | `pub enum PageCipher { XChaCha20Poly1305, Aes256Gcm }` | `dinkydb_sync::crypto_io` | `XChaCha20Poly1305` | None |
| `AEAD_OVERHEAD` | `pub const AEAD_OVERHEAD: usize = 40` | `dinkydb_sync::crypto_io` | `40` (24B nonce + 16B tag) | None |
| `AES_GCM_OVERHEAD` | `pub const AES_GCM_OVERHEAD: usize = 28` | `dinkydb_sync::crypto_io` | `28` (12B nonce + 16B tag) | None |
| `DINKY_DEK_HKDF_SALT` | `pub const DINKY_DEK_HKDF_SALT: &[u8] = b"dinkydb:dek:salt:v1"` | `dinkydb_sync::crypto_io` | `b"dinkydb:dek:salt:v1"` | None |
| `derive_page_key` | `derive_page_key(master_key, salt) -> Result<SecretKey, SyncError>` | `dinkydb_sync::crypto_io` | None | None |
| `derive_wal_key` | `derive_wal_key(master_key, salt) -> Result<SecretKey, SyncError>` | `dinkydb_sync::crypto_io` | None | None |
| `rekey_database` | `rekey_database(src, dst, old_key, old_salt, new_key, new_salt)` | `dinkydb_sync::crypto_io` | None | `dinky kms rekey` |
| `rekey_encrypted_storage` | `rekey_encrypted_storage(src, dst) -> Result<u64, SyncError>` | `dinkydb_sync::crypto_io` | None | None |
| `rekey_encrypted_file` | `rekey_encrypted_file(path, page_size, old_dek, new_dek)` | `dinkydb_sync::crypto_io` | None | `dinky kms rekey` |
| `KeyEnvelope` | `KeyEnvelope::new(primary, recovery)` | `dinkydb_sync::kms` | `DKMS` v1 | `dinky kms status` |
| `DKMS_MAGIC` | `pub const DKMS_MAGIC: &[u8; 4] = b"DKMS"` | `dinkydb_sync::kms` | `b"DKMS"` | None |
| `DKMS_VERSION` | `pub const DKMS_VERSION: u16 = 1` | `dinkydb_sync::kms` | `1` | None |
| `PrimarySlot` | `pub enum PrimarySlot { Tpm2Sealed, SystemdCred, KeyFileWrapped, ExternalKek }` | `dinkydb_sync::kms` | None | `encryption.tpm2`, `encryption.systemd_cred_name`, `encryption.key_file` |
| `RecoverySlot` | `RecoverySlot::wrap(envelope_id, passphrase, dek)` | `dinkydb_sync::kms` | `iterations=4`, `mem_kib=256` | `encryption.recovery_slot` |
| `KeyProvider` | `pub enum KeyProvider { Tpm2, SystemdCred, KeyFile, ExternalKek, RecoveryPassphrase }` | `dinkydb_sync::kms` | None | None |
| `KeyResolver` | `KeyResolver::resolve_or_init(db_path, cfg, recovery_passphrase)` | `dinkydb_sync::kms` | None | `dinky kms init` |
| `ResolvedKey` | `pub struct ResolvedKey { provider, envelope_path, ... }` | `dinkydb_sync::kms` | None | None |
| `key_envelope_path` | `key_envelope_path(db_path: &Path) -> PathBuf` | `dinkydb_sync::kms` | `<db>.dinky.key` | None |
| `zeroize_key` | `zeroize_key(bytes: &mut [u8])` | `dinkydb_sync::kms` | None | None |
| `Tpm2Mode` | `pub enum Tpm2Mode { Auto, Required, Off }` | `dinkydb_core` | `Auto` | `encryption.tpm2` |
| `Tpm2Device` | `Tpm2Device::open_default()` | `dinkydb_sync::tpm2` | `/dev/tpmrm0` | `dinky kms tpm-status` |
| `Tpm2SealedBlob` | `pub struct Tpm2SealedBlob { pcr_mask, srk_template, priv_blob, pub_blob }` | `dinkydb_sync::tpm2` | None | `encryption.tpm2_pcrs` |
| `Tpm2Transport` | `pub trait Tpm2Transport: Send + Sync` | `dinkydb_sync::tpm2` | None | None |
| `LinuxTpm2Transport` | `LinuxTpm2Transport::open_default()` | `dinkydb_sync::tpm2` | `/dev/tpmrm0` | `--device` |
| `MockTpm2Transport` | `MockTpm2Transport::new()` | `dinkydb_sync::tpm2` | in-memory mock | None |
| `pcrs_to_mask` | `pcrs_to_mask(pcrs: &[u8]) -> Result<u32, SyncError>` | `dinkydb_sync::tpm2` | None | `encryption.tpm2_pcrs` |
| `mask_to_pcr_select` | `mask_to_pcr_select(pcr_mask: u32) -> [u8; 3]` | `dinkydb_sync::tpm2` | None | None |
| `default_ecc_p256_srk_template` | `default_ecc_p256_srk_template() -> Vec<u8>` | `dinkydb_sync::tpm2` | ECC NIST P-256 | None |
| `SyncError` | `pub enum SyncError` | `dinkydb_sync` | None | None |

## Concise Examples

```bash
# Check TPM 2.0 availability and initialize a 2-slot KMS envelope
dinky kms tpm-status
dinky kms init app.dinky --tpm2 --pcr 0,2,7 --recovery-passphrase-file recovery.pass
dinky kms status app.dinky

# Crash-safe key rotation
dinky kms rekey app.dinky --old-key-file old.key --new-key-file new.key
```

```rust
use dinkydb_sync::{BranchStore, ChunkStore, ProllyTree, decode_patch, encode_patch};

let mut store = ChunkStore::new();
let r1 = ProllyTree::from_sorted_entries(&mut store, &[(b"a".to_vec(), b"1".to_vec())]);
let r2 = ProllyTree::from_sorted_entries(&mut store, &[
    (b"a".to_vec(), b"1".to_vec()),
    (b"b".to_vec(), b"2".to_vec()),
]);
let diff = ProllyTree::diff(&store, &r1, &r2)?;
let patch_bytes = encode_patch(&r1, &r2, &diff.ops);
let patch = decode_patch(&patch_bytes)?;
assert_eq!(ProllyTree::apply_patch(&mut store, &patch)?, r2);

let mut branches = BranchStore::new();
branches.commit_table_snapshot("main", "kv", &[(b"a".to_vec(), b"1".to_vec())], "init")?;
branches.create_branch("feature", "main")?;
```

## Item Reference

### `ProllyTree`
Stateless operations over BLAKE3 content-addressed Prolly trees stored in a `ChunkStore`. Exposes `from_sorted_entries`, `from_sorted_entries_with_bits`, `root_equal` (constant-time), `get`, `scan_all`, `entry_count`, `node_count`, `leaf_count`, `diff` (`O(diff)` subtree skipping), `apply_diff`, `apply_diff_with_bits`, `apply_patch`, and `apply_patch_with_bits`.

### `EMPTY_ROOT`
Canonical 32-byte all-zero digest representing an empty Prolly tree.

### `DEFAULT_FANOUT_BITS`
Default content-defined chunking shift (`5`), targeting an average fan-out of `2^5 = 32`. Clamped to `1..=16` in `from_sorted_entries_with_bits`.

### `MAX_CHUNK_LEN`
Hard ceiling of `256` entries or children per Prolly node to bound chunk size on pathological keys.

### `ProllyNode`
Immutable tree node: `Leaf { entries }` (level 0) or `Branch { level, children }` (`level >= 1`). `compute_hash` produces domain-separated BLAKE3 Merkle digests via `merkle_leaf_hash` and `merkle_branch_hash`.

### `BranchEntry`
Child pointer inside `ProllyNode::Branch` holding `min_key`, `max_key`, `hash: [u8; 32]`, and `entry_count: u64`.

### `ChunkStore`
Content-addressed map from 32-byte BLAKE3 digests to immutable `ProllyNode`s. Supports `new`, `put`, `get`, `contains`, `len`, `is_empty`, `merge_from`, and `shared_chunks`.

### `DiffOp`
Single key-level mutation produced by `ProllyTree::diff`: `Insert { key, value }`, `Update { key, value }`, or `Delete { key }`.

### `DiffResult`
Pairs `ops: Vec<DiffOp>` with subtree-skip telemetry (`subtrees_skipped`, `entries_skipped`, `nodes_visited`) and `skip_ratio() -> f64`.

### `SyncPatch`
Decoded delta sync patch linking `base_root: [u8; 32]`, `target_root: [u8; 32]`, and `ops: Vec<DiffOp>`.

### `encode_patch`
Serializes `(base_root, target_root, ops)` into the `DKPATCH1` binary patch format.

### `decode_patch`
Decodes and validates a `DKPATCH1` patch buffer into a `SyncPatch`.

### `BranchStore`
Git-like branching and time-travel store backed by a `ChunkStore`. Exposes `commit_table_snapshot`, `create_branch`, `resolve_ref`, `table_root`, `checkout_table`, `diff_branches`, `history`, `lowest_common_ancestor`, and `merge_3way`. Disjoint and convergent identical edits auto-merge; divergent edits return `SyncError::MergeConflict` without advancing the target branch.

### `CommitNode`
Immutable commit DAG node referencing `id`, `parent`, `second_parent`, per-table Prolly roots (`table_roots: BTreeMap<String, [u8; 32]>`), `timestamp`, and `message`.

### `MergeConflict`
Describes a key-level conflict with `table`, `key`, `base`, `ours`, and `theirs` optional byte payloads.

### `MergeReport`
Outcome of a successful `merge_3way`: `commit_id`, `base_commit`, `target_branch`, `source_branch`, `table`, `fast_forward`, `merged_root`, `applied_ops`, and `subtrees_skipped`.

### `snapshot_engine_table`
Reads all entries from a `dinkydb_core::StorageEngine` table into sorted `Vec<KvEntry>`.

### `restore_engine_table`
Restores a table in `StorageEngine` from a snapshot entry slice.

### `commit_engine_table`
Snapshots a `StorageEngine` table and commits it onto a `BranchStore` branch.

### `checkout_into_engine`
Checks out a branch or commit ref from `BranchStore` and writes it into `StorageEngine`.

### `EncryptedStorageIo`
Transparent per-page AEAD wrapper over any `dinkydb_io::StorageIo`. Supports `PageCipher::XChaCha20Poly1305` (`40B` overhead, default) and hardware-accelerated `PageCipher::Aes256Gcm` (`28B` overhead). Exposes `new`, `new_aes256_gcm`, `with_derived_key`, `with_derived_key_cipher`, `cipher`, `inner`, `into_inner`, `physical_page_size`, and `physical_page_count`. Preserves batched `read_pages_batch` calls for `io_uring`.

### `EncryptedWalIo`
Transparent per-frame `XChaCha20-Poly1305` wrapper over any `dinkydb_io::WalIo`. Frame layout is `[seq: u64][logical_start: u64][plain_len: u32][AEAD envelope: plain_len + 40B]`, binding `(seq, logical_start, plain_len)` in AAD to prevent reordering, splicing, or replay.

### `PageCipher`
At-rest page cipher selection: `XChaCha20Poly1305` (portable default) or `Aes256Gcm` (hardware AES-NI / ARMv8 AES+PMULL).

### `AEAD_OVERHEAD`
Constant equal to `40` bytes (`24B` XChaCha20 nonce + `16B` Poly1305 tag).

### `AES_GCM_OVERHEAD`
Constant equal to `28` bytes (`12B` AES-GCM nonce + `16B` GHASH tag).

### `DINKY_DEK_HKDF_SALT`
Canonical salt `b"dinkydb:dek:salt:v1"` passed to HKDF-SHA256 when deriving per-page and per-WAL subkeys from a 256-bit DEK.

### `derive_page_key`
Derives a 256-bit page subkey from `(master_key, salt)` using HKDF-SHA256 with domain info `b"dinkydb:aead:page:v1"`.

### `derive_wal_key`
Derives a 256-bit WAL subkey from `(master_key, salt)` using HKDF-SHA256 with domain info `b"dinkydb:aead:wal:v1"`.

### `rekey_database`
Re-encrypts every page from `(old_key, old_salt)` on `src` to `(new_key, new_salt)` on `dst` with fresh 24-byte random nonces and calls `sync_data()`.

### `rekey_encrypted_storage`
Low-level copy-and-rotate helper re-encrypting all pages between two `EncryptedStorageIo` instances while wiping plaintext buffers via `Zeroizing`.

### `rekey_encrypted_file`
Crash-safe file rekeying wrapper: writes re-encrypted pages to a sibling temp file (`<path>.rekey.<pid>.tmp`), calls `sync_data()`, and atomically replaces `path` via `rename()`. Deletes the temp file on any error so the original database stays intact.

### `KeyEnvelope`
2-slot `DKMS` v1 key envelope persisted at `<db>.dinky.key` (mode `0600` via `dinkydb_sec::atomic_write_file`) with a trailing 32-byte BLAKE3 integrity tag. Exposes `new`, `new_with_external_kek`, `unlock_with_external_kek`, `unlock_with_recovery`, `replace_primary`, `encode`, `decode`, `save`, and `load`. Maximum envelope size is `65536` bytes.

### `DKMS_MAGIC`
4-byte binary header magic `b"DKMS"` identifying `dinkydb` KMS envelopes.

### `DKMS_VERSION`
Binary envelope format version `1`.

### `PrimarySlot`
Slot 0 auto-unlock variants: `Tpm2Sealed`, `SystemdCred` (loaded from `$CREDENTIALS_DIRECTORY/<cred_name>`), `KeyFileWrapped`, and `ExternalKek` (for platform hardware keystores).

### `RecoverySlot`
Slot 1 offline recovery passphrase wrapper using a memory-hard BLAKE3 sponge + HKDF-SHA256 KDF (`DEFAULT_RECOVERY_ITERATIONS = 4`, `DEFAULT_RECOVERY_MEM_KIB = 256`, capped at `1024` iterations and `64 MiB`) and `XChaCha20-Poly1305` wrapping.

### `KeyProvider`
Telemetry enum naming the active unlock provider: `Tpm2`, `SystemdCred`, `KeyFile`, `ExternalKek`, or `RecoveryPassphrase`.

### `KeyResolver`
Orchestrates envelope creation and unlock across configured Slot 0 and Slot 1 providers. Exposes `resolve_or_init`, `resolve_or_init_detailed`, `with_tpm2`, `without_tpm2`, `with_credentials_dir`, and `resolve`.

### `ResolvedKey`
Holds the resolved 256-bit `SecretKey` DEK plus `provider: KeyProvider` and `envelope_path: PathBuf`.

### `key_envelope_path`
Computes the canonical `<db>.dinky.key` path without duplicating `.dinky` when `db_path` already ends with `.dinky`.

### `zeroize_key`
Overwrites sensitive key byte slices in place using `zeroize`.

### `Tpm2Mode`
Hardware TPM 2.0 policy in `dinkydb_core::EncryptionConfig`: `Auto` (default, use `/dev/tpmrm0` when present and fall back cleanly), `Required` (fail closed without TPM 2.0), or `Off` (never probe `/dev/tpmrm0`).

### `Tpm2Device`
Pure-Rust TPM 2.0 command driver generic over `Tpm2Transport` (defaults to `LinuxTpm2Transport`). Exposes `open_default`, `with_transport`, `get_capability`, `create_primary_srk`, `start_auth_session`, `policy_pcr`, `policy_get_digest`, `create_sealed_object`, `load_object`, `unseal_object`, `flush_context`, `seal_dek`, and `unseal_blob`.

### `Tpm2SealedBlob`
Persisted Slot 0 TPM 2.0 object containing `pcr_mask: u32`, `srk_template: Vec<u8>`, `priv_blob: Vec<u8>`, and `pub_blob: Vec<u8>`.

### `Tpm2Transport`
Trait abstracting raw big-endian TPM 2.0 command/response frame transmission (`transmit`, `is_ready`).

### `LinuxTpm2Transport`
Production Linux transport talking directly to `/dev/tpmrm0` with zero C FFI (`libtss2` not used). Holds a single persistent file descriptor so multi-command sequences share one kernel `tpm_space`.

### `MockTpm2Transport`
Deterministic wire-accurate in-memory TPM 2.0 transport for tests on hosts without hardware TPM 2.0. Supports `extend_pcr`, `pcr_value`, `set_available`, `transmit_count`, and `active_handle_count`.

### `pcrs_to_mask`
Converts PCR indices (`0..=23`) into a 24-bit PCR selection bitmask.

### `mask_to_pcr_select`
Encodes a 24-bit PCR bitmask into the 3-byte `pcrSelect` array used by `TPMS_PCR_SELECTION`.

### `default_ecc_p256_srk_template`
Builds the TCG L-2 ECC NIST P-256 Storage Root Key (SRK) `TPMT_PUBLIC` wire template.

### `SyncError`
Error enum covering Prolly chunks, branches, merge conflicts, patches, AEAD crypto, page size limits, rekey mismatches, TPM 2.0 errors, and KMS format/unlock failures.

## Security, Performance, and Operational Notes

- **Memory safety:** `dinkydb-sync` compiles with `#![forbid(unsafe_code)]` and performs zero C FFI for TPM 2.0 communication.
- **AAD binding:** Every encrypted page binds `b"dinkydb:page:v1\0" || page_id` as AAD; every encrypted WAL frame binds `b"dinkydb:wal:v1\0" || seq || logical_start || plain_len` as AAD. Plaintext buffers are zeroized on authentication failure and during rekeying.
- **PCR sealing invariant:** When `pcr_mask != 0`, sealed TPM objects omit `userWithAuth` (`TPMA_OBJECT_SEALED_POLICY = 0x0000_0412`) so empty password auth cannot bypass `PolicyPCR`.
- **Key envelope permissions:** `KeyEnvelope::save` writes `<db>.dinky.key` atomically with mode `0600` and checks the trailing 32-byte BLAKE3 digest in constant time on load.

## Live Diagnostics and Introspection

- Run `dinky kms tpm-status [--device <PATH>] [--json]` to verify TPM 2.0 readiness.
- Run `dinky kms status <path.dinky> [--json]` to inspect configured `DKMS` slots and provider metadata.
- Run `dinky diff <left.dinky> <right.dinky> [--table <NAME>] [--json | --ai] [--top <N>]` to inspect Prolly tree diffs.
- Inspect `DiffResult::skip_ratio()` in Rust to measure subtree-skipping efficiency during replication.

## Compatibility Deltas and See Also

- All compiled cryptographic imports in `crates/dinkydb-sync` use the vendored workspace crate `dinkydb_sec`.
- `rekey_database` uses `PageCipher::XChaCha20Poly1305` by default (`40B` overhead); databases using hardware `AES-256-GCM` (`28B` overhead) must be opened with matching cipher via `EncryptedStorageIo::new_aes256_gcm` or `with_derived_key_cipher`.
- See also: [toml-config.md](toml-config.md), [storage-engine.md](storage-engine.md), [dinky-cli.md](dinky-cli.md), [README.md](../../README.md).
