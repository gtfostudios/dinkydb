# rust-api

Reference for the embedded Rust API exposed by the `dinkydb` facade crate, including `Database`, `QueryEngine`, `SqlSession`, `SharedCatalog`, `Transaction`, configuration types, re-exported subsystem entry points, and workspace Cargo feature flags.

- **Kind:** API
- **Status:** Built-in
- **AI Spec:** [docs/ai/reference/rust-api.txt](../ai/reference/rust-api.txt)

## Overview

The `dinkydb` crate (`crates/dinkydb`) is declared with `#![forbid(unsafe_code)]` and re-exports the core storage, SQL parser, optimizer, execution engine, PAX columnar segment, hybrid search, JSONB shredding, incremental live view, and encryption/sync subsystems through a single crate root.

Callers open a `.dinky` file with `Database::open` (or `open_with_budget`, `open_read_only`, `open_encrypted_with_key`, `open_with_kms`, `open_encrypted`, `open_with_io`). Low-level key-value work runs through `Database::begin`, `begin_with`, `run_tx`, or `run_tx_with` returning or taking a `Transaction`. SQL workloads obtain a lightweight `QueryEngine` session via `Database::query_engine`, which shares one recovered `SharedCatalog` across sessions on the same `Database`.

## Summary Table

| Item | Syntax | Context / Scope | Default | TOML / CLI Key |
| :--- | :--- | :--- | :--- | :--- |
| `Database` | `pub struct Database` | Embedded handle wrapping `Arc<StorageEngine>` and `OnceLock<Arc<SharedCatalog>>` | None | `dinkydb.toml` |
| `QueryEngine` | `pub use dinkydb_exec::QueryEngine` | Stateful SQL session sharing a `SharedCatalog` | None | `dinky exec` |
| `SqlSession` | `pub use dinkydb_exec::SqlSession` | Per-session SQL state re-exported from `dinkydb-exec` | None | None |
| `SharedCatalog` | `pub use dinkydb_exec::SharedCatalog` | Thread-safe recovered schema catalog shared across sessions | None | None |
| `Transaction` | `pub use dinkydb_core::Transaction` | MVCC read/write transaction handle (`Si` or `Ssi`) | `IsolationMode::Si` | `concurrency.isolation` |
| `Value` | `pub use dinkydb_core::Value` | Typed cell value enum (`Null`, `Bool`, `Int`, `Float`, `Decimal`, `Text`, `Blob`, `Timestamp`, `Uuid`, `Ip`) | None | None |
| `ExecResult` | `pub use dinkydb_exec::ExecResult` | SQL execution outcome (`Rows`, `Affected`, `Explain`, `Ok`) | None | None |
| `PhysicalPlan` | `pub use dinkydb_exec::PhysicalPlan` | Physical operator plan produced by the rule/cost optimizer | None | None |
| `CollationRegistry` | `pub use dinkydb_exec::CollationRegistry` | Registry for built-in and optional ICU collations | Built-in (`BINARY`, `NOCASE`, `RTRIM`, `UNICODE`) | `locale-icu` |
| `DinkyConfig` | `pub use dinkydb_core::DinkyConfig` | Declarative database configuration struct (`for_profile`, `from_toml`) | `NamedProfile::HtapFast` | `dinkydb.toml` |
| `AutoTuneConfig` | `pub use dinkydb_core::AutoTuneConfig` | Auto-tune mode, RAM cap, stabilizer, and explain flags | `AutoTuneMode::Off` | `auto_tune.*` |
| `AutoTunePlan` | `pub use dinkydb_core::AutoTunePlan` | Computed memory, I/O, and stabilizer tuning plan | None | `auto_tune.explain` |
| `io-uring` | `features = ["io-uring"]` | Cargo feature on `dinkydb` and `dinkydb-io` enabling Linux `io_uring` `O_DIRECT` | Disabled | `storage.io_engine` |
| `locale-icu` | `features = ["locale-icu"]` | Cargo feature on `dinkydb` and `dinkydb-exec` enabling ICU4X collations | Disabled | None |
| `legacy-file-import` | `features = ["legacy-file-import"]` | Cargo feature on `dinkydb-server` and `dinky-cli` for legacy file conversion | Disabled | `dinky convert` |
| `legacy-wire-import` | `features = ["legacy-wire-import"]` | Cargo feature on `dinkydb-server` and `dinky-cli` for legacy wire import | Disabled | `dinky convert` |
| `jni` | `features = ["jni"]` | Cargo feature on `dinkydb-ffi` enabling Android/Kotlin JNI exports | Disabled | None |
| Subsystem re-exports | `pub use dinkydb_*::{...}` | Facade re-exports for core, exec, io, ivm, json, pax, search, sql, sync | None | None |

## Concise Examples

```rust
use dinkydb::{Database, DinkyConfig, IsolationMode, NamedProfile, ExecResult};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Open database with declarative profile
    let cfg = DinkyConfig::for_profile(NamedProfile::EdgeFlash);
    let db = Database::open("app.dinky", cfg)?;

    // 2. Run MVCC key-value transaction with automatic retry
    db.create_table("kv")?;
    db.run_tx_with(IsolationMode::Ssi, 4, |tx| {
        tx.put("kv", b"hello", b"world")
    })?;

    // 3. Execute SQL through a shared-catalog QueryEngine session
    let qe = db.query_engine();
    qe.execute_sql("CREATE TABLE IF NOT EXISTS items (id INT PRIMARY KEY, name TEXT)")?;
    qe.execute_sql("INSERT INTO items VALUES (1, 'alpha')")?;
    if let ExecResult::Rows { columns, rows } = qe.execute_sql("SELECT id, name FROM items")? {
        println!("{columns:?} -> {rows:?}");
    }

    // 4. Persist state and truncate WAL
    let flushed_pages = db.checkpoint()?;
    println!("checkpointed {flushed_pages} pages");
    Ok(())
}
```

```rust
use dinkydb::{Database, DinkyConfig, EncryptionConfig, NamedProfile, Tpm2Mode};
use std::path::PathBuf;

// Open encrypted database using the 2-slot DKMS envelope with key_file and recovery passphrase
let mut cfg = DinkyConfig::for_profile(NamedProfile::StrictAcid);
cfg.encryption = EncryptionConfig {
    enabled: true,
    tpm2: Tpm2Mode::Off,
    tpm2_pcrs: vec![0, 2, 7],
    systemd_cred_name: None,
    key_file: Some(PathBuf::from("master.kek")),
    recovery_slot: true,
};
let db = Database::open_encrypted("vault.dinky", cfg, Some(b"recovery-passphrase"))?;
db.checkpoint()?;
```

## Item Reference

### `Database`

High-level handle to a `.dinky` file with multi-writer MVCC, group-committed BLAKE3 WAL, Heads/Hints B+Tree persistence, and declarative profile configuration (`crates/dinkydb/src/lib.rs`).

Opening constructors:

- **Open or create:** `Database::open(path: impl AsRef<Path>, config: DinkyConfig) -> Result<Self, CoreError>` opens or creates `<path>` alongside `<path>.wal`, applying `apply_embedded_autotune` when `config.auto_tune.mode != AutoTuneMode::Off`.
- **Shared budget:** `Database::open_with_budget(path: impl AsRef<Path>, config: DinkyConfig, shared_budget: Option<Arc<FrameBudget>>) -> Result<Self, CoreError>` shares a server-wide `FrameBudget` across multiple databases in one process; embedded auto-tune is skipped when `shared_budget` is `Some`.
- **Read-only:** `Database::open_read_only(path: impl AsRef<Path>, config: DinkyConfig) -> Result<Self, CoreError>` and `Database::open_read_only_with_budget(path, config, shared_budget)` open strictly read-only via `PosixFileIo::open_read_only` and `PosixWalIo::open_read_only`, replaying committed sibling `.wal` frames in memory without writing, creating, or truncating files.
- **Explicit DEK:** `Database::open_encrypted_with_key(path: impl AsRef<Path>, config: DinkyConfig, dek: [u8; 32]) -> Result<Self, SyncError>` wraps page and WAL I/O in `EncryptedStorageIo` and `EncryptedWalIo` (XChaCha20-Poly1305 AEAD) and zeroizes the local stack copy of `dek` immediately.
- **KMS resolution:** `Database::open_with_kms(path: impl AsRef<Path>, config: DinkyConfig, recovery_passphrase: Option<&[u8]>) -> Result<Self, SyncError>` honors `config.encryption.enabled`; when `true`, resolves or initializes the 32-byte DEK via `KeyResolver::resolve_or_init`.
- **Forced encryption:** `Database::open_encrypted(path: impl AsRef<Path>, config: DinkyConfig, recovery_passphrase: Option<&[u8]>) -> Result<Self, SyncError>` sets `config.encryption.enabled = true` and delegates to `open_with_kms`.
- **Custom I/O:** `Database::open_with_io(io: Arc<dyn StorageIo>, wal_io: Arc<dyn WalIo>, config: DinkyConfig) -> Result<Self, CoreError>` accepts injected backends (used by `dinkydb-sim`).

Session, transaction, maintenance, and inspection methods:

- **SQL session:** `query_engine(&self) -> QueryEngine` returns a lightweight session sharing this database's recovered `SharedCatalog` and applying `config.work_mem_bytes` when set.
- **Schema snapshot:** `catalog_snapshot(&self) -> Arc<dinkydb_sql::SchemaCatalog>` returns an `O(1)` snapshot without allocating a session.
- **Engine handle:** `engine(&self) -> &Arc<StorageEngine>` exposes the underlying storage engine.
- **Table creation:** `create_table(&self, name: &str) -> Result<(), TxError>` ensures a named table exists.
- **Transactions:** `begin(&self) -> Transaction` uses the configured default isolation; `begin_with(&self, isolation: IsolationMode) -> Transaction` overrides isolation (`Si` or `Ssi`).
- **Retry helpers:** `run_tx<T, F>(&self, max_retries: usize, f: F) -> Result<T, TxError>` and `run_tx_with<T, F>(&self, isolation: IsolationMode, max_retries: usize, f: F) -> Result<T, TxError>` retry automatically on `WriteConflict` or `SerializationFailure`.
- **Checkpoint:** `checkpoint(&self) -> Result<usize, CoreError>` persists committed MVCC state, updates the BLAKE3 Merkle root in the superblock, syncs, and truncates the WAL cleanly.
- **Vacuum:** `vacuum(&self) -> Result<(u64, u64), CoreError>` clears cached PAX segments, rebuilds every table B+Tree into a 92%-packed layout via a two-phase crash-safe copy, truncates unused trailing pages, and returns `(bytes_before, bytes_after)`.
- **Bulk load:** `bulk_insert_table(&self, table: &str, kvs: Vec<(Vec<u8>, Vec<u8>)>) -> Result<usize, CoreError>` inserts rows using the 92%-packed bottom-up B+Tree builder and syncs the superblock.
- **Accessors:** `config(&self) -> &DinkyConfig`, `superblock(&self) -> Superblock`, `table_names(&self) -> Vec<String>`, `has_uncheckpointed_data(&self) -> bool`, `wal_stats(&self) -> WalStats`, and `buffer_pool_stats(&self) -> BufferPoolStats`.

### `QueryEngine`

Re-exported from `dinkydb-exec`. Stateful SQL execution handle combining the parser (`dinkydb-sql`), rule/cost optimizer, OLTP fast path, cold PAX segment scanner, and incremental `CREATE LIVE VIEW` support. Obtained via `Database::query_engine()`.

### `SqlSession`

Re-exported from `dinkydb-exec`. Encapsulates per-session SQL execution context and settings.

### `SharedCatalog`

Re-exported from `dinkydb-exec`. Shared recovered schema catalog and PAX segment cache initialized lazily inside `Database` via `OnceLock<Arc<SharedCatalog>>`.

### `Transaction`

Re-exported from `dinkydb-core`. MVCC transaction handle created by `Database::begin` or `Database::begin_with`. Supports `IsolationMode::Si` (Snapshot Isolation) and `IsolationMode::Ssi` (Serializable Snapshot Isolation). Errors are reported via `TxError`.

### `Value`

Re-exported from `dinkydb-core`. Typed runtime value enum representing `Null`, `Bool`, `Int`, `Float`, `Decimal`, `Text`, `Blob`, `Timestamp`, `Uuid`, and `Ip`. Companion decimal, row-codec, and key-encoding helpers (`parse_decimal_str`, `format_decimal`, `rescale_decimal`, `normalize_decimal`, `decimal_add`, `decimal_sub`, `decimal_mul`, `decimal_div`, `decimal_rem`, `decimal_to_f64`, `decimal_digit_count`, `decimal_floor_parts`, `cmp_decimal`, `pow10_i128`, `pow10_u128`, `encode_row`, `decode_row`, `encode_i64_key`, `decode_i64_key`, `encode_u64_key`, `decode_u64_key`, `MAX_DECIMAL_SCALE`) are re-exported at the crate root.

### `ExecResult`

Re-exported from `dinkydb-exec`. Return enum from SQL execution with variants `Rows { columns, rows }`, `Affected { count, returning }`, `Explain(String)`, and `Ok(String)`.

### `PhysicalPlan`

Re-exported from `dinkydb-exec`. Executable physical plan tree emitted by the optimizer and rendered by `explain`.

### `CollationRegistry`

Re-exported from `dinkydb-exec` alongside `CollationFn`. Manages string collation functions. Built-in collations are `BINARY`, `NOCASE`, `RTRIM`, and `UNICODE`. Enable the `locale-icu` feature to activate ICU4X locale collations.

### `DinkyConfig`

Re-exported from `dinkydb-core` alongside `NamedProfile`, `IsolationMode`, `DurabilityMode`, `IoEngineMode`, `EncryptionConfig`, and `Tpm2Mode`. Configures page size, I/O engine, memory budget, isolation, durability, auto-tune settings, and encryption envelope options.

### `AutoTuneConfig`

Re-exported from `dinkydb-core` alongside `AutoTuneMode` (`Off`, `Embedded`, `Edge`, `Server`, `Dedicated`), `AutoTuneOverrides`, `HostResources`, `WorkloadSnapshot`, and `StorageClass`. Controls embedded and daemon automatic resource tuning.

### `AutoTunePlan`

Re-exported from `dinkydb-core` alongside `compute_autotune_plan`, `apply_embedded_autotune`, `probe_current_rss_bytes`, and `scan_workload_snapshot`. Holds the computed buffer pool, work memory, and stabilizer parameters derived from host resources and workload metrics.

### `io-uring`

Optional Cargo feature on `dinkydb` (`io-uring = ["dinkydb-io/io-uring"]`) and `dinkydb-io`. Enables Linux `io_uring` `O_DIRECT` page I/O when `IoEngineMode::Auto` or `IoEngineMode::IoUringDirect` is selected. Off by default.

### `locale-icu`

Optional Cargo feature on `dinkydb` (`locale-icu = ["dinkydb-exec/locale-icu"]`) and `dinkydb-exec` (`dep:icu_collator`, `dep:icu_locale_core`). Adds ICU4X Unicode collation support. Off by default.

### `legacy-file-import`

Optional Cargo feature on `dinkydb-server` (`dep:rusqlite`) and `dinky-cli`. Enables `convert_from_legacy_file` and `convert_to_legacy_file` for file-level migration. Off by default so standard builds exclude `rusqlite`.

### `legacy-wire-import`

Optional Cargo feature on `dinkydb-server` and `dinky-cli`. Enables `import_from_legacy_wire` for streaming migration over a legacy wire connection. Off by default.

### `jni`

Optional Cargo feature on `dinkydb-ffi` (`jni = ["dep:jni"]`). Compiles `crates/dinkydb-ffi/src/jni_bridge.rs` with 7 Android/Kotlin JNI functions. Off by default.

### Subsystem re-exports

All major workspace subsystem types and helpers are re-exported directly from `dinkydb`:

- **Core (`dinkydb-core`):** `apply_embedded_autotune`, `codecs`, `compute_autotune_plan`, `probe_current_rss_bytes`, `scan_workload_snapshot`, `AutoTuneConfig`, `AutoTuneMode`, `AutoTuneOverrides`, `AutoTunePlan`, `BinaryFuse8`, `CoreError`, `CountMinSketch`, `DinkyConfig`, `DurabilityMode`, `EncryptionConfig`, `FrameBudget`, `GrafiteFilter`, `HostResources`, `HyperLogLog`, `IoEngineMode`, `IsolationMode`, `MementoFilter`, `NamedProfile`, `PgmIndex`, `RadixSpline`, `RowLockKind`, `RowLockWait`, `StorageClass`, `StorageEngine`, `Superblock`, `Tpm2Mode`, `Transaction`, `TxError`, `Value`, `WalStats`, `WorkloadSnapshot`.
- **Execution (`dinkydb-exec`):** `format_unix_utc`, `parse_iso_datetime_secs`, `parse_timestamp_value_secs`, `BBox`, `RTreeIndex`, `CollationFn`, `CollationRegistry`, `ColumnStats`, `ExecError`, `ExecResult`, `PhysicalPlan`, `QueryEngine`, `SharedCatalog`, `SqlSession`, `STATS_TABLE`.
- **I/O (`dinkydb-io`):** `open_best_io`, `BufferPoolStats`, `IoError`, `OlcVersion`, `PageKind`, `PosixFileIo`, `PosixWalIo`, `StorageIo`, `WalIo`, `DEFAULT_PAGE_SIZE`.
- **Incremental views (`dinkydb-ivm`):** `AggSpec`, `LiveViewDef`, `LiveViewEngine`, `RowFilter`.
- **JSONB (`dinkydb-json`):** `JsonError`, `ShredConfig`, `ShredType`, `ShreddedJsonColumn`.
- **PAX columnar (`dinkydb-pax`):** `compact_table_to_pax`, `PaxColumnSchema`, `PaxColumnType`, `PaxTableSegment`.
- **Hybrid search (`dinkydb-search`):** `Bm25Index`, `HybridIndex`, `RaBitQCodebook`, `ScoredDoc`, `VamanaIndex`.
- **SQL parser (`dinkydb-sql`):** `parse_one`, `parse_sql`, `SqlError`.
- **Sync, AEAD, and KMS (`dinkydb-sync`):** `key_envelope_path`, `rekey_database`, `rekey_encrypted_file`, `rekey_encrypted_storage`, `zeroize_key`, `BranchStore`, `ChunkStore`, `EncryptedStorageIo`, `EncryptedWalIo`, `KeyEnvelope`, `KeyProvider`, `KeyResolver`, `LinuxTpm2Transport`, `MockTpm2Transport`, `PrimarySlot`, `ProllyTree`, `RecoverySlot`, `ResolvedKey`, `SyncError`, `Tpm2Device`, `Tpm2SealedBlob`, `Tpm2Transport`, `AEAD_OVERHEAD`, `DINKY_DEK_HKDF_SALT`, `DKMS_MAGIC`, `DKMS_VERSION`.

## Security, Performance, and Operational Notes

- **Memory safety:** `crates/dinkydb/src/lib.rs` enforces `#![forbid(unsafe_code)]`. Raw pointers and `unsafe` FFI live exclusively in `dinkydb-ffi`, `dinkydb-php`, and `dinkydb-php-abi`.
- **Key zeroization:** `Database::open_encrypted_with_key` and `Database::open_with_kms` zeroize local stack copies of the 32-byte DEK via `zeroize_key` before returning.
- **Release profile panic behavior:** Workspace `[profile.release]` keeps `panic = "unwind"` so `cdylib` crates (`dinkydb-ffi`, `dinkydb-php`) can catch panics across ABI boundaries. Standalone CLI/server distribution builds use `[profile.release-dist]` (`lto = "fat"`, `panic = "abort"`).
- **Read-only WAL replay:** `open_read_only` replays uncheckpointed sibling `.wal` frames in memory even on `0444` files without modifying disk state.
- **Shared catalog recovery:** `Database::query_engine` and `Database::catalog_snapshot` initialize `SharedCatalog` once per `Database` handle, avoiding repeated catalog scans across sessions.

## Live Diagnostics and Introspection

- `db.wal_stats()` returns `WalStats` for WAL frame counts, bytes, and group-commit activity.
- `db.buffer_pool_stats()` returns `BufferPoolStats` for frame usage, hits, and evictions.
- `db.superblock()` returns the active `Superblock` metadata and BLAKE3 Merkle root.
- `db.has_uncheckpointed_data()` reports whether committed MVCC state awaits a `checkpoint()`.
- `db.table_names()` lists user tables registered in the storage engine.
- `probe_current_rss_bytes()` and `scan_workload_snapshot()` feed `compute_autotune_plan()` for memory budgeting diagnostics.

## Compatibility Deltas and See Also

- `dinkydb` carries `rusqlite` only as a `[dev-dependencies]` benchmark comparator and behind the opt-in `legacy-file-import` feature on `dinkydb-server` and `dinky-cli`.
- See [ffi-php-apis.md](ffi-php-apis.md) for C99 ABI, PHP 8.2+ FFI, Kotlin/Android JNI, and native PHP 8.5 Zend extension APIs.
- See [toml-config.md](toml-config.md) for `dinkydb.toml` keys mapped onto `DinkyConfig` and `AutoTuneConfig`.
- See [storage-engine.md](storage-engine.md) and [sync-crypto-kms.md](sync-crypto-kms.md) for internal engine and DKMS details.
