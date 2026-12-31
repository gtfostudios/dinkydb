//! `dinkydb` — Compact, memory-safe, adaptive HTAP embedded Rust database.
//!
//! *"That's what it does: it stores and it knows things."*

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

pub use dinkydb_core::{
    apply_embedded_autotune, cmp_decimal, codecs, compute_autotune_plan, decimal_add,
    decimal_digit_count, decimal_div, decimal_floor_parts, decimal_mul, decimal_rem, decimal_sub,
    decimal_to_f64, decode_i64_key, decode_row, decode_u64_key, encode_i64_key, encode_row,
    encode_u64_key, format_decimal, normalize_decimal, parse_decimal_str, pow10_i128, pow10_u128,
    probe_current_rss_bytes, rescale_decimal, scan_workload_snapshot, AutoTuneConfig, AutoTuneMode,
    AutoTuneOverrides, AutoTunePlan, BinaryFuse8, CoreError, CountMinSketch, DinkyConfig,
    DurabilityMode, EncryptionConfig, FrameBudget, GrafiteFilter, HostResources, HyperLogLog,
    IoEngineMode, IsolationMode, MementoFilter, NamedProfile, PgmIndex, RadixSpline, RowLockKind,
    RowLockWait, StorageClass, StorageEngine, Superblock, Tpm2Mode, Transaction, TxError, Value,
    WalStats, WorkloadSnapshot, MAX_DECIMAL_SCALE,
};
pub use dinkydb_exec::{
    format_unix_utc, parse_iso_datetime_secs, parse_timestamp_value_secs,
    rtree::{BBox, RTreeIndex},
    CollationFn, CollationRegistry, ColumnStats, ExecError, ExecResult, PhysicalPlan, QueryEngine,
    SharedCatalog, SqlSession, STATS_TABLE,
};
pub use dinkydb_io::{
    open_best_io, BufferPoolStats, IoError, OlcVersion, PageKind, PosixFileIo, PosixWalIo,
    StorageIo, WalIo, DEFAULT_PAGE_SIZE,
};
pub use dinkydb_ivm::{AggSpec, LiveViewDef, LiveViewEngine, RowFilter};
pub use dinkydb_json::{JsonError, ShredConfig, ShredType, ShreddedJsonColumn};
pub use dinkydb_pax::{
    compact_table_to_pax, ColumnSchema as PaxColumnSchema, ColumnType as PaxColumnType,
    PaxTableSegment,
};
pub use dinkydb_search::{Bm25Index, HybridIndex, RaBitQCodebook, ScoredDoc, VamanaIndex};
pub use dinkydb_sql::{parse_one, parse_sql, SqlError};
pub use dinkydb_sync::{
    key_envelope_path, rekey_database, rekey_encrypted_file, rekey_encrypted_storage, zeroize_key,
    BranchStore, ChunkStore, EncryptedStorageIo, EncryptedWalIo, KeyEnvelope, KeyProvider,
    KeyResolver, LinuxTpm2Transport, MockTpm2Transport, PrimarySlot, ProllyTree, RecoverySlot,
    ResolvedKey, SyncError, Tpm2Device, Tpm2SealedBlob, Tpm2Transport, AEAD_OVERHEAD,
    DINKY_DEK_HKDF_SALT, DKMS_MAGIC, DKMS_VERSION,
};

/// High-level handle to a `.dinky` database with multi-writer MVCC, group-committed BLAKE3 WAL,
/// Heads/Hints B+Tree persistence, and declarative profile configuration.
pub struct Database {
    engine: Arc<StorageEngine>,
    shared_catalog: OnceLock<Arc<SharedCatalog>>,
}

impl Database {
    /// Opens an existing `.dinky` database (recovering any durable WAL frames atomically)
    /// or creates a new one alongside `<path>.wal`.
    pub fn open(path: impl AsRef<Path>, config: DinkyConfig) -> Result<Self, CoreError> {
        Self::open_with_budget(path, config, None)
    }

    /// Opens an existing `.dinky` database or creates a new one while sharing a server-wide
    /// [`FrameBudget`] across multiple databases inside one daemon process.
    pub fn open_with_budget(
        path: impl AsRef<Path>,
        mut config: DinkyConfig,
        shared_budget: Option<Arc<FrameBudget>>,
    ) -> Result<Self, CoreError> {
        let db_path = path.as_ref();
        // Apply embedded auto-tuning when requested and not governed by a server-wide `FrameBudget`.
        if shared_budget.is_none() && config.auto_tune.mode != AutoTuneMode::Off {
            let _ = apply_embedded_autotune(&mut config, db_path);
        }
        let wal_path = wal_path_for(db_path);
        let prefer_uring = !matches!(config.io_engine, IoEngineMode::Posix);
        let io: Arc<dyn StorageIo> =
            dinkydb_io::open_best_io(db_path, config.page_size_bytes, prefer_uring)?;
        let wal_io: Arc<dyn WalIo> = Arc::new(PosixWalIo::open(&wal_path)?);
        let engine = StorageEngine::open_with_budget(io, wal_io, config, shared_budget)?;
        Ok(Self {
            engine,
            shared_catalog: OnceLock::new(),
        })
    }

    /// Opens an existing `.dinky` database strictly read-only (replaying any committed sibling
    /// `.wal` frames in memory without writing, creating, or truncating files on disk).
    pub fn open_read_only(path: impl AsRef<Path>, config: DinkyConfig) -> Result<Self, CoreError> {
        Self::open_read_only_with_budget(path, config, None)
    }

    /// Opens an existing `.dinky` database strictly read-only, optionally sharing a server-wide
    /// [`FrameBudget`].
    pub fn open_read_only_with_budget(
        path: impl AsRef<Path>,
        config: DinkyConfig,
        shared_budget: Option<Arc<FrameBudget>>,
    ) -> Result<Self, CoreError> {
        let db_path = path.as_ref();
        let wal_path = wal_path_for(db_path);
        let io: Arc<dyn StorageIo> = Arc::new(PosixFileIo::open_read_only(
            db_path,
            config.page_size_bytes,
        )?);
        let wal_io: Arc<dyn WalIo> = Arc::new(PosixWalIo::open_read_only(&wal_path)?);
        let engine =
            StorageEngine::open_read_only_with_budget(io, wal_io, config, shared_budget)?;
        Ok(Self {
            engine,
            shared_catalog: OnceLock::new(),
        })
    }

    /// Opens or creates an AEAD-encrypted `.dinky` database using an explicit 256-bit DEK.
    ///
    /// Wraps both storage pages and WAL frames in XChaCha20-Poly1305 AEAD (`EncryptedStorageIo`
    /// and `EncryptedWalIo`) and immediately zeroizes the caller's stack copy of `dek`.
    pub fn open_encrypted_with_key(
        path: impl AsRef<Path>,
        config: DinkyConfig,
        mut dek: [u8; 32],
    ) -> Result<Self, SyncError> {
        let db_path = path.as_ref();
        let wal_path = wal_path_for(db_path);

        let wrapped = open_encrypted_io_pair(db_path, &wal_path, config.page_size_bytes, &dek);
        // Zeroize local stack DEK copy immediately before opening or returning an error.
        zeroize_key(&mut dek);

        let (io, wal_io) = wrapped?;
        Ok(Self::open_with_io(io, wal_io, config)?)
    }

    /// Opens or creates a `.dinky` database honoring `config.encryption` via the 2-slot `"DKMS"` KMS.
    ///
    /// When `config.encryption.enabled` is `false`, opens an unencrypted database via [`Self::open`].
    /// Otherwise resolves or initializes the 32-byte DEK via [`KeyResolver::resolve_or_init`]
    /// (TPM 2.0 / systemd credentials / key file / Slot 1 recovery passphrase) and opens encrypted.
    pub fn open_with_kms(
        path: impl AsRef<Path>,
        config: DinkyConfig,
        recovery_passphrase: Option<&[u8]>,
    ) -> Result<Self, SyncError> {
        let db_path = path.as_ref();
        match KeyResolver::resolve_or_init(&config.encryption, db_path, recovery_passphrase)? {
            Some(mut dek) => {
                let res = Self::open_encrypted_with_key(db_path, config, dek);
                zeroize_key(&mut dek);
                res
            }
            None => Ok(Self::open(db_path, config)?),
        }
    }

    /// Opens or creates an encrypted `.dinky` database using [`KeyResolver`] (forcing
    /// `config.encryption.enabled = true`).
    pub fn open_encrypted(
        path: impl AsRef<Path>,
        mut config: DinkyConfig,
        recovery_passphrase: Option<&[u8]>,
    ) -> Result<Self, SyncError> {
        config.encryption.enabled = true;
        Self::open_with_kms(path, config, recovery_passphrase)
    }

    /// Opens or initializes a database over custom [`StorageIo`] and [`WalIo`] backends
    /// (used directly by `dinkydb-sim` for Deterministic Simulation Testing).
    pub fn open_with_io(
        io: Arc<dyn StorageIo>,
        wal_io: Arc<dyn WalIo>,
        config: DinkyConfig,
    ) -> Result<Self, CoreError> {
        let engine = StorageEngine::open(io, wal_io, config)?;
        Ok(Self {
            engine,
            shared_catalog: OnceLock::new(),
        })
    }

    /// Returns a lightweight stateful SQL [`QueryEngine`] session (with rule/cost RPT optimizer,
    /// OLTP fast path, cold PAX scanning, and incremental `CREATE LIVE VIEW` support) sharing
    /// this database's recovered [`SharedCatalog`].
    pub fn query_engine(&self) -> QueryEngine {
        let shared = self
            .shared_catalog
            .get_or_init(|| SharedCatalog::recover(&self.engine));
        let eng = QueryEngine::with_shared_catalog(Arc::clone(&self.engine), Arc::clone(shared));
        if let Some(wm) = self.engine.config().work_mem_bytes {
            eng.set_work_mem_bytes(wm);
        }
        eng
    }

    /// Returns a zero-copy `O(1)` snapshot of this database's recovered [`dinkydb_sql::SchemaCatalog`]
    /// without allocating a session.
    pub fn catalog_snapshot(&self) -> Arc<dinkydb_sql::SchemaCatalog> {
        let shared = self
            .shared_catalog
            .get_or_init(|| SharedCatalog::recover(&self.engine));
        shared.catalog_snapshot()
    }

    /// Returns a shared handle to the underlying [`StorageEngine`].
    #[inline]
    pub fn engine(&self) -> &Arc<StorageEngine> {
        &self.engine
    }

    /// Ensures a named table exists.
    pub fn create_table(&self, name: &str) -> Result<(), TxError> {
        self.engine.create_table(name)
    }

    /// Begins an MVCC transaction using the database's configured default isolation mode (`SI` or `SSI`).
    pub fn begin(&self) -> Transaction {
        self.engine.begin(self.engine.config().isolation)
    }

    /// Begins an MVCC transaction with an explicit isolation override (`Si` or `Ssi`).
    pub fn begin_with(&self, isolation: IsolationMode) -> Transaction {
        self.engine.begin(isolation)
    }

    /// Runs `f` inside an MVCC transaction with automatic bounded retries on `WriteConflict`/`SerializationFailure`.
    pub fn run_tx<T, F>(&self, max_retries: usize, f: F) -> Result<T, TxError>
    where
        F: FnMut(&mut Transaction) -> Result<T, TxError>,
    {
        self.engine
            .run_tx_with_retry(self.engine.config().isolation, max_retries, f)
    }

    /// Runs `f` inside an MVCC transaction with explicit isolation and bounded conflict retries.
    pub fn run_tx_with<T, F>(
        &self,
        isolation: IsolationMode,
        max_retries: usize,
        f: F,
    ) -> Result<T, TxError>
    where
        F: FnMut(&mut Transaction) -> Result<T, TxError>,
    {
        self.engine.run_tx_with_retry(isolation, max_retries, f)
    }

    /// Persists all committed MVCC state into the main `.dinky` file B+Trees, updates the
    /// BLAKE3 Merkle root in the superblock, syncs, and truncates the WAL cleanly.
    pub fn checkpoint(&self) -> Result<usize, CoreError> {
        self.engine.checkpoint()
    }

    /// Rebuilds every table's B+Tree into a freshly compacted, 92%-packed layout via a
    /// two-phase crash-safe copy and truncates trailing unused pages.
    /// Returns `(bytes_before, bytes_after)`.
    pub fn vacuum(&self) -> Result<(u64, u64), CoreError> {
        if let Some(shared) = self.shared_catalog.get() {
            shared.clear_pax_segments();
        }
        self.engine.vacuum()
    }

    /// Bulk-inserts sorted (or unsorted) key-value rows directly into a table's B+Tree using
    /// the 92%-packed bottom-up builder and syncs the superblock cleanly.
    pub fn bulk_insert_table(
        &self,
        table: &str,
        kvs: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<usize, CoreError> {
        self.engine.bulk_insert_table(table, kvs)
    }

    #[inline]
    pub fn config(&self) -> &DinkyConfig {
        self.engine.config()
    }

    #[inline]
    pub fn superblock(&self) -> Superblock {
        self.engine.superblock()
    }

    #[inline]
    pub fn table_names(&self) -> Vec<String> {
        self.engine.table_names()
    }

    #[inline]
    pub fn has_uncheckpointed_data(&self) -> bool {
        self.engine.has_uncheckpointed_data()
    }

    #[inline]
    pub fn wal_stats(&self) -> WalStats {
        self.engine.wal_stats()
    }

    #[inline]
    pub fn buffer_pool_stats(&self) -> BufferPoolStats {
        self.engine.buffer_pool_stats()
    }
}

type EncryptedIoPair = (Arc<dyn StorageIo>, Arc<dyn WalIo>);

fn open_encrypted_io_pair(
    db_path: &Path,
    wal_path: &Path,
    page_size: usize,
    dek: &[u8; 32],
) -> Result<EncryptedIoPair, SyncError> {
    let raw_io = PosixFileIo::open(db_path, page_size)?;
    let raw_wal = PosixWalIo::open(wal_path)?;
    let enc_io = EncryptedStorageIo::new(raw_io, dek, DINKY_DEK_HKDF_SALT)?;
    let enc_wal = EncryptedWalIo::open(raw_wal, dek, DINKY_DEK_HKDF_SALT)?;
    Ok((Arc::new(enc_io), Arc::new(enc_wal)))
}

fn wal_path_for(db_path: &Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(".wal");
    PathBuf::from(os)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn open_read_only_replays_wal_on_0444_files_without_writes() {
        let dir = std::env::temp_dir().join(format!(
            "dinkydb-ro-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("ro.dinky");
        let wal_path = wal_path_for(&db_path);

        let mut cfg = DinkyConfig::for_profile(NamedProfile::EdgeFlash);
        cfg.durability = DurabilityMode::CheckpointSync;
        {
            let db = Database::open(&db_path, cfg.clone()).unwrap();
            db.create_table("t").unwrap();
            db.run_tx(4, |tx| tx.put("t", b"k1", b"v1")).unwrap();
            db.checkpoint().unwrap();
            // Commit an uncheckpointed WAL update to verify in-memory WAL replay.
            db.run_tx(4, |tx| tx.put("t", b"k2", b"v2")).unwrap();
        }

        // Lock both files to strict read-only permissions (0444).
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o444)).unwrap();
        if wal_path.exists() {
            fs::set_permissions(&wal_path, fs::Permissions::from_mode(0o444)).unwrap();
        }

        let ro = Database::open_read_only(&db_path, cfg).unwrap();
        let mut tx = ro.begin();
        assert_eq!(tx.get("t", b"k1").unwrap().as_deref(), Some(&b"v1"[..]));
        assert_eq!(tx.get("t", b"k2").unwrap().as_deref(), Some(&b"v2"[..]));
        tx.rollback();

        // Restore write bit so cleanup succeeds cleanly.
        let _ = fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644));
        if wal_path.exists() {
            let _ = fs::set_permissions(&wal_path, fs::Permissions::from_mode(0o644));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_encrypted_with_key_and_kms_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "dinkydb-kms-open-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();

        // 1. Direct 32-byte DEK encrypted open + wrong-key rejection.
        let direct_path = dir.join("direct.dinky");
        let dek = [0x5Au8; 32];
        let wrong_dek = [0xA5u8; 32];
        let mut cfg = DinkyConfig::for_profile(NamedProfile::EdgeFlash);
        cfg.page_size_bytes = 4096;
        {
            let db = Database::open_encrypted_with_key(&direct_path, cfg.clone(), dek).unwrap();
            db.create_table("secrets").unwrap();
            db.run_tx(4, |tx| tx.put("secrets", b"k1", b"TOP_SECRET_VALUE_42"))
                .unwrap();
            db.checkpoint().unwrap();
        }
        // Raw file must not contain plaintext payload.
        let raw_bytes = fs::read(&direct_path).unwrap();
        assert!(!raw_bytes
            .windows(b"TOP_SECRET_VALUE_42".len())
            .any(|w| w == b"TOP_SECRET_VALUE_42"));
        // Wrong key must fail.
        assert!(Database::open_encrypted_with_key(&direct_path, cfg.clone(), wrong_dek).is_err());
        // Right key reads exact row back.
        {
            let db = Database::open_encrypted_with_key(&direct_path, cfg.clone(), dek).unwrap();
            let val = db
                .run_tx(4, |tx| tx.get("secrets", b"k1"))
                .unwrap()
                .unwrap();
            assert_eq!(val, b"TOP_SECRET_VALUE_42");
        }

        // 2. KMS 2-slot open with key_file + recovery fallback when key_file is removed.
        let kms_path = dir.join("kms_vault.dinky");
        let kf_path = dir.join("master.kek");
        let mut kms_cfg = DinkyConfig::for_profile(NamedProfile::EdgeFlash);
        kms_cfg.page_size_bytes = 4096;
        kms_cfg.encryption = EncryptionConfig {
            enabled: true,
            tpm2: Tpm2Mode::Off,
            tpm2_pcrs: vec![0, 2, 7],
            systemd_cred_name: None,
            key_file: Some(kf_path.clone()),
            recovery_slot: true,
        };
        {
            let db =
                Database::open_encrypted(&kms_path, kms_cfg.clone(), Some(b"recovery-pass-99"))
                    .unwrap();
            db.create_table("notes").unwrap();
            db.run_tx(4, |tx| tx.put("notes", b"n1", b"kms-protected"))
                .unwrap();
            db.checkpoint().unwrap();
        }
        assert!(key_envelope_path(&kms_path).exists());

        // Remove key file -> Slot 0 fails, Slot 1 recovery passphrase still unlocks DB cleanly!
        fs::remove_file(&kf_path).unwrap();
        assert!(Database::open_with_kms(&kms_path, kms_cfg.clone(), None).is_err());
        {
            let db =
                Database::open_with_kms(&kms_path, kms_cfg, Some(b"recovery-pass-99")).unwrap();
            let val = db.run_tx(4, |tx| tx.get("notes", b"n1")).unwrap().unwrap();
            assert_eq!(val, b"kms-protected");
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
