//! `#![forbid(unsafe_code)]` Core `.dinky` file superblock, hybrid TOML/header configuration,
//! and vendored crate re-exports (`dinkydb-math`, `dinkydb-sec`, `dinkydb-codec::columnar`).

#![forbid(unsafe_code)]

pub mod autotune;
pub mod btree;
pub mod bulk;
pub mod mvcc;
pub mod record;
pub mod wal;

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use dinkydb_io::{
    encode_page_frame, verify_page_frame, IoError, PageKind, StorageIo, DEFAULT_PAGE_SIZE,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use autotune::{
    apply_embedded_autotune, compute_autotune_plan, probe_current_rss_bytes,
    scan_workload_snapshot, AutoTuneConfig, AutoTuneMode, AutoTuneOverrides, AutoTunePlan,
    HostResources, StorageClass, WorkloadSnapshot,
};
pub use btree::{
    key_head, salvage_leaf_entries, shortest_separator, BTree, INLINE_VALUE_THRESHOLD,
};
pub use bulk::{BULK_FILL_PERCENT, CHECKPOINT_BULK_THRESHOLD};
pub use dinkydb_io::FrameBudget;
pub use mvcc::{RowLockKind, RowLockWait, StorageEngine, Transaction, TxError};
pub use record::{
    cmp_decimal, decimal_add, decimal_digit_count, decimal_div, decimal_floor_parts, decimal_mul,
    decimal_rem, decimal_sub, decimal_to_f64, decode_i64_key, decode_row, decode_row_projected,
    decode_u64_key, encode_i64_key, encode_row, encode_u64_key, format_decimal, normalize_decimal,
    parse_decimal_str, pow10_i128, pow10_u128, rescale_decimal, Value, MAX_DECIMAL_SCALE,
};
pub use wal::{GroupCommitWal, RecoveredBatch, WalOp, WalRecoveryReport, WalStats};

pub use dinkydb_codec::columnar as codecs;
/// Re-export central GTFO math, filter, sketch, learned-index, crypto, and columnar codec crates
/// so downstream `dinkydb` layers never re-implement these primitives locally.
pub use dinkydb_math::{
    BinaryFuse8, CountMinSketch, GrafiteFilter, HyperLogLog, MementoFilter, PgmIndex, RadixSpline,
    SplitMix64,
};
pub use dinkydb_sec::{blake3_bytes, blake3_page_checksum, merkle_leaf_hash, merkle_root};

pub const DINKY_MAGIC: &[u8; 8] = b"DINKYDB\0";
pub const FORMAT_VERSION: u16 = 1;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("storage error: {0}")]
    Io(#[from] IoError),
    #[error("invalid .dinky superblock: {0}")]
    InvalidSuperblock(&'static str),
    #[error("config parse error: {0}")]
    Config(String),
    #[error("storage busy: {0}")]
    Busy(String),
}

/// MVCC isolation level stored in `.dinky` header / runtime profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationMode {
    Si,
    Ssi,
}

/// Durability / flash-wear mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DurabilityMode {
    GroupCommit,
    StrictFsync,
    CheckpointSync,
}

/// Built-in named tuning profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NamedProfile {
    EdgeFlash,
    HtapFast,
    StrictAcid,
    EphemeralCache,
}

/// Hardware TPM 2.0 usage policy for envelope key sealing and unsealing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tpm2Mode {
    /// Use `/dev/tpmrm0` when present and accessible; fall back cleanly to configured non-TPM providers.
    #[default]
    Auto,
    /// Require `/dev/tpmrm0`; fail closed if no hardware TPM 2.0 device is accessible.
    Required,
    /// Never probe `/dev/tpmrm0`; unlock strictly via configured credential/key/recovery providers.
    Off,
}

/// At-rest AEAD encryption and 2-slot Envelope KMS configuration (`[encryption]` in `dinkydb.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EncryptionConfig {
    pub enabled: bool,
    pub tpm2: Tpm2Mode,
    pub tpm2_pcrs: Vec<u8>,
    pub systemd_cred_name: Option<String>,
    pub key_file: Option<PathBuf>,
    pub recovery_slot: bool,
}

impl Default for EncryptionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            tpm2: Tpm2Mode::Auto,
            tpm2_pcrs: vec![0, 2, 7],
            systemd_cred_name: None,
            key_file: None,
            recovery_slot: true,
        }
    }
}

/// Storage page I/O backend preference (`[storage].io_engine`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IoEngineMode {
    /// Let auto-tuning or platform defaults pick the best backend (`io_uring` vs `posix`).
    #[default]
    Auto,
    /// Portable lockless `pread`/`pwrite` POSIX I/O (zero per-DB ring/FD/memlock overhead).
    Posix,
    /// Prefer Linux `io_uring` (`O_DIRECT` with graceful buffered/POSIX fallback).
    IoUringDirect,
}

/// Runtime + portable database configuration (hybrid `.dinky` header + `dinkydb.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DinkyConfig {
    pub profile: NamedProfile,
    pub page_size_bytes: usize,
    #[serde(default)]
    pub io_engine: IoEngineMode,
    pub buffer_pool_mib: usize,
    pub isolation: IsolationMode,
    pub durability: DurabilityMode,
    #[serde(default = "default_conflict_retries")]
    pub conflict_retries: usize,
    pub group_commit_window_us: u64,
    #[serde(default = "default_wal_max_mib")]
    pub wal_max_mib: usize,
    #[serde(default)]
    pub work_mem_bytes: Option<usize>,
    pub verify_checksums_on_read: bool,
    pub flash_nowa_packing: bool,
    #[serde(default)]
    pub encryption: EncryptionConfig,
    #[serde(default)]
    pub auto_tune: AutoTuneConfig,
}

fn default_conflict_retries() -> usize {
    4
}

fn default_wal_max_mib() -> usize {
    64
}

impl DinkyConfig {
    pub fn for_profile(profile: NamedProfile) -> Self {
        match profile {
            NamedProfile::EdgeFlash => Self {
                profile,
                page_size_bytes: DEFAULT_PAGE_SIZE,
                io_engine: IoEngineMode::Auto,
                buffer_pool_mib: 64,
                isolation: IsolationMode::Si,
                durability: DurabilityMode::CheckpointSync,
                conflict_retries: 4,
                group_commit_window_us: 2_000,
                wal_max_mib: 16,
                work_mem_bytes: None,
                verify_checksums_on_read: true,
                flash_nowa_packing: true,
                encryption: EncryptionConfig::default(),
                auto_tune: AutoTuneConfig::default(),
            },
            NamedProfile::HtapFast => Self {
                profile,
                page_size_bytes: DEFAULT_PAGE_SIZE,
                io_engine: IoEngineMode::Auto,
                buffer_pool_mib: 256,
                isolation: IsolationMode::Si,
                durability: DurabilityMode::GroupCommit,
                conflict_retries: 4,
                group_commit_window_us: 1_000,
                wal_max_mib: 64,
                work_mem_bytes: None,
                verify_checksums_on_read: true,
                flash_nowa_packing: true,
                encryption: EncryptionConfig::default(),
                auto_tune: AutoTuneConfig::default(),
            },
            NamedProfile::StrictAcid => Self {
                profile,
                page_size_bytes: DEFAULT_PAGE_SIZE,
                io_engine: IoEngineMode::Auto,
                buffer_pool_mib: 128,
                isolation: IsolationMode::Ssi,
                durability: DurabilityMode::StrictFsync,
                conflict_retries: 6,
                group_commit_window_us: 0,
                wal_max_mib: 32,
                work_mem_bytes: None,
                verify_checksums_on_read: true,
                flash_nowa_packing: true,
                encryption: EncryptionConfig::default(),
                auto_tune: AutoTuneConfig::default(),
            },
            NamedProfile::EphemeralCache => Self {
                profile,
                page_size_bytes: DEFAULT_PAGE_SIZE,
                io_engine: IoEngineMode::Posix,
                buffer_pool_mib: 64,
                isolation: IsolationMode::Si,
                durability: DurabilityMode::CheckpointSync,
                conflict_retries: 2,
                group_commit_window_us: 5_000,
                wal_max_mib: 32,
                work_mem_bytes: None,
                verify_checksums_on_read: true,
                flash_nowa_packing: false,
                encryption: EncryptionConfig::default(),
                auto_tune: AutoTuneConfig::default(),
            },
        }
    }

    /// Loads a runtime config from TOML text, merging base sections and any `[profiles.<name>]`
    /// section overrides on top of the selected profile.
    pub fn from_toml_str(src: &str) -> Result<Self, CoreError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawToml {
            profile: Option<NamedProfile>,
            storage: Option<RawStorage>,
            memory: Option<RawMemory>,
            concurrency: Option<RawConcurrency>,
            durability: Option<RawDurability>,
            encryption: Option<RawEncryption>,
            auto_tune: Option<RawAutoTune>,
            #[serde(default)]
            profiles: HashMap<String, RawProfileOverride>,
        }
        #[derive(Deserialize, Default)]
        #[serde(deny_unknown_fields)]
        struct RawProfileOverride {
            storage: Option<RawStorage>,
            memory: Option<RawMemory>,
            concurrency: Option<RawConcurrency>,
            durability: Option<RawDurability>,
            auto_tune: Option<RawAutoTune>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawStorage {
            page_size_bytes: Option<usize>,
            io_engine: Option<IoEngineMode>,
            verify_checksums_on_read: Option<bool>,
            flash_nowa_packing: Option<bool>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawMemory {
            buffer_pool_mib: Option<usize>,
            hot_record_tier_mib: Option<usize>,
            work_mem_mib: Option<usize>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawConcurrency {
            isolation: Option<IsolationMode>,
            conflict_retries: Option<usize>,
            group_commit_window_us: Option<u64>,
            wal_max_mib: Option<usize>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawDurability {
            mode: Option<DurabilityMode>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawEncryption {
            enabled: Option<bool>,
            tpm2: Option<Tpm2Mode>,
            tpm2_pcrs: Option<Vec<u8>>,
            systemd_cred_name: Option<String>,
            key_file: Option<PathBuf>,
            recovery_slot: Option<bool>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawAutoTune {
            mode: Option<AutoTuneMode>,
            max_ram_percent: Option<u8>,
            dynamic_stabilizer: Option<bool>,
            explain: Option<bool>,
        }

        fn apply_sections(
            cfg: &mut DinkyConfig,
            storage: Option<RawStorage>,
            memory: Option<RawMemory>,
            concurrency: Option<RawConcurrency>,
            durability: Option<RawDurability>,
            auto_tune: Option<RawAutoTune>,
        ) -> Result<(), CoreError> {
            if let Some(s) = storage {
                if let Some(ps) = s.page_size_bytes {
                    if ps != 4096 && ps != 16384 && ps != 65536 {
                        return Err(CoreError::Config(format!(
                            "unsupported page_size_bytes {ps} (expected 4096, 16384, or 65536)"
                        )));
                    }
                    cfg.page_size_bytes = ps;
                }
                if let Some(io) = s.io_engine {
                    cfg.io_engine = io;
                }
                if let Some(v) = s.verify_checksums_on_read {
                    cfg.verify_checksums_on_read = v;
                }
                if let Some(f) = s.flash_nowa_packing {
                    cfg.flash_nowa_packing = f;
                }
            }
            if let Some(m) = memory {
                if let Some(mb) = m.buffer_pool_mib {
                    cfg.buffer_pool_mib = mb.max(4);
                }
                let _ = m.hot_record_tier_mib;
                if let Some(wm_mib) = m.work_mem_mib {
                    cfg.work_mem_bytes = Some(wm_mib.max(1).saturating_mul(1024 * 1024));
                }
            }
            if let Some(c) = concurrency {
                if let Some(iso) = c.isolation {
                    cfg.isolation = iso;
                }
                if let Some(r) = c.conflict_retries {
                    cfg.conflict_retries = r.min(64);
                }
                if let Some(us) = c.group_commit_window_us {
                    cfg.group_commit_window_us = us;
                }
                if let Some(wm) = c.wal_max_mib {
                    cfg.wal_max_mib = wm.max(1);
                }
            }
            if let Some(d) = durability {
                if let Some(mode) = d.mode {
                    cfg.durability = mode;
                }
            }
            if let Some(a) = auto_tune {
                if let Some(mode) = a.mode {
                    cfg.auto_tune.mode = mode;
                }
                if let Some(pct) = a.max_ram_percent {
                    if !(5..=80).contains(&pct) {
                        return Err(CoreError::Config(format!(
                            "auto_tune.max_ram_percent must be 5..=80 (got {pct})"
                        )));
                    }
                    cfg.auto_tune.max_ram_percent = Some(pct);
                }
                if let Some(dyn_s) = a.dynamic_stabilizer {
                    cfg.auto_tune.dynamic_stabilizer = dyn_s;
                }
                if let Some(exp) = a.explain {
                    cfg.auto_tune.explain = exp;
                }
            }
            Ok(())
        }

        let mut raw: RawToml = toml::from_str(src).map_err(|e| CoreError::Config(e.to_string()))?;
        let selected_profile = raw.profile.unwrap_or(NamedProfile::HtapFast);
        let mut cfg = Self::for_profile(selected_profile);

        // Apply base top-level tables first, then merge any matching `[profiles.<selected>]` overrides.
        apply_sections(
            &mut cfg,
            raw.storage,
            raw.memory,
            raw.concurrency,
            raw.durability,
            raw.auto_tune,
        )?;
        let profile_key = match selected_profile {
            NamedProfile::EdgeFlash => "edge-flash",
            NamedProfile::HtapFast => "htap-fast",
            NamedProfile::StrictAcid => "strict-acid",
            NamedProfile::EphemeralCache => "ephemeral-cache",
        };
        if let Some(ov) = raw.profiles.remove(profile_key) {
            apply_sections(
                &mut cfg,
                ov.storage,
                ov.memory,
                ov.concurrency,
                ov.durability,
                ov.auto_tune,
            )?;
        }
        if let Some(e) = raw.encryption {
            if let Some(enabled) = e.enabled {
                cfg.encryption.enabled = enabled;
            }
            if let Some(tpm2) = e.tpm2 {
                cfg.encryption.tpm2 = tpm2;
            }
            if let Some(pcrs) = e.tpm2_pcrs {
                for &pcr in &pcrs {
                    if pcr >= 24 {
                        return Err(CoreError::Config(format!(
                            "invalid TPM2 PCR index {pcr} (expected 0..=23)"
                        )));
                    }
                }
                cfg.encryption.tpm2_pcrs = pcrs;
            }
            if let Some(name) = e.systemd_cred_name {
                cfg.encryption.systemd_cred_name = if name.is_empty() { None } else { Some(name) };
            }
            if let Some(path) = e.key_file {
                cfg.encryption.key_file = if path.as_os_str().is_empty() {
                    None
                } else {
                    Some(path)
                };
            }
            if let Some(recovery_slot) = e.recovery_slot {
                cfg.encryption.recovery_slot = recovery_slot;
            }
        }
        Ok(cfg)
    }

    pub fn from_toml_file(path: &Path) -> Result<Self, CoreError> {
        let text = std::fs::read_to_string(path).map_err(|e| CoreError::Config(e.to_string()))?;
        Self::from_toml_str(&text)
    }
}

/// Portable `.dinky` file superblock persisted on page 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Superblock {
    pub format_version: u16,
    pub page_size: u32,
    pub epoch: u64,
    pub catalog_root_page: u64,
    pub merkle_root: [u8; 32],
    pub isolation: IsolationMode,
}

impl Superblock {
    pub fn new(page_size: u32, isolation: IsolationMode) -> Self {
        Self {
            format_version: FORMAT_VERSION,
            page_size,
            epoch: 1,
            catalog_root_page: 0,
            merkle_root: [0u8; 32],
            isolation,
        }
    }

    pub fn encode_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(DINKY_MAGIC);
        out.extend_from_slice(&self.format_version.to_le_bytes());
        out.push(match self.isolation {
            IsolationMode::Si => 0,
            IsolationMode::Ssi => 1,
        });
        out.push(0); // reserved
        out.extend_from_slice(&self.page_size.to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.catalog_root_page.to_le_bytes());
        out.extend_from_slice(&self.merkle_root);
        out
    }

    pub fn decode_payload(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() < 64 {
            return Err(CoreError::InvalidSuperblock("payload truncated"));
        }
        if &bytes[0..8] != DINKY_MAGIC {
            return Err(CoreError::InvalidSuperblock("bad magic bytes"));
        }
        let format_version = u16::from_le_bytes(bytes[8..10].try_into().unwrap());
        if format_version != FORMAT_VERSION {
            return Err(CoreError::InvalidSuperblock("unsupported format version"));
        }
        let isolation = match bytes[10] {
            0 => IsolationMode::Si,
            1 => IsolationMode::Ssi,
            _ => return Err(CoreError::InvalidSuperblock("invalid isolation mode")),
        };
        let page_size = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
        let epoch = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        let catalog_root_page = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
        let mut merkle_root = [0u8; 32];
        merkle_root.copy_from_slice(&bytes[32..64]);
        Ok(Self {
            format_version,
            page_size,
            epoch,
            catalog_root_page,
            merkle_root,
            isolation,
        })
    }

    /// Writes and syncs this superblock onto page 0 of `io`.
    pub fn write_to(&self, io: &dyn StorageIo) -> Result<(), CoreError> {
        let mut frame = vec![0u8; io.page_size()];
        let payload = self.encode_payload();
        encode_page_frame(0, self.epoch, PageKind::Superblock, &payload, &mut frame)?;
        io.write_page_raw(0, &frame)?;
        io.sync_data()?;
        Ok(())
    }

    /// Reads and verifies page 0 from `io`.
    pub fn read_from(io: &dyn StorageIo) -> Result<Self, CoreError> {
        let mut frame = vec![0u8; io.page_size()];
        io.read_page_raw(0, &mut frame)?;
        let (_epoch, kind, payload) = verify_page_frame(0, &frame)?;
        if kind != PageKind::Superblock {
            return Err(CoreError::InvalidSuperblock("page 0 is not a superblock"));
        }
        Self::decode_payload(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_parses_example_toml_cleanly() {
        let cfg = DinkyConfig::from_toml_str(include_str!("../../../config/dinkydb.example.toml"))
            .unwrap();
        assert_eq!(cfg.profile, NamedProfile::HtapFast);
        assert_eq!(cfg.page_size_bytes, 16_384);
        assert_eq!(cfg.isolation, IsolationMode::Si);
        assert_eq!(cfg.durability, DurabilityMode::GroupCommit);
        assert_eq!(cfg.encryption, EncryptionConfig::default());
        assert!(!cfg.encryption.enabled);
        assert_eq!(cfg.encryption.tpm2, Tpm2Mode::Auto);
        assert_eq!(cfg.encryption.tpm2_pcrs, vec![0, 2, 7]);
        assert!(cfg.encryption.recovery_slot);
    }

    #[test]
    fn config_parses_encryption_section_and_validates_pcrs() {
        let toml_req = r#"
profile = "strict-acid"

[encryption]
enabled = true
tpm2 = "required"
tpm2_pcrs = [0, 4, 7]
systemd_cred_name = "db-master-key"
key_file = "/var/lib/app/master.key"
recovery_slot = false
"#;
        let cfg = DinkyConfig::from_toml_str(toml_req).unwrap();
        assert!(cfg.encryption.enabled);
        assert_eq!(cfg.encryption.tpm2, Tpm2Mode::Required);
        assert_eq!(cfg.encryption.tpm2_pcrs, vec![0, 4, 7]);
        assert_eq!(
            cfg.encryption.systemd_cred_name.as_deref(),
            Some("db-master-key")
        );
        assert_eq!(
            cfg.encryption.key_file.as_deref(),
            Some(Path::new("/var/lib/app/master.key"))
        );
        assert!(!cfg.encryption.recovery_slot);

        let toml_off = r#"
[encryption]
enabled = true
tpm2 = "off"
"#;
        let cfg_off = DinkyConfig::from_toml_str(toml_off).unwrap();
        assert_eq!(cfg_off.encryption.tpm2, Tpm2Mode::Off);
        assert_eq!(cfg_off.encryption.tpm2_pcrs, vec![0, 2, 7]);
        assert!(cfg_off.encryption.recovery_slot);

        let bad_pcr = r#"
[encryption]
enabled = true
tpm2_pcrs = [0, 24]
"#;
        assert!(matches!(
            DinkyConfig::from_toml_str(bad_pcr),
            Err(CoreError::Config(_))
        ));

        let bad_mode = r#"
[encryption]
tpm2 = "maybe"
"#;
        assert!(matches!(
            DinkyConfig::from_toml_str(bad_mode),
            Err(CoreError::Config(_))
        ));
    }
}
