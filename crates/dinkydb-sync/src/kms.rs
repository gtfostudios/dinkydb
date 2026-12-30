//! 2-Slot Envelope Key Management System (`"DKMS"` v1) for `dinkydb`.
//!
//! Stores a compact, BLAKE3-authenticated binary key envelope at `<db>.dinky.key` (mode `0600` via
//! `dinkydb_sec::atomic_write_file`) containing:
//! - **Slot 0 (Primary Auto-Unlock):** TPM 2.0 sealed DEK (`Tpm2Sealed`), systemd encrypted
//!   credential KEK (`SystemdCred`), local key-file KEK (`KeyFileWrapped`), or an external
//!   platform KEK (`ExternalKek`, e.g., Android StrongBox / Keystore).
//! - **Slot 1 (Optional Offline Recovery Passphrase):** Memory-hard + iterated KDF built on
//!   `dinkydb_sec` HKDF-SHA256 & BLAKE3 + XChaCha20-Poly1305 wrapped 32-byte DEK so firmware updates
//!   or hardware swaps never brick an encrypted database.

use std::fs;
use std::path::{Path, PathBuf};

use dinkydb_core::{EncryptionConfig, Tpm2Mode};
use dinkydb_sec::{
    atomic_write_file, blake3_bytes, blake3_keyed, ct_eq_fixed, fill_entropy_bytes,
    hkdf_sha256_derive_key, open_xchacha20_poly1305, random_bytes_32, seal_xchacha20_poly1305,
    SecretKey, XCHACHA_NONCE_LEN,
};
use zeroize::Zeroize;

use crate::tpm2::{LinuxTpm2Transport, Tpm2Device, Tpm2SealedBlob, Tpm2Transport};
use crate::SyncError;

/// Binary magic header for `dinkydb` KMS envelopes.
pub const DKMS_MAGIC: &[u8; 4] = b"DKMS";
/// Current `"DKMS"` binary envelope format version.
pub const DKMS_VERSION: u16 = 1;
/// Hard ceiling on `.dinky.key` file size to prevent memory exhaustion on corrupt inputs.
const MAX_ENVELOPE_BYTES: usize = 64 * 1024;

// Flags bitmask in DKMS v1 header
const FLAG_HAS_SLOT0: u16 = 1 << 0;
const FLAG_HAS_SLOT1: u16 = 1 << 1;

// Slot 0 variant tags
const SLOT0_TAG_TPM2: u8 = 1;
const SLOT0_TAG_SYSTEMD_CRED: u8 = 2;
const SLOT0_TAG_KEY_FILE: u8 = 3;
const SLOT0_TAG_EXTERNAL_KEK: u8 = 4;

// Slot 1 KDF identifier & defaults (memory-hard BLAKE3 sponge + HKDF-SHA256)
const RECOVERY_KDF_HKDF_BLAKE3_V1: u8 = 1;
const DEFAULT_RECOVERY_ITERATIONS: u32 = 4;
const DEFAULT_RECOVERY_MEM_KIB: u32 = 256;
const MAX_RECOVERY_MEM_KIB: u32 = 64 * 1024;
const MAX_RECOVERY_ITERATIONS: u32 = 1024;

/// Securely overwrites sensitive key bytes in place using `zeroize`.
#[inline]
pub fn zeroize_key(bytes: &mut [u8]) {
    bytes.zeroize();
}

/// Computes the canonical `<db>.dinky.key` envelope path for a database file path.
///
/// Avoids duplicating `.dinky` when `db_path` already ends with `.dinky`.
pub fn key_envelope_path(db_path: &Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    let ends_with_dinky = db_path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("dinky"));
    if ends_with_dinky {
        os.push(".key");
    } else {
        os.push(".dinky.key");
    }
    PathBuf::from(os)
}

/// Active KMS provider selected during initialization or unlock (for telemetry/logging).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyProvider {
    Tpm2,
    SystemdCred,
    KeyFile,
    ExternalKek,
    RecoveryPassphrase,
}

impl KeyProvider {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tpm2 => "tpm2",
            Self::SystemdCred => "systemd-cred",
            Self::KeyFile => "key-file",
            Self::ExternalKek => "external-kek",
            Self::RecoveryPassphrase => "recovery-passphrase",
        }
    }
}

/// Resolved 256-bit database encryption key plus active provider metadata.
#[derive(Debug)]
pub struct ResolvedKey {
    dek: SecretKey,
    pub provider: KeyProvider,
    pub envelope_path: PathBuf,
}

impl ResolvedKey {
    #[inline]
    pub fn key_bytes(&self) -> &[u8; 32] {
        self.dek.as_bytes()
    }

    #[inline]
    pub fn secret_key(&self) -> &SecretKey {
        &self.dek
    }

    #[inline]
    pub fn provider_name(&self) -> &'static str {
        self.provider.as_str()
    }
}

/// Slot 0 (Primary Auto-Unlock) variants stored in a `"DKMS"` v1 envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrimarySlot {
    /// Hardware TPM 2.0 sealed DEK bound to `pcr_mask` under `srk_template`.
    Tpm2Sealed {
        pcr_mask: u32,
        srk_template: Vec<u8>,
        priv_blob: Vec<u8>,
        pub_blob: Vec<u8>,
    },
    /// DEK wrapped by a KEK loaded from `$CREDENTIALS_DIRECTORY/<cred_name>`.
    SystemdCred {
        cred_name: String,
        nonce: [u8; XCHACHA_NONCE_LEN],
        wrapped_dek: Vec<u8>,
    },
    /// DEK wrapped by a KEK loaded from a local `0600` key file.
    KeyFileWrapped {
        key_hint: String,
        nonce: [u8; XCHACHA_NONCE_LEN],
        wrapped_dek: Vec<u8>,
    },
    /// DEK wrapped by an external hardware/platform KEK (e.g. Android StrongBox / Keystore).
    ExternalKek {
        provider_label: String,
        nonce: [u8; XCHACHA_NONCE_LEN],
        wrapped_dek: Vec<u8>,
    },
}

/// Slot 1 (Optional Offline Recovery Passphrase) wrapped DEK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoverySlot {
    pub kdf_id: u8,
    pub iterations: u32,
    pub mem_kib: u32,
    pub salt: [u8; 32],
    pub nonce: [u8; XCHACHA_NONCE_LEN],
    pub wrapped_dek: Vec<u8>,
}

impl RecoverySlot {
    /// Wraps `dek` with an offline recovery passphrase using memory-hard HKDF+BLAKE3 + XChaCha20-Poly1305.
    pub fn wrap(
        envelope_id: &[u8; 16],
        passphrase: &[u8],
        dek: &[u8; 32],
    ) -> Result<Self, SyncError> {
        Self::wrap_with_params(
            envelope_id,
            passphrase,
            dek,
            DEFAULT_RECOVERY_ITERATIONS,
            DEFAULT_RECOVERY_MEM_KIB,
        )
    }

    /// Wraps `dek` with explicit KDF cost parameters.
    pub fn wrap_with_params(
        envelope_id: &[u8; 16],
        passphrase: &[u8],
        dek: &[u8; 32],
        iterations: u32,
        mem_kib: u32,
    ) -> Result<Self, SyncError> {
        if passphrase.is_empty() {
            return Err(SyncError::KmsUnlockFailed(
                "recovery passphrase must not be empty".into(),
            ));
        }
        let iterations = iterations.clamp(1, MAX_RECOVERY_ITERATIONS);
        let mem_kib = mem_kib.clamp(1, MAX_RECOVERY_MEM_KIB);
        let salt = random_bytes_32();
        let mut nonce = [0u8; XCHACHA_NONCE_LEN];
        fill_entropy_bytes(&mut nonce);

        let kek = derive_recovery_kek(passphrase, &salt, iterations, mem_kib)?;
        let aad = recovery_slot_aad(
            envelope_id,
            RECOVERY_KDF_HKDF_BLAKE3_V1,
            iterations,
            mem_kib,
        );
        let wrapped_dek = seal_xchacha20_poly1305(&kek, &nonce, &aad, dek)?;

        Ok(Self {
            kdf_id: RECOVERY_KDF_HKDF_BLAKE3_V1,
            iterations,
            mem_kib,
            salt,
            nonce,
            wrapped_dek,
        })
    }

    /// Unwraps and authenticates the 32-byte DEK using `passphrase`.
    pub fn unwrap_dek(
        &self,
        envelope_id: &[u8; 16],
        passphrase: &[u8],
    ) -> Result<SecretKey, SyncError> {
        if self.kdf_id != RECOVERY_KDF_HKDF_BLAKE3_V1 {
            return Err(SyncError::KmsFormat(format!(
                "unsupported recovery KDF id {}",
                self.kdf_id
            )));
        }
        if self.iterations == 0
            || self.iterations > MAX_RECOVERY_ITERATIONS
            || self.mem_kib == 0
            || self.mem_kib > MAX_RECOVERY_MEM_KIB
        {
            return Err(SyncError::KmsFormat(
                "recovery KDF parameters out of allowed bounds".into(),
            ));
        }
        let kek = derive_recovery_kek(passphrase, &self.salt, self.iterations, self.mem_kib)?;
        let aad = recovery_slot_aad(envelope_id, self.kdf_id, self.iterations, self.mem_kib);
        let mut plain = open_xchacha20_poly1305(&kek, &self.nonce, &aad, &self.wrapped_dek)
            .map_err(|_| {
                SyncError::KmsUnlockFailed("recovery passphrase authentication failed".into())
            })?;
        if plain.len() != 32 {
            plain.zeroize();
            return Err(SyncError::KmsFormat(
                "unwrapped recovery DEK is not 32 bytes".into(),
            ));
        }
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&plain);
        plain.zeroize();
        let key = SecretKey::from_bytes(raw);
        raw.zeroize();
        Ok(key)
    }
}

/// 2-Slot `"DKMS"` v1 Key Envelope persisted alongside an encrypted `.dinky` database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEnvelope {
    pub version: u16,
    pub envelope_id: [u8; 16],
    pub primary: Option<PrimarySlot>,
    pub recovery: Option<RecoverySlot>,
}

impl KeyEnvelope {
    /// Creates a new envelope with a fresh random 16-byte `envelope_id`.
    pub fn new(primary: Option<PrimarySlot>, recovery: Option<RecoverySlot>) -> Self {
        let mut envelope_id = [0u8; 16];
        fill_entropy_bytes(&mut envelope_id);
        Self {
            version: DKMS_VERSION,
            envelope_id,
            primary,
            recovery,
        }
    }

    /// Creates a 2-slot envelope sealed under an external hardware KEK (e.g., Android StrongBox)
    /// with an optional Slot 1 offline recovery passphrase.
    pub fn new_with_external_kek(
        dek: &[u8; 32],
        provider_label: &str,
        external_kek: &[u8],
        recovery_passphrase: Option<&[u8]>,
    ) -> Result<Self, SyncError> {
        let mut envelope_id = [0u8; 16];
        fill_entropy_bytes(&mut envelope_id);
        let primary = wrap_external_kek_slot(&envelope_id, provider_label, external_kek, dek)?;
        let recovery = match recovery_passphrase {
            Some(pass) if !pass.is_empty() => Some(RecoverySlot::wrap(&envelope_id, pass, dek)?),
            _ => None,
        };
        Ok(Self {
            version: DKMS_VERSION,
            envelope_id,
            primary: Some(primary),
            recovery,
        })
    }

    /// Unlocks an `ExternalKek` primary slot using the platform-provided KEK bytes.
    pub fn unlock_with_external_kek(&self, external_kek: &[u8]) -> Result<SecretKey, SyncError> {
        match &self.primary {
            Some(PrimarySlot::ExternalKek {
                provider_label,
                nonce,
                wrapped_dek,
            }) => unwrap_kek_slot(
                &self.envelope_id,
                b"dinkydb:kms:external-kek:v1",
                b"dinkydb:kms:slot0:external\0",
                provider_label,
                external_kek,
                nonce,
                wrapped_dek,
            ),
            _ => Err(SyncError::KmsUnlockFailed(
                "envelope primary slot is not ExternalKek".into(),
            )),
        }
    }

    /// Unlocks Slot 1 using an offline recovery passphrase.
    pub fn unlock_with_recovery(&self, passphrase: &[u8]) -> Result<SecretKey, SyncError> {
        let Some(rec) = &self.recovery else {
            return Err(SyncError::KmsUnlockFailed(
                "envelope does not contain a recovery passphrase slot".into(),
            ));
        };
        rec.unwrap_dek(&self.envelope_id, passphrase)
    }

    /// Replaces Slot 0 (for example, re-sealing to updated TPM 2.0 PCRs after recovering via Slot 1).
    pub fn replace_primary(&mut self, new_primary: PrimarySlot) {
        self.primary = Some(new_primary);
    }

    /// Encodes this envelope into the authenticated `"DKMS"` v1 binary wire format.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(DKMS_MAGIC);
        out.extend_from_slice(&self.version.to_le_bytes());

        let mut flags = 0u16;
        if self.primary.is_some() {
            flags |= FLAG_HAS_SLOT0;
        }
        if self.recovery.is_some() {
            flags |= FLAG_HAS_SLOT1;
        }
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&self.envelope_id);

        if let Some(slot0) = &self.primary {
            encode_primary_slot(slot0, &mut out);
        }
        if let Some(slot1) = &self.recovery {
            out.push(slot1.kdf_id);
            out.extend_from_slice(&slot1.iterations.to_le_bytes());
            out.extend_from_slice(&slot1.mem_kib.to_le_bytes());
            out.extend_from_slice(&slot1.salt);
            out.extend_from_slice(&slot1.nonce);
            write_len_prefixed(&slot1.wrapped_dek, &mut out);
        }

        // Trailing 32-byte BLAKE3 integrity tag over the entire header + slot payloads.
        let digest = blake3_bytes(&out);
        out.extend_from_slice(&digest);
        out
    }

    /// Decodes and authenticates a `"DKMS"` v1 binary envelope.
    pub fn decode(bytes: &[u8]) -> Result<Self, SyncError> {
        // Header (24B) + trailing BLAKE3 digest (32B) = 56B minimum.
        if bytes.len() < 56 || bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(SyncError::KmsFormat(format!(
                "invalid envelope length {}",
                bytes.len()
            )));
        }
        let body_len = bytes.len() - 32;
        let expected_tag = blake3_bytes(&bytes[..body_len]);
        let stored_tag: [u8; 32] = bytes[body_len..].try_into().unwrap();
        if !ct_eq_fixed(&stored_tag, &expected_tag) {
            return Err(SyncError::KmsFormat(
                "envelope BLAKE3 integrity check failed".into(),
            ));
        }

        let mut cur = EnvelopeReader::new(&bytes[..body_len]);
        let magic = cur.read_slice(4)?;
        if magic != DKMS_MAGIC {
            return Err(SyncError::KmsFormat("bad DKMS magic header".into()));
        }
        let version = cur.read_u16()?;
        if version != DKMS_VERSION {
            return Err(SyncError::KmsFormat(format!(
                "unsupported DKMS version {version}"
            )));
        }
        let flags = cur.read_u16()?;
        if (flags & !(FLAG_HAS_SLOT0 | FLAG_HAS_SLOT1)) != 0 {
            return Err(SyncError::KmsFormat(format!(
                "unknown DKMS flags 0x{flags:04x}"
            )));
        }
        let mut envelope_id = [0u8; 16];
        envelope_id.copy_from_slice(cur.read_slice(16)?);

        let primary = if (flags & FLAG_HAS_SLOT0) != 0 {
            Some(decode_primary_slot(&mut cur)?)
        } else {
            None
        };
        let recovery = if (flags & FLAG_HAS_SLOT1) != 0 {
            let kdf_id = cur.read_u8()?;
            let iterations = cur.read_u32()?;
            let mem_kib = cur.read_u32()?;
            let mut salt = [0u8; 32];
            salt.copy_from_slice(cur.read_slice(32)?);
            let mut nonce = [0u8; XCHACHA_NONCE_LEN];
            nonce.copy_from_slice(cur.read_slice(XCHACHA_NONCE_LEN)?);
            let wrapped_dek = cur.read_len_prefixed()?.to_vec();
            Some(RecoverySlot {
                kdf_id,
                iterations,
                mem_kib,
                salt,
                nonce,
                wrapped_dek,
            })
        } else {
            None
        };

        if cur.remaining() != 0 {
            return Err(SyncError::KmsFormat(format!(
                "unexpected {} trailing bytes in DKMS envelope",
                cur.remaining()
            )));
        }
        if primary.is_none() && recovery.is_none() {
            return Err(SyncError::KmsFormat(
                "DKMS envelope must contain at least one key slot".into(),
            ));
        }

        Ok(Self {
            version,
            envelope_id,
            primary,
            recovery,
        })
    }

    /// Atomically persists this envelope to `path` with strict `0600` POSIX permissions.
    pub fn save(&self, path: &Path) -> Result<(), SyncError> {
        let encoded = self.encode();
        atomic_write_file(path, &encoded, 0o600).map_err(|e| {
            SyncError::KmsFormat(format!(
                "failed to write KMS envelope {}: {e}",
                path.display()
            ))
        })
    }

    /// Reads and verifies a `"DKMS"` v1 envelope from `path`.
    pub fn load(path: &Path) -> Result<Self, SyncError> {
        let bytes = fs::read(path).map_err(|e| {
            SyncError::KmsFormat(format!(
                "failed to read KMS envelope {}: {e}",
                path.display()
            ))
        })?;
        Self::decode(&bytes)
    }
}

/// Resolves or initializes a database's 256-bit DEK using a configurable 2-slot `"DKMS"` envelope.
pub struct KeyResolver<T: Tpm2Transport = LinuxTpm2Transport> {
    tpm2: Option<Tpm2Device<T>>,
    credentials_dir_override: Option<PathBuf>,
}

impl KeyResolver<LinuxTpm2Transport> {
    /// Resolves (or initializes on first open) the 32-byte DEK for `db_path`.
    ///
    /// - Returns `Ok(None)` immediately when `!cfg.enabled`.
    /// - Fails closed with [`SyncError::Tpm2Unavailable`] when `cfg.tpm2 == Tpm2Mode::Required`
    ///   and `/dev/tpmrm0` is not accessible.
    /// - Under `Tpm2Mode::Auto`, prefers `/dev/tpmrm0` and falls back to `systemd_cred_name`,
    ///   `key_file`, or the Slot 1 recovery passphrase.
    /// - Under `Tpm2Mode::Off`, never probes `/dev/tpmrm0`.
    pub fn resolve_or_init(
        cfg: &EncryptionConfig,
        db_path: &Path,
        recovery_passphrase: Option<&[u8]>,
    ) -> Result<Option<[u8; 32]>, SyncError> {
        let Some(resolved) = Self::resolve_or_init_detailed(cfg, db_path, recovery_passphrase)?
        else {
            return Ok(None);
        };
        Ok(Some(*resolved.key_bytes()))
    }

    /// Like [`Self::resolve_or_init`], returning the active [`KeyProvider`] for telemetry/logging
    /// alongside a drop-zeroizing [`ResolvedKey`].
    pub fn resolve_or_init_detailed(
        cfg: &EncryptionConfig,
        db_path: &Path,
        recovery_passphrase: Option<&[u8]>,
    ) -> Result<Option<ResolvedKey>, SyncError> {
        let tpm2 = if cfg.enabled && cfg.tpm2 != Tpm2Mode::Off {
            Tpm2Device::open_default().ok()
        } else {
            None
        };
        let resolver = KeyResolver {
            tpm2,
            credentials_dir_override: None,
        };
        resolver.resolve(cfg, db_path, recovery_passphrase)
    }
}

impl<T: Tpm2Transport> KeyResolver<T> {
    /// Creates a resolver using an explicit TPM 2.0 device (such as [`crate::tpm2::MockTpm2Transport`]).
    pub fn with_tpm2(device: Tpm2Device<T>) -> Self {
        Self {
            tpm2: Some(device),
            credentials_dir_override: None,
        }
    }

    /// Creates a resolver with no TPM 2.0 device attached.
    pub fn without_tpm2() -> Self {
        Self {
            tpm2: None,
            credentials_dir_override: None,
        }
    }

    /// Overrides `$CREDENTIALS_DIRECTORY` (useful in isolated tests or custom service harnesses).
    pub fn with_credentials_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.credentials_dir_override = Some(dir.into());
        self
    }

    /// Executes the 2-slot KMS resolution or first-open initialization workflow.
    pub fn resolve(
        &self,
        cfg: &EncryptionConfig,
        db_path: &Path,
        recovery_passphrase: Option<&[u8]>,
    ) -> Result<Option<ResolvedKey>, SyncError> {
        // 1. Short-circuit immediately when encryption is disabled.
        if !cfg.enabled {
            return Ok(None);
        }

        // 2. Enforce Tpm2Mode policy without ever probing TPM2 when `Tpm2Mode::Off`.
        let active_tpm: Option<&Tpm2Device<T>> = match cfg.tpm2 {
            Tpm2Mode::Off => None,
            Tpm2Mode::Auto => self.tpm2.as_ref().filter(|d| d.is_transport_ready()),
            Tpm2Mode::Required => {
                let Some(dev) = self.tpm2.as_ref().filter(|d| d.is_transport_ready()) else {
                    return Err(SyncError::Tpm2Unavailable(
                        "tpm2 mode is 'required' but /dev/tpmrm0 is not available".into(),
                    ));
                };
                Some(dev)
            }
        };

        let env_path = key_envelope_path(db_path);
        if env_path.exists() {
            self.unlock_existing(cfg, &env_path, active_tpm, recovery_passphrase)
        } else {
            self.init_new(cfg, &env_path, active_tpm, recovery_passphrase)
        }
    }

    fn init_new(
        &self,
        cfg: &EncryptionConfig,
        env_path: &Path,
        active_tpm: Option<&Tpm2Device<T>>,
        recovery_passphrase: Option<&[u8]>,
    ) -> Result<Option<ResolvedKey>, SyncError> {
        let mut raw_dek = random_bytes_32();
        let dek = SecretKey::from_bytes(raw_dek);
        raw_dek.zeroize();

        let mut envelope_id = [0u8; 16];
        fill_entropy_bytes(&mut envelope_id);

        // 1. Select Slot 0 provider by priority: TPM2 -> systemd_cred_name -> key_file.
        let (primary, provider) = if let Some(tpm) = active_tpm {
            let sealed = tpm.seal_dek(dek.as_bytes(), &cfg.tpm2_pcrs)?;
            (
                Some(PrimarySlot::Tpm2Sealed {
                    pcr_mask: sealed.pcr_mask,
                    srk_template: sealed.srk_template,
                    priv_blob: sealed.priv_blob,
                    pub_blob: sealed.pub_blob,
                }),
                KeyProvider::Tpm2,
            )
        } else if let Some(cred_name) = cfg.systemd_cred_name.as_deref() {
            if let Some(mut cred_bytes) = self.try_read_systemd_cred(cred_name)? {
                let slot_res =
                    wrap_systemd_cred_slot(&envelope_id, cred_name, &cred_bytes, dek.as_bytes());
                cred_bytes.zeroize();
                (Some(slot_res?), KeyProvider::SystemdCred)
            } else if let Some(kf) = cfg.key_file.as_deref() {
                let slot = init_and_wrap_key_file_slot(&envelope_id, kf, dek.as_bytes())?;
                (Some(slot), KeyProvider::KeyFile)
            } else if cfg.recovery_slot && recovery_passphrase.is_some_and(|pass| !pass.is_empty())
            {
                (None, KeyProvider::RecoveryPassphrase)
            } else {
                return Err(SyncError::KmsNoProvider(format!(
                    "systemd credential '{cred_name}' not found in CREDENTIALS_DIRECTORY and no fallback key_file/recovery passphrase configured"
                )));
            }
        } else if let Some(kf) = cfg.key_file.as_deref() {
            let slot = init_and_wrap_key_file_slot(&envelope_id, kf, dek.as_bytes())?;
            (Some(slot), KeyProvider::KeyFile)
        } else if cfg.recovery_slot && recovery_passphrase.is_some_and(|pass| !pass.is_empty()) {
            (None, KeyProvider::RecoveryPassphrase)
        } else {
            return Err(SyncError::KmsNoProvider(
                "no TPM 2.0 device, systemd_cred_name, key_file, or recovery passphrase available"
                    .into(),
            ));
        };

        // 2. Optionally populate Slot 1 (offline recovery passphrase).
        let recovery = if cfg.recovery_slot {
            match recovery_passphrase {
                Some(pass) if !pass.is_empty() => {
                    Some(RecoverySlot::wrap(&envelope_id, pass, dek.as_bytes())?)
                }
                _ => None,
            }
        } else {
            None
        };

        // 3. Persist `"DKMS"` v1 envelope atomically with 0600 permissions.
        let envelope = KeyEnvelope {
            version: DKMS_VERSION,
            envelope_id,
            primary,
            recovery,
        };
        envelope.save(env_path)?;

        Ok(Some(ResolvedKey {
            dek,
            provider,
            envelope_path: env_path.to_path_buf(),
        }))
    }

    fn unlock_existing(
        &self,
        cfg: &EncryptionConfig,
        env_path: &Path,
        active_tpm: Option<&Tpm2Device<T>>,
        recovery_passphrase: Option<&[u8]>,
    ) -> Result<Option<ResolvedKey>, SyncError> {
        let envelope = KeyEnvelope::load(env_path)?;
        let mut primary_err: Option<String> = None;

        // 1. Attempt Slot 0 (Primary Auto-Unlock) when permitted by config.
        if let Some(slot0) = &envelope.primary {
            match slot0 {
                PrimarySlot::Tpm2Sealed {
                    pcr_mask,
                    srk_template,
                    priv_blob,
                    pub_blob,
                } => {
                    if let Some(tpm) = active_tpm {
                        let blob = Tpm2SealedBlob {
                            pcr_mask: *pcr_mask,
                            srk_template: srk_template.clone(),
                            priv_blob: priv_blob.clone(),
                            pub_blob: pub_blob.clone(),
                        };
                        match tpm.unseal_blob(&blob) {
                            Ok(dek) => {
                                return Ok(Some(ResolvedKey {
                                    dek,
                                    provider: KeyProvider::Tpm2,
                                    envelope_path: env_path.to_path_buf(),
                                }));
                            }
                            Err(e) => primary_err = Some(format!("TPM 2.0 unseal failed: {e}")),
                        }
                    } else if cfg.tpm2 == Tpm2Mode::Off {
                        primary_err = Some("TPM 2.0 disabled by config (tpm2 = \"off\")".into());
                    } else {
                        primary_err = Some("TPM 2.0 device unavailable".into());
                    }
                }
                PrimarySlot::SystemdCred {
                    cred_name,
                    nonce,
                    wrapped_dek,
                } => {
                    let lookup_name = cfg.systemd_cred_name.as_deref().unwrap_or(cred_name);
                    match self.try_read_systemd_cred(lookup_name) {
                        Ok(Some(mut cred_bytes)) => {
                            let res = unwrap_kek_slot(
                                &envelope.envelope_id,
                                b"dinkydb:kms:systemd-cred:v1",
                                b"dinkydb:kms:slot0:systemd\0",
                                cred_name,
                                &cred_bytes,
                                nonce,
                                wrapped_dek,
                            );
                            cred_bytes.zeroize();
                            match res {
                                Ok(dek) => {
                                    return Ok(Some(ResolvedKey {
                                        dek,
                                        provider: KeyProvider::SystemdCred,
                                        envelope_path: env_path.to_path_buf(),
                                    }));
                                }
                                Err(e) => {
                                    primary_err =
                                        Some(format!("systemd credential unlock failed: {e}"));
                                }
                            }
                        }
                        Ok(None) => {
                            primary_err = Some(format!(
                                "systemd credential '{lookup_name}' not found in CREDENTIALS_DIRECTORY"
                            ));
                        }
                        Err(e) => primary_err = Some(e.to_string()),
                    }
                }
                PrimarySlot::KeyFileWrapped {
                    key_hint,
                    nonce,
                    wrapped_dek,
                } => {
                    if let Some(kf) = cfg.key_file.as_deref() {
                        match fs::read(kf) {
                            Ok(mut key_bytes) if !key_bytes.is_empty() => {
                                let res = unwrap_kek_slot(
                                    &envelope.envelope_id,
                                    b"dinkydb:kms:key-file:v1",
                                    b"dinkydb:kms:slot0:keyfile\0",
                                    key_hint,
                                    &key_bytes,
                                    nonce,
                                    wrapped_dek,
                                );
                                key_bytes.zeroize();
                                match res {
                                    Ok(dek) => {
                                        return Ok(Some(ResolvedKey {
                                            dek,
                                            provider: KeyProvider::KeyFile,
                                            envelope_path: env_path.to_path_buf(),
                                        }));
                                    }
                                    Err(e) => {
                                        primary_err = Some(format!("key_file unlock failed: {e}"));
                                    }
                                }
                            }
                            Ok(_) => primary_err = Some("configured key_file is empty".into()),
                            Err(e) => {
                                primary_err =
                                    Some(format!("failed to read key_file {}: {e}", kf.display()));
                            }
                        }
                    } else {
                        primary_err = Some(
                            "envelope uses KeyFileWrapped slot but no key_file configured".into(),
                        );
                    }
                }
                PrimarySlot::ExternalKek { provider_label, .. } => {
                    primary_err = Some(format!(
                        "envelope primary slot requires external KEK provider '{provider_label}'"
                    ));
                }
            }
        }

        // 2. Fallback to Slot 1 (Offline Recovery Passphrase) whenever Slot 0 is unavailable or
        //    failed (e.g. PCR drift after firmware update or missing credential).
        if let Some(rec) = &envelope.recovery {
            if let Some(pass) = recovery_passphrase {
                if !pass.is_empty() {
                    let dek = rec.unwrap_dek(&envelope.envelope_id, pass)?;
                    return Ok(Some(ResolvedKey {
                        dek,
                        provider: KeyProvider::RecoveryPassphrase,
                        envelope_path: env_path.to_path_buf(),
                    }));
                }
            }
        }

        let detail = primary_err.unwrap_or_else(|| "no primary key slot present".into());
        let hint = if envelope.recovery.is_some() {
            " (Slot 1 offline recovery passphrase available)"
        } else {
            ""
        };
        Err(SyncError::KmsUnlockFailed(format!("{detail}{hint}")))
    }

    fn try_read_systemd_cred(&self, cred_name: &str) -> Result<Option<Vec<u8>>, SyncError> {
        validate_cred_name(cred_name)?;
        let dir = match &self.credentials_dir_override {
            Some(d) => d.clone(),
            None => match std::env::var_os("CREDENTIALS_DIRECTORY") {
                Some(v) if !v.is_empty() => PathBuf::from(v),
                _ => return Ok(None),
            },
        };
        let path = dir.join(cred_name);
        match fs::read(&path) {
            Ok(bytes) if !bytes.is_empty() => Ok(Some(bytes)),
            Ok(_) => Err(SyncError::KmsUnlockFailed(format!(
                "systemd credential '{cred_name}' is empty"
            ))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(SyncError::KmsUnlockFailed(format!(
                "failed to read systemd credential '{cred_name}': {e}"
            ))),
        }
    }
}

// ---------------------------------------------------------------------------
// Cryptographic KDF, AEAD slot wrapping, and binary serialization helpers
// ---------------------------------------------------------------------------

fn validate_cred_name(name: &str) -> Result<(), SyncError> {
    if name.is_empty()
        || name.len() > 128
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(SyncError::KmsFormat(format!(
            "invalid systemd credential name '{name}'"
        )));
    }
    Ok(())
}

/// Memory-hard + iterated KDF built purely on `dinkydb_sec` HKDF-SHA256 and keyed BLAKE3.
fn derive_recovery_kek(
    passphrase: &[u8],
    salt: &[u8; 32],
    iterations: u32,
    mem_kib: u32,
) -> Result<SecretKey, SyncError> {
    // 1. Seed initial 256-bit state via RFC 5869 HKDF-SHA256.
    let seed = hkdf_sha256_derive_key(passphrase, salt, b"dinkydb:kms:recovery:init:v1")?;

    // 2. Fill `mem_kib` KiB (32 blocks per KiB) sequentially via keyed BLAKE3.
    let block_count = (mem_kib as usize) * 32;
    let mut mem = vec![[0u8; 32]; block_count];
    let mut prev = *seed.as_bytes();
    for (idx, block) in mem.iter_mut().enumerate() {
        let mut msg = [0u8; 40];
        msg[..32].copy_from_slice(&prev);
        msg[32..40].copy_from_slice(&(idx as u64).to_le_bytes());
        *block = blake3_keyed(seed.as_bytes(), &msg);
        prev = *block;
    }

    // 3. Run `iterations` data-dependent memory-mixing passes.
    let mut acc = prev;
    for round in 0..iterations {
        for idx in 0..block_count {
            let ref_idx = (u64::from_le_bytes(acc[..8].try_into().unwrap()) as usize) % block_count;
            let mut mix = [0u8; 72];
            mix[..32].copy_from_slice(&mem[idx]);
            mix[32..64].copy_from_slice(&mem[ref_idx]);
            mix[64..68].copy_from_slice(&round.to_le_bytes());
            mix[68..72].copy_from_slice(&(idx as u32).to_le_bytes());
            let next = blake3_keyed(&acc, &mix);
            mem[idx] = next;
            acc = next;
        }
    }

    // 4. Extract final 256-bit KEK and zeroize all intermediate scratch memory.
    let kek = hkdf_sha256_derive_key(&acc, salt, b"dinkydb:kms:recovery:kek:v1")?;
    for block in &mut mem {
        block.zeroize();
    }
    prev.zeroize();
    acc.zeroize();
    Ok(kek)
}

fn recovery_slot_aad(envelope_id: &[u8; 16], kdf_id: u8, iterations: u32, mem_kib: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48);
    aad.extend_from_slice(b"dinkydb:kms:slot1:recovery\0");
    aad.extend_from_slice(envelope_id);
    aad.push(kdf_id);
    aad.extend_from_slice(&iterations.to_le_bytes());
    aad.extend_from_slice(&mem_kib.to_le_bytes());
    aad
}

fn slot0_aad(domain: &[u8], envelope_id: &[u8; 16], label: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(domain.len() + 16 + label.len());
    aad.extend_from_slice(domain);
    aad.extend_from_slice(envelope_id);
    aad.extend_from_slice(label.as_bytes());
    aad
}

fn wrap_kek_bytes(
    envelope_id: &[u8; 16],
    hkdf_info: &[u8],
    aad_domain: &[u8],
    label: &str,
    kek_material: &[u8],
    dek: &[u8; 32],
) -> Result<([u8; XCHACHA_NONCE_LEN], Vec<u8>), SyncError> {
    let kek = hkdf_sha256_derive_key(kek_material, envelope_id, hkdf_info)?;
    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    fill_entropy_bytes(&mut nonce);
    let aad = slot0_aad(aad_domain, envelope_id, label);
    let wrapped = seal_xchacha20_poly1305(&kek, &nonce, &aad, dek)?;
    Ok((nonce, wrapped))
}

fn unwrap_kek_slot(
    envelope_id: &[u8; 16],
    hkdf_info: &[u8],
    aad_domain: &[u8],
    label: &str,
    kek_material: &[u8],
    nonce: &[u8; XCHACHA_NONCE_LEN],
    wrapped_dek: &[u8],
) -> Result<SecretKey, SyncError> {
    let kek = hkdf_sha256_derive_key(kek_material, envelope_id, hkdf_info)?;
    let aad = slot0_aad(aad_domain, envelope_id, label);
    let mut plain = open_xchacha20_poly1305(&kek, nonce, &aad, wrapped_dek).map_err(|_| {
        SyncError::KmsUnlockFailed("primary slot AEAD authentication failed".into())
    })?;
    if plain.len() != 32 {
        plain.zeroize();
        return Err(SyncError::KmsFormat(
            "unwrapped primary DEK is not 32 bytes".into(),
        ));
    }
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&plain);
    plain.zeroize();
    let key = SecretKey::from_bytes(raw);
    raw.zeroize();
    Ok(key)
}

fn wrap_systemd_cred_slot(
    envelope_id: &[u8; 16],
    cred_name: &str,
    cred_bytes: &[u8],
    dek: &[u8; 32],
) -> Result<PrimarySlot, SyncError> {
    let (nonce, wrapped_dek) = wrap_kek_bytes(
        envelope_id,
        b"dinkydb:kms:systemd-cred:v1",
        b"dinkydb:kms:slot0:systemd\0",
        cred_name,
        cred_bytes,
        dek,
    )?;
    Ok(PrimarySlot::SystemdCred {
        cred_name: cred_name.to_string(),
        nonce,
        wrapped_dek,
    })
}

fn init_and_wrap_key_file_slot(
    envelope_id: &[u8; 16],
    key_file: &Path,
    dek: &[u8; 32],
) -> Result<PrimarySlot, SyncError> {
    let mut key_bytes = if key_file.exists() {
        let existing = fs::read(key_file).map_err(|e| {
            SyncError::KmsUnlockFailed(format!(
                "failed to read key_file {}: {e}",
                key_file.display()
            ))
        })?;
        if existing.is_empty() {
            return Err(SyncError::KmsUnlockFailed(format!(
                "key_file {} is empty",
                key_file.display()
            )));
        }
        existing
    } else {
        let mut generated = random_bytes_32();
        atomic_write_file(key_file, &generated, 0o600).map_err(|e| {
            generated.zeroize();
            SyncError::KmsFormat(format!(
                "failed to initialize key_file {}: {e}",
                key_file.display()
            ))
        })?;
        let vec = generated.to_vec();
        generated.zeroize();
        vec
    };

    let hint = key_file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("keyfile")
        .to_string();
    let wrap_res = wrap_kek_bytes(
        envelope_id,
        b"dinkydb:kms:key-file:v1",
        b"dinkydb:kms:slot0:keyfile\0",
        &hint,
        &key_bytes,
        dek,
    );
    key_bytes.zeroize();
    let (nonce, wrapped_dek) = wrap_res?;

    Ok(PrimarySlot::KeyFileWrapped {
        key_hint: hint,
        nonce,
        wrapped_dek,
    })
}

fn wrap_external_kek_slot(
    envelope_id: &[u8; 16],
    provider_label: &str,
    external_kek: &[u8],
    dek: &[u8; 32],
) -> Result<PrimarySlot, SyncError> {
    if external_kek.is_empty() {
        return Err(SyncError::KmsUnlockFailed(
            "external KEK must not be empty".into(),
        ));
    }
    let (nonce, wrapped_dek) = wrap_kek_bytes(
        envelope_id,
        b"dinkydb:kms:external-kek:v1",
        b"dinkydb:kms:slot0:external\0",
        provider_label,
        external_kek,
        dek,
    )?;
    Ok(PrimarySlot::ExternalKek {
        provider_label: provider_label.to_string(),
        nonce,
        wrapped_dek,
    })
}

fn write_len_prefixed(bytes: &[u8], out: &mut Vec<u8>) {
    let len = u16::try_from(bytes.len()).expect("DKMS field fits u16");
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
}

fn encode_primary_slot(slot: &PrimarySlot, out: &mut Vec<u8>) {
    match slot {
        PrimarySlot::Tpm2Sealed {
            pcr_mask,
            srk_template,
            priv_blob,
            pub_blob,
        } => {
            out.push(SLOT0_TAG_TPM2);
            out.extend_from_slice(&pcr_mask.to_le_bytes());
            write_len_prefixed(srk_template, out);
            write_len_prefixed(priv_blob, out);
            write_len_prefixed(pub_blob, out);
        }
        PrimarySlot::SystemdCred {
            cred_name,
            nonce,
            wrapped_dek,
        } => {
            out.push(SLOT0_TAG_SYSTEMD_CRED);
            write_len_prefixed(cred_name.as_bytes(), out);
            out.extend_from_slice(nonce);
            write_len_prefixed(wrapped_dek, out);
        }
        PrimarySlot::KeyFileWrapped {
            key_hint,
            nonce,
            wrapped_dek,
        } => {
            out.push(SLOT0_TAG_KEY_FILE);
            write_len_prefixed(key_hint.as_bytes(), out);
            out.extend_from_slice(nonce);
            write_len_prefixed(wrapped_dek, out);
        }
        PrimarySlot::ExternalKek {
            provider_label,
            nonce,
            wrapped_dek,
        } => {
            out.push(SLOT0_TAG_EXTERNAL_KEK);
            write_len_prefixed(provider_label.as_bytes(), out);
            out.extend_from_slice(nonce);
            write_len_prefixed(wrapped_dek, out);
        }
    }
}

fn decode_primary_slot(cur: &mut EnvelopeReader<'_>) -> Result<PrimarySlot, SyncError> {
    let tag = cur.read_u8()?;
    match tag {
        SLOT0_TAG_TPM2 => {
            let pcr_mask = cur.read_u32()?;
            let srk_template = cur.read_len_prefixed()?.to_vec();
            let priv_blob = cur.read_len_prefixed()?.to_vec();
            let pub_blob = cur.read_len_prefixed()?.to_vec();
            Ok(PrimarySlot::Tpm2Sealed {
                pcr_mask,
                srk_template,
                priv_blob,
                pub_blob,
            })
        }
        SLOT0_TAG_SYSTEMD_CRED => {
            let cred_name = cur.read_utf8_string()?;
            let mut nonce = [0u8; XCHACHA_NONCE_LEN];
            nonce.copy_from_slice(cur.read_slice(XCHACHA_NONCE_LEN)?);
            let wrapped_dek = cur.read_len_prefixed()?.to_vec();
            Ok(PrimarySlot::SystemdCred {
                cred_name,
                nonce,
                wrapped_dek,
            })
        }
        SLOT0_TAG_KEY_FILE => {
            let key_hint = cur.read_utf8_string()?;
            let mut nonce = [0u8; XCHACHA_NONCE_LEN];
            nonce.copy_from_slice(cur.read_slice(XCHACHA_NONCE_LEN)?);
            let wrapped_dek = cur.read_len_prefixed()?.to_vec();
            Ok(PrimarySlot::KeyFileWrapped {
                key_hint,
                nonce,
                wrapped_dek,
            })
        }
        SLOT0_TAG_EXTERNAL_KEK => {
            let provider_label = cur.read_utf8_string()?;
            let mut nonce = [0u8; XCHACHA_NONCE_LEN];
            nonce.copy_from_slice(cur.read_slice(XCHACHA_NONCE_LEN)?);
            let wrapped_dek = cur.read_len_prefixed()?.to_vec();
            Ok(PrimarySlot::ExternalKek {
                provider_label,
                nonce,
                wrapped_dek,
            })
        }
        other => Err(SyncError::KmsFormat(format!(
            "unknown DKMS Slot 0 tag {other}"
        ))),
    }
}

struct EnvelopeReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> EnvelopeReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, SyncError> {
        let s = self.read_slice(1)?;
        Ok(s[0])
    }

    fn read_u16(&mut self) -> Result<u16, SyncError> {
        let s = self.read_slice(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, SyncError> {
        let s = self.read_slice(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], SyncError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| SyncError::KmsFormat("envelope offset overflow".into()))?;
        if end > self.buf.len() {
            return Err(SyncError::KmsFormat(format!(
                "truncated DKMS envelope: need {len} bytes, {} remaining",
                self.remaining()
            )));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_len_prefixed(&mut self) -> Result<&'a [u8], SyncError> {
        let len = self.read_u16()? as usize;
        self.read_slice(len)
    }

    fn read_utf8_string(&mut self) -> Result<String, SyncError> {
        let raw = self.read_len_prefixed()?;
        std::str::from_utf8(raw)
            .map(str::to_string)
            .map_err(|_| SyncError::KmsFormat("invalid UTF-8 label in DKMS envelope".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tpm2::MockTpm2Transport;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let id = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("dinkydb_kms_{tag}_{pid}_{id}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn disabled_encryption_returns_none_without_touching_tpm_or_disk() {
        let dir = TempDir::new("disabled");
        let db_path = dir.path.join("plain.dinky");
        let mock = Arc::new(MockTpm2Transport::new());
        let resolver = KeyResolver::with_tpm2(Tpm2Device::with_transport(Arc::clone(&mock)));

        let cfg = EncryptionConfig::default();
        assert!(!cfg.enabled);
        assert!(resolver.resolve(&cfg, &db_path, None).unwrap().is_none());
        assert_eq!(mock.transmit_count(), 0);
        assert!(!key_envelope_path(&db_path).exists());
    }

    #[test]
    fn tpm2_mode_required_fails_closed_when_unavailable_and_seals_when_available() {
        let dir = TempDir::new("tpm_required");
        let db_path = dir.path.join("strict.dinky");

        let cfg = EncryptionConfig {
            enabled: true,
            tpm2: Tpm2Mode::Required,
            tpm2_pcrs: vec![0, 2, 7],
            systemd_cred_name: None,
            key_file: Some(dir.path.join("fallback.key")),
            recovery_slot: true,
        };

        // Unavailable TPM2 under `Required` MUST fail closed with Tpm2Unavailable (no fallback!).
        let unavailable = Arc::new(MockTpm2Transport::unavailable());
        let bad_resolver =
            KeyResolver::with_tpm2(Tpm2Device::with_transport(Arc::clone(&unavailable)));
        assert!(matches!(
            bad_resolver.resolve(&cfg, &db_path, Some(b"recovery-pass")),
            Err(SyncError::Tpm2Unavailable(_))
        ));
        assert!(!key_envelope_path(&db_path).exists());

        // Available TPM2 under `Required` seals + persists 0600 DKMS envelope + unseals cleanly.
        let mock = Arc::new(MockTpm2Transport::new());
        let resolver = KeyResolver::with_tpm2(Tpm2Device::with_transport(Arc::clone(&mock)));
        let first = resolver
            .resolve(&cfg, &db_path, Some(b"backup-recovery-pass"))
            .unwrap()
            .unwrap();
        assert_eq!(first.provider, KeyProvider::Tpm2);
        assert_eq!(first.provider_name(), "tpm2");
        assert!(first.envelope_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&first.envelope_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, ".dinky.key must be 0600");
        }

        // Second open unseals the exact same 32-byte DEK via TPM2 without recovery passphrase.
        let second = resolver.resolve(&cfg, &db_path, None).unwrap().unwrap();
        assert_eq!(second.provider, KeyProvider::Tpm2);
        assert_eq!(first.key_bytes(), second.key_bytes());
    }

    #[test]
    fn tpm2_two_slot_recovery_fallback_survives_pcr_change() {
        let dir = TempDir::new("pcr_recovery");
        let db_path = dir.path.join("vault.dinky");
        let mock = Arc::new(MockTpm2Transport::new());
        let resolver = KeyResolver::with_tpm2(Tpm2Device::with_transport(Arc::clone(&mock)));

        let cfg = EncryptionConfig {
            enabled: true,
            tpm2: Tpm2Mode::Auto,
            tpm2_pcrs: vec![0, 2, 7],
            systemd_cred_name: None,
            key_file: None,
            recovery_slot: true,
        };

        let recovery_pass = b"correct-horse-battery-staple-recovery";
        let created = resolver
            .resolve(&cfg, &db_path, Some(recovery_pass))
            .unwrap()
            .unwrap();
        assert_eq!(created.provider, KeyProvider::Tpm2);

        // Simulate a BIOS/Secure Boot firmware update changing PCR 7.
        mock.extend_pcr(7, b"uefi-dbx-revocation-update");

        // Auto-unlock without recovery passphrase now fails cleanly.
        assert!(matches!(
            resolver.resolve(&cfg, &db_path, None),
            Err(SyncError::KmsUnlockFailed(_))
        ));

        // Wrong recovery passphrase MUST fail authentication.
        assert!(matches!(
            resolver.resolve(&cfg, &db_path, Some(b"wrong-passphrase")),
            Err(SyncError::KmsUnlockFailed(_))
        ));

        // Correct Slot 1 recovery passphrase seamlessly recovers the exact original DEK!
        let recovered = resolver
            .resolve(&cfg, &db_path, Some(recovery_pass))
            .unwrap()
            .unwrap();
        assert_eq!(recovered.provider, KeyProvider::RecoveryPassphrase);
        assert_eq!(recovered.key_bytes(), created.key_bytes());
    }

    #[test]
    fn tpm2_mode_off_never_probes_tpm_and_uses_systemd_cred_env_dir() {
        let _guard = ENV_LOCK.lock().unwrap();
        let dir = TempDir::new("systemd_cred");
        let creds_dir = dir.path.join("creds");
        fs::create_dir_all(&creds_dir).unwrap();
        fs::write(
            creds_dir.join("dinky-master-kek"),
            b"32-byte-systemd-cred-secret-key!",
        )
        .unwrap();

        let prev_env = std::env::var_os("CREDENTIALS_DIRECTORY");
        std::env::set_var("CREDENTIALS_DIRECTORY", &creds_dir);

        let db_path = dir.path.join("service.dinky");
        let mock = Arc::new(MockTpm2Transport::new());
        let resolver = KeyResolver::with_tpm2(Tpm2Device::with_transport(Arc::clone(&mock)));

        let cfg = EncryptionConfig {
            enabled: true,
            tpm2: Tpm2Mode::Off,
            tpm2_pcrs: vec![0, 2, 7],
            systemd_cred_name: Some("dinky-master-kek".into()),
            key_file: None,
            recovery_slot: true,
        };

        let init = resolver
            .resolve(&cfg, &db_path, Some(b"offline-recovery"))
            .unwrap()
            .unwrap();
        assert_eq!(init.provider, KeyProvider::SystemdCred);
        assert_eq!(
            mock.transmit_count(),
            0,
            "Tpm2Mode::Off must NEVER touch TPM2 transport"
        );

        // Also verify static KeyResolver::resolve_or_init reads real $CREDENTIALS_DIRECTORY.
        let dek2 = KeyResolver::resolve_or_init(&cfg, &db_path, None)
            .unwrap()
            .unwrap();
        assert_eq!(&dek2, init.key_bytes());

        // Path traversal credential names must be rejected.
        let mut bad_cfg = cfg.clone();
        bad_cfg.systemd_cred_name = Some("../escape".into());
        assert!(matches!(
            resolver.resolve(&bad_cfg, &dir.path.join("bad.dinky"), None),
            Err(SyncError::KmsFormat(_))
        ));

        match prev_env {
            Some(v) => std::env::set_var("CREDENTIALS_DIRECTORY", v),
            None => std::env::remove_var("CREDENTIALS_DIRECTORY"),
        }
    }

    #[test]
    fn tpm2_mode_auto_falls_back_to_systemd_cred_then_key_file() {
        let dir = TempDir::new("auto_fallback");
        let creds_dir = dir.path.join("creds");
        fs::create_dir_all(&creds_dir).unwrap();
        fs::write(creds_dir.join("svc-kek"), b"cred-kek-material-0123456789").unwrap();

        // 1. Unavailable TPM + valid systemd cred -> selects SystemdCred.
        let db1 = dir.path.join("one.dinky");
        let resolver =
            KeyResolver::<MockTpm2Transport>::without_tpm2().with_credentials_dir(&creds_dir);
        let cfg1 = EncryptionConfig {
            enabled: true,
            tpm2: Tpm2Mode::Auto,
            tpm2_pcrs: vec![0, 2, 7],
            systemd_cred_name: Some("svc-kek".into()),
            key_file: Some(dir.path.join("fallback.key")),
            recovery_slot: true,
        };
        let r1 = resolver.resolve(&cfg1, &db1, None).unwrap().unwrap();
        assert_eq!(r1.provider, KeyProvider::SystemdCred);

        // 2. Unavailable TPM + missing systemd cred + configured key_file -> falls back to KeyFile.
        let db2 = dir.path.join("two.dinky");
        let cfg2 = EncryptionConfig {
            enabled: true,
            tpm2: Tpm2Mode::Auto,
            tpm2_pcrs: vec![0, 2, 7],
            systemd_cred_name: Some("missing-cred".into()),
            key_file: Some(dir.path.join("auto-created.key")),
            recovery_slot: true,
        };
        let r2 = resolver.resolve(&cfg2, &db2, None).unwrap().unwrap();
        assert_eq!(r2.provider, KeyProvider::KeyFile);
        let r2_reopen = resolver.resolve(&cfg2, &db2, None).unwrap().unwrap();
        assert_eq!(r2.key_bytes(), r2_reopen.key_bytes());
    }

    #[test]
    fn external_kek_envelope_roundtrip_and_tamper_rejection() {
        let dek = random_bytes_32();
        let strongbox_kek = random_bytes_32();
        let wrong_kek = random_bytes_32();

        let env = KeyEnvelope::new_with_external_kek(
            &dek,
            "android-strongbox",
            &strongbox_kek,
            Some(b"strongbox-recovery-pass"),
        )
        .unwrap();

        let encoded = env.encode();
        assert_eq!(&encoded[..4], DKMS_MAGIC);
        let decoded = KeyEnvelope::decode(&encoded).unwrap();
        assert_eq!(decoded, env);

        assert_eq!(
            decoded
                .unlock_with_external_kek(&strongbox_kek)
                .unwrap()
                .as_bytes(),
            &dek
        );
        assert!(decoded.unlock_with_external_kek(&wrong_kek).is_err());
        assert_eq!(
            decoded
                .unlock_with_recovery(b"strongbox-recovery-pass")
                .unwrap()
                .as_bytes(),
            &dek
        );

        // Any single-bit flip in the encoded DKMS envelope MUST fail integrity verification.
        let mut tampered = encoded;
        tampered[12] ^= 0x01;
        assert!(matches!(
            KeyEnvelope::decode(&tampered),
            Err(SyncError::KmsFormat(_))
        ));
    }

    #[test]
    fn key_envelope_path_avoids_double_dinky_suffix() {
        assert_eq!(
            key_envelope_path(Path::new("/var/lib/app/data.dinky")),
            PathBuf::from("/var/lib/app/data.dinky.key")
        );
        assert_eq!(
            key_envelope_path(Path::new("/var/lib/app/data")),
            PathBuf::from("/var/lib/app/data.dinky.key")
        );
    }
}
