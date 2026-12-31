//! Pure-Rust (`#![forbid(unsafe_code)]`) Linux TPM 2.0 binary wire marshaller over `/dev/tpmrm0`.
//!
//! Speaks TCG TPM 2.0 Library Specification (Parts 2 & 3) big-endian command/response frames
//! directly with zero C FFI (`libtss2` forbidden). Exposes [`Tpm2Transport`] with a production
//! [`LinuxTpm2Transport`] (`/dev/tpmrm0`) and a deterministic wire-accurate [`MockTpm2Transport`]
//! for unit tests on hosts without a hardware TPM 2.0 device.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use dinkydb_sec::{
    blake3_bytes, ct_eq, fill_entropy_bytes, open_envelope, seal_envelope, SecretKey,
};
use zeroize::Zeroize;

use crate::SyncError;

/// Default Linux kernel in-kernel TPM 2.0 resource manager device node.
pub const DEFAULT_TPM_DEVICE: &str = "/dev/tpmrm0";
/// Number of standard SHA-256 PCR registers (PCR 0..=23).
pub const TPM2_PCR_COUNT: usize = 24;
/// Maximum TPM 2.0 command/response packet buffer size.
pub const TPM2_MAX_FRAME_SIZE: usize = 4096;
/// Length of a TPM 2.0 command or response header (`tag: u16, size: u32, cc/rc: u32`).
const TPM2_HEADER_LEN: usize = 10;

// TPM_ST tags
pub const TPM_ST_NO_SESSIONS: u16 = 0x8001;
pub const TPM_ST_SESSIONS: u16 = 0x8002;

// TPM_CC command codes
pub const TPM_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
pub const TPM_CC_CREATE: u32 = 0x0000_0153;
pub const TPM_CC_LOAD: u32 = 0x0000_0157;
pub const TPM_CC_UNSEAL: u32 = 0x0000_015E;
pub const TPM_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
pub const TPM_CC_START_AUTH_SESSION: u32 = 0x0000_0176;
pub const TPM_CC_GET_CAPABILITY: u32 = 0x0000_017A;
pub const TPM_CC_POLICY_PCR: u32 = 0x0000_017F;
pub const TPM_CC_POLICY_GET_DIGEST: u32 = 0x0000_0189;

// TPM_RC response codes
pub const TPM_RC_SUCCESS: u32 = 0x0000_0000;
pub const TPM_RC_VALUE: u32 = 0x0000_0084;
pub const TPM_RC_HANDLE: u32 = 0x0000_008B;
pub const TPM_RC_COMMAND_CODE: u32 = 0x0000_0143;
pub const TPM_RC_POLICY_FAIL: u32 = 0x0000_099D;

// Permanent handles
pub const TPM_RH_OWNER: u32 = 0x4000_0001;
pub const TPM_RH_NULL: u32 = 0x4000_0007;
pub const TPM_RS_PW: u32 = 0x4000_0009;

// Algorithm IDs & curve constants
pub const TPM_ALG_AES: u16 = 0x0006;
pub const TPM_ALG_KEYEDHASH: u16 = 0x0008;
pub const TPM_ALG_SHA256: u16 = 0x000B;
pub const TPM_ALG_NULL: u16 = 0x0010;
pub const TPM_ALG_ECC: u16 = 0x0023;
pub const TPM_ALG_CFB: u16 = 0x0043;
pub const TPM_ECC_NIST_P256: u16 = 0x0003;

// Session types
pub const TPM_SE_POLICY: u8 = 0x01;
pub const TPM_SE_TRIAL: u8 = 0x03;

// Capability constants
pub const TPM_CAP_TPM_PROPERTIES: u32 = 0x0000_0006;
pub const TPM_PT_FAMILY_INDICATOR: u32 = 0x0000_0100;
pub const TPM_PT_MANUFACTURER: u32 = 0x0000_0105;
pub const TPM_PT_PCR_COUNT: u32 = 0x0000_0112;

// Object attribute bitmasks (TPMA_OBJECT)
// TCG Provisioning Guidance L-2 ECC P-256 SRK:
// fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | noDA | restricted | decrypt
const TPMA_OBJECT_SRK: u32 = 0x0003_0472;
// Sealed object bound to PCR policy: omit `userWithAuth` so empty PW auth cannot bypass PolicyPCR.
const TPMA_OBJECT_SEALED_POLICY: u32 = 0x0000_0412;
// Sealed object without PCR policy (pcr_mask == 0): unlocked via hardware SRK + empty PW auth.
const TPMA_OBJECT_SEALED_NO_POLICY: u32 = 0x0000_0452;

/// Sealed TPM 2.0 object blobs persisted in Slot 0 of a `"DKMS"` key envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tpm2SealedBlob {
    pub pcr_mask: u32,
    pub srk_template: Vec<u8>,
    pub priv_blob: Vec<u8>,
    pub pub_blob: Vec<u8>,
}

/// Converts a list of PCR indices (`0..=23`) into a 24-bit PCR selection bitmask.
pub fn pcrs_to_mask(pcrs: &[u8]) -> Result<u32, SyncError> {
    let mut mask = 0u32;
    for &pcr in pcrs {
        if usize::from(pcr) >= TPM2_PCR_COUNT {
            return Err(SyncError::Tpm2Protocol(format!(
                "invalid PCR index {pcr} (expected 0..=23)"
            )));
        }
        mask |= 1u32 << pcr;
    }
    Ok(mask)
}

/// Encodes a 24-bit PCR bitmask into the 3-byte `pcrSelect` array used by `TPMS_PCR_SELECTION`.
#[inline]
pub fn mask_to_pcr_select(pcr_mask: u32) -> [u8; 3] {
    [
        (pcr_mask & 0xFF) as u8,
        ((pcr_mask >> 8) & 0xFF) as u8,
        ((pcr_mask >> 16) & 0xFF) as u8,
    ]
}

/// Builds the TCG L-2 ECC NIST P-256 Storage Root Key (SRK) `TPMT_PUBLIC` wire template.
pub fn default_ecc_p256_srk_template() -> Vec<u8> {
    let mut w = WireWriter::with_capacity(96);
    w.push_u16(TPM_ALG_ECC);
    w.push_u16(TPM_ALG_SHA256);
    w.push_u32(TPMA_OBJECT_SRK);
    w.push_tpm2b(&[]); // authPolicy (empty)
                       // TPMS_ECC_PARMS: symmetric(AES-128-CFB), scheme(NULL), curve(NIST_P256), kdf(NULL)
    w.push_u16(TPM_ALG_AES);
    w.push_u16(128);
    w.push_u16(TPM_ALG_CFB);
    w.push_u16(TPM_ALG_NULL);
    w.push_u16(TPM_ECC_NIST_P256);
    w.push_u16(TPM_ALG_NULL);
    // TPMS_ECC_POINT unique: 32 zero bytes for X and Y per TCG SRK L-2 template.
    w.push_tpm2b(&[0u8; 32]);
    w.push_tpm2b(&[0u8; 32]);
    w.into_vec()
}

/// Raw TPM 2.0 command/response packet transport.
pub trait Tpm2Transport: Send + Sync {
    /// Sends one complete TPM 2.0 command frame and returns the complete response frame.
    fn transmit(&self, command: &[u8]) -> Result<Vec<u8>, SyncError>;

    /// Returns `true` if this transport is backed by an accessible TPM 2.0 device.
    fn is_ready(&self) -> bool {
        true
    }
}

impl<T: Tpm2Transport + ?Sized> Tpm2Transport for Arc<T> {
    fn transmit(&self, command: &[u8]) -> Result<Vec<u8>, SyncError> {
        (**self).transmit(command)
    }

    fn is_ready(&self) -> bool {
        (**self).is_ready()
    }
}

/// Production Linux transport communicating directly with `/dev/tpmrm0` (zero C FFI).
///
/// Holds a single persistent open file descriptor (`Arc<Mutex<File>>`) so multi-command
/// sequences (`CreatePrimary` -> `StartAuthSession` -> `PolicyPCR` -> `Create`/`Load`/`Unseal`)
/// share one Linux kernel TPM resource-manager `tpm_space`. Closing `/dev/tpmrm0` between
/// commands would trigger `tpmrm_release` and flush transient handles before the next command.
#[derive(Debug, Clone)]
pub struct LinuxTpm2Transport {
    path: PathBuf,
    file: Arc<Mutex<File>>,
}

impl LinuxTpm2Transport {
    /// Opens the default Linux TPM 2.0 resource manager (`/dev/tpmrm0`).
    pub fn open_default() -> Result<Self, SyncError> {
        Self::open_path(DEFAULT_TPM_DEVICE)
    }

    /// Opens a specific TPM 2.0 character device path and retains its fd for the transport lifetime.
    pub fn open_path(path: impl Into<PathBuf>) -> Result<Self, SyncError> {
        let path = path.into();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|e| {
                SyncError::Tpm2Unavailable(format!(
                    "{} does not exist or is not accessible: {e}",
                    path.display()
                ))
            })?;
        Ok(Self {
            path,
            file: Arc::new(Mutex::new(file)),
        })
    }

    /// Checks whether a TPM 2.0 device node exists and can be opened for command/response I/O.
    pub fn check_available(path: &Path) -> bool {
        OpenOptions::new().read(true).write(true).open(path).is_ok()
    }

    #[inline]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Tpm2Transport for LinuxTpm2Transport {
    fn is_ready(&self) -> bool {
        !self.file.is_poisoned()
    }

    fn transmit(&self, command: &[u8]) -> Result<Vec<u8>, SyncError> {
        if command.len() < TPM2_HEADER_LEN || command.len() > TPM2_MAX_FRAME_SIZE {
            return Err(SyncError::Tpm2Protocol(format!(
                "invalid TPM2 command frame size {}",
                command.len()
            )));
        }

        let mut dev = self.file.lock().map_err(|_| {
            SyncError::Tpm2Protocol(format!(
                "TPM2 transport lock poisoned for {}",
                self.path.display()
            ))
        })?;

        dev.write_all(command).map_err(|e| {
            SyncError::Tpm2Protocol(format!(
                "failed to write TPM2 command to {}: {e}",
                self.path.display()
            ))
        })?;

        let mut buf = [0u8; TPM2_MAX_FRAME_SIZE];
        let n = dev.read(&mut buf).map_err(|e| {
            buf.zeroize();
            SyncError::Tpm2Protocol(format!(
                "failed to read TPM2 response from {}: {e}",
                self.path.display()
            ))
        })?;

        if n < TPM2_HEADER_LEN {
            buf.zeroize();
            return Err(SyncError::Tpm2Protocol(format!(
                "truncated TPM2 response ({n} bytes < {TPM2_HEADER_LEN})"
            )));
        }
        let declared_size = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]) as usize;
        if declared_size < TPM2_HEADER_LEN || declared_size > n {
            buf.zeroize();
            return Err(SyncError::Tpm2Protocol(format!(
                "TPM2 response declared size {declared_size} outside read length {n}"
            )));
        }

        let resp = buf[..declared_size].to_vec();
        buf.zeroize();
        Ok(resp)
    }
}

/// High-level TPM 2.0 command marshaller parameterized over [`Tpm2Transport`].
pub struct Tpm2Device<T: Tpm2Transport = LinuxTpm2Transport> {
    transport: T,
}

impl Tpm2Device<LinuxTpm2Transport> {
    /// Returns `true` if `/dev/tpmrm0` exists and is accessible to this process.
    pub fn is_available() -> bool {
        LinuxTpm2Transport::check_available(Path::new(DEFAULT_TPM_DEVICE))
    }

    /// Returns `true` if `path` exists and is accessible for TPM 2.0 I/O.
    pub fn is_available_at(path: &Path) -> bool {
        LinuxTpm2Transport::check_available(path)
    }

    /// Opens the default `/dev/tpmrm0` device.
    pub fn open_default() -> Result<Self, SyncError> {
        Ok(Self {
            transport: LinuxTpm2Transport::open_default()?,
        })
    }
}

impl<T: Tpm2Transport> Tpm2Device<T> {
    /// Wraps any [`Tpm2Transport`] (such as [`MockTpm2Transport`]).
    pub fn with_transport(transport: T) -> Self {
        Self { transport }
    }

    #[inline]
    pub fn transport(&self) -> &T {
        &self.transport
    }

    #[inline]
    pub fn is_transport_ready(&self) -> bool {
        self.transport.is_ready()
    }

    /// Queries `TPM_CAP_TPM_PROPERTIES` via `TPM2_GetCapability`.
    pub fn get_capability(&self, property: u32, count: u32) -> Result<Vec<(u32, u32)>, SyncError> {
        let mut w = WireWriter::with_capacity(22);
        w.write_header_placeholder(TPM_ST_NO_SESSIONS, TPM_CC_GET_CAPABILITY);
        w.push_u32(TPM_CAP_TPM_PROPERTIES);
        w.push_u32(property);
        w.push_u32(count);
        let cmd = w.finish();

        let resp = self.transport.transmit(&cmd)?;
        let mut r = parse_response_header(&resp, TPM_ST_NO_SESSIONS, TPM_CC_GET_CAPABILITY)?;
        let _more_data = r.read_u8()?;
        let cap = r.read_u32()?;
        if cap != TPM_CAP_TPM_PROPERTIES {
            return Err(SyncError::Tpm2Protocol(format!(
                "unexpected capability 0x{cap:08x} in GetCapability response"
            )));
        }
        let prop_count = r.read_u32()? as usize;
        if prop_count > 256 {
            return Err(SyncError::Tpm2Protocol(format!(
                "excessive TPM property count {prop_count}"
            )));
        }
        let mut out = Vec::with_capacity(prop_count);
        for _ in 0..prop_count {
            let prop = r.read_u32()?;
            let val = r.read_u32()?;
            out.push((prop, val));
        }
        Ok(out)
    }

    /// Creates a deterministic transient ECC P-256 SRK under `TPM_RH_OWNER` via `TPM2_CreatePrimary`.
    pub fn create_primary_srk(&self, srk_template: &[u8]) -> Result<u32, SyncError> {
        let mut w = WireWriter::with_capacity(160);
        w.write_header_placeholder(TPM_ST_SESSIONS, TPM_CC_CREATE_PRIMARY);
        w.push_u32(TPM_RH_OWNER);
        w.push_empty_auth_area(TPM_RS_PW, 0x00);
        // inSensitive: TPM2B_SENSITIVE_CREATE { userAuth: 0, data: 0 }
        w.push_u16(4);
        w.push_u16(0);
        w.push_u16(0);
        // inPublic: TPM2B_PUBLIC
        w.push_tpm2b(srk_template);
        // outsideInfo: TPM2B_DATA (empty)
        w.push_u16(0);
        // creationPCR: TPML_PCR_SELECTION (count = 0)
        w.push_u32(0);
        let cmd = w.finish();

        let resp = self.transport.transmit(&cmd)?;
        let mut r = parse_response_header(&resp, TPM_ST_SESSIONS, TPM_CC_CREATE_PRIMARY)?;
        let obj_handle = r.read_u32()?;
        let param_size = r.read_u32()? as usize;
        r.skip_exact(param_size)?;
        validate_auth_response_tail(&mut r)?;
        Ok(obj_handle)
    }

    /// Starts an unbound, unsalted SHA-256 policy or trial auth session via `TPM2_StartAuthSession`.
    pub fn start_auth_session(&self, trial: bool) -> Result<u32, SyncError> {
        let mut nonce_caller = [0u8; 16];
        fill_entropy_bytes(&mut nonce_caller);

        let mut w = WireWriter::with_capacity(64);
        w.write_header_placeholder(TPM_ST_NO_SESSIONS, TPM_CC_START_AUTH_SESSION);
        w.push_u32(TPM_RH_NULL); // tpmKey
        w.push_u32(TPM_RH_NULL); // bind
        w.push_tpm2b(&nonce_caller);
        w.push_u16(0); // encryptedSalt (empty)
        w.push_u8(if trial { TPM_SE_TRIAL } else { TPM_SE_POLICY });
        w.push_u16(TPM_ALG_NULL); // symmetric
        w.push_u16(TPM_ALG_SHA256); // authHash
        let cmd = w.finish();
        nonce_caller.zeroize();

        let resp = self.transport.transmit(&cmd)?;
        let mut r = parse_response_header(&resp, TPM_ST_NO_SESSIONS, TPM_CC_START_AUTH_SESSION)?;
        let session_handle = r.read_u32()?;
        let _nonce_tpm = r.read_tpm2b()?;
        Ok(session_handle)
    }

    /// Binds an active policy/trial session to the current SHA-256 PCR values specified by `pcr_mask`.
    pub fn policy_pcr(&self, session_handle: u32, pcr_mask: u32) -> Result<(), SyncError> {
        let pcr_select = mask_to_pcr_select(pcr_mask);
        let mut w = WireWriter::with_capacity(32);
        w.write_header_placeholder(TPM_ST_NO_SESSIONS, TPM_CC_POLICY_PCR);
        w.push_u32(session_handle);
        w.push_u16(0); // empty pcrDigest => measure current hardware PCR values
        w.push_u32(1); // TPML_PCR_SELECTION count = 1
        w.push_u16(TPM_ALG_SHA256);
        w.push_u8(3); // sizeofSelect = 3 (24 PCRs)
        w.push_bytes(&pcr_select);
        let cmd = w.finish();

        let resp = self.transport.transmit(&cmd)?;
        let r = parse_response_header(&resp, TPM_ST_NO_SESSIONS, TPM_CC_POLICY_PCR)?;
        if r.remaining() != 0 {
            return Err(SyncError::Tpm2Protocol(format!(
                "unexpected trailing {} bytes in PolicyPCR response",
                r.remaining()
            )));
        }
        Ok(())
    }

    /// Reads the 32-byte SHA-256 policy digest from an active policy/trial session.
    pub fn policy_get_digest(&self, session_handle: u32) -> Result<[u8; 32], SyncError> {
        let mut w = WireWriter::with_capacity(14);
        w.write_header_placeholder(TPM_ST_NO_SESSIONS, TPM_CC_POLICY_GET_DIGEST);
        w.push_u32(session_handle);
        let cmd = w.finish();

        let resp = self.transport.transmit(&cmd)?;
        let mut r = parse_response_header(&resp, TPM_ST_NO_SESSIONS, TPM_CC_POLICY_GET_DIGEST)?;
        let digest = r.read_tpm2b()?;
        if digest.len() != 32 {
            return Err(SyncError::Tpm2Protocol(format!(
                "expected 32-byte PolicyGetDigest, got {} bytes",
                digest.len()
            )));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(digest);
        Ok(out)
    }

    /// Seals a 32-byte DEK under `srk_handle` via `TPM2_Create`, returning `(priv_blob, pub_blob)`.
    pub fn create_sealed_object(
        &self,
        srk_handle: u32,
        dek: &[u8; 32],
        auth_policy: Option<&[u8; 32]>,
    ) -> Result<(Vec<u8>, Vec<u8>), SyncError> {
        // 1. Marshal TPM2_Create command carrying the 32-byte DEK in `inSensitive.data`.
        let mut pub_body = WireWriter::with_capacity(64);
        pub_body.push_u16(TPM_ALG_KEYEDHASH);
        pub_body.push_u16(TPM_ALG_SHA256);
        pub_body.push_u32(if auth_policy.is_some() {
            TPMA_OBJECT_SEALED_POLICY
        } else {
            TPMA_OBJECT_SEALED_NO_POLICY
        });
        match auth_policy {
            Some(digest) => pub_body.push_tpm2b(digest),
            None => pub_body.push_u16(0),
        }
        pub_body.push_u16(TPM_ALG_NULL); // TPMS_KEYEDHASH_PARMS.scheme = NULL (sealed data)
        pub_body.push_u16(0); // unique (empty)
        let pub_bytes = pub_body.into_vec();

        let mut w = WireWriter::with_capacity(160);
        w.write_header_placeholder(TPM_ST_SESSIONS, TPM_CC_CREATE);
        w.push_u32(srk_handle);
        w.push_empty_auth_area(TPM_RS_PW, 0x00);
        // inSensitive: TPM2B_SENSITIVE_CREATE { userAuth(0), data(32B DEK) }
        w.push_u16((2 + 2 + dek.len()) as u16);
        w.push_u16(0);
        w.push_tpm2b(dek);
        w.push_tpm2b(&pub_bytes);
        w.push_u16(0); // outsideInfo
        w.push_u32(0); // creationPCR count = 0
        let mut cmd = w.finish();

        // 2. Transmit and immediately zeroize the command frame containing plaintext DEK bytes.
        let resp_res = self.transport.transmit(&cmd);
        cmd.zeroize();
        let resp = resp_res?;

        // 3. Parse outPrivate and outPublic blobs from TPM_ST_SESSIONS parameter area.
        let mut r = parse_response_header(&resp, TPM_ST_SESSIONS, TPM_CC_CREATE)?;
        let param_size = r.read_u32()? as usize;
        let param_bytes = r.read_slice(param_size)?;
        validate_auth_response_tail(&mut r)?;

        let mut pr = WireReader::new(param_bytes);
        let priv_blob = pr.read_tpm2b()?.to_vec();
        let pub_blob = pr.read_tpm2b()?.to_vec();
        if priv_blob.is_empty() || pub_blob.is_empty() {
            return Err(SyncError::Tpm2Protocol(
                "TPM2_Create returned empty private or public blob".into(),
            ));
        }
        Ok((priv_blob, pub_blob))
    }

    /// Loads a previously sealed object under `srk_handle` via `TPM2_Load`, returning its handle.
    pub fn load_object(
        &self,
        srk_handle: u32,
        priv_blob: &[u8],
        pub_blob: &[u8],
    ) -> Result<u32, SyncError> {
        let mut w = WireWriter::with_capacity(64 + priv_blob.len() + pub_blob.len());
        w.write_header_placeholder(TPM_ST_SESSIONS, TPM_CC_LOAD);
        w.push_u32(srk_handle);
        w.push_empty_auth_area(TPM_RS_PW, 0x00);
        w.push_tpm2b(priv_blob);
        w.push_tpm2b(pub_blob);
        let cmd = w.finish();

        let resp = self.transport.transmit(&cmd)?;
        let mut r = parse_response_header(&resp, TPM_ST_SESSIONS, TPM_CC_LOAD)?;
        let obj_handle = r.read_u32()?;
        let param_size = r.read_u32()? as usize;
        r.skip_exact(param_size)?;
        validate_auth_response_tail(&mut r)?;
        Ok(obj_handle)
    }

    /// Unseals a 32-byte DEK from `item_handle` via `TPM2_Unseal` and zeroizes response buffers.
    pub fn unseal_object(
        &self,
        item_handle: u32,
        policy_session: Option<u32>,
    ) -> Result<SecretKey, SyncError> {
        let auth_handle = policy_session.unwrap_or(TPM_RS_PW);
        let mut w = WireWriter::with_capacity(32);
        w.write_header_placeholder(TPM_ST_SESSIONS, TPM_CC_UNSEAL);
        w.push_u32(item_handle);
        // sessionAttributes = 0x00 tells the TPM to auto-flush the policy session upon success.
        w.push_empty_auth_area(auth_handle, 0x00);
        let cmd = w.finish();

        let mut resp = self.transport.transmit(&cmd)?;
        let parse_res = (|| -> Result<SecretKey, SyncError> {
            let mut r = parse_response_header(&resp, TPM_ST_SESSIONS, TPM_CC_UNSEAL)?;
            let param_size = r.read_u32()? as usize;
            let param_bytes = r.read_slice(param_size)?;
            validate_auth_response_tail(&mut r)?;

            let mut pr = WireReader::new(param_bytes);
            let data = pr.read_tpm2b()?;
            if data.len() != 32 {
                return Err(SyncError::Tpm2Protocol(format!(
                    "expected 32-byte unsealed DEK, got {} bytes",
                    data.len()
                )));
            }
            let mut raw_key = [0u8; 32];
            raw_key.copy_from_slice(data);
            let secret = SecretKey::from_bytes(raw_key);
            raw_key.zeroize();
            Ok(secret)
        })();
        resp.zeroize();
        parse_res
    }

    /// Flushes a transient object or auth session handle from TPM RAM via `TPM2_FlushContext`.
    pub fn flush_context(&self, handle: u32) -> Result<(), SyncError> {
        let mut w = WireWriter::with_capacity(14);
        w.write_header_placeholder(TPM_ST_NO_SESSIONS, TPM_CC_FLUSH_CONTEXT);
        w.push_u32(handle);
        let cmd = w.finish();

        let resp = self.transport.transmit(&cmd)?;
        let _ = parse_response_header(&resp, TPM_ST_NO_SESSIONS, TPM_CC_FLUSH_CONTEXT)?;
        Ok(())
    }

    /// High-level sealing workflow: creates ECC P-256 SRK, computes optional PCR policy digest,
    /// seals `dek`, and flushes all transient handles cleanly even on error.
    pub fn seal_dek(&self, dek: &[u8; 32], pcrs: &[u8]) -> Result<Tpm2SealedBlob, SyncError> {
        let pcr_mask = pcrs_to_mask(pcrs)?;
        let srk_template = default_ecc_p256_srk_template();
        let srk_handle = self.create_primary_srk(&srk_template)?;

        let result = (|| -> Result<Tpm2SealedBlob, SyncError> {
            let auth_policy = if pcr_mask != 0 {
                let trial_session = self.start_auth_session(true)?;
                let policy_res = (|| -> Result<[u8; 32], SyncError> {
                    self.policy_pcr(trial_session, pcr_mask)?;
                    self.policy_get_digest(trial_session)
                })();
                let _ = self.flush_context(trial_session);
                Some(policy_res?)
            } else {
                None
            };

            let (priv_blob, pub_blob) =
                self.create_sealed_object(srk_handle, dek, auth_policy.as_ref())?;
            Ok(Tpm2SealedBlob {
                pcr_mask,
                srk_template,
                priv_blob,
                pub_blob,
            })
        })();

        let _ = self.flush_context(srk_handle);
        result
    }

    /// High-level unsealing workflow: recreates the exact SRK template, loads the sealed object,
    /// evaluates the PCR policy session (if `pcr_mask != 0`), unseals the 32-byte DEK, and flushes
    /// all transient handles cleanly.
    pub fn unseal_blob(&self, blob: &Tpm2SealedBlob) -> Result<SecretKey, SyncError> {
        let srk_handle = self.create_primary_srk(&blob.srk_template)?;

        let result = (|| -> Result<SecretKey, SyncError> {
            let item_handle = self.load_object(srk_handle, &blob.priv_blob, &blob.pub_blob)?;
            let unseal_res = (|| -> Result<SecretKey, SyncError> {
                if blob.pcr_mask != 0 {
                    let policy_session = self.start_auth_session(false)?;
                    let policy_res = self.policy_pcr(policy_session, blob.pcr_mask);
                    if let Err(err) = policy_res {
                        let _ = self.flush_context(policy_session);
                        return Err(err);
                    }
                    let secret_res = self.unseal_object(item_handle, Some(policy_session));
                    if secret_res.is_err() {
                        // Auto-flush only fires on success; explicitly flush failed sessions.
                        let _ = self.flush_context(policy_session);
                    }
                    secret_res
                } else {
                    self.unseal_object(item_handle, None)
                }
            })();
            let _ = self.flush_context(item_handle);
            unseal_res
        })();

        let _ = self.flush_context(srk_handle);
        result
    }
}

// ---------------------------------------------------------------------------
// Strict big-endian TPM 2.0 wire reader/writer helpers
// ---------------------------------------------------------------------------

struct WireWriter {
    buf: Vec<u8>,
}

impl WireWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    fn write_header_placeholder(&mut self, tag: u16, command_code: u32) {
        self.push_u16(tag);
        self.push_u32(0); // patched by finish()
        self.push_u32(command_code);
    }

    fn push_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn push_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn push_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    fn push_tpm2b(&mut self, bytes: &[u8]) {
        let len = u16::try_from(bytes.len()).expect("TPM2B length fits u16");
        self.push_u16(len);
        self.push_bytes(bytes);
    }

    fn push_empty_auth_area(&mut self, session_handle: u32, session_attributes: u8) {
        // TPMS_AUTH_COMMAND: handle(4) + nonce(2) + attrs(1) + hmac(2) = 9 bytes.
        self.push_u32(9);
        self.push_u32(session_handle);
        self.push_u16(0); // nonce
        self.push_u8(session_attributes);
        self.push_u16(0); // hmac
    }

    fn finish(mut self) -> Vec<u8> {
        let total = u32::try_from(self.buf.len()).expect("TPM2 frame fits u32");
        self.buf[2..6].copy_from_slice(&total.to_be_bytes());
        self.buf
    }

    fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, SyncError> {
        if self.remaining() < 1 {
            return Err(SyncError::Tpm2Protocol("unexpected EOF reading u8".into()));
        }
        let v = self.buf[self.pos];
        self.pos += 1;
        Ok(v)
    }

    fn read_u16(&mut self) -> Result<u16, SyncError> {
        let s = self.read_slice(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, SyncError> {
        let s = self.read_slice(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], SyncError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| SyncError::Tpm2Protocol("wire offset overflow".into()))?;
        if end > self.buf.len() {
            return Err(SyncError::Tpm2Protocol(format!(
                "truncated TPM2 frame: need {len} bytes, only {} remaining",
                self.remaining()
            )));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn skip_exact(&mut self, len: usize) -> Result<(), SyncError> {
        let _ = self.read_slice(len)?;
        Ok(())
    }

    fn read_tpm2b(&mut self) -> Result<&'a [u8], SyncError> {
        let len = self.read_u16()? as usize;
        self.read_slice(len)
    }
}

fn parse_response_header<'a>(
    resp: &'a [u8],
    expected_tag: u16,
    command_code: u32,
) -> Result<WireReader<'a>, SyncError> {
    if resp.len() < TPM2_HEADER_LEN {
        return Err(SyncError::Tpm2Protocol(format!(
            "TPM2 response too short ({} bytes)",
            resp.len()
        )));
    }
    let mut r = WireReader::new(resp);
    let tag = r.read_u16()?;
    let size = r.read_u32()? as usize;
    let rc = r.read_u32()?;

    if size != resp.len() {
        return Err(SyncError::Tpm2Protocol(format!(
            "TPM2 response header size {size} != actual frame length {}",
            resp.len()
        )));
    }
    if rc != TPM_RC_SUCCESS {
        return Err(SyncError::Tpm2CommandFailed {
            command_code,
            response_code: rc,
        });
    }
    if tag != expected_tag {
        return Err(SyncError::Tpm2Protocol(format!(
            "TPM2 response tag mismatch: expected 0x{expected_tag:04x}, got 0x{tag:04x}"
        )));
    }
    Ok(r)
}

fn validate_auth_response_tail(r: &mut WireReader<'_>) -> Result<(), SyncError> {
    // One TPMS_AUTH_RESPONSE: nonce(TPM2B) + sessionAttributes(u8) + hmac(TPM2B).
    let _nonce = r.read_tpm2b()?;
    let _attrs = r.read_u8()?;
    let _hmac = r.read_tpm2b()?;
    if r.remaining() != 0 {
        return Err(SyncError::Tpm2Protocol(format!(
            "unexpected {} trailing bytes after TPM2 auth response",
            r.remaining()
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Deterministic wire-accurate MockTpm2Transport for testing without /dev/tpmrm0
// ---------------------------------------------------------------------------

struct MockSrk {
    template_hash: [u8; 32],
}

struct MockLoadedSealed {
    parent_srk_hash: [u8; 32],
    attributes: u32,
    auth_policy: Option<[u8; 32]>,
    sealed_envelope: Vec<u8>,
}

enum MockHandle {
    Srk(MockSrk),
    Sealed(MockLoadedSealed),
}

struct MockSession {
    trial: bool,
    policy_digest: [u8; 32],
}

struct MockState {
    srk_seed: [u8; 32],
    pcrs: [[u8; 32]; TPM2_PCR_COUNT],
    next_obj_handle: u32,
    next_session_handle: u32,
    objects: HashMap<u32, MockHandle>,
    sessions: HashMap<u32, MockSession>,
}

/// Deterministic software TPM 2.0 command processor speaking exact TPM 2.0 wire frames.
///
/// Enables full end-to-end testing of SRK creation, PCR policy digests, DEK sealing/unsealing,
/// PCR drift rejection (`TPM_RC_POLICY_FAIL`), and handle flushing on hosts without `/dev/tpmrm0`.
pub struct MockTpm2Transport {
    state: Mutex<MockState>,
    available: AtomicBool,
    transmit_count: AtomicU64,
}

impl Default for MockTpm2Transport {
    fn default() -> Self {
        Self::new()
    }
}

impl MockTpm2Transport {
    /// Creates an available mock TPM 2.0 with deterministic initial PCR values and SRK seed.
    pub fn new() -> Self {
        Self::with_seed(blake3_bytes(b"dinkydb:mock-tpm2:default-srk-seed:v1"))
    }

    /// Creates an available mock TPM 2.0 seeded with a custom 32-byte hardware root secret.
    pub fn with_seed(srk_seed: [u8; 32]) -> Self {
        let mut pcrs = [[0u8; 32]; TPM2_PCR_COUNT];
        for (idx, pcr) in pcrs.iter_mut().enumerate() {
            let tag = format!("dinkydb:mock-pcr-init:{idx}");
            *pcr = blake3_bytes(tag.as_bytes());
        }
        Self {
            state: Mutex::new(MockState {
                srk_seed,
                pcrs,
                next_obj_handle: 0x8000_0000,
                next_session_handle: 0x0300_0000,
                objects: HashMap::new(),
                sessions: HashMap::new(),
            }),
            available: AtomicBool::new(true),
            transmit_count: AtomicU64::new(0),
        }
    }

    /// Creates a mock transport simulating an absent or inaccessible `/dev/tpmrm0`.
    pub fn unavailable() -> Self {
        let mock = Self::new();
        mock.available.store(false, Ordering::Release);
        mock
    }

    /// Simulates extending a hardware PCR register (`PCR[i] = H(PCR[i] || H(data))`),
    /// such as after a firmware or Secure Boot update.
    pub fn extend_pcr(&self, pcr: u8, data: &[u8]) {
        assert!(usize::from(pcr) < TPM2_PCR_COUNT, "PCR index out of range");
        let mut st = self.state.lock().unwrap();
        let data_hash = blake3_bytes(data);
        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(&st.pcrs[usize::from(pcr)]);
        combined[32..64].copy_from_slice(&data_hash);
        st.pcrs[usize::from(pcr)] = blake3_bytes(&combined);
    }

    /// Returns the current simulated 32-byte digest of `pcr`.
    pub fn pcr_value(&self, pcr: u8) -> [u8; 32] {
        assert!(usize::from(pcr) < TPM2_PCR_COUNT, "PCR index out of range");
        self.state.lock().unwrap().pcrs[usize::from(pcr)]
    }

    /// Toggles simulated device availability at runtime.
    pub fn set_available(&self, ready: bool) {
        self.available.store(ready, Ordering::Release);
    }

    /// Total number of raw TPM 2.0 frames transmitted to this mock device.
    pub fn transmit_count(&self) -> u64 {
        self.transmit_count.load(Ordering::Acquire)
    }

    /// Number of currently active (unflushed) transient object and session handles.
    pub fn active_handle_count(&self) -> usize {
        let st = self.state.lock().unwrap();
        st.objects.len() + st.sessions.len()
    }

    fn derive_srk_key(srk_seed: &[u8; 32], template_hash: &[u8; 32]) -> SecretKey {
        let mut material = [0u8; 64];
        material[..32].copy_from_slice(srk_seed);
        material[32..64].copy_from_slice(template_hash);
        let key_bytes = blake3_bytes(&material);
        material.zeroize();
        SecretKey::from_bytes(key_bytes)
    }
}

impl Tpm2Transport for MockTpm2Transport {
    fn is_ready(&self) -> bool {
        self.available.load(Ordering::Acquire)
    }

    fn transmit(&self, command: &[u8]) -> Result<Vec<u8>, SyncError> {
        if !self.is_ready() {
            return Err(SyncError::Tpm2Unavailable(
                "mock TPM 2.0 device marked unavailable".into(),
            ));
        }
        self.transmit_count.fetch_add(1, Ordering::Relaxed);

        if command.len() < TPM2_HEADER_LEN {
            return Err(SyncError::Tpm2Protocol("mock received short frame".into()));
        }
        let mut r = WireReader::new(command);
        let tag = r.read_u16()?;
        let size = r.read_u32()? as usize;
        let cc = r.read_u32()?;
        if size != command.len() {
            return Err(SyncError::Tpm2Protocol("mock frame size mismatch".into()));
        }

        let mut st = self.state.lock().unwrap();
        match cc {
            TPM_CC_GET_CAPABILITY => Ok(mock_get_capability(&mut r)),
            TPM_CC_CREATE_PRIMARY => Ok(mock_create_primary(&mut st, tag, &mut r)),
            TPM_CC_START_AUTH_SESSION => Ok(mock_start_auth_session(&mut st, &mut r)),
            TPM_CC_POLICY_PCR => Ok(mock_policy_pcr(&mut st, &mut r)),
            TPM_CC_POLICY_GET_DIGEST => Ok(mock_policy_get_digest(&st, &mut r)),
            TPM_CC_CREATE => Ok(mock_create(&st, tag, &mut r)),
            TPM_CC_LOAD => Ok(mock_load(&mut st, tag, &mut r)),
            TPM_CC_UNSEAL => Ok(mock_unseal(&mut st, tag, &mut r)),
            TPM_CC_FLUSH_CONTEXT => Ok(mock_flush_context(&mut st, &mut r)),
            _ => Ok(mock_error_response(TPM_RC_COMMAND_CODE)),
        }
    }
}

fn mock_error_response(rc: u32) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(TPM2_HEADER_LEN);
    w.write_header_placeholder(TPM_ST_NO_SESSIONS, rc);
    w.finish()
}

fn mock_append_empty_auth_response(w: &mut WireWriter) {
    w.push_u16(0); // nonce
    w.push_u8(0); // sessionAttributes
    w.push_u16(0); // hmac
}

fn mock_read_auth_handle(r: &mut WireReader<'_>) -> Result<(u32, u8), SyncError> {
    let auth_size = r.read_u32()? as usize;
    let auth_bytes = r.read_slice(auth_size)?;
    let mut ar = WireReader::new(auth_bytes);
    let session_handle = ar.read_u32()?;
    let _nonce = ar.read_tpm2b()?;
    let attrs = ar.read_u8()?;
    let _hmac = ar.read_tpm2b()?;
    Ok((session_handle, attrs))
}

fn mock_get_capability(r: &mut WireReader<'_>) -> Vec<u8> {
    let Ok(cap) = r.read_u32() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let Ok(prop) = r.read_u32() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let Ok(count) = r.read_u32() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    if cap != TPM_CAP_TPM_PROPERTIES {
        return mock_error_response(TPM_RC_VALUE);
    }

    let catalog: [(u32, u32); 3] = [
        (TPM_PT_FAMILY_INDICATOR, 0x322E_3000), // "2.0\0"
        (TPM_PT_MANUFACTURER, 0x4D4F_434B),     // "MOCK"
        (TPM_PT_PCR_COUNT, TPM2_PCR_COUNT as u32),
    ];
    let selected: Vec<(u32, u32)> = catalog
        .iter()
        .copied()
        .filter(|(p, _)| *p >= prop)
        .take(count as usize)
        .collect();

    let mut w = WireWriter::with_capacity(48);
    w.write_header_placeholder(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS);
    w.push_u8(0); // moreData = false
    w.push_u32(TPM_CAP_TPM_PROPERTIES);
    w.push_u32(selected.len() as u32);
    for (p, v) in selected {
        w.push_u32(p);
        w.push_u32(v);
    }
    w.finish()
}

fn mock_create_primary(st: &mut MockState, tag: u16, r: &mut WireReader<'_>) -> Vec<u8> {
    if tag != TPM_ST_SESSIONS {
        return mock_error_response(TPM_RC_VALUE);
    }
    let Ok(primary_handle) = r.read_u32() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    if primary_handle != TPM_RH_OWNER {
        return mock_error_response(TPM_RC_HANDLE);
    }
    let Ok((auth_h, _)) = mock_read_auth_handle(r) else {
        return mock_error_response(TPM_RC_VALUE);
    };
    if auth_h != TPM_RS_PW {
        return mock_error_response(TPM_RC_HANDLE);
    }
    let Ok(_in_sensitive) = r.read_tpm2b() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let Ok(in_public) = r.read_tpm2b() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    if in_public.len() < 8 {
        return mock_error_response(TPM_RC_VALUE);
    }
    let alg = u16::from_be_bytes([in_public[0], in_public[1]]);
    if alg != TPM_ALG_ECC {
        return mock_error_response(TPM_RC_VALUE);
    }

    let handle = st.next_obj_handle;
    st.next_obj_handle = st.next_obj_handle.wrapping_add(1);
    let template_hash = blake3_bytes(in_public);
    st.objects
        .insert(handle, MockHandle::Srk(MockSrk { template_hash }));

    // Parameters: minimal outPublic(TPM2B) + creationData + creationHash + ticket + name.
    let mut params = WireWriter::with_capacity(64);
    params.push_tpm2b(in_public);
    params.push_u16(0);
    params.push_u16(0);
    params.push_u16(0);
    params.push_tpm2b(&template_hash);
    let param_bytes = params.into_vec();

    let mut w = WireWriter::with_capacity(32 + param_bytes.len());
    w.write_header_placeholder(TPM_ST_SESSIONS, TPM_RC_SUCCESS);
    w.push_u32(handle);
    w.push_u32(param_bytes.len() as u32);
    w.push_bytes(&param_bytes);
    mock_append_empty_auth_response(&mut w);
    w.finish()
}

fn mock_start_auth_session(st: &mut MockState, r: &mut WireReader<'_>) -> Vec<u8> {
    let Ok(_tpm_key) = r.read_u32() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let Ok(_bind) = r.read_u32() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let Ok(nonce_caller) = r.read_tpm2b() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    if nonce_caller.len() < 16 {
        return mock_error_response(TPM_RC_VALUE);
    }
    let Ok(_salt) = r.read_tpm2b() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let Ok(session_type) = r.read_u8() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let trial = match session_type {
        TPM_SE_TRIAL => true,
        TPM_SE_POLICY => false,
        _ => return mock_error_response(TPM_RC_VALUE),
    };
    let Ok(_sym_alg) = r.read_u16() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let Ok(auth_hash) = r.read_u16() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    if auth_hash != TPM_ALG_SHA256 {
        return mock_error_response(TPM_RC_VALUE);
    }

    let handle = st.next_session_handle;
    st.next_session_handle = st.next_session_handle.wrapping_add(1);
    st.sessions.insert(
        handle,
        MockSession {
            trial,
            policy_digest: [0u8; 32],
        },
    );

    let mut w = WireWriter::with_capacity(40);
    w.write_header_placeholder(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS);
    w.push_u32(handle);
    w.push_tpm2b(&[0xA5u8; 16]); // nonceTPM
    w.finish()
}

fn mock_policy_pcr(st: &mut MockState, r: &mut WireReader<'_>) -> Vec<u8> {
    let Ok(session_handle) = r.read_u32() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let Ok(_pcr_digest) = r.read_tpm2b() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let Ok(count) = r.read_u32() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    if count != 1 {
        return mock_error_response(TPM_RC_VALUE);
    }
    let Ok(hash_alg) = r.read_u16() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let Ok(sizeof_select) = r.read_u8() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    if hash_alg != TPM_ALG_SHA256 || sizeof_select != 3 {
        return mock_error_response(TPM_RC_VALUE);
    }
    let Ok(select_bytes) = r.read_slice(3) else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let pcr_mask = u32::from(select_bytes[0])
        | (u32::from(select_bytes[1]) << 8)
        | (u32::from(select_bytes[2]) << 16);

    let mut pcr_concat = Vec::with_capacity(64);
    for (idx, pcr) in st.pcrs.iter().enumerate() {
        if (pcr_mask & (1u32 << idx)) != 0 {
            pcr_concat.extend_from_slice(pcr);
        }
    }
    let pcr_bank_digest = blake3_bytes(&pcr_concat);

    let Some(sess) = st.sessions.get_mut(&session_handle) else {
        return mock_error_response(TPM_RC_HANDLE);
    };
    let mut policy_input = Vec::with_capacity(32 + 4 + 3 + 32);
    policy_input.extend_from_slice(&sess.policy_digest);
    policy_input.extend_from_slice(&TPM_CC_POLICY_PCR.to_be_bytes());
    policy_input.extend_from_slice(select_bytes);
    policy_input.extend_from_slice(&pcr_bank_digest);
    sess.policy_digest = blake3_bytes(&policy_input);

    let mut w = WireWriter::with_capacity(TPM2_HEADER_LEN);
    w.write_header_placeholder(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS);
    w.finish()
}

fn mock_policy_get_digest(st: &MockState, r: &mut WireReader<'_>) -> Vec<u8> {
    let Ok(session_handle) = r.read_u32() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let Some(sess) = st.sessions.get(&session_handle) else {
        return mock_error_response(TPM_RC_HANDLE);
    };
    let mut w = WireWriter::with_capacity(48);
    w.write_header_placeholder(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS);
    w.push_tpm2b(&sess.policy_digest);
    w.finish()
}

fn mock_create(st: &MockState, tag: u16, r: &mut WireReader<'_>) -> Vec<u8> {
    if tag != TPM_ST_SESSIONS {
        return mock_error_response(TPM_RC_VALUE);
    }
    let Ok(parent_handle) = r.read_u32() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let Some(MockHandle::Srk(srk)) = st.objects.get(&parent_handle) else {
        return mock_error_response(TPM_RC_HANDLE);
    };
    let Ok((auth_h, _)) = mock_read_auth_handle(r) else {
        return mock_error_response(TPM_RC_VALUE);
    };
    if auth_h != TPM_RS_PW {
        return mock_error_response(TPM_RC_HANDLE);
    }

    let Ok(in_sens_bytes) = r.read_tpm2b() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let mut sr = WireReader::new(in_sens_bytes);
    let Ok(_user_auth) = sr.read_tpm2b() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let Ok(sens_data) = sr.read_tpm2b() else {
        return mock_error_response(TPM_RC_VALUE);
    };

    let Ok(in_pub_bytes) = r.read_tpm2b() else {
        return mock_error_response(TPM_RC_VALUE);
    };

    let srk_key = MockTpm2Transport::derive_srk_key(&st.srk_seed, &srk.template_hash);
    let pub_hash = blake3_bytes(in_pub_bytes);
    let Ok(priv_blob) = seal_envelope(&srk_key, &pub_hash, sens_data) else {
        return mock_error_response(TPM_RC_VALUE);
    };

    let mut params = WireWriter::with_capacity(32 + priv_blob.len() + in_pub_bytes.len());
    params.push_tpm2b(&priv_blob);
    params.push_tpm2b(in_pub_bytes);
    params.push_u16(0); // creationData
    params.push_u16(0); // creationHash
    params.push_u16(0); // creationTicket
    let param_bytes = params.into_vec();

    let mut w = WireWriter::with_capacity(32 + param_bytes.len());
    w.write_header_placeholder(TPM_ST_SESSIONS, TPM_RC_SUCCESS);
    w.push_u32(param_bytes.len() as u32);
    w.push_bytes(&param_bytes);
    mock_append_empty_auth_response(&mut w);
    w.finish()
}

fn mock_load(st: &mut MockState, tag: u16, r: &mut WireReader<'_>) -> Vec<u8> {
    if tag != TPM_ST_SESSIONS {
        return mock_error_response(TPM_RC_VALUE);
    }
    let Ok(parent_handle) = r.read_u32() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let Some(MockHandle::Srk(srk)) = st.objects.get(&parent_handle) else {
        return mock_error_response(TPM_RC_HANDLE);
    };
    let parent_srk_hash = srk.template_hash;
    let Ok((auth_h, _)) = mock_read_auth_handle(r) else {
        return mock_error_response(TPM_RC_VALUE);
    };
    if auth_h != TPM_RS_PW {
        return mock_error_response(TPM_RC_HANDLE);
    }

    let Ok(in_priv) = r.read_tpm2b() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let Ok(in_pub) = r.read_tpm2b() else {
        return mock_error_response(TPM_RC_VALUE);
    };

    // Parse attributes + authPolicy out of TPMT_PUBLIC.
    let mut pr = WireReader::new(in_pub);
    let Ok(obj_type) = pr.read_u16() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let Ok(_name_alg) = pr.read_u16() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let Ok(attributes) = pr.read_u32() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let Ok(policy_slice) = pr.read_tpm2b() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    if obj_type != TPM_ALG_KEYEDHASH {
        return mock_error_response(TPM_RC_VALUE);
    }
    let auth_policy = if policy_slice.is_empty() {
        None
    } else if policy_slice.len() == 32 {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(policy_slice);
        Some(arr)
    } else {
        return mock_error_response(TPM_RC_VALUE);
    };

    // Store pub_hash || priv_blob so Unseal can authenticate the exact public metadata binding.
    let pub_hash = blake3_bytes(in_pub);
    let mut sealed_envelope = Vec::with_capacity(32 + in_priv.len());
    sealed_envelope.extend_from_slice(&pub_hash);
    sealed_envelope.extend_from_slice(in_priv);

    let handle = st.next_obj_handle;
    st.next_obj_handle = st.next_obj_handle.wrapping_add(1);
    st.objects.insert(
        handle,
        MockHandle::Sealed(MockLoadedSealed {
            parent_srk_hash,
            attributes,
            auth_policy,
            sealed_envelope,
        }),
    );

    let mut params = WireWriter::with_capacity(40);
    params.push_tpm2b(&pub_hash);
    let param_bytes = params.into_vec();

    let mut w = WireWriter::with_capacity(32 + param_bytes.len());
    w.write_header_placeholder(TPM_ST_SESSIONS, TPM_RC_SUCCESS);
    w.push_u32(handle);
    w.push_u32(param_bytes.len() as u32);
    w.push_bytes(&param_bytes);
    mock_append_empty_auth_response(&mut w);
    w.finish()
}

fn mock_unseal(st: &mut MockState, tag: u16, r: &mut WireReader<'_>) -> Vec<u8> {
    if tag != TPM_ST_SESSIONS {
        return mock_error_response(TPM_RC_VALUE);
    }
    let Ok(item_handle) = r.read_u32() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let Ok((auth_handle, session_attrs)) = mock_read_auth_handle(r) else {
        return mock_error_response(TPM_RC_VALUE);
    };

    let Some(MockHandle::Sealed(obj)) = st.objects.get(&item_handle) else {
        return mock_error_response(TPM_RC_HANDLE);
    };

    // Enforce TPM 2.0 policy authorization rules strictly.
    if let Some(expected_policy) = obj.auth_policy {
        let Some(sess) = st.sessions.get(&auth_handle) else {
            return mock_error_response(TPM_RC_POLICY_FAIL);
        };
        if sess.trial || !ct_eq(&sess.policy_digest, &expected_policy) {
            return mock_error_response(TPM_RC_POLICY_FAIL);
        }
    } else if auth_handle != TPM_RS_PW || (obj.attributes & 0x0000_0040) == 0 {
        return mock_error_response(TPM_RC_POLICY_FAIL);
    }

    if obj.sealed_envelope.len() < 32 {
        return mock_error_response(TPM_RC_VALUE);
    }
    let pub_hash = &obj.sealed_envelope[..32];
    let priv_blob = &obj.sealed_envelope[32..];
    let srk_key = MockTpm2Transport::derive_srk_key(&st.srk_seed, &obj.parent_srk_hash);
    let Ok(mut plain) = open_envelope(&srk_key, pub_hash, priv_blob) else {
        return mock_error_response(TPM_RC_VALUE);
    };

    // Auto-flush non-continue policy session on success (mirrors real TPM 2.0 behavior).
    if auth_handle != TPM_RS_PW && (session_attrs & 0x01) == 0 {
        st.sessions.remove(&auth_handle);
    }

    let mut params = WireWriter::with_capacity(2 + plain.len());
    params.push_tpm2b(&plain);
    plain.zeroize();
    let param_bytes = params.into_vec();

    let mut w = WireWriter::with_capacity(32 + param_bytes.len());
    w.write_header_placeholder(TPM_ST_SESSIONS, TPM_RC_SUCCESS);
    w.push_u32(param_bytes.len() as u32);
    w.push_bytes(&param_bytes);
    mock_append_empty_auth_response(&mut w);
    w.finish()
}

fn mock_flush_context(st: &mut MockState, r: &mut WireReader<'_>) -> Vec<u8> {
    let Ok(handle) = r.read_u32() else {
        return mock_error_response(TPM_RC_VALUE);
    };
    let removed_obj = st.objects.remove(&handle).is_some();
    let removed_sess = st.sessions.remove(&handle).is_some();
    if !removed_obj && !removed_sess {
        return mock_error_response(TPM_RC_HANDLE);
    }
    let mut w = WireWriter::with_capacity(TPM2_HEADER_LEN);
    w.write_header_placeholder(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS);
    w.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcr_bitmask_and_capability_roundtrip() {
        let mask = pcrs_to_mask(&[0, 2, 7]).unwrap();
        assert_eq!(mask, (1 << 0) | (1 << 2) | (1 << 7));
        assert_eq!(mask_to_pcr_select(mask), [0b1000_0101, 0, 0]);

        let mask_hi = pcrs_to_mask(&[0, 8, 23]).unwrap();
        assert_eq!(mask_to_pcr_select(mask_hi), [0x01, 0x01, 0x80]);

        assert!(matches!(
            pcrs_to_mask(&[24]),
            Err(SyncError::Tpm2Protocol(_))
        ));

        let mock = Arc::new(MockTpm2Transport::new());
        let dev = Tpm2Device::with_transport(Arc::clone(&mock));
        let props = dev.get_capability(TPM_PT_FAMILY_INDICATOR, 3).unwrap();
        assert_eq!(props.len(), 3);
        assert_eq!(props[0], (TPM_PT_FAMILY_INDICATOR, 0x322E_3000));
        assert_eq!(props[2], (TPM_PT_PCR_COUNT, 24));
        assert_eq!(mock.active_handle_count(), 0);
    }

    #[test]
    fn mock_tpm2_seal_unseal_and_pcr_drift_rejection() {
        let mock = Arc::new(MockTpm2Transport::new());
        let dev = Tpm2Device::with_transport(Arc::clone(&mock));

        let dek = [0x42u8; 32];
        let blob = dev.seal_dek(&dek, &[0, 2, 7]).unwrap();
        assert_eq!(blob.pcr_mask, (1 << 0) | (1 << 2) | (1 << 7));
        assert!(!blob.priv_blob.is_empty());
        assert!(!blob.pub_blob.is_empty());
        assert_eq!(mock.active_handle_count(), 0, "seal must flush all handles");

        // Unsealing with matching PCRs returns exact 32-byte DEK.
        let unsealed = dev.unseal_blob(&blob).unwrap();
        assert_eq!(unsealed.as_bytes(), &dek);
        assert_eq!(
            mock.active_handle_count(),
            0,
            "unseal must flush all handles"
        );

        // Extending an unrelated PCR (PCR 10) still succeeds.
        mock.extend_pcr(10, b"unrelated-measurement");
        let still_ok = dev.unseal_blob(&blob).unwrap();
        assert_eq!(still_ok.as_bytes(), &dek);

        // Extending bound PCR 7 (e.g. firmware/Secure Boot update) MUST fail with TPM_RC_POLICY_FAIL.
        mock.extend_pcr(7, b"firmware-update-v2");
        let err = dev.unseal_blob(&blob).unwrap_err();
        assert!(matches!(
            err,
            SyncError::Tpm2CommandFailed {
                command_code: TPM_CC_UNSEAL,
                response_code: TPM_RC_POLICY_FAIL
            }
        ));
        assert_eq!(
            mock.active_handle_count(),
            0,
            "failed unseal must still flush all handles"
        );
    }

    #[test]
    fn mock_tpm2_seal_without_pcrs_and_corrupt_response_checks() {
        let mock = Arc::new(MockTpm2Transport::new());
        let dev = Tpm2Device::with_transport(Arc::clone(&mock));

        let dek = [0x99u8; 32];
        let blob = dev.seal_dek(&dek, &[]).unwrap();
        assert_eq!(blob.pcr_mask, 0);
        let unsealed = dev.unseal_blob(&blob).unwrap();
        assert_eq!(unsealed.as_bytes(), &dek);
        assert_eq!(mock.active_handle_count(), 0);

        // Truncated or tag-mismatched response must fail strictly.
        assert!(matches!(
            parse_response_header(
                &[0x80, 0x01, 0, 0, 0, 10],
                TPM_ST_NO_SESSIONS,
                TPM_CC_GET_CAPABILITY
            ),
            Err(SyncError::Tpm2Protocol(_))
        ));
        let wrong_tag = [0x80, 0x02, 0, 0, 0, 10, 0, 0, 0, 0];
        assert!(matches!(
            parse_response_header(&wrong_tag, TPM_ST_NO_SESSIONS, TPM_CC_GET_CAPABILITY),
            Err(SyncError::Tpm2Protocol(_))
        ));
        assert!(!Tpm2Device::is_available_at(Path::new(
            "/nonexistent/tpmrm-missing"
        )));
    }
}
