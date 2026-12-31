//! Optional TLS 1.3 server listener configuration (`#![forbid(unsafe_code)]`, `rustls` 0.23 +
//! `rcgen` Ed25519 self-signed certificate generation/persistence).
//!
//! Exposes the leaf certificate's lowercase 64-char SHA-256 hex digest for startup logging,
//! `ServerStatus`, and mDNS discovery TXT records so clients can perform TOFU pinning cleanly.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dinkydb_sec::sha256_hex;
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use rustls::crypto::ring;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;

use crate::ServerError;

const SELF_SIGNED_CERT_FILE: &str = "_dinky_tls_cert.pem";
const SELF_SIGNED_KEY_FILE: &str = "_dinky_tls_key.pem";

/// TLS 1.3 server configuration for `DNKY` v2 TCP listeners.
#[derive(Debug, Clone)]
pub enum ServerTlsConfig {
    /// Load certificate chain PEM and private key PEM from explicit filesystem paths.
    PemFiles {
        cert_path: PathBuf,
        key_path: PathBuf,
    },
    /// Auto-generate an Ed25519 self-signed certificate (optionally persisted in `data_dir` so
    /// TOFU fingerprints remain stable across server restarts).
    SelfSigned {
        extra_sans: Vec<String>,
        persist_in_data_dir: bool,
    },
}

/// Ready-to-serve TLS 1.3 `ServerConfig` paired with its leaf DER SHA-256 hex fingerprint.
#[derive(Clone)]
pub struct LoadedTlsIdentity {
    pub server_config: Arc<ServerConfig>,
    pub cert_sha256: String,
}

/// Loads PEM files or generates/reloads a persisted self-signed Ed25519 identity and builds a
/// TLS 1.3-only [`ServerConfig`].
pub fn load_or_generate_tls(
    cfg: &ServerTlsConfig,
    data_dir: &Path,
) -> Result<LoadedTlsIdentity, ServerError> {
    let (cert_chain, private_key) = match cfg {
        ServerTlsConfig::PemFiles {
            cert_path,
            key_path,
        } => load_pem_identity(cert_path, key_path)?,
        ServerTlsConfig::SelfSigned {
            extra_sans,
            persist_in_data_dir,
        } => {
            if *persist_in_data_dir {
                let cert_path = data_dir.join(SELF_SIGNED_CERT_FILE);
                let key_path = data_dir.join(SELF_SIGNED_KEY_FILE);
                if cert_path.is_file() && key_path.is_file() {
                    load_pem_identity(&cert_path, &key_path)?
                } else {
                    let (cert_pem, key_pem, chain, key) = generate_self_signed(extra_sans)?;
                    write_pem_files(&cert_path, &key_path, &cert_pem, &key_pem)?;
                    (chain, key)
                }
            } else {
                let (_, _, chain, key) = generate_self_signed(extra_sans)?;
                (chain, key)
            }
        }
    };

    let leaf = cert_chain
        .first()
        .ok_or_else(|| ServerError::Tls("TLS certificate chain is empty".into()))?;
    let cert_sha256 = sha256_hex(leaf.as_ref());

    // Match dinkydb-client's pure-ring provider for zero cmake/aws-lc-sys dependency divergence.
    #[allow(deprecated)]
    let provider = Arc::new(ring::default_provider());
    let mut server_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| ServerError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, private_key)
        .map_err(|e| ServerError::Tls(e.to_string()))?;
    server_cfg.ignore_client_order = true;

    Ok(LoadedTlsIdentity {
        server_config: Arc::new(server_cfg),
        cert_sha256,
    })
}

fn load_pem_identity(
    cert_path: &Path,
    key_path: &Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), ServerError> {
    let cert_chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| {
            ServerError::Tls(format!(
                "failed reading TLS cert '{}': {e}",
                cert_path.display()
            ))
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            ServerError::Tls(format!(
                "invalid PEM certificate in '{}': {e}",
                cert_path.display()
            ))
        })?;
    if cert_chain.is_empty() {
        return Err(ServerError::Tls(format!(
            "no certificates found in '{}'",
            cert_path.display()
        )));
    }
    let key = PrivateKeyDer::from_pem_file(key_path).map_err(|e| {
        ServerError::Tls(format!(
            "failed reading TLS key '{}': {e}",
            key_path.display()
        ))
    })?;
    Ok((cert_chain, key))
}

fn generate_self_signed(
    extra_sans: &[String],
) -> Result<
    (
        String,
        String,
        Vec<CertificateDer<'static>>,
        PrivateKeyDer<'static>,
    ),
    ServerError,
> {
    let mut sans = vec![
        "localhost".to_string(),
        "dinkydb.local".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    if let Some(host) = detect_local_hostname() {
        sans.push(host.clone());
        sans.push(format!("{host}.local"));
    }
    for s in extra_sans {
        let trimmed = s.trim();
        if !trimmed.is_empty() && !sans.iter().any(|x| x.eq_ignore_ascii_case(trimmed)) {
            sans.push(trimmed.to_string());
        }
    }

    let kp = KeyPair::generate_for(&PKCS_ED25519)
        .map_err(|e| ServerError::Tls(format!("Ed25519 keygen failed: {e}")))?;
    let params = CertificateParams::new(sans)
        .map_err(|e| ServerError::Tls(format!("cert params failed: {e}")))?;
    let cert = params
        .self_signed(&kp)
        .map_err(|e| ServerError::Tls(format!("self-signed cert generation failed: {e}")))?;

    let cert_pem = cert.pem();
    let key_pem = kp.serialize_pem();
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::try_from(kp.serialize_der())
        .map_err(|e| ServerError::Tls(format!("private key DER error: {e}")))?;
    Ok((cert_pem, key_pem, vec![cert_der], key_der))
}

fn write_pem_files(
    cert_path: &Path,
    key_path: &Path,
    cert_pem: &str,
    key_pem: &str,
) -> Result<(), ServerError> {
    fs::write(cert_path, cert_pem)?;
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        // Create private key atomically with 0o600 permissions (no TOCTOU window under umask).
        let mut key_file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(key_path)?;
        fs::set_permissions(key_path, fs::Permissions::from_mode(0o600))?;
        key_file.write_all(key_pem.as_bytes())?;
        key_file.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        fs::write(key_path, key_pem)?;
    }
    Ok(())
}

pub(crate) fn detect_local_hostname() -> Option<String> {
    if let Ok(raw) = fs::read_to_string("/etc/hostname") {
        let h = raw.trim();
        if !h.is_empty() {
            return Some(h.to_string());
        }
    }
    std::env::var("HOSTNAME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}
