//! Optional TLS 1.3 client transport with SHA-256 certificate fingerprint pinning & TOFU
//! callback verification (`#![forbid(unsafe_code)]`, pure-`ring` crypto provider for clean
//! `aarch64-linux-android` cross-compilation).

use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use dinkydb_sec::{ct_eq_str, sha256_hex};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme,
};

use crate::ClientError;

/// Callback invoked during TLS 1.3 handshake with the server's lowercase 64-char SHA-256
/// certificate fingerprint (`Ok(())` trusts, `Err(reason)` aborts the handshake).
pub type TofuVerifyFn = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

/// Certificate verification mode for TLS 1.3 `DNKY` v2 client connections.
#[derive(Clone)]
pub enum TlsVerifyMode {
    /// Rejects any server whose leaf DER certificate SHA-256 does not match in constant time.
    /// Accepts raw hex or colon/dash/space-separated fingerprints (case-insensitive).
    PinnedSha256(String),
    /// Trust-On-First-Use callback receiving the lowercase 64-hex SHA-256 DER digest.
    TofuCallback(TofuVerifyFn),
    /// Accepts any valid TLS 1.3 certificate without fingerprint checking (useful for initial
    /// discovery probe before inspecting [`crate::DinkyClient::peer_cert_sha256`]).
    AcceptAnySelfSigned,
}

impl fmt::Debug for TlsVerifyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PinnedSha256(fp) => f.debug_tuple("PinnedSha256").field(fp).finish(),
            Self::TofuCallback(_) => f.write_str("TofuCallback(<fn>)"),
            Self::AcceptAnySelfSigned => f.write_str("AcceptAnySelfSigned"),
        }
    }
}

/// TLS 1.3 client configuration for [`crate::DinkyClient::connect_tls`].
#[derive(Debug, Clone)]
pub struct TlsConfig {
    /// Optional SNI hostname (defaults to target IP address when omitted).
    pub server_name: Option<String>,
    /// Server certificate verification policy (pinned SHA-256, TOFU callback, or accept-any).
    pub verify_mode: TlsVerifyMode,
}

impl TlsConfig {
    /// Builds a TLS 1.3 config pinned to a specific server certificate SHA-256 hex fingerprint.
    pub fn pinned(sha256_hex: impl Into<String>) -> Self {
        Self {
            server_name: None,
            verify_mode: TlsVerifyMode::PinnedSha256(normalize_fingerprint(&sha256_hex.into())),
        }
    }

    /// Builds a TLS 1.3 config invoking a Trust-On-First-Use callback with the leaf SHA-256 hex.
    pub fn tofu<F>(callback: F) -> Self
    where
        F: Fn(&str) -> Result<(), String> + Send + Sync + 'static,
    {
        Self {
            server_name: None,
            verify_mode: TlsVerifyMode::TofuCallback(Arc::new(callback)),
        }
    }

    /// Builds a TLS 1.3 config accepting any self-signed certificate (still records peer SHA-256).
    pub fn accept_any() -> Self {
        Self {
            server_name: None,
            verify_mode: TlsVerifyMode::AcceptAnySelfSigned,
        }
    }

    /// Sets an explicit SNI hostname for the TLS 1.3 ClientHello.
    pub fn with_server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = Some(name.into());
        self
    }
}

/// Strips colons, dashes, and whitespace and lowercases a SHA-256 hex fingerprint string.
pub fn normalize_fingerprint(fp: &str) -> String {
    fp.chars()
        .filter(|c| !matches!(c, ':' | '-' | ' ' | '\t' | '\r' | '\n'))
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Computes the lowercase 64-char SHA-256 hex fingerprint of a DER-encoded X.509 certificate.
pub fn cert_der_sha256_hex(der: &[u8]) -> String {
    sha256_hex(der)
}

#[derive(Debug)]
pub(crate) struct HandshakeCapture {
    pub(crate) observed_fp: Mutex<Option<String>>,
    pub(crate) rejected: Mutex<Option<(Option<String>, String)>>,
}

impl HandshakeCapture {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            observed_fp: Mutex::new(None),
            rejected: Mutex::new(None),
        })
    }
}

#[derive(Debug)]
struct TofuCertVerifier {
    mode: TlsVerifyMode,
    algs: WebPkiSupportedAlgorithms,
    capture: Arc<HandshakeCapture>,
}

impl ServerCertVerifier for TofuCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual = sha256_hex(end_entity.as_ref());
        if let Ok(mut slot) = self.capture.observed_fp.lock() {
            *slot = Some(actual.clone());
        }
        match &self.mode {
            TlsVerifyMode::PinnedSha256(expected_raw) => {
                let expected = normalize_fingerprint(expected_raw);
                if !expected.is_empty() && ct_eq_str(&actual, &expected) {
                    Ok(ServerCertVerified::assertion())
                } else {
                    if let Ok(mut rej) = self.capture.rejected.lock() {
                        *rej = Some((Some(expected), actual));
                    }
                    Err(TlsError::InvalidCertificate(
                        CertificateError::UnknownIssuer,
                    ))
                }
            }
            TlsVerifyMode::TofuCallback(cb) => match cb(&actual) {
                Ok(()) => Ok(ServerCertVerified::assertion()),
                Err(_reason) => {
                    if let Ok(mut rej) = self.capture.rejected.lock() {
                        *rej = Some((None, actual));
                    }
                    Err(TlsError::InvalidCertificate(
                        CertificateError::UnknownIssuer,
                    ))
                }
            },
            TlsVerifyMode::AcceptAnySelfSigned => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::InvalidCertificate(CertificateError::BadSignature))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

pub(crate) fn build_tls_client_config(
    tls: &TlsConfig,
    addr: SocketAddr,
) -> Result<
    (
        Arc<ClientConfig>,
        ServerName<'static>,
        Arc<HandshakeCapture>,
    ),
    ClientError,
> {
    // ring compiles cleanly via cc/asm on aarch64-linux-android without cmake/aws-lc-sys.
    #[allow(deprecated)]
    let provider = Arc::new(ring::default_provider());
    let capture = HandshakeCapture::new();
    let verifier = Arc::new(TofuCertVerifier {
        mode: tls.verify_mode.clone(),
        algs: provider.signature_verification_algorithms,
        capture: Arc::clone(&capture),
    });
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| ClientError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let server_name = match &tls.server_name {
        Some(name) if !name.trim().is_empty() => ServerName::try_from(name.trim().to_string())
            .map_err(|e| ClientError::Tls(format!("invalid TLS server name '{name}': {e}")))?,
        _ => ServerName::from(addr.ip()),
    };

    Ok((Arc::new(cfg), server_name, capture))
}
