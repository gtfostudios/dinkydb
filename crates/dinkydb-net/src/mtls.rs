//! Ephemeral mutual-auth TLS 1.3 with SHA-256 certificate fingerprint pinning (`#![forbid(unsafe_code)]`).
//!
//! Designed for SSH-bootstrapped direct data channels where both peers exchange their
//! freshly generated Ed25519 certificate SHA-256 fingerprints over an authenticated control plane.
//! Forces TLS 1.3 exclusively and validates **both** fingerprint equality (constant-time) and
//! `CertificateVerify` proof of possession on both server and client.

#![forbid(unsafe_code)]

use std::fmt;
use std::sync::Arc;

use dinkydb_sec::{ct_eq_str, sha256_hex};
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error as TlsError,
    ServerConfig, SignatureScheme,
};

/// Errors produced while generating ephemeral identities or building pinned TLS 1.3 configs.
#[derive(Debug)]
pub enum MtlsError {
    Keygen(String),
    Tls(String),
}

impl fmt::Display for MtlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Keygen(msg) => write!(f, "ephemeral identity generation failed: {msg}"),
            Self::Tls(msg) => write!(f, "pinned mTLS config error: {msg}"),
        }
    }
}

impl std::error::Error for MtlsError {}

/// Freshly generated self-signed Ed25519 certificate + PKCS#8 private key + SHA-256 DER digest.
#[derive(Debug, Clone)]
pub struct EphemeralIdentity {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
    pub sha256_hex: String,
}

impl EphemeralIdentity {
    /// Generates a new Ed25519 self-signed identity for `cn` (takes ~0.15 ms).
    pub fn generate(cn: &str) -> Result<Self, MtlsError> {
        let kp =
            KeyPair::generate_for(&PKCS_ED25519).map_err(|e| MtlsError::Keygen(e.to_string()))?;
        let params = CertificateParams::new(vec![cn.to_string()])
            .map_err(|e| MtlsError::Keygen(e.to_string()))?;
        let cert = params
            .self_signed(&kp)
            .map_err(|e| MtlsError::Keygen(e.to_string()))?;
        let cert_der = cert.der().to_vec();
        let key_der = kp.serialize_der();
        let sha256_hex = sha256_hex(&cert_der);
        Ok(Self {
            cert_der,
            key_der,
            sha256_hex,
        })
    }

    fn cert_chain(&self) -> Vec<CertificateDer<'static>> {
        vec![CertificateDer::from(self.cert_der.clone())]
    }

    fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()))
    }
}

#[derive(Debug)]
struct PinnedCertVerifier {
    expected_fp_hex: String,
    algs: WebPkiSupportedAlgorithms,
}

impl PinnedCertVerifier {
    fn new(expected_fp_hex: &str, algs: WebPkiSupportedAlgorithms) -> Self {
        Self {
            expected_fp_hex: expected_fp_hex.trim().to_ascii_lowercase(),
            algs,
        }
    }

    fn check_fp(&self, end_entity: &CertificateDer<'_>) -> Result<(), TlsError> {
        let got = sha256_hex(end_entity.as_ref());
        if ct_eq_str(&got, &self.expected_fp_hex) {
            Ok(())
        } else {
            Err(TlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ))
        }
    }
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        self.check_fp(end_entity)?;
        Ok(ServerCertVerified::assertion())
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

impl ClientCertVerifier for PinnedCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        self.check_fp(end_entity)?;
        Ok(ClientCertVerified::assertion())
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

/// Builds a TLS 1.3-only `ServerConfig` requiring a client certificate matching `expected_client_fp`.
pub fn build_pinned_server_config(
    server_id: &EphemeralIdentity,
    expected_client_fp: &str,
) -> Result<Arc<ServerConfig>, MtlsError> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let verifier = Arc::new(PinnedCertVerifier::new(
        expected_client_fp,
        provider.signature_verification_algorithms,
    ));
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| MtlsError::Tls(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(server_id.cert_chain(), server_id.private_key())
        .map_err(|e| MtlsError::Tls(e.to_string()))?;
    cfg.ignore_client_order = true;
    Ok(Arc::new(cfg))
}

/// Builds a TLS 1.3-only `ClientConfig` pinning `expected_server_fp` and presenting `client_id`.
pub fn build_pinned_client_config(
    client_id: &EphemeralIdentity,
    expected_server_fp: &str,
) -> Result<Arc<ClientConfig>, MtlsError> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let verifier = Arc::new(PinnedCertVerifier::new(
        expected_server_fp,
        provider.signature_verification_algorithms,
    ));
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| MtlsError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(client_id.cert_chain(), client_id.private_key())
        .map_err(|e| MtlsError::Tls(e.to_string()))?;
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{ClientConnection, ServerConnection, Stream};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    fn run_handshake(
        server_cfg: Arc<ServerConfig>,
        client_cfg: Arc<ClientConfig>,
    ) -> Result<(), String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let srv = std::thread::spawn(move || -> Result<(), String> {
            let (mut sock, _) = listener.accept().map_err(|e| e.to_string())?;
            let mut conn = ServerConnection::new(server_cfg).map_err(|e| e.to_string())?;
            let mut tls = Stream::new(&mut conn, &mut sock);
            let mut buf = [0u8; 5];
            tls.read_exact(&mut buf).map_err(|e| e.to_string())?;
            if &buf != b"hello" {
                return Err("unexpected payload".into());
            }
            tls.write_all(b"world").map_err(|e| e.to_string())?;
            tls.flush().map_err(|e| e.to_string())?;
            Ok(())
        });

        let mut sock = TcpStream::connect(addr).map_err(|e| e.to_string())?;
        let name = ServerName::try_from("wcp-direct").map_err(|e| e.to_string())?;
        let mut conn = ClientConnection::new(client_cfg, name).map_err(|e| e.to_string())?;
        let mut tls = Stream::new(&mut conn, &mut sock);
        tls.write_all(b"hello").map_err(|e| e.to_string())?;
        tls.flush().map_err(|e| e.to_string())?;
        let mut reply = [0u8; 5];
        tls.read_exact(&mut reply).map_err(|e| e.to_string())?;
        if &reply != b"world" {
            return Err("unexpected reply".into());
        }
        srv.join().map_err(|_| "server panicked".to_string())?
    }

    #[test]
    fn mutual_tls13_pinned_roundtrip_succeeds() {
        let s_id = EphemeralIdentity::generate("wcp-direct").unwrap();
        let c_id = EphemeralIdentity::generate("wcp-direct-client").unwrap();
        let s_cfg = build_pinned_server_config(&s_id, &c_id.sha256_hex).unwrap();
        let c_cfg = build_pinned_client_config(&c_id, &s_id.sha256_hex).unwrap();
        assert!(run_handshake(s_cfg, c_cfg).is_ok());
    }

    #[test]
    fn rejects_mismatched_server_and_client_fingerprints() {
        let s_id = EphemeralIdentity::generate("wcp-direct").unwrap();
        let c_id = EphemeralIdentity::generate("wcp-direct-client").unwrap();
        let rogue = EphemeralIdentity::generate("rogue").unwrap();

        let s_ok = build_pinned_server_config(&s_id, &c_id.sha256_hex).unwrap();
        let c_bad_srv = build_pinned_client_config(&c_id, &rogue.sha256_hex).unwrap();
        assert!(run_handshake(s_ok, c_bad_srv).is_err());

        let s_bad_cli = build_pinned_server_config(&s_id, &rogue.sha256_hex).unwrap();
        let c_ok = build_pinned_client_config(&c_id, &s_id.sha256_hex).unwrap();
        assert!(run_handshake(s_bad_cli, c_ok).is_err());
    }
}
