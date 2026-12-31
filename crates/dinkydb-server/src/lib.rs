#![forbid(unsafe_code)]
//! Multi-database wire SQL server, `DNKY` v2 binary RPC server (with optional TLS 1.3,
//! multi-user Argon2id RBAC, and opt-in mDNS LAN discovery), and optional offline legacy
//! database importers (`legacy-file-import` and `legacy-wire-import` features).
//!
//! Ownership: wire framing and `DinkyClient` live in the thin `dinkydb-client` crate and are
//! re-exported here with zero duplication; `dinkydb-server` owns multi-database SQL/RPC session
//! routing, Argon2id user ACLs, TLS 1.3 server listeners, mDNS discovery, and legacy importers.

pub mod auth;
#[cfg(feature = "legacy-file-import")]
pub mod legacy_file_import;
#[cfg(feature = "legacy-wire-import")]
pub mod legacy_wire_import;
pub mod mdns;
#[cfg(unix)]
pub mod server;
pub mod tls;
pub mod wire_sql;

use std::io;

pub use dinkydb::Value;
use dinkydb::{CoreError, TxError};
pub use dinkydb_client::{
    cert_der_sha256_hex, classify_sql, classify_sql_report, client, dinky_params, frame_blake3_tag,
    normalize_fingerprint, protocol, read_frame, read_frame_into, write_frame,
    write_frame_adaptive, AuthSessionInfo, ClientError, ColumnarMorsel, DatabaseInfo,
    DinkyCancelHandle, DinkyClient, DinkyPool, DinkyPoolConfig, FleetServerStatus, KvPair,
    MorselColumn, Opcode, PooledDinkyClient, Request, Response, ServerStats, SessionInfo,
    SqlExecOutcome, SqlResponse, SqlRow, SqlRows, SqlSafetyClass, SqlSafetyReport, TlsConfig,
    TlsVerifyMode, ToDinkyParam, UserInfo, UserRole, DEFAULT_DINKY_RPC_PORT,
    DEFAULT_DINKY_RPC_SOCKET, DEFAULT_DINKY_UNIX_SOCKET, FRAME_FLAGS_NONE, FRAME_FLAG_LZ4,
    FRAME_HEADER_LEN, FRAME_MAGIC, MAX_FRAME_BYTES,
};
use thiserror::Error;

pub use auth::{AuthStore, SessionPrincipal, AUTH_DB_NAME, USERS_TABLE};
#[cfg(feature = "legacy-file-import")]
pub use legacy_file_import::{convert_from_legacy_file, convert_to_legacy_file, MigrationReport};
#[cfg(feature = "legacy-wire-import")]
pub use legacy_wire_import::{
    import_from_legacy_wire, LegacyWireImportConfig, LegacyWireImportReport,
    DEFAULT_WIRE_IMPORT_BATCH_SIZE,
};
pub use mdns::{
    build_mdns_announcement, build_mdns_query, build_mdns_response, parse_mdns_questions,
    MdnsAdvertisement, MdnsQuestion, MdnsResponder, DINKY_MDNS_SERVICE_TYPE, MDNS_MULTICAST_V4,
    MDNS_PORT,
};
#[cfg(unix)]
pub use server::DinkyServer;
pub use tls::{load_or_generate_tls, LoadedTlsIdentity, ServerTlsConfig};
pub use wire_sql::{
    compute_native_password_token, derive_sibling_rpc_socket, DinkySqlServer, SqlServerConfig,
    DEFAULT_DINKY_PORT, DINKY_WIRE_HANDSHAKE_VERSION,
};

/// Unified error type for wire framing, transport, TLS, database execution, and migration.
#[derive(Debug, Error)]
pub enum ServerError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("storage error: {0}")]
    Core(#[from] CoreError),
    #[error("transaction error: {0}")]
    Tx(#[from] TxError),
    #[error("invalid frame magic bytes")]
    BadMagic,
    #[error("frame payload {len} bytes exceeds limit {max} bytes")]
    FrameTooLarge { len: usize, max: usize },
    #[error("unknown wire opcode: {0}")]
    InvalidOpcode(u8),
    #[error("frame BLAKE3 checksum mismatch")]
    ChecksumMismatch,
    #[error("malformed frame payload: {0}")]
    MalformedPayload(&'static str),
    #[error("remote server error: {0}")]
    Remote(String),
    #[error("unexpected response variant from server")]
    UnexpectedResponse,
    #[error("socket path is not a unix socket: {0}")]
    InvalidSocketPath(String),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("conversion error: {0}")]
    Conversion(String),
    #[cfg(feature = "legacy-file-import")]
    #[error("legacy import error: {0}")]
    LegacyImport(String),
}

impl From<ClientError> for ServerError {
    fn from(err: ClientError) -> Self {
        match err {
            ClientError::Io(e) => Self::Io(e),
            ClientError::Core(e) => Self::Core(e),
            ClientError::BadMagic => Self::BadMagic,
            ClientError::FrameTooLarge { len, max } => Self::FrameTooLarge { len, max },
            ClientError::InvalidOpcode(op) => Self::InvalidOpcode(op),
            ClientError::ChecksumMismatch => Self::ChecksumMismatch,
            ClientError::MalformedPayload(m) => Self::MalformedPayload(m),
            ClientError::Remote(m) => Self::Remote(m),
            ClientError::UnexpectedResponse => Self::UnexpectedResponse,
            ClientError::InvalidSocketPath(p) => Self::InvalidSocketPath(p),
            ClientError::Tls(m) => Self::Tls(m),
            ClientError::TlsFingerprintRejected { actual, .. } => {
                Self::Tls(format!("TLS certificate fingerprint rejected ({actual})"))
            }
        }
    }
}
