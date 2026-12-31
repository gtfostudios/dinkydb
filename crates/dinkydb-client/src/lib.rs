#![forbid(unsafe_code)]
//! Thin, `#![forbid(unsafe_code)]` `DNKY` v2 wire protocol, synchronous RPC/SQL client,
//! optional TLS 1.3 TOFU certificate-fingerprint verification, and SQL pre-flight safety
//! classifier.
//!
//! Ownership: intentionally excludes the embedded `dinkydb` storage, SQL parser/executor, and
//! search engines so remote-only clients (including `aarch64-linux-android`) link a minimal
//! pure-Rust footprint while staying 100% wire-identical with `dinkydb-server`.

pub mod client;
pub mod protocol;
pub mod safety;
mod time_util;
#[cfg(feature = "tls")]
pub mod tls;

use std::io;

pub use dinkydb_core::{CoreError, Value};
use thiserror::Error;

pub use client::{
    DinkyCancelHandle, DinkyClient, DinkyPool, DinkyPoolConfig, PooledDinkyClient, SqlExecOutcome,
    SqlRow, SqlRows, ToDinkyParam, DEFAULT_DINKY_RPC_PORT, DEFAULT_DINKY_RPC_SOCKET,
    DEFAULT_DINKY_UNIX_SOCKET,
};
pub use protocol::{
    frame_blake3_tag, read_frame, read_frame_into, write_frame, write_frame_adaptive,
    AuthSessionInfo, ColumnarMorsel, DatabaseInfo, FleetServerStatus, KvPair, MorselColumn, Opcode,
    Request, Response, ServerStats, SessionInfo, SqlResponse, UserInfo, UserRole, FRAME_FLAGS_NONE,
    FRAME_FLAG_LZ4, FRAME_HEADER_LEN, FRAME_MAGIC, MAX_FRAME_BYTES,
};
pub use safety::{classify_sql, classify_sql_report, SqlSafetyClass, SqlSafetyReport};
#[cfg(feature = "tls")]
pub use tls::{cert_der_sha256_hex, normalize_fingerprint, TlsConfig, TlsVerifyMode};

/// Unified error type for `DNKY` v2 wire framing, transport, TLS verification, and remote errors.
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("value codec error: {0}")]
    Core(#[from] CoreError),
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
    #[error("TLS certificate fingerprint rejected (actual: {actual})")]
    TlsFingerprintRejected {
        expected: Option<String>,
        actual: String,
    },
}

/// Builds a typed parameter slice for [`DinkyClient::query_sql`] and [`DinkyClient::exec_sql`].
#[macro_export]
macro_rules! dinky_params {
    () => {
        &[] as &[$crate::Value]
    };
    ($($val:expr),+ $(,)?) => {
        &[$($crate::ToDinkyParam::to_dinky_param(&($val))),+] as &[$crate::Value]
    };
}
