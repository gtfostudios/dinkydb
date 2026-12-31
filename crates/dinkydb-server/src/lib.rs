#![forbid(unsafe_code)]
//! Multi-database wire SQL server, local Unix-socket RPC server/client, and optional offline
//! legacy database importers (`legacy-file-import` and `legacy-wire-import` features).
//!
//! Ownership: `dinkydb-server` owns wire framing, multi-database SQL session routing, Unix-socket
//! RPC transport, and opt-in offline legacy importers. Storage durability and MVCC semantics
//! stay inside `dinkydb` / `dinkydb-core`.

pub mod client;
#[cfg(feature = "legacy-file-import")]
pub mod legacy_file_import;
#[cfg(feature = "legacy-wire-import")]
pub mod legacy_wire_import;
pub mod protocol;
#[cfg(unix)]
pub mod server;
pub mod wire_sql;

use std::io;

pub use dinkydb::Value;
use dinkydb::{CoreError, TxError};
use thiserror::Error;

pub use client::{
    DinkyCancelHandle, DinkyClient, DinkyPool, DinkyPoolConfig, PooledDinkyClient, SqlExecOutcome,
    SqlRow, SqlRows, ToDinkyParam, DEFAULT_DINKY_RPC_PORT, DEFAULT_DINKY_RPC_SOCKET,
    DEFAULT_DINKY_UNIX_SOCKET,
};
#[cfg(feature = "legacy-file-import")]
pub use legacy_file_import::{convert_from_legacy_file, convert_to_legacy_file, MigrationReport};
#[cfg(feature = "legacy-wire-import")]
pub use legacy_wire_import::{
    import_from_legacy_wire, LegacyWireImportConfig, LegacyWireImportReport,
    DEFAULT_WIRE_IMPORT_BATCH_SIZE,
};
pub use protocol::{
    read_frame, write_frame, write_frame_adaptive, ColumnarMorsel, DatabaseInfo, FleetServerStatus,
    KvPair, MorselColumn, Opcode, Request, Response, ServerStats, SessionInfo, SqlResponse,
    FRAME_FLAGS_NONE, FRAME_FLAG_LZ4, FRAME_HEADER_LEN, FRAME_MAGIC, MAX_FRAME_BYTES,
};
#[cfg(unix)]
pub use server::DinkyServer;
pub use wire_sql::{
    compute_native_password_token, derive_sibling_rpc_socket, DinkySqlServer, SqlServerConfig,
    DEFAULT_DINKY_PORT, DINKY_WIRE_HANDSHAKE_VERSION,
};

/// Unified error type for wire framing, Unix-socket transport, database execution, and migration.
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
    #[error("conversion error: {0}")]
    Conversion(String),
    #[cfg(feature = "legacy-file-import")]
    #[error("legacy import error: {0}")]
    LegacyImport(String),
}
