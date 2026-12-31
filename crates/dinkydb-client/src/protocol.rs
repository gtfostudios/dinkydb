//! Lean framed binary wire protocol (`DNKY` v2) for `dinkydb` Unix-socket, TCP, and TLS 1.3 RPC.
//!
//! Wire header layout (28 bytes, little-endian integers):
//! `[magic: 4B "DNKY"][payload_len: u32][op: u8][flags: u8][reserved: u16][blake3_tag: 16B]`
//!
//! Every frame verifies its payload integrity with `dinkydb_sec::blake3_bytes` and
//! `dinkydb_sec::ct_eq_fixed`, and rejects oversized frames before allocating payload buffers.
//! Typed SQL parameter and result rows reuse `dinkydb_core::encode_row` / `decode_row`
//! so `Int`, `Float`, `Decimal`, `Bool`, `Timestamp`, `Text`, `Blob`, `Uuid`, and `Ip` travel
//! across the wire without string formatting or SQL literal interpolation.

use std::collections::HashMap;
use std::fmt;
use std::io::{Read, Write};

use dinkydb_core::{decode_row, encode_row, Value};
use dinkydb_sec::{blake3_bytes, ct_eq_fixed};

use crate::time_util::format_unix_utc;
use crate::ClientError;

/// 4-byte protocol magic prefix.
pub const FRAME_MAGIC: &[u8; 4] = b"DNKY";
/// Fixed binary header size in bytes.
pub const FRAME_HEADER_LEN: usize = 28;
/// Hard per-frame payload allocation cap (16 MiB) preventing DoS memory exhaustion.
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Uncompressed wire frame flags.
pub const FRAME_FLAGS_NONE: u8 = 0;
/// Bomb-capped LZ4-compressed payload (`[uncompressed_len: u32 LE][lz4_block...]`).
pub const FRAME_FLAG_LZ4: u8 = 0x01;
/// Minimum payload byte threshold where adaptive LZ4 compression is attempted.
const ADAPTIVE_LZ4_MIN_BYTES: usize = 4096;

/// Wire operation codes carried in frame header byte 8.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opcode {
    Ping = 1,
    CreateTable = 2,
    ListTables = 3,
    Get = 4,
    Put = 5,
    Delete = 6,
    ScanRange = 7,
    Checkpoint = 8,
    Stats = 9,
    // DNKY v2 multi-database typed SQL & fleet telemetry opcodes
    SelectDb = 10,
    QuerySql = 11,
    PrepareSql = 12,
    ExecPrepared = 13,
    CloseStmt = 14,
    ListDatabases = 15,
    ServerStatus = 16,
    // DNKY v2 Phase 3 fast-path scalar, columnar dictionary morsel, & FPM RSHUTDOWN reset opcodes
    QueryScalar = 17,
    ExecMorsel = 18,
    ResetSession = 19,
    // DNKY v2 Wave B database lifecycle & live session administration opcodes
    CreateDb = 20,
    DropDb = 21,
    CloneDb = 22,
    ListSessions = 23,
    KillSession = 24,
    // DNKY v2 Phase 2 multi-user Argon2id authentication & RBAC administration opcodes
    Authenticate = 25,
    ListUsers = 26,
    CreateUser = 27,
    DropUser = 28,
    SetPassword = 29,
    UpdateUserGrants = 30,
    Ok = 128,
    Err = 129,
}

impl Opcode {
    /// Parses a raw wire opcode byte.
    pub fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Ping),
            2 => Some(Self::CreateTable),
            3 => Some(Self::ListTables),
            4 => Some(Self::Get),
            5 => Some(Self::Put),
            6 => Some(Self::Delete),
            7 => Some(Self::ScanRange),
            8 => Some(Self::Checkpoint),
            9 => Some(Self::Stats),
            10 => Some(Self::SelectDb),
            11 => Some(Self::QuerySql),
            12 => Some(Self::PrepareSql),
            13 => Some(Self::ExecPrepared),
            14 => Some(Self::CloseStmt),
            15 => Some(Self::ListDatabases),
            16 => Some(Self::ServerStatus),
            17 => Some(Self::QueryScalar),
            18 => Some(Self::ExecMorsel),
            19 => Some(Self::ResetSession),
            20 => Some(Self::CreateDb),
            21 => Some(Self::DropDb),
            22 => Some(Self::CloneDb),
            23 => Some(Self::ListSessions),
            24 => Some(Self::KillSession),
            25 => Some(Self::Authenticate),
            26 => Some(Self::ListUsers),
            27 => Some(Self::CreateUser),
            28 => Some(Self::DropUser),
            29 => Some(Self::SetPassword),
            30 => Some(Self::UpdateUserGrants),
            128 => Some(Self::Ok),
            129 => Some(Self::Err),
            _ => None,
        }
    }
}

/// Role assigned to a multi-user `dinkydb-server` account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UserRole {
    /// Full server, user, session, and database administration plus read/write access.
    Admin,
    /// Read and write SQL/KV access on granted databases; can rotate own password.
    ReadWrite,
    /// Read-only SQL/KV access on granted databases; can rotate own password.
    ReadOnly,
}

impl UserRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::ReadWrite => "readwrite",
            Self::ReadOnly => "readonly",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "admin" | "superuser" | "all" => Some(Self::Admin),
            "readwrite" | "read_write" | "rw" | "write" => Some(Self::ReadWrite),
            "readonly" | "read_only" | "ro" | "read" | "select" => Some(Self::ReadOnly),
            _ => None,
        }
    }

    pub fn to_wire_u8(self) -> u8 {
        match self {
            Self::Admin => 0,
            Self::ReadWrite => 1,
            Self::ReadOnly => 2,
        }
    }

    pub fn from_wire_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Admin),
            1 => Some(Self::ReadWrite),
            2 => Some(Self::ReadOnly),
            _ => None,
        }
    }

    #[inline]
    pub fn is_admin(self) -> bool {
        matches!(self, Self::Admin)
    }

    #[inline]
    pub fn can_write(self) -> bool {
        matches!(self, Self::Admin | Self::ReadWrite)
    }
}

impl fmt::Display for UserRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Public user metadata returned by [`Request::ListUsers`] (password hashes are never exposed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserInfo {
    pub username: String,
    pub role: UserRole,
    pub databases: Vec<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Authenticated session identity returned by [`Request::Authenticate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSessionInfo {
    pub username: String,
    pub role: UserRole,
    pub databases: Vec<String>,
}

/// Live client session summary returned by [`Request::ListSessions`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub conn_id: u32,
    pub protocol: String,
    pub database: String,
    pub state: String,
    pub elapsed_ms: u64,
    pub current_query: String,
}

/// Snapshot of single-database storage and WAL counters returned by [`Request::Stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ServerStats {
    pub epoch: u64,
    pub table_count: u64,
    pub wal_frames_written: u64,
    pub wal_sync_calls: u64,
    pub wal_group_batches: u64,
    pub wal_bytes_written: u64,
    pub pool_hits: u64,
    pub pool_misses: u64,
    pub pool_evictions: u64,
    pub pool_flushes: u64,
    pub pool_cached_pages: u64,
    pub pool_capacity_pages: u64,
}

impl ServerStats {
    const ENCODED_LEN: usize = 12 * 8;

    fn encode_into(&self, out: &mut Vec<u8>) {
        for field in [
            self.epoch,
            self.table_count,
            self.wal_frames_written,
            self.wal_sync_calls,
            self.wal_group_batches,
            self.wal_bytes_written,
            self.pool_hits,
            self.pool_misses,
            self.pool_evictions,
            self.pool_flushes,
            self.pool_cached_pages,
            self.pool_capacity_pages,
        ] {
            out.extend_from_slice(&field.to_le_bytes());
        }
    }

    fn decode(bytes: &[u8]) -> Result<Self, ClientError> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(ClientError::MalformedPayload(
                "invalid stats payload length",
            ));
        }
        let read_u64 = |idx: usize| -> u64 {
            let start = idx * 8;
            u64::from_le_bytes(bytes[start..start + 8].try_into().expect("8-byte slice"))
        };
        Ok(Self {
            epoch: read_u64(0),
            table_count: read_u64(1),
            wal_frames_written: read_u64(2),
            wal_sync_calls: read_u64(3),
            wal_group_batches: read_u64(4),
            wal_bytes_written: read_u64(5),
            pool_hits: read_u64(6),
            pool_misses: read_u64(7),
            pool_evictions: read_u64(8),
            pool_flushes: read_u64(9),
            pool_cached_pages: read_u64(10),
            pool_capacity_pages: read_u64(11),
        })
    }
}

/// Per-database metadata returned by [`Request::ListDatabases`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseInfo {
    pub name: String,
    pub is_open: bool,
    pub file_bytes: u64,
    pub wal_bytes: u64,
    pub table_count: u64,
    pub epoch: u64,
}

/// Server-wide health, cache budget, TLS/auth posture, and query telemetry returned by
/// [`Request::ServerStatus`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetServerStatus {
    pub version: String,
    pub uptime_secs: u64,
    pub buffer_pool_mib: u64,
    pub cached_pages: u64,
    pub capacity_pages: u64,
    pub swizzled_nodes: u64,
    pub max_swizzled_nodes: u64,
    pub active_connections: u64,
    pub max_connections: u64,
    pub total_connections: u64,
    pub rejected_connections: u64,
    pub total_queries: u64,
    pub checkpoints_run: u64,
    pub open_databases: u64,
    pub tls_enabled: bool,
    pub tls_cert_sha256: Option<String>,
    pub auth_enabled: bool,
}

/// Typed SQL execution outcome returned by [`Request::QuerySql`] and [`Request::ExecPrepared`].
#[derive(Debug, Clone, PartialEq)]
pub enum SqlResponse {
    Affected {
        affected_rows: u64,
        last_auto_id: u64,
    },
    Rows {
        columns: Vec<String>,
        rows: Vec<Vec<Value>>,
    },
}

/// Per-column wire encoding lane inside a [`ColumnarMorsel`].
#[derive(Debug, Clone, PartialEq)]
pub enum MorselColumn {
    /// Entire column is `NULL` across all `row_count` rows (`0` cell bytes).
    AllNull,
    /// Contiguous little-endian `i64` lane with optional `ceil(row_count / 8)` validity bitmap.
    Int64 {
        valid_bitmap: Option<Vec<u8>>,
        values: Vec<i64>,
    },
    /// Contiguous little-endian `f64` lane with optional `ceil(row_count / 8)` validity bitmap.
    Float64 {
        valid_bitmap: Option<Vec<u8>>,
        values: Vec<f64>,
    },
    /// Bitpacked boolean lane (`ceil(non_null / 8)` bytes) with optional validity bitmap.
    Bool {
        valid_bitmap: Option<Vec<u8>>,
        bits: Vec<u8>,
    },
    /// Dictionary-deduplicated UTF-8 string lane (`<= 256` unique values).
    DictText {
        valid_bitmap: Option<Vec<u8>>,
        dict: Vec<String>,
        codes: Vec<u8>,
    },
    /// Fallback heterogeneous / high-cardinality `Value` lane (`row_count` items).
    Cells(Vec<Value>),
}

/// Column-oriented resultset payload enabling shape-cloned `HashTable` materialization
/// and dictionary string deduplication across multi-row queries.
#[derive(Debug, Clone, PartialEq)]
pub struct ColumnarMorsel {
    pub columns: Vec<String>,
    pub row_count: u32,
    pub lanes: Vec<MorselColumn>,
}

const LANE_ALL_NULL: u8 = 0;
const LANE_INT64: u8 = 1;
const LANE_FLOAT64: u8 = 2;
const LANE_BOOL: u8 = 3;
const LANE_DICT_TEXT: u8 = 4;
const LANE_CELLS: u8 = 5;

impl ColumnarMorsel {
    /// Transposes row-major rows into compact typed columnar lanes, automatically
    /// dictionary-coding repeated `Text` / `Timestamp` columns (`<= 256` distinct entries).
    pub fn from_rows(columns: Vec<String>, rows: Vec<Vec<Value>>) -> Self {
        let row_count = rows.len();
        let col_count = columns.len();
        let mut lanes = Vec::with_capacity(col_count);

        for ci in 0..col_count {
            lanes.push(encode_morsel_column(&rows, ci, row_count));
        }

        Self {
            columns,
            row_count: u32::try_from(row_count).unwrap_or(u32::MAX),
            lanes,
        }
    }

    /// Reconstructs row-major `Vec<Vec<Value>>` from columnar lanes.
    pub fn to_rows(&self) -> Result<Vec<Vec<Value>>, ClientError> {
        let n = self.row_count as usize;
        let c = self.columns.len();
        if self.lanes.len() != c {
            return Err(ClientError::MalformedPayload("morsel lane count mismatch"));
        }
        let mut rows = vec![vec![Value::Null; c]; n];
        for (ci, lane) in self.lanes.iter().enumerate() {
            match lane {
                MorselColumn::AllNull => {}
                MorselColumn::Int64 {
                    valid_bitmap,
                    values,
                } => {
                    let mut vi = 0usize;
                    for (ri, row) in rows.iter_mut().enumerate() {
                        if bitmap_is_valid(valid_bitmap.as_deref(), ri) {
                            let v = *values.get(vi).ok_or(ClientError::MalformedPayload(
                                "truncated int64 morsel lane",
                            ))?;
                            row[ci] = Value::Int(v);
                            vi += 1;
                        }
                    }
                }
                MorselColumn::Float64 {
                    valid_bitmap,
                    values,
                } => {
                    let mut vi = 0usize;
                    for (ri, row) in rows.iter_mut().enumerate() {
                        if bitmap_is_valid(valid_bitmap.as_deref(), ri) {
                            let v = *values.get(vi).ok_or(ClientError::MalformedPayload(
                                "truncated float64 morsel lane",
                            ))?;
                            row[ci] = Value::Float(v);
                            vi += 1;
                        }
                    }
                }
                MorselColumn::Bool { valid_bitmap, bits } => {
                    let mut vi = 0usize;
                    for (ri, row) in rows.iter_mut().enumerate() {
                        if bitmap_is_valid(valid_bitmap.as_deref(), ri) {
                            let byte = *bits.get(vi / 8).ok_or(ClientError::MalformedPayload(
                                "truncated bool morsel lane",
                            ))?;
                            let b = ((byte >> (vi % 8)) & 1) != 0;
                            row[ci] = Value::Bool(b);
                            vi += 1;
                        }
                    }
                }
                MorselColumn::DictText {
                    valid_bitmap,
                    dict,
                    codes,
                } => {
                    let mut vi = 0usize;
                    for (ri, row) in rows.iter_mut().enumerate() {
                        if bitmap_is_valid(valid_bitmap.as_deref(), ri) {
                            let code = *codes
                                .get(vi)
                                .ok_or(ClientError::MalformedPayload("truncated dict code lane"))?
                                as usize;
                            let s = dict
                                .get(code)
                                .ok_or(ClientError::MalformedPayload("out-of-bounds dict code"))?;
                            row[ci] = Value::Text(s.clone());
                            vi += 1;
                        }
                    }
                }
                MorselColumn::Cells(cells) => {
                    if cells.len() != n {
                        return Err(ClientError::MalformedPayload(
                            "cells morsel lane row mismatch",
                        ));
                    }
                    for (ri, val) in cells.iter().enumerate() {
                        rows[ri][ci] = val.clone();
                    }
                }
            }
        }
        Ok(rows)
    }
}

#[inline]
fn bitmap_is_valid(bm: Option<&[u8]>, row_idx: usize) -> bool {
    match bm {
        None => true,
        Some(bytes) => bytes
            .get(row_idx / 8)
            .map(|b| ((b >> (row_idx % 8)) & 1) != 0)
            .unwrap_or(false),
    }
}

fn encode_morsel_column(rows: &[Vec<Value>], ci: usize, row_count: usize) -> MorselColumn {
    if row_count == 0 {
        return MorselColumn::AllNull;
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Kind {
        Unknown,
        Int,
        Float,
        Bool,
        TextLike,
        Mixed,
    }
    let mut kind = Kind::Unknown;
    let mut non_null = 0usize;

    for row in rows {
        let v = row.get(ci).unwrap_or(&Value::Null);
        match v {
            Value::Null => {}
            Value::Int(_) => {
                non_null += 1;
                kind = match kind {
                    Kind::Unknown | Kind::Int => Kind::Int,
                    _ => Kind::Mixed,
                };
            }
            Value::Float(_) => {
                non_null += 1;
                kind = match kind {
                    Kind::Unknown | Kind::Float => Kind::Float,
                    _ => Kind::Mixed,
                };
            }
            Value::Bool(_) => {
                non_null += 1;
                kind = match kind {
                    Kind::Unknown | Kind::Bool => Kind::Bool,
                    _ => Kind::Mixed,
                };
            }
            Value::Text(_) | Value::Timestamp(_) => {
                non_null += 1;
                kind = match kind {
                    Kind::Unknown | Kind::TextLike => Kind::TextLike,
                    _ => Kind::Mixed,
                };
            }
            _ => {
                non_null += 1;
                kind = Kind::Mixed;
            }
        }
        if kind == Kind::Mixed {
            break;
        }
    }

    if non_null == 0 {
        return MorselColumn::AllNull;
    }

    let has_nulls = non_null < row_count;
    let build_bitmap = || -> Option<Vec<u8>> {
        if !has_nulls {
            return None;
        }
        let mut bm = vec![0u8; row_count.div_ceil(8)];
        for (ri, row) in rows.iter().enumerate() {
            if !matches!(row.get(ci), None | Some(Value::Null)) {
                bm[ri / 8] |= 1u8 << (ri % 8);
            }
        }
        Some(bm)
    };

    match kind {
        Kind::Int => {
            let mut values = Vec::with_capacity(non_null);
            for row in rows {
                if let Some(Value::Int(i)) = row.get(ci) {
                    values.push(*i);
                }
            }
            MorselColumn::Int64 {
                valid_bitmap: build_bitmap(),
                values,
            }
        }
        Kind::Float => {
            let mut values = Vec::with_capacity(non_null);
            for row in rows {
                if let Some(Value::Float(f)) = row.get(ci) {
                    values.push(*f);
                }
            }
            MorselColumn::Float64 {
                valid_bitmap: build_bitmap(),
                values,
            }
        }
        Kind::Bool => {
            let mut bits = vec![0u8; non_null.div_ceil(8)];
            let mut vi = 0usize;
            for row in rows {
                if let Some(Value::Bool(b)) = row.get(ci) {
                    if *b {
                        bits[vi / 8] |= 1u8 << (vi % 8);
                    }
                    vi += 1;
                }
            }
            MorselColumn::Bool {
                valid_bitmap: build_bitmap(),
                bits,
            }
        }
        Kind::TextLike if non_null >= 4 => {
            let mut dict: Vec<String> = Vec::new();
            let mut lookup: HashMap<String, u8> = HashMap::new();
            let mut codes: Vec<u8> = Vec::with_capacity(non_null);
            let mut overflow = false;

            for row in rows {
                let s_opt = match row.get(ci) {
                    Some(Value::Text(s)) => Some(s.clone()),
                    Some(Value::Timestamp(ts)) => Some(format_unix_utc(*ts, true)),
                    _ => None,
                };
                if let Some(s) = s_opt {
                    if let Some(&code) = lookup.get(&s) {
                        codes.push(code);
                    } else if dict.len() < 256 {
                        let code = dict.len() as u8;
                        dict.push(s.clone());
                        lookup.insert(s, code);
                        codes.push(code);
                    } else {
                        overflow = true;
                        break;
                    }
                }
            }

            if !overflow && (dict.len() * 2 <= non_null || dict.len() + 4 <= non_null) {
                return MorselColumn::DictText {
                    valid_bitmap: build_bitmap(),
                    dict,
                    codes,
                };
            }
            let cells = rows
                .iter()
                .map(|r| r.get(ci).cloned().unwrap_or(Value::Null))
                .collect();
            MorselColumn::Cells(cells)
        }
        _ => {
            let cells = rows
                .iter()
                .map(|r| r.get(ci).cloned().unwrap_or(Value::Null))
                .collect();
            MorselColumn::Cells(cells)
        }
    }
}

/// Client-to-server RPC request payload.
#[derive(Debug, Clone, PartialEq)]
pub enum Request {
    Ping,
    CreateTable {
        name: String,
    },
    ListTables,
    Get {
        table: String,
        key: Vec<u8>,
    },
    Put {
        table: String,
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Delete {
        table: String,
        key: Vec<u8>,
    },
    ScanRange {
        table: String,
        lo: Vec<u8>,
        hi: Vec<u8>,
    },
    Checkpoint,
    Stats,
    SelectDb {
        db_name: String,
        auth_token: Option<String>,
    },
    QuerySql {
        sql: String,
        params: Vec<Value>,
    },
    PrepareSql {
        sql: String,
    },
    ExecPrepared {
        stmt_id: u32,
        params: Vec<Value>,
    },
    CloseStmt {
        stmt_id: u32,
    },
    ListDatabases,
    ServerStatus,
    QueryScalar {
        stmt_id: u32,
        params: Vec<Value>,
    },
    ExecMorsel {
        stmt_id: u32,
        params: Vec<Value>,
    },
    ResetSession,
    CreateDb {
        name: String,
        if_not_exists: bool,
    },
    DropDb {
        name: String,
        if_exists: bool,
    },
    CloneDb {
        src: String,
        dst: String,
    },
    ListSessions,
    KillSession {
        conn_id: u32,
    },
    Authenticate {
        username: String,
        password: String,
        db_name: Option<String>,
    },
    ListUsers,
    CreateUser {
        username: String,
        password: String,
        role: UserRole,
        databases: Vec<String>,
    },
    DropUser {
        username: String,
        if_exists: bool,
    },
    SetPassword {
        username: Option<String>,
        new_password: String,
    },
    UpdateUserGrants {
        username: String,
        role: Option<UserRole>,
        databases: Vec<String>,
    },
}

/// Owned key-value row returned from range scans.
pub type KvPair = (Vec<u8>, Vec<u8>);

/// Server-to-client RPC response payload.
#[derive(Debug, Clone, PartialEq)]
pub enum Response {
    Ok,
    Pong,
    Tables(Vec<String>),
    Value(Option<Vec<u8>>),
    Rows(Vec<KvPair>),
    Checkpointed(usize),
    Stats(ServerStats),
    Prepared { stmt_id: u32, num_params: u16 },
    SqlResult(SqlResponse),
    Databases(Vec<DatabaseInfo>),
    ServerStatus(FleetServerStatus),
    SqlScalar(Option<Value>),
    SqlMorsel(ColumnarMorsel),
    Cloned { tables: u64, entries: u64 },
    Sessions(Vec<SessionInfo>),
    Killed(bool),
    AuthOk(AuthSessionInfo),
    Users(Vec<UserInfo>),
    Err(String),
}

// Response body sub-tags carried inside `Opcode::Ok` payloads.
const RESP_OK: u8 = 0;
const RESP_PONG: u8 = 1;
const RESP_TABLES: u8 = 2;
const RESP_VALUE: u8 = 3;
const RESP_ROWS: u8 = 4;
const RESP_CHECKPOINTED: u8 = 5;
const RESP_STATS: u8 = 6;
const RESP_PREPARED: u8 = 7;
const RESP_SQL_AFFECTED: u8 = 8;
const RESP_SQL_ROWS: u8 = 9;
const RESP_DATABASES: u8 = 10;
const RESP_SERVER_STATUS: u8 = 11;
const RESP_SQL_SCALAR: u8 = 12;
const RESP_SQL_MORSEL: u8 = 13;
const RESP_CLONED: u8 = 14;
const RESP_SESSIONS: u8 = 15;
const RESP_KILLED: u8 = 16;
const RESP_AUTH_OK: u8 = 17;
const RESP_USERS: u8 = 18;

/// Computes the truncated 16-byte BLAKE3 integrity tag for a frame payload.
#[inline]
pub fn frame_blake3_tag(payload: &[u8]) -> [u8; 16] {
    let full = blake3_bytes(payload);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&full[..16]);
    tag
}

/// Writes one BLAKE3-tagged binary frame to `writer`.
pub fn write_frame<W: Write>(
    writer: &mut W,
    op: Opcode,
    flags: u8,
    payload: &[u8],
) -> Result<(), ClientError> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(ClientError::FrameTooLarge {
            len: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }

    let tag = frame_blake3_tag(payload);
    let mut header = [0u8; FRAME_HEADER_LEN];
    header[0..4].copy_from_slice(FRAME_MAGIC);
    header[4..8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    header[8] = op as u8;
    header[9] = flags;
    header[10..12].copy_from_slice(&0u16.to_le_bytes());
    header[12..28].copy_from_slice(&tag);

    writer.write_all(&header)?;
    if !payload.is_empty() {
        writer.write_all(payload)?;
    }
    writer.flush()?;
    Ok(())
}

/// Writes one BLAKE3-tagged binary frame to `writer`, optionally LZ4-compressing payloads
/// `>= 4 KiB` when `allow_lz4` is set and compression saves at least 12.5% wire bytes.
pub fn write_frame_adaptive<W: Write>(
    writer: &mut W,
    op: Opcode,
    payload: &[u8],
    allow_lz4: bool,
) -> Result<(), ClientError> {
    if allow_lz4 && payload.len() >= ADAPTIVE_LZ4_MIN_BYTES && payload.len() <= MAX_FRAME_BYTES {
        let framed = dinkydb_codec::lz4::compress_block(payload);
        if framed.len() < payload.len() - (payload.len() / 8) {
            return write_frame(writer, op, FRAME_FLAG_LZ4, &framed);
        }
    }
    write_frame(writer, op, FRAME_FLAGS_NONE, payload)
}

/// Reads and authenticates one binary frame from `reader` into reusable `buf` (zero per-RPC
/// heap allocation once warmed up; shrinks retained capacity above 256 KiB after burst frames).
pub fn read_frame_into<R: Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<(Opcode, u8), ClientError> {
    // 1. Read and validate fixed header before sizing payload memory.
    let mut header = [0u8; FRAME_HEADER_LEN];
    reader.read_exact(&mut header)?;

    if &header[0..4] != FRAME_MAGIC {
        return Err(ClientError::BadMagic);
    }
    let payload_len = u32::from_le_bytes(header[4..8].try_into().expect("4-byte len")) as usize;
    if payload_len > MAX_FRAME_BYTES {
        return Err(ClientError::FrameTooLarge {
            len: payload_len,
            max: MAX_FRAME_BYTES,
        });
    }
    let op = Opcode::from_u8(header[8]).ok_or(ClientError::InvalidOpcode(header[8]))?;
    let flags = header[9];
    let stored_tag: [u8; 16] = header[12..28].try_into().expect("16-byte tag");

    // 2. Read payload bytes directly into reusable scratch buffer.
    if buf.capacity() > 256 * 1024 && payload_len <= 64 * 1024 {
        *buf = Vec::with_capacity(payload_len.max(4096));
    }
    buf.resize(payload_len, 0);
    if payload_len > 0 {
        reader.read_exact(buf)?;
    }

    // 3. Authenticate payload integrity in constant time BEFORE any decompression.
    let expected_tag = frame_blake3_tag(buf);
    if !ct_eq_fixed(&stored_tag, &expected_tag) {
        return Err(ClientError::ChecksumMismatch);
    }

    // 4. Bomb-capped LZ4 decompression via dinkydb_codec::lz4 when FRAME_FLAG_LZ4 is set.
    if (flags & FRAME_FLAG_LZ4) != 0 {
        let decompressed = dinkydb_codec::lz4::decompress_block(buf, MAX_FRAME_BYTES).map_err(
            |err| match err {
                dinkydb_codec::lz4::Lz4Error::TruncatedHeader => {
                    ClientError::MalformedPayload("truncated lz4 frame header")
                }
                dinkydb_codec::lz4::Lz4Error::BombExceeded { declared, max } => {
                    ClientError::FrameTooLarge { len: declared, max }
                }
                dinkydb_codec::lz4::Lz4Error::DecodeFailed(_) => {
                    ClientError::MalformedPayload("lz4 decompression failed")
                }
            },
        )?;
        *buf = decompressed;
    }

    Ok((op, flags))
}

/// Reads and authenticates one binary frame from `reader`.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<(Opcode, u8, Vec<u8>), ClientError> {
    let mut payload = Vec::new();
    let (op, flags) = read_frame_into(reader, &mut payload)?;
    Ok((op, flags, payload))
}

impl Request {
    /// Serializes a request into its wire opcode and payload bytes.
    pub fn encode(&self) -> Result<(Opcode, Vec<u8>), ClientError> {
        let mut buf = Vec::new();
        let op = match self {
            Self::Ping => Opcode::Ping,
            Self::CreateTable { name } => {
                put_str(&mut buf, name)?;
                Opcode::CreateTable
            }
            Self::ListTables => Opcode::ListTables,
            Self::Get { table, key } => {
                put_str(&mut buf, table)?;
                put_bytes(&mut buf, key)?;
                Opcode::Get
            }
            Self::Put { table, key, value } => {
                put_str(&mut buf, table)?;
                put_bytes(&mut buf, key)?;
                put_bytes(&mut buf, value)?;
                Opcode::Put
            }
            Self::Delete { table, key } => {
                put_str(&mut buf, table)?;
                put_bytes(&mut buf, key)?;
                Opcode::Delete
            }
            Self::ScanRange { table, lo, hi } => {
                put_str(&mut buf, table)?;
                put_bytes(&mut buf, lo)?;
                put_bytes(&mut buf, hi)?;
                Opcode::ScanRange
            }
            Self::Checkpoint => Opcode::Checkpoint,
            Self::Stats => Opcode::Stats,
            Self::SelectDb {
                db_name,
                auth_token,
            } => {
                put_str(&mut buf, db_name)?;
                match auth_token {
                    Some(tok) => {
                        buf.push(1);
                        put_str(&mut buf, tok)?;
                    }
                    None => buf.push(0),
                }
                Opcode::SelectDb
            }
            Self::QuerySql { sql, params } => {
                put_str(&mut buf, sql)?;
                put_bytes(&mut buf, &encode_row(params))?;
                Opcode::QuerySql
            }
            Self::PrepareSql { sql } => {
                put_str(&mut buf, sql)?;
                Opcode::PrepareSql
            }
            Self::ExecPrepared { stmt_id, params } => {
                buf.extend_from_slice(&stmt_id.to_le_bytes());
                put_bytes(&mut buf, &encode_row(params))?;
                Opcode::ExecPrepared
            }
            Self::CloseStmt { stmt_id } => {
                buf.extend_from_slice(&stmt_id.to_le_bytes());
                Opcode::CloseStmt
            }
            Self::ListDatabases => Opcode::ListDatabases,
            Self::ServerStatus => Opcode::ServerStatus,
            Self::QueryScalar { stmt_id, params } => {
                buf.extend_from_slice(&stmt_id.to_le_bytes());
                put_bytes(&mut buf, &encode_row(params))?;
                Opcode::QueryScalar
            }
            Self::ExecMorsel { stmt_id, params } => {
                buf.extend_from_slice(&stmt_id.to_le_bytes());
                put_bytes(&mut buf, &encode_row(params))?;
                Opcode::ExecMorsel
            }
            Self::ResetSession => Opcode::ResetSession,
            Self::CreateDb {
                name,
                if_not_exists,
            } => {
                put_str(&mut buf, name)?;
                buf.push(u8::from(*if_not_exists));
                Opcode::CreateDb
            }
            Self::DropDb { name, if_exists } => {
                put_str(&mut buf, name)?;
                buf.push(u8::from(*if_exists));
                Opcode::DropDb
            }
            Self::CloneDb { src, dst } => {
                put_str(&mut buf, src)?;
                put_str(&mut buf, dst)?;
                Opcode::CloneDb
            }
            Self::ListSessions => Opcode::ListSessions,
            Self::KillSession { conn_id } => {
                buf.extend_from_slice(&conn_id.to_le_bytes());
                Opcode::KillSession
            }
            Self::Authenticate {
                username,
                password,
                db_name,
            } => {
                put_str(&mut buf, username)?;
                put_str(&mut buf, password)?;
                match db_name {
                    Some(db) => {
                        buf.push(1);
                        put_str(&mut buf, db)?;
                    }
                    None => buf.push(0),
                }
                Opcode::Authenticate
            }
            Self::ListUsers => Opcode::ListUsers,
            Self::CreateUser {
                username,
                password,
                role,
                databases,
            } => {
                put_str(&mut buf, username)?;
                put_str(&mut buf, password)?;
                buf.push(role.to_wire_u8());
                put_len(&mut buf, databases.len())?;
                for db in databases {
                    put_str(&mut buf, db)?;
                }
                Opcode::CreateUser
            }
            Self::DropUser {
                username,
                if_exists,
            } => {
                put_str(&mut buf, username)?;
                buf.push(u8::from(*if_exists));
                Opcode::DropUser
            }
            Self::SetPassword {
                username,
                new_password,
            } => {
                match username {
                    Some(u) => {
                        buf.push(1);
                        put_str(&mut buf, u)?;
                    }
                    None => buf.push(0),
                }
                put_str(&mut buf, new_password)?;
                Opcode::SetPassword
            }
            Self::UpdateUserGrants {
                username,
                role,
                databases,
            } => {
                put_str(&mut buf, username)?;
                match role {
                    Some(r) => {
                        buf.push(1);
                        buf.push(r.to_wire_u8());
                    }
                    None => buf.push(0),
                }
                put_len(&mut buf, databases.len())?;
                for db in databases {
                    put_str(&mut buf, db)?;
                }
                Opcode::UpdateUserGrants
            }
        };
        if buf.len() > MAX_FRAME_BYTES {
            return Err(ClientError::FrameTooLarge {
                len: buf.len(),
                max: MAX_FRAME_BYTES,
            });
        }
        Ok((op, buf))
    }

    /// Decodes a request from its wire opcode and authenticated payload bytes.
    pub fn decode(op: Opcode, payload: &[u8]) -> Result<Self, ClientError> {
        let mut cursor = Cursor::new(payload);
        let req = match op {
            Opcode::Ping => Self::Ping,
            Opcode::CreateTable => Self::CreateTable {
                name: cursor.take_str()?,
            },
            Opcode::ListTables => Self::ListTables,
            Opcode::Get => Self::Get {
                table: cursor.take_str()?,
                key: cursor.take_bytes()?,
            },
            Opcode::Put => Self::Put {
                table: cursor.take_str()?,
                key: cursor.take_bytes()?,
                value: cursor.take_bytes()?,
            },
            Opcode::Delete => Self::Delete {
                table: cursor.take_str()?,
                key: cursor.take_bytes()?,
            },
            Opcode::ScanRange => Self::ScanRange {
                table: cursor.take_str()?,
                lo: cursor.take_bytes()?,
                hi: cursor.take_bytes()?,
            },
            Opcode::Checkpoint => Self::Checkpoint,
            Opcode::Stats => Self::Stats,
            Opcode::SelectDb => {
                let db_name = cursor.take_str()?;
                let auth_token = match cursor.take_u8()? {
                    0 => None,
                    1 => Some(cursor.take_str()?),
                    _ => return Err(ClientError::MalformedPayload("invalid auth option tag")),
                };
                Self::SelectDb {
                    db_name,
                    auth_token,
                }
            }
            Opcode::QuerySql => {
                let sql = cursor.take_str()?;
                let raw_params = cursor.take_bytes()?;
                let params = decode_row(&raw_params)?;
                Self::QuerySql { sql, params }
            }
            Opcode::PrepareSql => Self::PrepareSql {
                sql: cursor.take_str()?,
            },
            Opcode::ExecPrepared => {
                let stmt_id = cursor.take_u32()?;
                let raw_params = cursor.take_bytes()?;
                let params = decode_row(&raw_params)?;
                Self::ExecPrepared { stmt_id, params }
            }
            Opcode::CloseStmt => Self::CloseStmt {
                stmt_id: cursor.take_u32()?,
            },
            Opcode::ListDatabases => Self::ListDatabases,
            Opcode::ServerStatus => Self::ServerStatus,
            Opcode::QueryScalar => {
                let stmt_id = cursor.take_u32()?;
                let raw_params = cursor.take_bytes()?;
                let params = decode_row(&raw_params)?;
                Self::QueryScalar { stmt_id, params }
            }
            Opcode::ExecMorsel => {
                let stmt_id = cursor.take_u32()?;
                let raw_params = cursor.take_bytes()?;
                let params = decode_row(&raw_params)?;
                Self::ExecMorsel { stmt_id, params }
            }
            Opcode::ResetSession => Self::ResetSession,
            Opcode::CreateDb => Self::CreateDb {
                name: cursor.take_str()?,
                if_not_exists: cursor.take_u8()? != 0,
            },
            Opcode::DropDb => Self::DropDb {
                name: cursor.take_str()?,
                if_exists: cursor.take_u8()? != 0,
            },
            Opcode::CloneDb => Self::CloneDb {
                src: cursor.take_str()?,
                dst: cursor.take_str()?,
            },
            Opcode::ListSessions => Self::ListSessions,
            Opcode::KillSession => Self::KillSession {
                conn_id: cursor.take_u32()?,
            },
            Opcode::Authenticate => {
                let username = cursor.take_str()?;
                let password = cursor.take_str()?;
                let db_name = match cursor.take_u8()? {
                    0 => None,
                    1 => Some(cursor.take_str()?),
                    _ => return Err(ClientError::MalformedPayload("invalid db option tag")),
                };
                Self::Authenticate {
                    username,
                    password,
                    db_name,
                }
            }
            Opcode::ListUsers => Self::ListUsers,
            Opcode::CreateUser => {
                let username = cursor.take_str()?;
                let password = cursor.take_str()?;
                let role = UserRole::from_wire_u8(cursor.take_u8()?)
                    .ok_or(ClientError::MalformedPayload("invalid user role tag"))?;
                let count = cursor.take_len()?;
                let mut databases = Vec::with_capacity(count.min(cursor.remaining() / 4));
                for _ in 0..count {
                    databases.push(cursor.take_str()?);
                }
                Self::CreateUser {
                    username,
                    password,
                    role,
                    databases,
                }
            }
            Opcode::DropUser => Self::DropUser {
                username: cursor.take_str()?,
                if_exists: cursor.take_u8()? != 0,
            },
            Opcode::SetPassword => {
                let username = match cursor.take_u8()? {
                    0 => None,
                    1 => Some(cursor.take_str()?),
                    _ => return Err(ClientError::MalformedPayload("invalid user option tag")),
                };
                let new_password = cursor.take_str()?;
                Self::SetPassword {
                    username,
                    new_password,
                }
            }
            Opcode::UpdateUserGrants => {
                let username = cursor.take_str()?;
                let role = match cursor.take_u8()? {
                    0 => None,
                    1 => Some(
                        UserRole::from_wire_u8(cursor.take_u8()?)
                            .ok_or(ClientError::MalformedPayload("invalid user role tag"))?,
                    ),
                    _ => return Err(ClientError::MalformedPayload("invalid role option tag")),
                };
                let count = cursor.take_len()?;
                let mut databases = Vec::with_capacity(count.min(cursor.remaining() / 4));
                for _ in 0..count {
                    databases.push(cursor.take_str()?);
                }
                Self::UpdateUserGrants {
                    username,
                    role,
                    databases,
                }
            }
            Opcode::Ok | Opcode::Err => {
                return Err(ClientError::InvalidOpcode(op as u8));
            }
        };
        cursor.finish()?;
        Ok(req)
    }
}

impl Response {
    /// Serializes a response into its wire opcode and payload bytes.
    pub fn encode(&self) -> Result<(Opcode, Vec<u8>), ClientError> {
        let mut buf = Vec::new();
        let op = match self {
            Self::Ok => {
                buf.push(RESP_OK);
                Opcode::Ok
            }
            Self::Pong => {
                buf.push(RESP_PONG);
                Opcode::Ok
            }
            Self::Tables(names) => {
                buf.push(RESP_TABLES);
                put_len(&mut buf, names.len())?;
                for name in names {
                    put_str(&mut buf, name)?;
                }
                Opcode::Ok
            }
            Self::Value(opt) => {
                buf.push(RESP_VALUE);
                match opt {
                    Some(v) => {
                        buf.push(1);
                        put_bytes(&mut buf, v)?;
                    }
                    None => buf.push(0),
                }
                Opcode::Ok
            }
            Self::Rows(rows) => {
                buf.push(RESP_ROWS);
                put_len(&mut buf, rows.len())?;
                for (k, v) in rows {
                    put_bytes(&mut buf, k)?;
                    put_bytes(&mut buf, v)?;
                }
                Opcode::Ok
            }
            Self::Checkpointed(pages) => {
                buf.push(RESP_CHECKPOINTED);
                buf.extend_from_slice(&(*pages as u64).to_le_bytes());
                Opcode::Ok
            }
            Self::Stats(stats) => {
                buf.push(RESP_STATS);
                stats.encode_into(&mut buf);
                Opcode::Ok
            }
            Self::Prepared {
                stmt_id,
                num_params,
            } => {
                buf.push(RESP_PREPARED);
                buf.extend_from_slice(&stmt_id.to_le_bytes());
                buf.extend_from_slice(&num_params.to_le_bytes());
                Opcode::Ok
            }
            Self::SqlResult(SqlResponse::Affected {
                affected_rows,
                last_auto_id,
            }) => {
                buf.push(RESP_SQL_AFFECTED);
                buf.extend_from_slice(&affected_rows.to_le_bytes());
                buf.extend_from_slice(&last_auto_id.to_le_bytes());
                Opcode::Ok
            }
            Self::SqlResult(SqlResponse::Rows { columns, rows }) => {
                buf.push(RESP_SQL_ROWS);
                put_len(&mut buf, columns.len())?;
                for col in columns {
                    put_str(&mut buf, col)?;
                }
                put_len(&mut buf, rows.len())?;
                for row in rows {
                    put_bytes(&mut buf, &encode_row(row))?;
                }
                Opcode::Ok
            }
            Self::Databases(dbs) => {
                buf.push(RESP_DATABASES);
                put_len(&mut buf, dbs.len())?;
                for db in dbs {
                    put_str(&mut buf, &db.name)?;
                    buf.push(u8::from(db.is_open));
                    buf.extend_from_slice(&db.file_bytes.to_le_bytes());
                    buf.extend_from_slice(&db.wal_bytes.to_le_bytes());
                    buf.extend_from_slice(&db.table_count.to_le_bytes());
                    buf.extend_from_slice(&db.epoch.to_le_bytes());
                }
                Opcode::Ok
            }
            Self::ServerStatus(st) => {
                buf.push(RESP_SERVER_STATUS);
                put_str(&mut buf, &st.version)?;
                for val in [
                    st.uptime_secs,
                    st.buffer_pool_mib,
                    st.cached_pages,
                    st.capacity_pages,
                    st.swizzled_nodes,
                    st.max_swizzled_nodes,
                    st.active_connections,
                    st.max_connections,
                    st.total_connections,
                    st.rejected_connections,
                    st.total_queries,
                    st.checkpoints_run,
                    st.open_databases,
                ] {
                    buf.extend_from_slice(&val.to_le_bytes());
                }
                // Trailing Phase 2 TLS & auth metadata (decoded optionally for forward/backward compat).
                buf.push(u8::from(st.tls_enabled));
                match &st.tls_cert_sha256 {
                    Some(fp) => {
                        buf.push(1);
                        put_str(&mut buf, fp)?;
                    }
                    None => buf.push(0),
                }
                buf.push(u8::from(st.auth_enabled));
                Opcode::Ok
            }
            Self::SqlScalar(opt_val) => {
                buf.push(RESP_SQL_SCALAR);
                match opt_val {
                    None => buf.push(0),
                    Some(val) => {
                        buf.push(1);
                        put_bytes(&mut buf, &encode_row(std::slice::from_ref(val)))?;
                    }
                }
                Opcode::Ok
            }
            Self::SqlMorsel(morsel) => {
                buf.push(RESP_SQL_MORSEL);
                put_len(&mut buf, morsel.columns.len())?;
                for col in &morsel.columns {
                    put_str(&mut buf, col)?;
                }
                buf.extend_from_slice(&morsel.row_count.to_le_bytes());
                for lane in &morsel.lanes {
                    encode_morsel_lane(&mut buf, lane)?;
                }
                Opcode::Ok
            }
            Self::Cloned { tables, entries } => {
                buf.push(RESP_CLONED);
                buf.extend_from_slice(&tables.to_le_bytes());
                buf.extend_from_slice(&entries.to_le_bytes());
                Opcode::Ok
            }
            Self::Sessions(sessions) => {
                buf.push(RESP_SESSIONS);
                put_len(&mut buf, sessions.len())?;
                for s in sessions {
                    buf.extend_from_slice(&s.conn_id.to_le_bytes());
                    put_str(&mut buf, &s.protocol)?;
                    put_str(&mut buf, &s.database)?;
                    put_str(&mut buf, &s.state)?;
                    buf.extend_from_slice(&s.elapsed_ms.to_le_bytes());
                    put_str(&mut buf, &s.current_query)?;
                }
                Opcode::Ok
            }
            Self::Killed(killed) => {
                buf.push(RESP_KILLED);
                buf.push(u8::from(*killed));
                Opcode::Ok
            }
            Self::AuthOk(info) => {
                buf.push(RESP_AUTH_OK);
                put_str(&mut buf, &info.username)?;
                buf.push(info.role.to_wire_u8());
                put_len(&mut buf, info.databases.len())?;
                for db in &info.databases {
                    put_str(&mut buf, db)?;
                }
                Opcode::Ok
            }
            Self::Users(users) => {
                buf.push(RESP_USERS);
                put_len(&mut buf, users.len())?;
                for u in users {
                    put_str(&mut buf, &u.username)?;
                    buf.push(u.role.to_wire_u8());
                    put_len(&mut buf, u.databases.len())?;
                    for db in &u.databases {
                        put_str(&mut buf, db)?;
                    }
                    buf.extend_from_slice(&u.created_at.to_le_bytes());
                    buf.extend_from_slice(&u.updated_at.to_le_bytes());
                }
                Opcode::Ok
            }
            Self::Err(msg) => {
                put_str(&mut buf, msg)?;
                Opcode::Err
            }
        };
        if buf.len() > MAX_FRAME_BYTES {
            return Err(ClientError::FrameTooLarge {
                len: buf.len(),
                max: MAX_FRAME_BYTES,
            });
        }
        Ok((op, buf))
    }

    /// Decodes a response from its wire opcode and authenticated payload bytes.
    pub fn decode(op: Opcode, payload: &[u8]) -> Result<Self, ClientError> {
        let mut cursor = Cursor::new(payload);
        let resp = match op {
            Opcode::Err => Self::Err(cursor.take_str()?),
            Opcode::Ok => {
                let kind = cursor.take_u8()?;
                match kind {
                    RESP_OK => Self::Ok,
                    RESP_PONG => Self::Pong,
                    RESP_TABLES => {
                        let count = cursor.take_len()?;
                        let mut tables = Vec::with_capacity(count.min(cursor.remaining() / 4));
                        for _ in 0..count {
                            tables.push(cursor.take_str()?);
                        }
                        Self::Tables(tables)
                    }
                    RESP_VALUE => {
                        let present = cursor.take_u8()?;
                        match present {
                            0 => Self::Value(None),
                            1 => Self::Value(Some(cursor.take_bytes()?)),
                            _ => return Err(ClientError::MalformedPayload("invalid option tag")),
                        }
                    }
                    RESP_ROWS => {
                        let count = cursor.take_len()?;
                        let mut rows = Vec::with_capacity(count.min(cursor.remaining() / 8));
                        for _ in 0..count {
                            let key = cursor.take_bytes()?;
                            let val = cursor.take_bytes()?;
                            rows.push((key, val));
                        }
                        Self::Rows(rows)
                    }
                    RESP_CHECKPOINTED => {
                        let n = cursor.take_u64()?;
                        Self::Checkpointed(n as usize)
                    }
                    RESP_STATS => {
                        let raw = cursor.take_fixed(ServerStats::ENCODED_LEN)?;
                        Self::Stats(ServerStats::decode(raw)?)
                    }
                    RESP_PREPARED => {
                        let stmt_id = cursor.take_u32()?;
                        let num_params = cursor.take_u16()?;
                        Self::Prepared {
                            stmt_id,
                            num_params,
                        }
                    }
                    RESP_SQL_AFFECTED => {
                        let affected_rows = cursor.take_u64()?;
                        let last_auto_id = cursor.take_u64()?;
                        Self::SqlResult(SqlResponse::Affected {
                            affected_rows,
                            last_auto_id,
                        })
                    }
                    RESP_SQL_ROWS => {
                        let col_count = cursor.take_len()?;
                        let mut columns = Vec::with_capacity(col_count.min(cursor.remaining() / 4));
                        for _ in 0..col_count {
                            columns.push(cursor.take_str()?);
                        }
                        let row_count = cursor.take_len()?;
                        let mut rows = Vec::with_capacity(row_count.min(cursor.remaining() / 4));
                        for _ in 0..row_count {
                            let raw_row = cursor.take_bytes()?;
                            rows.push(decode_row(&raw_row)?);
                        }
                        Self::SqlResult(SqlResponse::Rows { columns, rows })
                    }
                    RESP_DATABASES => {
                        let count = cursor.take_len()?;
                        let mut dbs = Vec::with_capacity(count.min(cursor.remaining() / 32));
                        for _ in 0..count {
                            let name = cursor.take_str()?;
                            let is_open = cursor.take_u8()? != 0;
                            let file_bytes = cursor.take_u64()?;
                            let wal_bytes = cursor.take_u64()?;
                            let table_count = cursor.take_u64()?;
                            let epoch = cursor.take_u64()?;
                            dbs.push(DatabaseInfo {
                                name,
                                is_open,
                                file_bytes,
                                wal_bytes,
                                table_count,
                                epoch,
                            });
                        }
                        Self::Databases(dbs)
                    }
                    RESP_SERVER_STATUS => {
                        let version = cursor.take_str()?;
                        let uptime_secs = cursor.take_u64()?;
                        let buffer_pool_mib = cursor.take_u64()?;
                        let cached_pages = cursor.take_u64()?;
                        let capacity_pages = cursor.take_u64()?;
                        let swizzled_nodes = cursor.take_u64()?;
                        let max_swizzled_nodes = cursor.take_u64()?;
                        let active_connections = cursor.take_u64()?;
                        let max_connections = cursor.take_u64()?;
                        let total_connections = cursor.take_u64()?;
                        let rejected_connections = cursor.take_u64()?;
                        let total_queries = cursor.take_u64()?;
                        let checkpoints_run = cursor.take_u64()?;
                        let open_databases = cursor.take_u64()?;
                        let (tls_enabled, tls_cert_sha256, auth_enabled) = if cursor.remaining() > 0
                        {
                            let tls = cursor.take_u8()? != 0;
                            let fp = match cursor.take_u8()? {
                                0 => None,
                                1 => Some(cursor.take_str()?),
                                _ => {
                                    return Err(ClientError::MalformedPayload(
                                        "invalid tls fingerprint tag",
                                    ));
                                }
                            };
                            let auth = cursor.take_u8()? != 0;
                            (tls, fp, auth)
                        } else {
                            (false, None, false)
                        };
                        Self::ServerStatus(FleetServerStatus {
                            version,
                            uptime_secs,
                            buffer_pool_mib,
                            cached_pages,
                            capacity_pages,
                            swizzled_nodes,
                            max_swizzled_nodes,
                            active_connections,
                            max_connections,
                            total_connections,
                            rejected_connections,
                            total_queries,
                            checkpoints_run,
                            open_databases,
                            tls_enabled,
                            tls_cert_sha256,
                            auth_enabled,
                        })
                    }
                    RESP_SQL_SCALAR => match cursor.take_u8()? {
                        0 => Self::SqlScalar(None),
                        1 => {
                            let raw = cursor.take_bytes()?;
                            let vals = decode_row(&raw)?;
                            Self::SqlScalar(vals.into_iter().next())
                        }
                        _ => return Err(ClientError::MalformedPayload("invalid scalar presence")),
                    },
                    RESP_SQL_MORSEL => {
                        let col_count = cursor.take_len()?;
                        let mut columns = Vec::with_capacity(col_count.min(cursor.remaining() / 4));
                        for _ in 0..col_count {
                            columns.push(cursor.take_str()?);
                        }
                        let row_count = cursor.take_u32()?;
                        let mut lanes = Vec::with_capacity(col_count.min(cursor.remaining()));
                        for _ in 0..col_count {
                            lanes.push(decode_morsel_lane(&mut cursor, row_count as usize)?);
                        }
                        Self::SqlMorsel(ColumnarMorsel {
                            columns,
                            row_count,
                            lanes,
                        })
                    }
                    RESP_CLONED => Self::Cloned {
                        tables: cursor.take_u64()?,
                        entries: cursor.take_u64()?,
                    },
                    RESP_SESSIONS => {
                        let count = cursor.take_len()?;
                        let mut sessions = Vec::with_capacity(count.min(cursor.remaining() / 24));
                        for _ in 0..count {
                            let conn_id = cursor.take_u32()?;
                            let protocol = cursor.take_str()?;
                            let database = cursor.take_str()?;
                            let state = cursor.take_str()?;
                            let elapsed_ms = cursor.take_u64()?;
                            let current_query = cursor.take_str()?;
                            sessions.push(SessionInfo {
                                conn_id,
                                protocol,
                                database,
                                state,
                                elapsed_ms,
                                current_query,
                            });
                        }
                        Self::Sessions(sessions)
                    }
                    RESP_KILLED => Self::Killed(cursor.take_u8()? != 0),
                    RESP_AUTH_OK => {
                        let username = cursor.take_str()?;
                        let role = UserRole::from_wire_u8(cursor.take_u8()?)
                            .ok_or(ClientError::MalformedPayload("invalid auth role tag"))?;
                        let count = cursor.take_len()?;
                        let mut databases = Vec::with_capacity(count.min(cursor.remaining() / 4));
                        for _ in 0..count {
                            databases.push(cursor.take_str()?);
                        }
                        Self::AuthOk(AuthSessionInfo {
                            username,
                            role,
                            databases,
                        })
                    }
                    RESP_USERS => {
                        let count = cursor.take_len()?;
                        let mut users = Vec::with_capacity(count.min(cursor.remaining() / 20));
                        for _ in 0..count {
                            let username = cursor.take_str()?;
                            let role = UserRole::from_wire_u8(cursor.take_u8()?)
                                .ok_or(ClientError::MalformedPayload("invalid user role tag"))?;
                            let db_count = cursor.take_len()?;
                            let mut databases =
                                Vec::with_capacity(db_count.min(cursor.remaining() / 4));
                            for _ in 0..db_count {
                                databases.push(cursor.take_str()?);
                            }
                            let created_at = cursor.take_i64()?;
                            let updated_at = cursor.take_i64()?;
                            users.push(UserInfo {
                                username,
                                role,
                                databases,
                                created_at,
                                updated_at,
                            });
                        }
                        Self::Users(users)
                    }
                    _ => return Err(ClientError::MalformedPayload("unknown response tag")),
                }
            }
            _ => return Err(ClientError::InvalidOpcode(op as u8)),
        };
        cursor.finish()?;
        Ok(resp)
    }
}

fn put_len(out: &mut Vec<u8>, len: usize) -> Result<(), ClientError> {
    let v = u32::try_from(len).map_err(|_| ClientError::FrameTooLarge {
        len,
        max: MAX_FRAME_BYTES,
    })?;
    out.extend_from_slice(&v.to_le_bytes());
    Ok(())
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), ClientError> {
    put_len(out, bytes.len())?;
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_str(out: &mut Vec<u8>, s: &str) -> Result<(), ClientError> {
    put_bytes(out, s.as_bytes())
}

fn put_opt_bitmap(out: &mut Vec<u8>, bm: &Option<Vec<u8>>) -> Result<(), ClientError> {
    match bm {
        None => {
            out.push(0);
            Ok(())
        }
        Some(bytes) => {
            out.push(1);
            put_bytes(out, bytes)
        }
    }
}

fn take_opt_bitmap(
    cursor: &mut Cursor<'_>,
    row_count: usize,
) -> Result<Option<Vec<u8>>, ClientError> {
    match cursor.take_u8()? {
        0 => Ok(None),
        1 => {
            let bytes = cursor.take_bytes()?;
            if bytes.len() != row_count.div_ceil(8) {
                return Err(ClientError::MalformedPayload(
                    "invalid validity bitmap length",
                ));
            }
            Ok(Some(bytes))
        }
        _ => Err(ClientError::MalformedPayload(
            "invalid validity bitmap flag",
        )),
    }
}

fn count_valid_rows(bm: &Option<Vec<u8>>, row_count: usize) -> usize {
    match bm {
        None => row_count,
        Some(bytes) => (0..row_count)
            .filter(|&ri| ((bytes[ri / 8] >> (ri % 8)) & 1) != 0)
            .count(),
    }
}

fn encode_morsel_lane(out: &mut Vec<u8>, lane: &MorselColumn) -> Result<(), ClientError> {
    match lane {
        MorselColumn::AllNull => {
            out.push(LANE_ALL_NULL);
            Ok(())
        }
        MorselColumn::Int64 {
            valid_bitmap,
            values,
        } => {
            out.push(LANE_INT64);
            put_opt_bitmap(out, valid_bitmap)?;
            put_len(out, values.len())?;
            for v in values {
                out.extend_from_slice(&v.to_le_bytes());
            }
            Ok(())
        }
        MorselColumn::Float64 {
            valid_bitmap,
            values,
        } => {
            out.push(LANE_FLOAT64);
            put_opt_bitmap(out, valid_bitmap)?;
            put_len(out, values.len())?;
            for v in values {
                out.extend_from_slice(&v.to_le_bytes());
            }
            Ok(())
        }
        MorselColumn::Bool { valid_bitmap, bits } => {
            out.push(LANE_BOOL);
            put_opt_bitmap(out, valid_bitmap)?;
            put_bytes(out, bits)
        }
        MorselColumn::DictText {
            valid_bitmap,
            dict,
            codes,
        } => {
            out.push(LANE_DICT_TEXT);
            put_opt_bitmap(out, valid_bitmap)?;
            put_len(out, dict.len())?;
            for entry in dict {
                put_str(out, entry)?;
            }
            put_bytes(out, codes)
        }
        MorselColumn::Cells(cells) => {
            out.push(LANE_CELLS);
            put_bytes(out, &encode_row(cells))
        }
    }
}

fn decode_morsel_lane(
    cursor: &mut Cursor<'_>,
    row_count: usize,
) -> Result<MorselColumn, ClientError> {
    match cursor.take_u8()? {
        LANE_ALL_NULL => Ok(MorselColumn::AllNull),
        LANE_INT64 => {
            let valid_bitmap = take_opt_bitmap(cursor, row_count)?;
            let count = cursor.take_len()?;
            if count != count_valid_rows(&valid_bitmap, row_count) {
                return Err(ClientError::MalformedPayload("int64 lane count mismatch"));
            }
            let raw = cursor.take_fixed(
                count
                    .checked_mul(8)
                    .ok_or(ClientError::MalformedPayload("int64 lane byte overflow"))?,
            )?;
            let mut values = Vec::with_capacity(count);
            for chunk in raw.as_chunks::<8>().0 {
                values.push(i64::from_le_bytes(*chunk));
            }
            Ok(MorselColumn::Int64 {
                valid_bitmap,
                values,
            })
        }
        LANE_FLOAT64 => {
            let valid_bitmap = take_opt_bitmap(cursor, row_count)?;
            let count = cursor.take_len()?;
            if count != count_valid_rows(&valid_bitmap, row_count) {
                return Err(ClientError::MalformedPayload("float64 lane count mismatch"));
            }
            let raw = cursor.take_fixed(
                count
                    .checked_mul(8)
                    .ok_or(ClientError::MalformedPayload("float64 lane byte overflow"))?,
            )?;
            let mut values = Vec::with_capacity(count);
            for chunk in raw.as_chunks::<8>().0 {
                values.push(f64::from_le_bytes(*chunk));
            }
            Ok(MorselColumn::Float64 {
                valid_bitmap,
                values,
            })
        }
        LANE_BOOL => {
            let valid_bitmap = take_opt_bitmap(cursor, row_count)?;
            let expected_valid = count_valid_rows(&valid_bitmap, row_count);
            let bits = cursor.take_bytes()?;
            if bits.len() != expected_valid.div_ceil(8) {
                return Err(ClientError::MalformedPayload(
                    "bool lane bit length mismatch",
                ));
            }
            Ok(MorselColumn::Bool { valid_bitmap, bits })
        }
        LANE_DICT_TEXT => {
            let valid_bitmap = take_opt_bitmap(cursor, row_count)?;
            let expected_valid = count_valid_rows(&valid_bitmap, row_count);
            let dict_len = cursor.take_len()?;
            if dict_len > 256 {
                return Err(ClientError::MalformedPayload(
                    "dict lane exceeds 256 entries",
                ));
            }
            let mut dict = Vec::with_capacity(dict_len);
            for _ in 0..dict_len {
                dict.push(cursor.take_str()?);
            }
            let codes = cursor.take_bytes()?;
            if codes.len() != expected_valid {
                return Err(ClientError::MalformedPayload("dict codes length mismatch"));
            }
            if codes.iter().any(|&c| (c as usize) >= dict_len) {
                return Err(ClientError::MalformedPayload("dict code out of bounds"));
            }
            Ok(MorselColumn::DictText {
                valid_bitmap,
                dict,
                codes,
            })
        }
        LANE_CELLS => {
            let raw = cursor.take_bytes()?;
            let cells = decode_row(&raw)?;
            if cells.len() != row_count {
                return Err(ClientError::MalformedPayload("cells lane count mismatch"));
            }
            Ok(MorselColumn::Cells(cells))
        }
        _ => Err(ClientError::MalformedPayload("unknown morsel lane tag")),
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take_u8(&mut self) -> Result<u8, ClientError> {
        let Some(&b) = self.buf.get(self.pos) else {
            return Err(ClientError::MalformedPayload("truncated u8"));
        };
        self.pos += 1;
        Ok(b)
    }

    fn take_u16(&mut self) -> Result<u16, ClientError> {
        let slice = self.take_fixed(2)?;
        Ok(u16::from_le_bytes(slice.try_into().expect("2-byte u16")))
    }

    fn take_u32(&mut self) -> Result<u32, ClientError> {
        let slice = self.take_fixed(4)?;
        Ok(u32::from_le_bytes(slice.try_into().expect("4-byte u32")))
    }

    fn take_u64(&mut self) -> Result<u64, ClientError> {
        let slice = self.take_fixed(8)?;
        Ok(u64::from_le_bytes(slice.try_into().expect("8-byte u64")))
    }

    fn take_i64(&mut self) -> Result<i64, ClientError> {
        let slice = self.take_fixed(8)?;
        Ok(i64::from_le_bytes(slice.try_into().expect("8-byte i64")))
    }

    fn take_len(&mut self) -> Result<usize, ClientError> {
        Ok(self.take_u32()? as usize)
    }

    fn take_fixed(&mut self, len: usize) -> Result<&'a [u8], ClientError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(ClientError::MalformedPayload("cursor overflow"))?;
        if end > self.buf.len() {
            return Err(ClientError::MalformedPayload("truncated payload"));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn take_bytes(&mut self) -> Result<Vec<u8>, ClientError> {
        let len = self.take_len()?;
        Ok(self.take_fixed(len)?.to_vec())
    }

    fn take_str(&mut self) -> Result<String, ClientError> {
        let bytes = self.take_bytes()?;
        String::from_utf8(bytes).map_err(|_| ClientError::MalformedPayload("invalid utf-8 string"))
    }

    fn finish(self) -> Result<(), ClientError> {
        if self.pos != self.buf.len() {
            return Err(ClientError::MalformedPayload("trailing payload bytes"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase2_auth_and_user_opcodes_roundtrip() {
        let reqs = vec![
            Request::Authenticate {
                username: "alice".into(),
                password: "secret".into(),
                db_name: Some("app".into()),
            },
            Request::ListUsers,
            Request::CreateUser {
                username: "bob".into(),
                password: "pw".into(),
                role: UserRole::ReadWrite,
                databases: vec!["app".into(), "logs".into()],
            },
            Request::DropUser {
                username: "bob".into(),
                if_exists: true,
            },
            Request::SetPassword {
                username: Some("alice".into()),
                new_password: "newpw".into(),
            },
            Request::UpdateUserGrants {
                username: "alice".into(),
                role: Some(UserRole::Admin),
                databases: vec!["*".into()],
            },
        ];
        for r in reqs {
            let (op, bytes) = r.encode().unwrap();
            let dec = Request::decode(op, &bytes).unwrap();
            assert_eq!(r, dec);
        }

        let resps = vec![
            Response::AuthOk(AuthSessionInfo {
                username: "alice".into(),
                role: UserRole::Admin,
                databases: vec!["*".into()],
            }),
            Response::Users(vec![UserInfo {
                username: "alice".into(),
                role: UserRole::Admin,
                databases: vec!["*".into()],
                created_at: 1_700_000_000,
                updated_at: 1_700_000_123,
            }]),
            Response::ServerStatus(FleetServerStatus {
                version: "0.4.3".into(),
                uptime_secs: 10,
                buffer_pool_mib: 64,
                cached_pages: 4,
                capacity_pages: 100,
                swizzled_nodes: 2,
                max_swizzled_nodes: 32,
                active_connections: 1,
                max_connections: 64,
                total_connections: 5,
                rejected_connections: 0,
                total_queries: 12,
                checkpoints_run: 1,
                open_databases: 1,
                tls_enabled: true,
                tls_cert_sha256: Some("a".repeat(64)),
                auth_enabled: true,
            }),
        ];
        for r in resps {
            let (op, bytes) = r.encode().unwrap();
            let dec = Response::decode(op, &bytes).unwrap();
            assert_eq!(r, dec);
        }
    }
}
