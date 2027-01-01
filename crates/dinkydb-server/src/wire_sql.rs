//! Clean-room, `#![forbid(unsafe_code)]` wire-protocol SQL server & multi-database stateful
//! session engine for `dinkydb`.
//!
//! Ownership: frames v10 wire packets (`HandshakeV10`, `COM_PING`, `COM_QUIT`, `COM_INIT_DB`,
//! `COM_QUERY`, `COM_STMT_PREPARE`, `COM_STMT_EXECUTE`, `COM_STMT_CLOSE`, `COM_STMT_RESET`,
//! `COM_STMT_SEND_LONG_DATA`) over a `0o660` Unix domain socket and/or loopback TCP socket,
//! routing SQL to lightweight per-connection `QueryEngine` sessions sharing one server-wide
//! [`FrameBudget`] and per-database [`SharedCatalog`].
//!
//! Security boundaries:
//! - Database identifiers are strictly `[a-zA-Z0-9_]+` (`1..=64` chars) verified through
//!   `dinkydb_sec::validate_relative_path` and `dinkydb_sec::ensure_confined_path` (zero path traversal).
//! - Password verification uses challenge-response tokens compared via `dinkydb_sec::ct_eq`
//!   (with constant-time `dinkydb_sec::ct_eq_str` fallback for empty/direct auth).
//! - Binary prepared statement parameters bind directly into `Vec<dinkydb::Value>` passed to
//!   `QueryEngine::execute_sql_with_params` (zero string interpolation / zero SQL injection).

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::{SocketAddr, TcpListener};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use dinkydb::{
    compute_autotune_plan, decode_row, decode_u64_key, format_decimal, format_unix_utc,
    parse_decimal_str, parse_timestamp_value_secs, probe_current_rss_bytes, rescale_decimal,
    scan_workload_snapshot, AutoTuneConfig, AutoTuneMode, AutoTuneOverrides, AutoTunePlan,
    Database, DinkyConfig, ExecError, ExecResult, FrameBudget, HostResources, IoEngineMode,
    IsolationMode, NamedProfile, QueryEngine, Value,
};
use dinkydb_client::{classify_sql, AuthSessionInfo, ClientError, SqlSafetyClass, UserRole};
use dinkydb_sec::{
    ct_eq, ct_eq_str, ensure_confined_path, fill_entropy_bytes, validate_relative_path,
};
use dinkydb_sql::{
    BinaryOp, DataType, Expr, FunctionArg, IndexMethod, InsertSource, Literal, OrderByExpr,
    ParamRef, Query, SchemaCatalog, SelectItem, SelectStmt, SetExpr, SortOrder, Statement,
    TableConstraint, TableFactor, TableSchema, UnaryOp,
};

use crate::auth::{AuthStore, SessionPrincipal, AUTH_DB_NAME};
use crate::client::DEFAULT_DINKY_RPC_PORT;
use crate::mdns::{MdnsAdvertisement, MdnsResponder};
use crate::protocol::{
    write_frame_adaptive, ColumnarMorsel, DatabaseInfo, FleetServerStatus, Request, Response,
    ServerStats, SessionInfo, SqlResponse, FRAME_FLAG_LZ4,
};
use crate::tls::{load_or_generate_tls, LoadedTlsIdentity, ServerTlsConfig};
use crate::ServerError;

/// Default loopback TCP port for `dinky serve` (`127.0.0.1:3465`).
pub const DEFAULT_DINKY_PORT: u16 = 3465;

/// Wire handshake version advertised in `HandshakeV10` and `SELECT VERSION()`.
/// Preserves an `8.4.0-` prefix so 4.1+ wire clients enable `utf8mb4` and binary prepared statements.
pub const DINKY_WIRE_HANDSHAKE_VERSION: &str = concat!("8.4.0-dinkydb-", env!("CARGO_PKG_VERSION"));

/// Derives the default sibling `DNKY` v2 binary RPC socket path from a SQL Unix socket path
/// (e.g. `/run/dinkydb/dinkydb.sock` -> `/run/dinkydb/dinkydb-rpc.sock`).
pub fn derive_sibling_rpc_socket(sql_socket: &Path) -> PathBuf {
    let parent = sql_socket.parent().unwrap_or_else(|| Path::new("."));
    let stem = sql_socket
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("dinkydb");
    match sql_socket.extension().and_then(|e| e.to_str()) {
        Some(ext) if !ext.is_empty() => parent.join(format!("{stem}-rpc.{ext}")),
        _ => parent.join(format!("{stem}-rpc.sock")),
    }
}

const DEFAULT_SERVER_BUFFER_POOL_MIB: usize = 64;
const DEFAULT_MAX_CONNECTIONS: usize = 64;
const DEFAULT_MAX_OPEN_DBS: usize = 64;
const DEFAULT_MAX_ACTIVE_QUERIES: usize = 16;
const DEFAULT_QUERY_MEM_POOL_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_WORK_MEM_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(300);
const DEFAULT_IDLE_IN_TX_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_CHECKPOINT_WAL_BYTES: u64 = 4 * 1024 * 1024;
const DEFAULT_CHECKPOINT_INTERVAL: Duration = Duration::from_secs(30);
const CHECKPOINT_WAKE_MAX: Duration = Duration::from_secs(2);
const CHECKPOINT_SLEEP_SLICE: Duration = Duration::from_millis(50);

const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(2);
const CLIENT_IO_TIMEOUT: Duration = Duration::from_millis(150);
const MAX_PACKET_PAYLOAD: usize = 0x00FF_FFFF;
const DEFAULT_DB_NAME: &str = "default";
const MAX_DB_NAME_LEN: usize = 64;
const CATALOG_TABLE: &str = "_dinky_catalog";
const INTERNAL_TABLE_PREFIX: &str = "_dinky_";

// Wire protocol capability flags
const CLIENT_LONG_PASSWORD: u32 = 0x0000_0001;
const CLIENT_FOUND_ROWS: u32 = 0x0000_0002;
const CLIENT_LONG_FLAG: u32 = 0x0000_0004;
const CLIENT_CONNECT_WITH_DB: u32 = 0x0000_0008;
const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
const CLIENT_TRANSACTIONS: u32 = 0x0000_2000;
const CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
const CLIENT_MULTI_STATEMENTS: u32 = 0x0001_0000;
const CLIENT_MULTI_RESULTS: u32 = 0x0002_0000;
const CLIENT_PS_MULTI_RESULTS: u32 = 0x0004_0000;
const CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;
const CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA: u32 = 0x0020_0000;

const SERVER_CAPABILITIES: u32 = CLIENT_LONG_PASSWORD
    | CLIENT_FOUND_ROWS
    | CLIENT_LONG_FLAG
    | CLIENT_CONNECT_WITH_DB
    | CLIENT_PROTOCOL_41
    | CLIENT_TRANSACTIONS
    | CLIENT_SECURE_CONNECTION
    | CLIENT_MULTI_STATEMENTS
    | CLIENT_MULTI_RESULTS
    | CLIENT_PS_MULTI_RESULTS
    | CLIENT_PLUGIN_AUTH
    | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA;

// Wire status flags
const SERVER_STATUS_IN_TRANS: u16 = 0x0001;
const SERVER_STATUS_AUTOCOMMIT: u16 = 0x0002;
const SERVER_MORE_RESULTS_EXISTS: u16 = 0x0008;
const SERVER_STATUS_NO_BACKSLASH_ESCAPES: u16 = 0x0200;

// Wire charsets
const CHARSET_UTF8MB4: u8 = 45;
const CHARSET_BINARY: u16 = 63;

// Wire command opcodes
const COM_QUIT: u8 = 0x01;
const COM_INIT_DB: u8 = 0x02;
const COM_QUERY: u8 = 0x03;
const COM_FIELD_LIST: u8 = 0x04;
const COM_PING: u8 = 0x0E;
const COM_STMT_PREPARE: u8 = 0x16;
const COM_STMT_EXECUTE: u8 = 0x17;
const COM_STMT_SEND_LONG_DATA: u8 = 0x18;
const COM_STMT_CLOSE: u8 = 0x19;
const COM_STMT_RESET: u8 = 0x1A;

// Wire field types
const WIRE_TYPE_DECIMAL: u8 = 0x00;
const WIRE_TYPE_TINY: u8 = 0x01;
const WIRE_TYPE_SHORT: u8 = 0x02;
const WIRE_TYPE_LONG: u8 = 0x03;
const WIRE_TYPE_FLOAT: u8 = 0x04;
const WIRE_TYPE_DOUBLE: u8 = 0x05;
const WIRE_TYPE_NULL: u8 = 0x06;
const WIRE_TYPE_TIMESTAMP: u8 = 0x07;
const WIRE_TYPE_LONGLONG: u8 = 0x08;
const WIRE_TYPE_INT24: u8 = 0x09;
const WIRE_TYPE_DATE: u8 = 0x0A;
const WIRE_TYPE_TIME: u8 = 0x0B;
const WIRE_TYPE_DATETIME: u8 = 0x0C;
const WIRE_TYPE_YEAR: u8 = 0x0D;
const WIRE_TYPE_VARCHAR: u8 = 0x0F;
const WIRE_TYPE_JSON: u8 = 0xF5;
const WIRE_TYPE_NEWDECIMAL: u8 = 0xF6;
const WIRE_TYPE_TINY_BLOB: u8 = 0xF9;
const WIRE_TYPE_MEDIUM_BLOB: u8 = 0xFA;
const WIRE_TYPE_LONG_BLOB: u8 = 0xFB;
const WIRE_TYPE_BLOB: u8 = 0xFC;
const WIRE_TYPE_VAR_STRING: u8 = 0xFD;
const WIRE_TYPE_STRING: u8 = 0xFE;

const FIELD_FLAG_BINARY: u16 = 0x0080;

/// Configuration for [`DinkySqlServer`].
#[derive(Debug, Clone)]
pub struct SqlServerConfig {
    /// Directory containing `<db_name>.dinky` files (created automatically if missing).
    pub data_dir: PathBuf,
    /// Optional Unix domain socket path bound with `0o660` permissions.
    pub unix_socket: Option<PathBuf>,
    /// Optional TCP bind address (e.g., `127.0.0.1:3465` or `127.0.0.1:0`).
    pub tcp_addr: Option<SocketAddr>,
    /// Optional native `DNKY` v2 binary RPC Unix domain socket (`0o660`; defaults to `<stem>-rpc.sock`).
    pub rpc_unix_socket: Option<PathBuf>,
    /// Optional native `DNKY` v2 binary RPC TCP bind address (defaults to `127.0.0.1:3466` when `tcp_addr` uses `3465`).
    pub rpc_tcp_addr: Option<SocketAddr>,
    /// Optional authentication password (`None` = local trust for empty or any password).
    pub password: Option<String>,
    /// Storage configuration used when opening or creating `.dinky` databases.
    pub db_config: DinkyConfig,
    /// Server-wide shared buffer pool ceiling in MiB across all open `.dinky` databases (default `64`).
    pub total_buffer_pool_mib: usize,
    /// Maximum concurrent client connections accepted before returning wire error `1040` (default `64`).
    pub max_connections: usize,
    /// WAL bytes written since last checkpoint before background auto-checkpoint triggers (default `4 MiB`).
    pub checkpoint_wal_bytes: u64,
    /// Maximum dirty age before background auto-checkpoint triggers (default `30s`).
    pub checkpoint_interval: Duration,
    /// Whether legacy v10 SQL wire listeners (`unix_socket` v10 + `tcp_addr` `:3465`) are enabled.
    /// When `false` (`--no-legacy-wire`), `unix_socket` speaks pure `DNKY` v2 RPC and legacy v10 TCP is omitted.
    pub enable_legacy_sql_wire: bool,
    /// Optional RAM/CPU/DB-size auto-tuning policy (`AutoTuneMode::Off` preserves manual fields).
    pub auto_tune: AutoTuneConfig,
    /// Explicit CLI/caller overrides that take precedence over auto-tuned values.
    pub auto_tune_overrides: AutoTuneOverrides,
    /// Maximum simultaneously open `.dinky` handles before LRU idle DB eviction (default `64`).
    pub max_open_dbs: usize,
    /// Maximum concurrent active SQL query executions (semaphore decoupled from idle sockets).
    pub max_active_queries: usize,
    /// Global query execution memory pool (bytes) divided across concurrent active queries.
    pub query_mem_pool_bytes: usize,
    /// Baseline per-query `work_mem_bytes` before dynamic concurrency/pressure scaling.
    pub work_mem_bytes: usize,
    /// Close idle non-transaction connections after this duration (`Duration::ZERO` disables).
    pub idle_connection_timeout: Duration,
    /// Roll back abandoned idle-in-transaction sessions after this duration (`Duration::ZERO` disables).
    pub idle_in_tx_timeout: Duration,
    /// Optional TLS 1.3 server configuration applied to `rpc_tcp_addr`.
    pub tls: Option<ServerTlsConfig>,
    /// Opt-in RFC 6762 mDNS responder advertising `_dinkydb._tcp.local.` on `224.0.0.251:5353`.
    pub lan_discover: bool,
    /// Optional UDP bind override for mDNS responder (intended for deterministic loopback tests).
    pub mdns_bind_override: Option<SocketAddr>,
}

impl SqlServerConfig {
    /// Builds a default configuration serving Unix socket `socket` (plus sibling `<stem>-rpc.sock`) out of `data_dir`.
    pub fn unix(data_dir: impl Into<PathBuf>, socket: impl Into<PathBuf>) -> Self {
        let sock = socket.into();
        let rpc_sock = derive_sibling_rpc_socket(&sock);
        Self {
            data_dir: data_dir.into(),
            unix_socket: Some(sock),
            tcp_addr: None,
            rpc_unix_socket: Some(rpc_sock),
            rpc_tcp_addr: None,
            password: None,
            db_config: DinkyConfig::for_profile(NamedProfile::HtapFast),
            total_buffer_pool_mib: DEFAULT_SERVER_BUFFER_POOL_MIB,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            checkpoint_wal_bytes: DEFAULT_CHECKPOINT_WAL_BYTES,
            checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
            enable_legacy_sql_wire: true,
            auto_tune: AutoTuneConfig::default(),
            auto_tune_overrides: AutoTuneOverrides::default(),
            max_open_dbs: DEFAULT_MAX_OPEN_DBS,
            max_active_queries: DEFAULT_MAX_ACTIVE_QUERIES,
            query_mem_pool_bytes: DEFAULT_QUERY_MEM_POOL_BYTES,
            work_mem_bytes: DEFAULT_WORK_MEM_BYTES,
            idle_connection_timeout: DEFAULT_IDLE_CONNECTION_TIMEOUT,
            idle_in_tx_timeout: DEFAULT_IDLE_IN_TX_TIMEOUT,
            tls: None,
            lan_discover: false,
            mdns_bind_override: None,
        }
    }

    /// Builds a default configuration serving loopback TCP `addr` out of `data_dir`.
    pub fn tcp(data_dir: impl Into<PathBuf>, addr: SocketAddr) -> Self {
        let rpc_tcp = (addr.port() == DEFAULT_DINKY_PORT)
            .then(|| SocketAddr::new(addr.ip(), DEFAULT_DINKY_RPC_PORT));
        Self {
            data_dir: data_dir.into(),
            unix_socket: None,
            tcp_addr: Some(addr),
            rpc_unix_socket: None,
            rpc_tcp_addr: rpc_tcp,
            password: None,
            db_config: DinkyConfig::for_profile(NamedProfile::HtapFast),
            total_buffer_pool_mib: DEFAULT_SERVER_BUFFER_POOL_MIB,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            checkpoint_wal_bytes: DEFAULT_CHECKPOINT_WAL_BYTES,
            checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
            enable_legacy_sql_wire: true,
            auto_tune: AutoTuneConfig::default(),
            auto_tune_overrides: AutoTuneOverrides::default(),
            max_open_dbs: DEFAULT_MAX_OPEN_DBS,
            max_active_queries: DEFAULT_MAX_ACTIVE_QUERIES,
            query_mem_pool_bytes: DEFAULT_QUERY_MEM_POOL_BYTES,
            work_mem_bytes: DEFAULT_WORK_MEM_BYTES,
            idle_connection_timeout: DEFAULT_IDLE_CONNECTION_TIMEOUT,
            idle_in_tx_timeout: DEFAULT_IDLE_IN_TX_TIMEOUT,
            tls: None,
            lan_discover: false,
            mdns_bind_override: None,
        }
    }
}

struct SharedDbEntry {
    db: Arc<Database>,
    last_checkpoint_wal_bytes: AtomicU64,
    dirty_since_ms: AtomicU64,
    last_used_ms: AtomicU64,
}

impl SharedDbEntry {
    fn mark_dirty(&self, now_ms: u64) {
        let stamp = now_ms.max(1);
        if self.dirty_since_ms.load(Ordering::Acquire) == 0 {
            let _ =
                self.dirty_since_ms
                    .compare_exchange(0, stamp, Ordering::AcqRel, Ordering::Acquire);
        }
    }

    #[inline]
    fn touch(&self, now_ms: u64) {
        self.last_used_ms.store(now_ms, Ordering::Relaxed);
    }
}

/// Bounded concurrency semaphore for active SQL queries, decoupled from idle client sockets.
struct QueryGate {
    max_active: usize,
    active: Mutex<usize>,
    cvar: Condvar,
}

impl QueryGate {
    fn new(max_active: usize) -> Self {
        Self {
            max_active: max_active.max(1),
            active: Mutex::new(0),
            cvar: Condvar::new(),
        }
    }

    fn acquire(&self) -> (QueryPermit<'_>, usize) {
        let mut cur = self.active.lock().unwrap();
        while *cur >= self.max_active {
            cur = self.cvar.wait(cur).unwrap();
        }
        *cur += 1;
        let now_active = *cur;
        drop(cur);
        (QueryPermit { gate: self }, now_active)
    }
}

struct QueryPermit<'a> {
    gate: &'a QueryGate,
}

impl Drop for QueryPermit<'_> {
    fn drop(&mut self) {
        let mut cur = self.gate.active.lock().unwrap();
        *cur = cur.saturating_sub(1);
        drop(cur);
        self.gate.cvar.notify_one();
    }
}

/// 64-byte cache-line-padded wrapper eliminating cross-core false sharing on hot server atomics.
#[repr(align(64))]
struct CachePadded<T>(T);

impl<T> std::ops::Deref for CachePadded<T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

struct ActiveSessionEntry {
    conn_id: u32,
    protocol: &'static str,
    started_at: Instant,
    killed: AtomicBool,
    meta: Mutex<(String, String, &'static str, String)>, // (username, database, state, current_query)
}

impl ActiveSessionEntry {
    fn new(conn_id: u32, protocol: &'static str) -> Self {
        Self {
            conn_id,
            protocol,
            started_at: Instant::now(),
            killed: AtomicBool::new(false),
            meta: Mutex::new((String::new(), String::new(), "idle", String::new())),
        }
    }

    fn set_status(&self, user: &str, db: &str, state: &'static str, query: &str) {
        if let Ok(mut g) = self.meta.lock() {
            g.0.clear();
            g.0.push_str(user);
            g.1.clear();
            g.1.push_str(db);
            g.2 = state;
            g.3.clear();
            let trimmed = query.trim();
            if trimmed.len() <= 200 {
                g.3.push_str(trimmed);
            } else {
                let mut end = 200;
                while !trimmed.is_char_boundary(end) {
                    end -= 1;
                }
                g.3.push_str(&trimmed[..end]);
            }
        }
    }

    fn snapshot(&self) -> SessionInfo {
        let (_, database, state, current_query) = self.snapshot_with_user();
        SessionInfo {
            conn_id: self.conn_id,
            protocol: self.protocol.to_string(),
            database,
            state,
            elapsed_ms: self.started_at.elapsed().as_millis() as u64,
            current_query,
        }
    }

    fn snapshot_with_user(&self) -> (String, String, String, String) {
        self.meta
            .lock()
            .map(|g| (g.0.clone(), g.1.clone(), g.2.to_string(), g.3.clone()))
            .unwrap_or_else(|_| {
                (
                    String::new(),
                    String::new(),
                    "unknown".to_string(),
                    String::new(),
                )
            })
    }
}

struct SessionTrackGuard {
    shared: Arc<ServerShared>,
    entry: Arc<ActiveSessionEntry>,
}

impl SessionTrackGuard {
    fn register(shared: &Arc<ServerShared>, conn_id: u32, protocol: &'static str) -> Self {
        let entry = Arc::new(ActiveSessionEntry::new(conn_id, protocol));
        if let Ok(mut map) = shared.active_sessions.write() {
            map.insert(conn_id, Arc::clone(&entry));
        }
        Self {
            shared: Arc::clone(shared),
            entry,
        }
    }
}

impl Drop for SessionTrackGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.shared.active_sessions.write() {
            map.remove(&self.entry.conn_id);
        }
    }
}

struct ServerShared {
    data_dir: PathBuf,
    db_config: DinkyConfig,
    total_buffer_pool_mib: usize,
    frame_budget: Arc<FrameBudget>,
    password: Option<String>,
    auth_store: AuthStore,
    tls_identity: Option<LoadedTlsIdentity>,
    databases: RwLock<HashMap<String, Arc<SharedDbEntry>>>,
    active_sessions: RwLock<HashMap<u32, Arc<ActiveSessionEntry>>>,
    next_conn_id: CachePadded<AtomicU32>,
    active_connections: CachePadded<AtomicUsize>,
    max_connections: usize,
    max_open_dbs: usize,
    query_gate: QueryGate,
    query_mem_pool_bytes: usize,
    base_work_mem_bytes: usize,
    idle_connection_timeout: Duration,
    idle_in_tx_timeout: Duration,
    dynamic_stabilizer: bool,
    rss_soft_limit_bytes: u64,
    rss_hard_limit_bytes: u64,
    /// 0 = normal, 1 = soft RSS pressure (shrink clean caches, halve work_mem), 2 = hard pressure.
    rss_pressure_level: CachePadded<AtomicU8>,
    autotune_plan: Option<AutoTunePlan>,
    total_connections: CachePadded<AtomicU64>,
    rejected_connections: CachePadded<AtomicU64>,
    total_queries: CachePadded<AtomicU64>,
    checkpoints_run: CachePadded<AtomicU64>,
    checkpoint_wal_bytes: u64,
    checkpoint_interval: Duration,
    started_at: Instant,
}

struct ConnectionGuard {
    shared: Arc<ServerShared>,
}

impl ConnectionGuard {
    fn try_acquire(shared: &Arc<ServerShared>) -> Option<Self> {
        let max = shared.max_connections.max(1);
        let mut cur = shared.active_connections.load(Ordering::Acquire);
        loop {
            if cur >= max {
                shared.rejected_connections.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            match shared.active_connections.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    shared.total_connections.fetch_add(1, Ordering::Relaxed);
                    return Some(Self {
                        shared: Arc::clone(shared),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.shared
            .active_connections
            .fetch_sub(1, Ordering::AcqRel);
    }
}

impl ServerShared {
    #[inline]
    fn elapsed_ms(&self) -> u64 {
        (self.started_at.elapsed().as_millis() as u64).max(1)
    }

    /// Returns `true` when either a static `--password` or multi-user `_dinky_users` accounts exist.
    #[inline]
    fn auth_is_required(&self) -> bool {
        self.password.is_some() || self.auth_store.has_users()
    }

    /// Authenticates structured `(username, password)` credentials against `_dinky_users`
    /// (Argon2id) and/or bootstrap `--password`.
    fn authenticate_credentials(&self, username: &str, password: &str) -> Option<AuthSessionInfo> {
        if !self.auth_is_required() {
            let clean = username.trim();
            return Some(AuthSessionInfo {
                username: if clean.is_empty() {
                    "root".to_string()
                } else {
                    clean.to_string()
                },
                role: UserRole::Admin,
                databases: vec!["*".to_string()],
            });
        }

        if let Some(info) = self.auth_store.verify_user(username, password) {
            return Some(info);
        }

        if let Some(ref static_pw) = self.password {
            if ct_eq_str(password, static_pw) {
                let u = username.trim();
                let is_bootstrap_admin = !self.auth_store.has_users()
                    || u.is_empty()
                    || u.eq_ignore_ascii_case("admin")
                    || u.eq_ignore_ascii_case("root");
                if is_bootstrap_admin {
                    return Some(AuthSessionInfo {
                        username: if u.is_empty() {
                            "admin".to_string()
                        } else {
                            u.to_ascii_lowercase()
                        },
                        role: UserRole::Admin,
                        databases: vec!["*".to_string()],
                    });
                }
            }
        }
        None
    }

    /// Authenticates a legacy `SelectDb` `auth_token` (raw static password OR `user:password`).
    fn authenticate_select_db_token(&self, auth_token: Option<&str>) -> Option<AuthSessionInfo> {
        if !self.auth_is_required() {
            return Some(AuthSessionInfo {
                username: "root".to_string(),
                role: UserRole::Admin,
                databases: vec!["*".to_string()],
            });
        }
        let tok = auth_token.unwrap_or("");
        if let Some(ref static_pw) = self.password {
            if ct_eq_str(tok, static_pw) {
                return Some(AuthSessionInfo {
                    username: "admin".to_string(),
                    role: UserRole::Admin,
                    databases: vec!["*".to_string()],
                });
            }
        }
        if let Some((user, pass)) = tok.split_once(':') {
            return self.authenticate_credentials(user, pass);
        }
        None
    }

    /// Strictly validates a database name: `[a-zA-Z0-9_]+` (`1..=64` chars) plus `gtfo-sec` path
    /// confinement validation (blocks traversal, NULs, dots, slashes, and reserved internal DBs).
    fn validate_db_name(&self, raw: &str) -> Result<String, WireError> {
        let name = strip_sql_ident_quotes(raw.trim());
        if name.is_empty()
            || name.len() > MAX_DB_NAME_LEN
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(WireError::new(
                1102,
                "42000",
                format!("Incorrect database name '{raw}'"),
            ));
        }
        let lower = name.to_ascii_lowercase();
        if lower == AUTH_DB_NAME || lower.starts_with(INTERNAL_TABLE_PREFIX) {
            return Err(WireError::new(
                1102,
                "42000",
                format!("Reserved database name '{raw}'"),
            ));
        }
        let file_name = format!("{lower}.dinky");
        validate_relative_path(&file_name).map_err(|_| {
            WireError::new(1102, "42000", format!("Incorrect database name '{raw}'"))
        })?;
        Ok(lower)
    }

    fn db_path_for(&self, validated_lower: &str) -> Result<PathBuf, WireError> {
        let file_name = format!("{validated_lower}.dinky");
        let clean_rel = validate_relative_path(&file_name)
            .map_err(|e| WireError::new(1102, "42000", format!("Invalid database path: {e}")))?;
        let candidate = self.data_dir.join(clean_rel);
        if candidate.exists() {
            ensure_confined_path(&self.data_dir, &candidate).map_err(|e| {
                WireError::new(1049, "42000", format!("Database path rejected: {e}"))
            })?;
        }
        Ok(candidate)
    }

    fn db_exists(&self, validated_lower: &str) -> Result<bool, WireError> {
        if self.databases.read().unwrap().contains_key(validated_lower) {
            return Ok(true);
        }
        let path = self.db_path_for(validated_lower)?;
        Ok(path.is_file())
    }

    fn open_or_create_db(&self, validated_lower: &str) -> Result<Arc<SharedDbEntry>, WireError> {
        let now_ms = self.elapsed_ms();
        if let Some(entry) = self.databases.read().unwrap().get(validated_lower).cloned() {
            entry.touch(now_ms);
            return Ok(entry);
        }
        let mut guard = self.databases.write().unwrap();
        if let Some(entry) = guard.get(validated_lower).cloned() {
            entry.touch(now_ms);
            return Ok(entry);
        }

        // Enforce `max_open_dbs` via LRU eviction of idle databases with zero active sessions/snapshots
        // so opening hundreds of databases stays safely within `RLIMIT_NOFILE`.
        if self.max_open_dbs > 0 && guard.len() >= self.max_open_dbs {
            let victim_name = guard
                .iter()
                .filter(|(_, e)| {
                    Arc::strong_count(e) == 1 && e.db.engine().active_snapshot_count() == 0
                })
                .min_by_key(|(_, e)| e.last_used_ms.load(Ordering::Relaxed))
                .map(|(name, _)| name.clone());
            if let Some(vname) = victim_name {
                if let Some(victim) = guard.remove(&vname) {
                    let _ = victim.db.checkpoint();
                }
            }
        }

        let path = self.db_path_for(validated_lower)?;
        let db = Database::open_with_budget(
            &path,
            self.db_config.clone(),
            Some(Arc::clone(&self.frame_budget)),
        )
        .map_err(|e| WireError::new(1105, "HY000", format!("failed to open database: {e}")))?;
        let initial_wal = db.wal_stats().bytes_written;
        let initial_dirty = if db.has_uncheckpointed_data() {
            now_ms
        } else {
            0
        };
        let entry = Arc::new(SharedDbEntry {
            db: Arc::new(db),
            last_checkpoint_wal_bytes: AtomicU64::new(initial_wal),
            dirty_since_ms: AtomicU64::new(initial_dirty),
            last_used_ms: AtomicU64::new(now_ms),
        });
        guard.insert(validated_lower.to_string(), Arc::clone(&entry));
        Ok(entry)
    }

    fn open_existing_db(&self, validated_lower: &str) -> Result<Arc<SharedDbEntry>, WireError> {
        if !self.db_exists(validated_lower)? {
            return Err(WireError::new(
                1049,
                "42000",
                format!("Unknown database '{validated_lower}'"),
            ));
        }
        self.open_or_create_db(validated_lower)
    }

    fn drop_db(&self, validated_lower: &str, if_exists: bool) -> Result<(), WireError> {
        let existed = self.db_exists(validated_lower)?;
        if !existed {
            if if_exists {
                return Ok(());
            }
            return Err(WireError::new(
                1008,
                "HY000",
                format!("Can't drop database '{validated_lower}'; database doesn't exist"),
            ));
        }
        let path = self.db_path_for(validated_lower)?;
        {
            let mut guard = self.databases.write().unwrap();
            if let Some(entry) = guard.get(validated_lower) {
                if Arc::strong_count(entry) > 1 {
                    return Err(WireError::new(
                        1008,
                        "HY000",
                        format!(
                            "Can't drop database '{validated_lower}'; database is in use by another session"
                        ),
                    ));
                }
            }
            guard.remove(validated_lower);
        }
        let _ = fs::remove_file(&path);
        let mut wal_os = path.as_os_str().to_os_string();
        wal_os.push(".wal");
        let _ = fs::remove_file(PathBuf::from(wal_os));
        Ok(())
    }

    fn clone_db(&self, src_lower: &str, dst_lower: &str) -> Result<(u64, u64), WireError> {
        if src_lower == dst_lower {
            return Err(WireError::new(
                1007,
                "HY000",
                "Source and destination database names must be distinct".to_string(),
            ));
        }
        if self.db_exists(dst_lower)? {
            return Err(WireError::new(
                1007,
                "HY000",
                format!("Can't clone database '{dst_lower}'; database already exists"),
            ));
        }
        let src_entry = self.open_existing_db(src_lower)?;
        let dst_path = self.db_path_for(dst_lower)?;

        let mut tmp_os = dst_path.as_os_str().to_os_string();
        tmp_os.push(format!(".clone.{}.tmp", std::process::id()));
        let tmp_path = PathBuf::from(tmp_os);
        let mut tmp_wal_os = tmp_path.as_os_str().to_os_string();
        tmp_wal_os.push(".wal");
        let tmp_wal_path = PathBuf::from(tmp_wal_os);
        let _ = fs::remove_file(&tmp_path);
        let _ = fs::remove_file(&tmp_wal_path);

        let mut dst_cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
        dst_cfg.page_size_bytes = src_entry.db.superblock().page_size as usize;
        dst_cfg.isolation = src_entry.db.superblock().isolation;
        dst_cfg.buffer_pool_mib = 16;

        let dst_db = Database::open(&tmp_path, dst_cfg).map_err(|e| {
            WireError::new(
                1105,
                "HY000",
                format!("failed initializing clone target: {e}"),
            )
        })?;

        let tables = src_entry.db.table_names();
        let hi = vec![0xFFu8; 16_384];
        let mut total_entries = 0u64;
        let mut tx = src_entry.db.begin_with(IsolationMode::Si);
        for tbl in &tables {
            if let Err(e) = dst_db.create_table(tbl) {
                tx.rollback();
                drop(dst_db);
                let _ = fs::remove_file(&tmp_path);
                let _ = fs::remove_file(&tmp_wal_path);
                return Err(WireError::new(
                    1105,
                    "HY000",
                    format!("clone create_table '{tbl}' failed: {e}"),
                ));
            }
            let kvs = match tx.scan_range(tbl, &[], &hi) {
                Ok(r) => r,
                Err(e) => {
                    tx.rollback();
                    drop(dst_db);
                    let _ = fs::remove_file(&tmp_path);
                    let _ = fs::remove_file(&tmp_wal_path);
                    return Err(WireError::new(
                        1105,
                        "HY000",
                        format!("clone scan '{tbl}' failed: {e}"),
                    ));
                }
            };
            total_entries = total_entries.saturating_add(kvs.len() as u64);
            if !kvs.is_empty() {
                if let Err(e) = dst_db.bulk_insert_table(tbl, kvs) {
                    tx.rollback();
                    drop(dst_db);
                    let _ = fs::remove_file(&tmp_path);
                    let _ = fs::remove_file(&tmp_wal_path);
                    return Err(WireError::new(
                        1105,
                        "HY000",
                        format!("clone bulk_insert '{tbl}' failed: {e}"),
                    ));
                }
            }
        }
        tx.rollback();

        if let Err(e) = dst_db.checkpoint() {
            drop(dst_db);
            let _ = fs::remove_file(&tmp_path);
            let _ = fs::remove_file(&tmp_wal_path);
            return Err(WireError::new(
                1105,
                "HY000",
                format!("clone checkpoint failed: {e}"),
            ));
        }
        drop(dst_db);
        let _ = fs::remove_file(&tmp_wal_path);
        fs::rename(&tmp_path, &dst_path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            WireError::new(1105, "HY000", format!("clone rename failed: {e}"))
        })?;
        Ok((tables.len() as u64, total_entries))
    }

    fn list_databases(&self) -> Vec<String> {
        let mut names: BTreeSet<String> = self.databases.read().unwrap().keys().cloned().collect();
        if let Ok(entries) = fs::read_dir(&self.data_dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("dinky") {
                    if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                        if self.validate_db_name(stem).is_ok() {
                            names.insert(stem.to_ascii_lowercase());
                        }
                    }
                }
            }
        }
        names.into_iter().collect()
    }
}

/// Multi-database wire-protocol SQL server with Unix socket (`0o660`) and/or TCP listeners,
/// shared server-wide [`FrameBudget`], connection admission cap, and background auto-checkpointing.
pub struct DinkySqlServer {
    data_dir: PathBuf,
    socket_path: Option<PathBuf>,
    tcp_addr: Option<SocketAddr>,
    rpc_socket_path: Option<PathBuf>,
    rpc_tcp_addr: Option<SocketAddr>,
    shared: Arc<ServerShared>,
    shutdown_flag: Arc<AtomicBool>,
    accept_handles: Vec<JoinHandle<()>>,
    checkpoint_handle: Option<JoinHandle<()>>,
    mdns_responder: Option<MdnsResponder>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
    stopped: bool,
}

impl DinkySqlServer {
    /// Starts the SQL & `DNKY` v2 RPC server on the configured Unix socket(s) and/or TCP address(es).
    pub fn start(config: SqlServerConfig) -> Result<Self, ServerError> {
        if config.unix_socket.is_none()
            && config.tcp_addr.is_none()
            && config.rpc_unix_socket.is_none()
            && config.rpc_tcp_addr.is_none()
        {
            return Err(ServerError::MalformedPayload(
                "at least one listener (unix_socket, tcp_addr, rpc_unix_socket, or rpc_tcp_addr) must be configured",
            ));
        }

        // 1. Ensure data_dir exists and canonicalize it for `dinkydb_sec::ensure_confined_path`.
        fs::create_dir_all(&config.data_dir)?;
        let data_dir = fs::canonicalize(&config.data_dir)?;

        let effective_autotune = if config.auto_tune.mode != AutoTuneMode::Off {
            config.auto_tune.clone()
        } else {
            config.db_config.auto_tune.clone()
        };

        let mut db_config = config.db_config;
        let page_size = db_config.page_size_bytes.max(4096);

        let (
            total_mib,
            raw_pages,
            swizzled_cap,
            per_db_cap_mib,
            max_connections,
            max_open_dbs,
            max_active_queries,
            query_mem_pool_bytes,
            base_work_mem_bytes,
            checkpoint_wal_bytes,
            checkpoint_interval,
            idle_connection_timeout,
            idle_in_tx_timeout,
            dynamic_stabilizer,
            rss_soft_limit_bytes,
            rss_hard_limit_bytes,
            autotune_plan,
        ) = if effective_autotune.mode != AutoTuneMode::Off {
            let resources = HostResources::probe(Some(&data_dir));
            let workload = scan_workload_snapshot(&data_dir);
            let plan = compute_autotune_plan(
                &effective_autotune,
                resources,
                workload,
                page_size,
                db_config.durability,
                config.auto_tune_overrides,
            );
            db_config.group_commit_window_us = plan.group_commit_window_us;
            db_config.wal_max_mib = ((plan.checkpoint_wal_bytes / (1024 * 1024)) as usize).max(4);
            db_config.work_mem_bytes = Some(plan.work_mem_bytes);
            if db_config.io_engine == IoEngineMode::Auto {
                db_config.io_engine = if plan.prefer_uring {
                    IoEngineMode::IoUringDirect
                } else {
                    IoEngineMode::Posix
                };
            }
            (
                plan.buffer_pool_mib,
                plan.raw_frame_pages,
                plan.swizzled_node_cap,
                plan.per_db_buffer_pool_mib,
                plan.max_connections,
                plan.max_open_dbs,
                plan.max_active_queries,
                plan.query_mem_pool_bytes,
                plan.work_mem_bytes,
                plan.checkpoint_wal_bytes,
                Duration::from_secs(plan.checkpoint_interval_secs),
                Duration::from_secs(plan.idle_connection_timeout_secs),
                Duration::from_secs(plan.idle_in_tx_timeout_secs),
                effective_autotune.dynamic_stabilizer,
                plan.rss_soft_limit_bytes,
                plan.rss_hard_limit_bytes,
                Some(plan),
            )
        } else {
            let total_mib = config.total_buffer_pool_mib.max(1);
            let budget_bytes = total_mib * 1024 * 1024;
            let raw_pages = ((budget_bytes * 5 / 8) / page_size).max(64);
            let swizzled_cap = (raw_pages / 8).clamp(32, 320);
            let per_db_cap_mib = (total_mib / 2).max(2);
            (
                total_mib,
                raw_pages,
                swizzled_cap,
                per_db_cap_mib,
                config.max_connections.max(1),
                config.max_open_dbs.max(4),
                config.max_active_queries.max(1),
                config.query_mem_pool_bytes.max(1024 * 1024),
                config.work_mem_bytes.max(1024),
                config.checkpoint_wal_bytes,
                config.checkpoint_interval,
                config.idle_connection_timeout,
                config.idle_in_tx_timeout,
                false,
                0,
                0,
                None,
            )
        };

        let frame_budget = FrameBudget::with_limits(raw_pages, swizzled_cap);
        db_config.buffer_pool_mib = db_config.buffer_pool_mib.min(per_db_cap_mib).max(1);

        let auth_store = AuthStore::open(&data_dir)?;
        let tls_identity = match config.tls {
            Some(ref tls_cfg) => Some(load_or_generate_tls(tls_cfg, &data_dir)?),
            None => None,
        };

        let shared = Arc::new(ServerShared {
            data_dir: data_dir.clone(),
            db_config,
            total_buffer_pool_mib: total_mib,
            frame_budget,
            password: config.password,
            auth_store,
            tls_identity,
            databases: RwLock::new(HashMap::new()),
            active_sessions: RwLock::new(HashMap::new()),
            next_conn_id: CachePadded(AtomicU32::new(1)),
            active_connections: CachePadded(AtomicUsize::new(0)),
            max_connections,
            max_open_dbs,
            query_gate: QueryGate::new(max_active_queries),
            query_mem_pool_bytes,
            base_work_mem_bytes,
            idle_connection_timeout,
            idle_in_tx_timeout,
            dynamic_stabilizer,
            rss_soft_limit_bytes,
            rss_hard_limit_bytes,
            rss_pressure_level: CachePadded(AtomicU8::new(0)),
            autotune_plan,
            total_connections: CachePadded(AtomicU64::new(0)),
            rejected_connections: CachePadded(AtomicU64::new(0)),
            total_queries: CachePadded(AtomicU64::new(0)),
            checkpoints_run: CachePadded(AtomicU64::new(0)),
            checkpoint_wal_bytes,
            checkpoint_interval,
            started_at: Instant::now(),
        });
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let workers: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
        let mut accept_handles = Vec::new();

        // 2. Bind optional Unix domain socket (`0o660`, removing stale socket files safely).
        // When `enable_legacy_sql_wire` is false, this primary socket speaks native `DNKY` v2 RPC!
        let legacy_wire = config.enable_legacy_sql_wire;
        #[cfg(unix)]
        let socket_path = if let Some(sock_path) = config.unix_socket {
            if let Ok(meta) = fs::symlink_metadata(&sock_path) {
                if !meta.file_type().is_socket() {
                    return Err(ServerError::InvalidSocketPath(
                        sock_path.display().to_string(),
                    ));
                }
                fs::remove_file(&sock_path)?;
            }
            if let Some(parent) = sock_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            let listener = UnixListener::bind(&sock_path)?;
            fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o660))?;

            let sh = Arc::clone(&shared);
            let sd = Arc::clone(&shutdown_flag);
            let wk = Arc::clone(&workers);
            if legacy_wire {
                accept_handles.push(thread::spawn(move || {
                    unix_accept_loop(listener, sh, sd, wk);
                }));
            } else {
                accept_handles.push(thread::spawn(move || {
                    rpc_unix_accept_loop(listener, sh, sd, wk);
                }));
            }
            Some(sock_path)
        } else {
            None
        };
        #[cfg(not(unix))]
        let socket_path: Option<PathBuf> = if let Some(sock_path) = config.unix_socket {
            return Err(ServerError::InvalidSocketPath(format!(
                "Unix sockets are not supported on this platform: {}",
                sock_path.display()
            )));
        } else {
            None
        };

        // 3. Bind optional legacy v10 TCP listener (omitted completely when `enable_legacy_sql_wire` is false).
        let tcp_addr = if legacy_wire {
            if let Some(addr) = config.tcp_addr {
                let listener = TcpListener::bind(addr)?;
                let bound = listener.local_addr()?;

                let sh = Arc::clone(&shared);
                let sd = Arc::clone(&shutdown_flag);
                let wk = Arc::clone(&workers);
                accept_handles.push(thread::spawn(move || {
                    tcp_accept_loop(listener, sh, sd, wk);
                }));
                Some(bound)
            } else {
                None
            }
        } else {
            None
        };

        // 3b. Bind optional native `DNKY` v2 binary RPC Unix socket (`0o660`) and TCP listener.
        #[cfg(unix)]
        let rpc_socket_path = if let Some(rpc_path) = config.rpc_unix_socket {
            if let Ok(meta) = fs::symlink_metadata(&rpc_path) {
                if !meta.file_type().is_socket() {
                    return Err(ServerError::InvalidSocketPath(
                        rpc_path.display().to_string(),
                    ));
                }
                fs::remove_file(&rpc_path)?;
            }
            if let Some(parent) = rpc_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            let listener = UnixListener::bind(&rpc_path)?;
            fs::set_permissions(&rpc_path, fs::Permissions::from_mode(0o660))?;

            let sh = Arc::clone(&shared);
            let sd = Arc::clone(&shutdown_flag);
            let wk = Arc::clone(&workers);
            accept_handles.push(thread::spawn(move || {
                rpc_unix_accept_loop(listener, sh, sd, wk);
            }));
            Some(rpc_path)
        } else {
            None
        };
        #[cfg(not(unix))]
        let rpc_socket_path: Option<PathBuf> = if let Some(rpc_path) = config.rpc_unix_socket {
            return Err(ServerError::InvalidSocketPath(format!(
                "Unix sockets are not supported on this platform: {}",
                rpc_path.display()
            )));
        } else {
            None
        };

        let rpc_tcp_addr = if let Some(addr) = config.rpc_tcp_addr {
            let listener = TcpListener::bind(addr)?;
            let bound = listener.local_addr()?;

            let sh = Arc::clone(&shared);
            let sd = Arc::clone(&shutdown_flag);
            let wk = Arc::clone(&workers);
            accept_handles.push(thread::spawn(move || {
                rpc_tcp_accept_loop(listener, sh, sd, wk);
            }));
            Some(bound)
        } else {
            None
        };

        // 4. Spawn background WAL / MVCC overlay auto-checkpoint worker.
        let ck_shared = Arc::clone(&shared);
        let ck_shutdown = Arc::clone(&shutdown_flag);
        let checkpoint_handle = Some(thread::spawn(move || {
            background_checkpoint_loop(ck_shared, ck_shutdown);
        }));

        // 5. Spawn opt-in RFC 6762 mDNS LAN discovery responder when `--lan-discover` is enabled.
        let mdns_responder = if config.lan_discover {
            if let Some(rpc_addr) = rpc_tcp_addr {
                let ad = MdnsAdvertisement::for_server(
                    rpc_addr,
                    env!("CARGO_PKG_VERSION"),
                    shared.tls_identity.is_some(),
                    shared.auth_is_required(),
                    shared.tls_identity.as_ref().map(|t| t.cert_sha256.as_str()),
                );
                Some(MdnsResponder::start(
                    ad,
                    config.mdns_bind_override,
                    Arc::clone(&shutdown_flag),
                )?)
            } else {
                None
            }
        } else {
            None
        };

        Ok(Self {
            data_dir,
            socket_path,
            tcp_addr,
            rpc_socket_path,
            rpc_tcp_addr,
            shared,
            shutdown_flag,
            accept_handles,
            checkpoint_handle,
            mdns_responder,
            workers,
            stopped: false,
        })
    }

    /// Returns the SHA-256 hex fingerprint of the server's leaf TLS 1.3 certificate, if TLS is enabled.
    #[inline]
    pub fn tls_cert_sha256(&self) -> Option<&str> {
        self.shared
            .tls_identity
            .as_ref()
            .map(|id| id.cert_sha256.as_str())
    }

    /// Returns the server's TLS 1.3 `ServerConfig` so co-hosted bridges (`dinky serve --web --web-tls`)
    /// can reuse the daemon's certificate identity cleanly.
    #[inline]
    pub fn tls_server_config(&self) -> Option<Arc<rustls::ServerConfig>> {
        self.shared
            .tls_identity
            .as_ref()
            .map(|id| Arc::clone(&id.server_config))
    }

    /// Returns `true` when password or multi-user authentication is required for client sessions.
    #[inline]
    pub fn auth_enabled(&self) -> bool {
        self.shared.auth_is_required()
    }

    /// Returns the bound UDP address of the opt-in mDNS discovery responder, if enabled.
    #[inline]
    pub fn mdns_local_addr(&self) -> Option<SocketAddr> {
        self.mdns_responder.as_ref().map(MdnsResponder::local_addr)
    }

    /// Returns the bound Unix socket path, if configured.
    #[inline]
    pub fn socket_path(&self) -> Option<&Path> {
        self.socket_path.as_deref()
    }

    /// Returns the bound TCP socket address, if configured.
    #[inline]
    pub fn tcp_addr(&self) -> Option<SocketAddr> {
        self.tcp_addr
    }

    /// Returns the bound native `DNKY` v2 binary RPC Unix socket path, if configured.
    #[inline]
    pub fn rpc_socket_path(&self) -> Option<&Path> {
        self.rpc_socket_path.as_deref()
    }

    /// Returns the bound native `DNKY` v2 binary RPC TCP address, if configured.
    #[inline]
    pub fn rpc_tcp_addr(&self) -> Option<SocketAddr> {
        self.rpc_tcp_addr
    }

    /// Returns the canonical database directory path.
    #[inline]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Returns the resolved [`AutoTunePlan`] when auto-tuning is enabled.
    #[inline]
    pub fn autotune_plan(&self) -> Option<&AutoTunePlan> {
        self.shared.autotune_plan.as_ref()
    }

    /// Returns the effective server-wide buffer pool budget in MiB.
    #[inline]
    pub fn effective_buffer_pool_mib(&self) -> usize {
        self.shared.total_buffer_pool_mib
    }

    /// Returns the effective maximum concurrent client connection cap.
    #[inline]
    pub fn effective_max_connections(&self) -> usize {
        self.shared.max_connections
    }

    /// Signals graceful shutdown, joins accept/worker/checkpoint threads, checkpoints open databases,
    /// and unlinks the Unix socket file.
    pub fn shutdown(mut self) {
        self.stop_and_cleanup();
    }

    fn stop_and_cleanup(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        self.shutdown_flag.store(true, Ordering::Release);

        // Wake all blocking accept() threads immediately via self-connect (0ms shutdown, 0 polling).
        #[cfg(unix)]
        if let Some(ref sock) = self.socket_path {
            let _ = std::os::unix::net::UnixStream::connect(sock);
        }
        #[cfg(unix)]
        if let Some(ref rpc_sock) = self.rpc_socket_path {
            let _ = std::os::unix::net::UnixStream::connect(rpc_sock);
        }
        if let Some(addr) = self.tcp_addr {
            let _ = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(50));
        }
        if let Some(addr) = self.rpc_tcp_addr {
            let _ = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(50));
        }

        for handle in self.accept_handles.drain(..) {
            let _ = handle.join();
        }
        if let Some(mut mdns) = self.mdns_responder.take() {
            mdns.join();
        }
        if let Some(ck) = self.checkpoint_handle.take() {
            let _ = ck.join();
        }
        let handles: Vec<JoinHandle<()>> = {
            let mut guard = self.workers.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for handle in handles {
            let _ = handle.join();
        }
        if let Ok(dbs) = self.shared.databases.read() {
            for entry in dbs.values() {
                let _ = entry.db.checkpoint();
            }
        }
        if let Some(ref sock) = self.socket_path {
            let _ = fs::remove_file(sock);
        }
        if let Some(ref rpc_sock) = self.rpc_socket_path {
            let _ = fs::remove_file(rpc_sock);
        }
    }
}

impl Drop for DinkySqlServer {
    fn drop(&mut self) {
        self.stop_and_cleanup();
    }
}

fn background_checkpoint_loop(shared: Arc<ServerShared>, shutdown: Arc<AtomicBool>) {
    let half_interval = (shared.checkpoint_interval / 2).max(CHECKPOINT_SLEEP_SLICE);
    let wake_period = CHECKPOINT_WAKE_MAX.min(half_interval);
    let interval_ms = (shared.checkpoint_interval.as_millis() as u64).max(1);
    let mut rr_cursor = 0usize;

    while !shutdown.load(Ordering::Acquire) {
        let mut slept = Duration::ZERO;
        while slept < wake_period && !shutdown.load(Ordering::Acquire) {
            let step = CHECKPOINT_SLEEP_SLICE.min(wake_period.saturating_sub(slept));
            thread::sleep(step);
            slept += step;
        }
        if shutdown.load(Ordering::Acquire) {
            break;
        }

        // 1. Live RSS / cgroup stabilizer: detect memory pressure early and shed clean caches
        //    + force dirty overlay checkpoint before kernel cgroup throttling or OOM kill.
        let mut rss_pressure = 0u8;
        if shared.dynamic_stabilizer && shared.rss_soft_limit_bytes > 0 {
            if let Some(rss) = probe_current_rss_bytes() {
                if rss >= shared.rss_hard_limit_bytes {
                    rss_pressure = 2;
                    shared.rss_pressure_level.store(2, Ordering::Release);
                    shared.frame_budget.shrink_clean_caches();
                } else if rss >= shared.rss_soft_limit_bytes {
                    rss_pressure = 1;
                    shared.rss_pressure_level.store(1, Ordering::Release);
                    shared.frame_budget.shrink_clean_caches();
                } else if rss < (shared.rss_soft_limit_bytes * 90) / 100 {
                    shared.rss_pressure_level.store(0, Ordering::Release);
                } else {
                    rss_pressure = shared.rss_pressure_level.load(Ordering::Acquire);
                }
            }
        }

        let entries: Vec<Arc<SharedDbEntry>> =
            shared.databases.read().unwrap().values().cloned().collect();
        if entries.is_empty() {
            continue;
        }
        let n = entries.len();
        let start = rr_cursor % n;
        rr_cursor = rr_cursor.wrapping_add(1);
        let now_ms = shared.elapsed_ms();

        // 2. Round-robin fair checkpointing across all open DBs so one huge DB cannot starve peers.
        for offset in 0..n {
            if shutdown.load(Ordering::Acquire) {
                break;
            }
            let entry = &entries[(start + offset) % n];
            let cur_wal = entry.db.wal_stats().bytes_written;
            let last_wal = entry.last_checkpoint_wal_bytes.load(Ordering::Acquire);
            let wal_delta = cur_wal.saturating_sub(last_wal);
            let has_overlay = entry.db.has_uncheckpointed_data();

            if !has_overlay && wal_delta == 0 {
                entry.dirty_since_ms.store(0, Ordering::Release);
                continue;
            }

            entry.mark_dirty(now_ms);
            let dirty_since = entry.dirty_since_ms.load(Ordering::Acquire);
            let age_ms = now_ms.saturating_sub(dirty_since);

            let wal_exceeded =
                shared.checkpoint_wal_bytes > 0 && wal_delta >= shared.checkpoint_wal_bytes;
            let age_exceeded = has_overlay && age_ms >= interval_ms;
            let pressure_flush = rss_pressure > 0 && has_overlay;

            if (wal_exceeded || age_exceeded || pressure_flush) && entry.db.checkpoint().is_ok() {
                let post_wal = entry.db.wal_stats().bytes_written;
                entry
                    .last_checkpoint_wal_bytes
                    .store(post_wal, Ordering::Release);
                if entry.db.has_uncheckpointed_data() {
                    entry
                        .dirty_since_ms
                        .store(shared.elapsed_ms(), Ordering::Release);
                } else {
                    entry.dirty_since_ms.store(0, Ordering::Release);
                }
                shared.checkpoints_run.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(unix)]
fn unix_accept_loop(
    listener: UnixListener,
    shared: Arc<ServerShared>,
    shutdown: Arc<AtomicBool>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
) {
    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                let Some(permit) = ConnectionGuard::try_acquire(&shared) else {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));
                    let err = WireError::new(1040, "08004", "Too many connections");
                    let _ = send_err_packet(&mut stream, 0, &err);
                    continue;
                };

                let mut guard = workers.lock().unwrap_or_else(|e| e.into_inner());
                guard.retain(|h| !h.is_finished());

                let sh = Arc::clone(&shared);
                let sd = Arc::clone(&shutdown);
                if let Ok(h) = thread::Builder::new()
                    .name("dinky-unix".into())
                    .stack_size(512 * 1024)
                    .spawn(move || {
                        let _permit = permit;
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(CLIENT_IO_TIMEOUT));
                        let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));
                        if let Ok(writer_stream) = stream.try_clone() {
                            serve_connection(stream, writer_stream, sh, sd);
                        }
                    })
                {
                    guard.push(h);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn tcp_accept_loop(
    listener: TcpListener,
    shared: Arc<ServerShared>,
    shutdown: Arc<AtomicBool>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
) {
    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                let Some(permit) = ConnectionGuard::try_acquire(&shared) else {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));
                    let err = WireError::new(1040, "08004", "Too many connections");
                    let _ = send_err_packet(&mut stream, 0, &err);
                    continue;
                };

                let mut guard = workers.lock().unwrap_or_else(|e| e.into_inner());
                guard.retain(|h| !h.is_finished());

                let sh = Arc::clone(&shared);
                let sd = Arc::clone(&shutdown);
                if let Ok(h) = thread::Builder::new()
                    .name("dinky-tcp".into())
                    .stack_size(512 * 1024)
                    .spawn(move || {
                        let _permit = permit;
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_nodelay(true);
                        let _ = stream.set_read_timeout(Some(CLIENT_IO_TIMEOUT));
                        let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));
                        if let Ok(writer_stream) = stream.try_clone() {
                            serve_connection(stream, writer_stream, sh, sd);
                        }
                    })
                {
                    guard.push(h);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

// ======================================================================
// Per-Connection Session State
// ======================================================================

#[derive(Debug, Clone)]
struct WireError {
    code: u16,
    sql_state: &'static str,
    message: String,
}

impl WireError {
    fn new(code: u16, sql_state: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            sql_state,
            message: message.into(),
        }
    }

    fn from_exec(err: ExecError) -> Self {
        match err {
            ExecError::TableNotFound(t) => {
                Self::new(1146, "42S02", format!("Table '{t}' doesn't exist"))
            }
            ExecError::ColumnNotFound(c) => {
                Self::new(1054, "42S22", format!("Unknown column '{c}'"))
            }
            ExecError::Constraint(msg) => Self::new(1062, "23000", msg),
            ExecError::Sql(e) => Self::new(1064, "42000", e.to_string()),
            ExecError::DivisionByZero => Self::new(1365, "22012", "Division by zero"),
            ExecError::Tx(e) => Self::new(1213, "40001", e.to_string()),
            other => Self::new(1105, "HY000", other.to_string()),
        }
    }
}

#[derive(Debug, Clone)]
struct PreparedStmt {
    sql: String,
    num_params: usize,
    param_types: Vec<(u8, u8)>,
    /// Optional target SQL column types inferred from AST + catalog so string-encoded wire
    /// numeric parameters (`WIRE_TYPE_VAR_STRING` "42" for an `INT` column) coerce safely.
    param_hints: Vec<Option<DataType>>,
    long_data: HashMap<usize, Vec<u8>>,
}

struct Session {
    conn_id: u32,
    username: String,
    principal: SessionPrincipal,
    active_db: Option<String>,
    db_entry: Option<Arc<SharedDbEntry>>,
    engine: Option<QueryEngine>,
    in_tx: bool,
    autocommit: bool,
    last_insert_id: u64,
    affected_rows: u64,
    next_stmt_id: u32,
    prepared_stmts: HashMap<u32, PreparedStmt>,
    client_caps: u32,
}

impl Session {
    fn new(conn_id: u32) -> Self {
        Self {
            conn_id,
            username: "root".to_string(),
            principal: SessionPrincipal::admin("root", true),
            active_db: None,
            db_entry: None,
            engine: None,
            in_tx: false,
            autocommit: true,
            last_insert_id: 0,
            affected_rows: 0,
            next_stmt_id: 1,
            prepared_stmts: HashMap::new(),
            client_caps: 0,
        }
    }

    fn status_flags(&self, more_results: bool) -> u16 {
        let mut flags = SERVER_STATUS_NO_BACKSLASH_ESCAPES;
        if self.in_tx {
            flags |= SERVER_STATUS_IN_TRANS;
        }
        if self.autocommit {
            flags |= SERVER_STATUS_AUTOCOMMIT;
        }
        if more_results {
            flags |= SERVER_MORE_RESULTS_EXISTS;
        }
        flags
    }

    /// Detaches the active database, rolling back any open transaction and clearing cached
    /// prepared statements so re-authentication can never retain a prior principal's DB handle.
    fn detach_database(&mut self) {
        if self.in_tx {
            if let Some(ref engine) = self.engine {
                let _ = engine.execute_sql("ROLLBACK");
            }
            self.in_tx = false;
        }
        self.prepared_stmts.clear();
        self.last_insert_id = 0;
        self.affected_rows = 0;
        self.active_db = None;
        self.db_entry = None;
        self.engine = None;
    }

    fn switch_database(&mut self, shared: &ServerShared, raw_name: &str) -> Result<(), WireError> {
        let name = shared.validate_db_name(raw_name)?;
        if !self.principal.can_access_db(&name) {
            return Err(WireError::new(
                1044,
                "42000",
                format!(
                    "Access denied for user '{}' to database '{name}'",
                    self.principal.username
                ),
            ));
        }
        // Roll back any open transaction on the previous DB before detaching it so locks/snapshots
        // are released cleanly, and discard previous-DB prepared statements so stale `stmt_id`s
        // cannot leak or execute against the wrong database.
        self.detach_database();
        let entry = shared.open_existing_db(&name)?;
        let engine = entry.db.query_engine();
        engine.set_allow_attach(false);
        self.active_db = Some(name);
        self.db_entry = Some(entry);
        self.engine = Some(engine);
        Ok(())
    }

    /// Ensures a lightweight `QueryEngine` session is bound to the active database
    /// (lazily opening `"default"` if no `USE` was run). Peer DDL mutations propagate
    /// automatically through `Database`'s shared `Arc<SharedCatalog>` with zero disk rescan.
    fn ensure_engine(&mut self, shared: &ServerShared) -> Result<&QueryEngine, WireError> {
        if let Some(ref cur_db) = self.active_db {
            if !self.principal.can_access_db(cur_db) {
                let denied_db = cur_db.clone();
                self.detach_database();
                return Err(WireError::new(
                    1044,
                    "42000",
                    format!(
                        "Access denied for user '{}' to database '{denied_db}'",
                        self.principal.username
                    ),
                ));
            }
        }
        if self.db_entry.is_none() {
            if !self.principal.can_access_db(DEFAULT_DB_NAME) {
                return Err(WireError::new(
                    1044,
                    "42000",
                    format!(
                        "Access denied for user '{}' to database '{DEFAULT_DB_NAME}'",
                        self.principal.username
                    ),
                ));
            }
            let entry = shared.open_or_create_db(DEFAULT_DB_NAME)?;
            self.active_db = Some(DEFAULT_DB_NAME.to_string());
            let eng = entry.db.query_engine();
            eng.set_allow_attach(false);
            self.engine = Some(eng);
            self.db_entry = Some(entry);
            self.in_tx = false;
        }
        Ok(self.engine.as_ref().unwrap())
    }
}

enum QueryOutcome {
    Ok {
        affected_rows: u64,
        last_insert_id: u64,
    },
    Rows {
        columns: Vec<String>,
        rows: Vec<Vec<Value>>,
    },
}

// ======================================================================
// Connection Handshake & Command Loop
// ======================================================================

fn serve_connection<R: Read, W: Write>(
    read_half: R,
    write_half: W,
    shared: Arc<ServerShared>,
    shutdown: Arc<AtomicBool>,
) {
    let mut reader = BufReader::new(read_half);
    let mut writer = BufWriter::new(write_half);

    let conn_id = shared.next_conn_id.fetch_add(1, Ordering::Relaxed);
    let track = SessionTrackGuard::register(&shared, conn_id, "sql-v10");
    let mut session = Session::new(conn_id);

    // 1. Generate 20-byte non-zero random scramble and send `HandshakeV10` (seq = 0).
    let scramble = generate_scramble();
    if send_handshake_v10(&mut writer, conn_id, &scramble).is_err() {
        return;
    }

    // 2. Read `HandshakeResponse41` (seq = 1) with tight pre-auth payload cap (64 KiB).
    const MAX_PREAUTH_PACKET_BYTES: usize = 64 * 1024;
    let (seq, hs_payload) =
        match read_packet_blocking(&mut reader, &shutdown, MAX_PREAUTH_PACKET_BYTES) {
            Ok(Some(pkt)) => pkt,
            _ => return,
        };
    let next_seq = seq.wrapping_add(1);
    let hs = match parse_handshake_response(&hs_payload) {
        Ok(h) => h,
        Err(err) => {
            let _ = send_err_packet(&mut writer, next_seq, &err);
            return;
        }
    };
    session.client_caps = hs.client_caps;
    if !hs.username.is_empty() {
        session.username = hs.username;
    }

    if shared.auth_is_required() {
        let mut authed: Option<SessionPrincipal> = None;
        if let Some(ref expected_pw) = shared.password {
            if verify_native_password(&hs.auth_response, expected_pw, &scramble) {
                authed = Some(SessionPrincipal::admin(session.username.clone(), true));
            }
        }
        if authed.is_none() {
            if let Ok(raw_pw) = std::str::from_utf8(&hs.auth_response) {
                let raw_pw = raw_pw.trim_end_matches('\0');
                if let Some(info) = shared.authenticate_credentials(&session.username, raw_pw) {
                    authed = Some(SessionPrincipal::from_auth_info(info));
                }
            }
        }
        let Some(principal) = authed else {
            let err = WireError::new(
                1045,
                "28000",
                format!("Access denied for user '{}'@'localhost'", session.username),
            );
            let _ = send_err_packet(&mut writer, next_seq, &err);
            return;
        };
        session.principal = principal;
    } else {
        session.principal = SessionPrincipal::admin(session.username.clone(), true);
    }
    track
        .entry
        .set_status(&session.principal.username, "", "idle", "");

    if let Some(ref initial_db) = hs.database {
        if !initial_db.is_empty() {
            if let Err(err) = session.switch_database(&shared, initial_db) {
                let _ = send_err_packet(&mut writer, next_seq, &err);
                return;
            }
        }
    }

    if send_ok_packet(&mut writer, next_seq, 0, 0, session.status_flags(false)).is_err() {
        return;
    }

    // 3. Main wire command dispatch loop.
    while !shutdown.load(Ordering::Acquire) && !track.entry.killed.load(Ordering::Acquire) {
        let (pkt_seq, payload) =
            match read_packet_blocking(&mut reader, &shutdown, MAX_PACKET_PAYLOAD) {
                Ok(Some(pkt)) => pkt,
                Ok(None) | Err(_) => break,
            };
        if payload.is_empty() {
            break;
        }
        let cmd = payload[0];
        let body = &payload[1..];
        let resp_seq = pkt_seq.wrapping_add(1);

        match cmd {
            COM_QUIT => break,
            COM_PING => {
                if send_ok_packet(&mut writer, resp_seq, 0, 0, session.status_flags(false)).is_err()
                {
                    break;
                }
            }
            COM_INIT_DB => {
                let db_name = String::from_utf8_lossy(body);
                let res = match session.switch_database(&shared, &db_name) {
                    Ok(()) => {
                        send_ok_packet(&mut writer, resp_seq, 0, 0, session.status_flags(false))
                    }
                    Err(err) => send_err_packet(&mut writer, resp_seq, &err),
                };
                if res.is_err() {
                    break;
                }
            }
            COM_FIELD_LIST => {
                // Minimal response for legacy `COM_FIELD_LIST` table inspection: EOF.
                if send_eof_packet(&mut writer, resp_seq, session.status_flags(false)).is_err() {
                    break;
                }
            }
            COM_QUERY => {
                let sql = match std::str::from_utf8(body) {
                    Ok(s) => s,
                    Err(_) => {
                        let err = WireError::new(1300, "HY000", "Invalid UTF-8 SQL query");
                        if send_err_packet(&mut writer, resp_seq, &err).is_err() {
                            break;
                        }
                        continue;
                    }
                };
                if handle_com_query(&mut writer, &mut session, &shared, sql, resp_seq).is_err() {
                    break;
                }
            }
            COM_STMT_PREPARE => {
                let sql = match std::str::from_utf8(body) {
                    Ok(s) => s,
                    Err(_) => {
                        let err = WireError::new(1300, "HY000", "Invalid UTF-8 prepared SQL");
                        if send_err_packet(&mut writer, resp_seq, &err).is_err() {
                            break;
                        }
                        continue;
                    }
                };
                if handle_stmt_prepare(&mut writer, &mut session, &shared, sql, resp_seq).is_err() {
                    break;
                }
            }
            COM_STMT_EXECUTE => {
                if handle_stmt_execute(&mut writer, &mut session, &shared, body, resp_seq).is_err()
                {
                    break;
                }
            }
            COM_STMT_SEND_LONG_DATA => {
                handle_stmt_send_long_data(&mut session, body);
                // Protocol specifies NO response packet for `COM_STMT_SEND_LONG_DATA`.
            }
            COM_STMT_CLOSE => {
                if body.len() >= 4 {
                    let stmt_id = u32::from_le_bytes(body[0..4].try_into().unwrap());
                    session.prepared_stmts.remove(&stmt_id);
                }
                // Protocol specifies NO response packet for `COM_STMT_CLOSE`.
            }
            COM_STMT_RESET => {
                let res = if body.len() >= 4 {
                    let stmt_id = u32::from_le_bytes(body[0..4].try_into().unwrap());
                    if let Some(st) = session.prepared_stmts.get_mut(&stmt_id) {
                        st.long_data.clear();
                        send_ok_packet(&mut writer, resp_seq, 0, 0, session.status_flags(false))
                    } else {
                        send_err_packet(
                            &mut writer,
                            resp_seq,
                            &WireError::new(
                                1243,
                                "HY000",
                                format!("Unknown prepared statement handler ({stmt_id})"),
                            ),
                        )
                    }
                } else {
                    send_err_packet(
                        &mut writer,
                        resp_seq,
                        &WireError::new(1243, "HY000", "Malformed COM_STMT_RESET packet"),
                    )
                };
                if res.is_err() {
                    break;
                }
            }
            other => {
                let err =
                    WireError::new(1047, "08S01", format!("Unsupported command 0x{other:02X}"));
                if send_err_packet(&mut writer, resp_seq, &err).is_err() {
                    break;
                }
            }
        }
    }

    // Cleanly roll back any dangling uncommitted transaction on client disconnect.
    if session.in_tx {
        if let Some(ref engine) = session.engine {
            let _ = engine.execute_sql("ROLLBACK");
        }
    }
}

// ======================================================================
// Native `DNKY` v2 Binary RPC & Multi-Database Typed SQL Transport
// ======================================================================

#[cfg(unix)]
fn rpc_unix_accept_loop(
    listener: UnixListener,
    shared: Arc<ServerShared>,
    shutdown: Arc<AtomicBool>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
) {
    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                let Some(permit) = ConnectionGuard::try_acquire(&shared) else {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));
                    let _ = send_rpc_response(
                        &mut stream,
                        &Response::Err("[SQLSTATE:08004] Too many connections".into()),
                        false,
                    );
                    continue;
                };

                let mut guard = workers.lock().unwrap_or_else(|e| e.into_inner());
                guard.retain(|h| !h.is_finished());

                let sh = Arc::clone(&shared);
                let sd = Arc::clone(&shutdown);
                if let Ok(h) = thread::Builder::new()
                    .name("dinky-rpc-ux".into())
                    .stack_size(512 * 1024)
                    .spawn(move || {
                        let _permit = permit;
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(CLIENT_IO_TIMEOUT));
                        let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));
                        if let Ok(writer_stream) = stream.try_clone() {
                            serve_rpc_connection(
                                RpcTransport::Plain {
                                    reader: BufReader::with_capacity(32 * 1024, stream),
                                    writer: BufWriter::with_capacity(32 * 1024, writer_stream),
                                },
                                sh,
                                sd,
                                false,
                            );
                        }
                    })
                {
                    guard.push(h);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn rpc_tcp_accept_loop(
    listener: TcpListener,
    shared: Arc<ServerShared>,
    shutdown: Arc<AtomicBool>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
) {
    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                let Some(permit) = ConnectionGuard::try_acquire(&shared) else {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));
                    let _ = send_rpc_response(
                        &mut stream,
                        &Response::Err("[SQLSTATE:08004] Too many connections".into()),
                        false,
                    );
                    continue;
                };

                let mut guard = workers.lock().unwrap_or_else(|e| e.into_inner());
                guard.retain(|h| !h.is_finished());

                let sh = Arc::clone(&shared);
                let sd = Arc::clone(&shutdown);
                if let Ok(h) = thread::Builder::new()
                    .name("dinky-rpc-tcp".into())
                    .stack_size(512 * 1024)
                    .spawn(move || {
                        let _permit = permit;
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_nodelay(true);
                        let _ = stream.set_read_timeout(Some(CLIENT_IO_TIMEOUT));
                        let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));
                        if let Some(ref tls_id) = sh.tls_identity {
                            let Ok(mut conn) =
                                rustls::ServerConnection::new(Arc::clone(&tls_id.server_config))
                            else {
                                return;
                            };
                            // Complete TLS 1.3 handshake inside worker thread with bounded timeout
                            // so slow or non-TLS peers cannot stall the accept loop.
                            let deadline = Instant::now() + Duration::from_secs(5);
                            while conn.is_handshaking() && !sd.load(Ordering::Acquire) {
                                match conn.complete_io(&mut stream) {
                                    Ok(_) => {}
                                    Err(ref e)
                                        if matches!(
                                            e.kind(),
                                            io::ErrorKind::WouldBlock
                                                | io::ErrorKind::TimedOut
                                                | io::ErrorKind::Interrupted
                                        ) =>
                                    {
                                        if Instant::now() >= deadline {
                                            return;
                                        }
                                    }
                                    Err(_) => return,
                                }
                            }
                            if conn.is_handshaking() {
                                return;
                            }
                            let tls_stream = rustls::StreamOwned::new(conn, stream);
                            serve_rpc_connection(
                                RpcTransport::<std::net::TcpStream, std::net::TcpStream>::Tls(
                                    Box::new(tls_stream),
                                ),
                                sh,
                                sd,
                                true,
                            );
                        } else if let Ok(writer_stream) = stream.try_clone() {
                            serve_rpc_connection(
                                RpcTransport::Plain {
                                    reader: BufReader::with_capacity(32 * 1024, stream),
                                    writer: BufWriter::with_capacity(32 * 1024, writer_stream),
                                },
                                sh,
                                sd,
                                true,
                            );
                        }
                    })
                {
                    guard.push(h);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

enum RpcTransport<R: Read, W: Write> {
    Plain {
        reader: BufReader<R>,
        writer: BufWriter<W>,
    },
    Tls(Box<rustls::StreamOwned<rustls::ServerConnection, std::net::TcpStream>>),
}

impl<R: Read, W: Write> RpcTransport<R, W> {
    fn read_frame_into(&mut self, buf: &mut Vec<u8>) -> Result<(crate::Opcode, u8), ClientError> {
        match self {
            Self::Plain { reader, .. } => crate::protocol::read_frame_into(reader, buf),
            Self::Tls(tls) => crate::protocol::read_frame_into(tls, buf),
        }
    }

    fn send_response(&mut self, response: &Response, allow_lz4: bool) -> Result<(), ServerError> {
        match self {
            Self::Plain { writer, .. } => send_rpc_response(writer, response, allow_lz4),
            Self::Tls(tls) => send_rpc_response(tls, response, allow_lz4),
        }
    }
}

fn send_rpc_response<W: Write>(
    writer: &mut W,
    response: &Response,
    allow_lz4: bool,
) -> Result<(), ServerError> {
    let (op, payload) = response.encode()?;
    write_frame_adaptive(writer, op, &payload, allow_lz4)?;
    Ok(())
}

fn serve_rpc_connection<R: Read, W: Write>(
    mut transport: RpcTransport<R, W>,
    shared: Arc<ServerShared>,
    shutdown: Arc<AtomicBool>,
    default_lz4: bool,
) {
    let mut rx_buf = Vec::with_capacity(4096);

    let conn_id = shared.next_conn_id.fetch_add(1, Ordering::Relaxed);
    let track = SessionTrackGuard::register(&shared, conn_id, "dnky-v2");
    let mut session = Session::new(conn_id);
    session.client_caps = SERVER_CAPABILITIES;
    session.principal = if shared.auth_is_required() {
        SessionPrincipal::unauthenticated()
    } else {
        SessionPrincipal::admin("root", true)
    };
    let mut last_activity = Instant::now();
    let mut tx_last_activity: Option<Instant> = None;

    while !shutdown.load(Ordering::Acquire) && !track.entry.killed.load(Ordering::Acquire) {
        let (op, flags) = match transport.read_frame_into(&mut rx_buf) {
            Ok(frame) => {
                last_activity = Instant::now();
                frame
            }
            Err(ClientError::Io(ref err))
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                // Auto-rollback abandoned idle-in-transaction sessions so one forgotten client
                // can never pin `min_active_snapshot()` and starve MVCC GC / WAL truncation.
                if session.in_tx
                    && !shared.idle_in_tx_timeout.is_zero()
                    && tx_last_activity.is_some_and(|t| t.elapsed() >= shared.idle_in_tx_timeout)
                {
                    if let Some(ref engine) = session.engine {
                        let _ = engine.execute_sql("ROLLBACK");
                    }
                    session.in_tx = false;
                    tx_last_activity = None;
                }
                if !session.in_tx
                    && !shared.idle_connection_timeout.is_zero()
                    && last_activity.elapsed() >= shared.idle_connection_timeout
                {
                    break;
                }
                continue;
            }
            Err(ClientError::Io(ref err)) if err.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(err @ ClientError::BadMagic)
            | Err(err @ ClientError::FrameTooLarge { .. })
            | Err(err @ ClientError::InvalidOpcode(_))
            | Err(err @ ClientError::ChecksumMismatch) => {
                let _ = transport.send_response(&Response::Err(err.to_string()), false);
                break;
            }
            Err(_) => break,
        };
        let payload = rx_buf.as_slice();

        let resp = match Request::decode(op, payload) {
            Ok(req) => {
                let db_label = session.active_db.as_deref().unwrap_or("");
                let query_hint = match &req {
                    Request::QuerySql { sql, .. } => sql.as_str(),
                    Request::PrepareSql { sql } => sql.as_str(),
                    Request::ExecPrepared { .. } => "<prepared>",
                    Request::QueryScalar { .. } => "<scalar>",
                    Request::ExecMorsel { .. } => "<morsel>",
                    _ => "",
                };
                track
                    .entry
                    .set_status(&session.principal.username, db_label, "active", query_hint);
                let out = dispatch_rpc_request(&mut session, &shared, req);
                let next_db = session.active_db.as_deref().unwrap_or("");
                let next_state = if session.in_tx { "in_tx" } else { "idle" };
                track
                    .entry
                    .set_status(&session.principal.username, next_db, next_state, "");
                out
            }
            Err(err) => Response::Err(err.to_string()),
        };
        if session.in_tx {
            tx_last_activity = Some(Instant::now());
        } else {
            tx_last_activity = None;
        }
        let allow_lz4 = default_lz4 || (flags & FRAME_FLAG_LZ4) != 0;
        if transport.send_response(&resp, allow_lz4).is_err() {
            break;
        }
    }

    if session.in_tx {
        if let Some(ref engine) = session.engine {
            let _ = engine.execute_sql("ROLLBACK");
        }
    }
}

fn dispatch_rpc_request(session: &mut Session, shared: &ServerShared, req: Request) -> Response {
    match req {
        Request::Ping => Response::Pong,
        Request::Authenticate {
            username,
            password,
            db_name,
        } => {
            // Always detach any previously bound database/tx/prepared state before switching principals.
            session.detach_database();
            let Some(info) = shared.authenticate_credentials(&username, &password) else {
                session.username.clear();
                session.principal = SessionPrincipal::unauthenticated();
                return Response::Err("[SQLSTATE:28000] Access denied: invalid credentials".into());
            };
            session.username = info.username.clone();
            session.principal = SessionPrincipal::from_auth_info(info.clone());
            if let Some(db) = db_name {
                if !db.trim().is_empty() {
                    if let Err(e) = session.switch_database(shared, &db) {
                        return Response::Err(format_rpc_wire_error(e));
                    }
                }
            }
            Response::AuthOk(info)
        }
        Request::SelectDb {
            db_name,
            auth_token,
        } => {
            if !session.principal.authenticated || auth_token.is_some() {
                session.detach_database();
                let Some(info) = shared.authenticate_select_db_token(auth_token.as_deref()) else {
                    session.username.clear();
                    session.principal = SessionPrincipal::unauthenticated();
                    return Response::Err(
                        "[SQLSTATE:28000] Access denied: invalid authentication token".into(),
                    );
                };
                session.username = info.username.clone();
                session.principal = SessionPrincipal::from_auth_info(info);
            }
            if db_name.trim().is_empty() {
                return Response::Ok;
            }
            match session.switch_database(shared, &db_name) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Err(e.message),
            }
        }
        other => {
            if !session.principal.authenticated {
                return Response::Err(
                    "[SQLSTATE:28000] Access denied: Authenticate or SelectDb authentication required"
                        .into(),
                );
            }
            match dispatch_authenticated_rpc(session, shared, other) {
                Ok(r) => r,
                Err(msg) => Response::Err(msg),
            }
        }
    }
}

fn dispatch_authenticated_rpc(
    session: &mut Session,
    shared: &ServerShared,
    req: Request,
) -> Result<Response, String> {
    match req {
        Request::QuerySql { sql, params } => {
            if params.is_empty() {
                let stmts = split_top_level_statements(&sql);
                if stmts.is_empty() {
                    return Ok(Response::SqlResult(SqlResponse::Affected {
                        affected_rows: 0,
                        last_auto_id: session.last_insert_id,
                    }));
                }
                let mut last_outcome = QueryOutcome::Ok {
                    affected_rows: 0,
                    last_insert_id: session.last_insert_id,
                };
                for stmt_sql in stmts {
                    last_outcome = execute_single_statement(session, shared, &stmt_sql, &[])
                        .map_err(format_rpc_wire_error)?;
                }
                Ok(Response::SqlResult(outcome_to_sql_response(last_outcome)))
            } else {
                let coerced = coerce_adhoc_rpc_params(session, shared, &sql, params);
                let outcome = execute_single_statement(session, shared, &sql, &coerced)
                    .map_err(format_rpc_wire_error)?;
                Ok(Response::SqlResult(outcome_to_sql_response(outcome)))
            }
        }
        Request::PrepareSql { sql } => {
            const MAX_PREPARED_STMTS_PER_SESSION: usize = 1024;
            if session.prepared_stmts.len() >= MAX_PREPARED_STMTS_PER_SESSION {
                return Err(format!(
                    "[SQLSTATE:53200] Prepared statement limit ({MAX_PREPARED_STMTS_PER_SESSION}) exceeded for session"
                ));
            }
            let trimmed = strip_leading_sql_comments(&sql).trim();
            let normalized = normalize_wire_sql(trimmed);
            let num_params = count_sql_placeholders(&normalized);
            let mut param_hints = vec![None; num_params];
            let is_probe = trimmed.to_ascii_uppercase().starts_with("SELECT ")
                && !contains_keyword_outside_quotes(trimmed, "FROM")
                && try_eval_session_probes(session, shared, trimmed).is_some();
            if !is_probe && prepare_information_schema_columns(trimmed).is_none() {
                let stmts = dinkydb_sql::parse_sql(&normalized)
                    .map_err(|e| format!("[SQLSTATE:42000] {e}"))?;
                if stmts.len() != 1 {
                    return Err("[SQLSTATE:42000] Prepared statement must contain exactly one SQL statement".into());
                }
                let engine = session
                    .ensure_engine(shared)
                    .map_err(format_rpc_wire_error)?;
                let catalog = engine.catalog_snapshot();
                infer_stmt_param_hints(&stmts[0], &catalog, &mut param_hints);
            }
            let stmt_id = session.next_stmt_id;
            session.next_stmt_id = session.next_stmt_id.wrapping_add(1).max(1);
            session.prepared_stmts.insert(
                stmt_id,
                PreparedStmt {
                    sql: normalized,
                    num_params,
                    param_types: vec![(WIRE_TYPE_VAR_STRING, 0); num_params],
                    param_hints,
                    long_data: HashMap::new(),
                },
            );
            Ok(Response::Prepared {
                stmt_id,
                num_params: u16::try_from(num_params).unwrap_or(u16::MAX),
            })
        }
        Request::ExecPrepared { stmt_id, params } => {
            let outcome = execute_prepared_rpc(session, shared, stmt_id, params)?;
            Ok(Response::SqlResult(outcome_to_sql_response(outcome)))
        }
        Request::QueryScalar { stmt_id, params } => {
            let outcome = execute_prepared_rpc(session, shared, stmt_id, params)?;
            match outcome {
                QueryOutcome::Rows { rows, .. } => {
                    let scalar = rows.into_iter().next().and_then(|r| r.into_iter().next());
                    Ok(Response::SqlScalar(scalar))
                }
                QueryOutcome::Ok { affected_rows, .. } => {
                    Ok(Response::SqlScalar(Some(Value::Int(affected_rows as i64))))
                }
            }
        }
        Request::ExecMorsel { stmt_id, params } => {
            let outcome = execute_prepared_rpc(session, shared, stmt_id, params)?;
            match outcome {
                QueryOutcome::Rows { columns, rows } => Ok(Response::SqlMorsel(
                    ColumnarMorsel::from_rows(columns, rows),
                )),
                QueryOutcome::Ok {
                    affected_rows,
                    last_insert_id,
                } => Ok(Response::SqlResult(SqlResponse::Affected {
                    affected_rows,
                    last_auto_id: last_insert_id,
                })),
            }
        }
        Request::ResetSession => {
            if session.in_tx {
                if let Some(ref engine) = session.engine {
                    let _ = engine.execute_sql("ROLLBACK");
                }
                session.in_tx = false;
            }
            session.autocommit = true;
            session.last_insert_id = 0;
            session.affected_rows = 0;
            Ok(Response::Ok)
        }
        Request::CloseStmt { stmt_id } => {
            session.prepared_stmts.remove(&stmt_id);
            Ok(Response::Ok)
        }
        Request::ListTables => {
            let _ = session.ensure_engine(shared).map_err(|e| e.message)?;
            let db = &session.db_entry.as_ref().unwrap().db;
            let tables: Vec<String> = db
                .table_names()
                .into_iter()
                .filter(|t| !t.starts_with(INTERNAL_TABLE_PREFIX))
                .collect();
            Ok(Response::Tables(tables))
        }
        Request::CreateTable { name } => {
            if !session.principal.can_write() {
                return Err(
                    "[SQLSTATE:42000] Access denied: readonly role cannot create tables".into(),
                );
            }
            let _ = session.ensure_engine(shared).map_err(|e| e.message)?;
            let db = &session.db_entry.as_ref().unwrap().db;
            db.create_table(&name)
                .map(|()| Response::Ok)
                .map_err(|e| e.to_string())
        }
        Request::Get { table, key } => {
            let _ = session.ensure_engine(shared).map_err(|e| e.message)?;
            let db = &session.db_entry.as_ref().unwrap().db;
            db.run_tx(8, |tx| tx.get(&table, &key))
                .map(Response::Value)
                .map_err(|e| e.to_string())
        }
        Request::Put { table, key, value } => {
            if !session.principal.can_write() {
                return Err("[SQLSTATE:42000] Access denied: readonly role cannot write".into());
            }
            let _ = session.ensure_engine(shared).map_err(|e| e.message)?;
            let entry = session.db_entry.as_ref().unwrap();
            let res = entry
                .db
                .run_tx(8, |tx| tx.put(&table, &key, &value))
                .map(|()| Response::Ok)
                .map_err(|e| e.to_string());
            if res.is_ok() {
                entry.mark_dirty(shared.elapsed_ms());
            }
            res
        }
        Request::Delete { table, key } => {
            if !session.principal.can_write() {
                return Err("[SQLSTATE:42000] Access denied: readonly role cannot delete".into());
            }
            let _ = session.ensure_engine(shared).map_err(|e| e.message)?;
            let entry = session.db_entry.as_ref().unwrap();
            let res = entry
                .db
                .run_tx(8, |tx| tx.delete(&table, &key))
                .map(|()| Response::Ok)
                .map_err(|e| e.to_string());
            if res.is_ok() {
                entry.mark_dirty(shared.elapsed_ms());
            }
            res
        }
        Request::ScanRange { table, lo, hi } => {
            let _ = session.ensure_engine(shared).map_err(|e| e.message)?;
            let db = &session.db_entry.as_ref().unwrap().db;
            db.run_tx(8, |tx| tx.scan_range(&table, &lo, &hi))
                .map(Response::Rows)
                .map_err(|e| e.to_string())
        }
        Request::Checkpoint => {
            if !session.principal.is_admin() {
                return Err(
                    "[SQLSTATE:42000] Access denied: admin role required for Checkpoint".into(),
                );
            }
            let mut total_pages = 0usize;
            if let Some(ref entry) = session.db_entry {
                total_pages = entry.db.checkpoint().map_err(|e| e.to_string())?;
                entry
                    .last_checkpoint_wal_bytes
                    .store(entry.db.wal_stats().bytes_written, Ordering::Release);
                entry.dirty_since_ms.store(0, Ordering::Release);
                shared.checkpoints_run.fetch_add(1, Ordering::Relaxed);
            } else {
                let entries: Vec<Arc<SharedDbEntry>> =
                    shared.databases.read().unwrap().values().cloned().collect();
                for entry in entries {
                    total_pages += entry.db.checkpoint().map_err(|e| e.to_string())?;
                    entry
                        .last_checkpoint_wal_bytes
                        .store(entry.db.wal_stats().bytes_written, Ordering::Release);
                    entry.dirty_since_ms.store(0, Ordering::Release);
                    shared.checkpoints_run.fetch_add(1, Ordering::Relaxed);
                }
            }
            Ok(Response::Checkpointed(total_pages))
        }
        Request::Stats => {
            let _ = session.ensure_engine(shared).map_err(|e| e.message)?;
            let db = &session.db_entry.as_ref().unwrap().db;
            let sb = db.superblock();
            let tables = db.table_names();
            let wal = db.wal_stats();
            let pool = db.buffer_pool_stats();
            Ok(Response::Stats(ServerStats {
                epoch: sb.epoch,
                table_count: tables.len() as u64,
                wal_frames_written: wal.frames_written,
                wal_sync_calls: wal.sync_calls,
                wal_group_batches: wal.group_batches,
                wal_bytes_written: wal.bytes_written,
                pool_hits: pool.hits,
                pool_misses: pool.misses,
                pool_evictions: pool.evictions,
                pool_flushes: pool.flushes,
                pool_cached_pages: pool.cached_pages as u64,
                pool_capacity_pages: pool.capacity_pages as u64,
            }))
        }
        Request::ListDatabases => {
            let names: Vec<String> = shared
                .list_databases()
                .into_iter()
                .filter(|name| session.principal.can_access_db(name))
                .collect();
            let open_map = shared.databases.read().unwrap();
            let mut out = Vec::with_capacity(names.len());
            for name in names {
                let path = shared.data_dir.join(format!("{name}.dinky"));
                let mut wal_os = path.as_os_str().to_os_string();
                wal_os.push(".wal");
                let wal_path = PathBuf::from(wal_os);
                let file_bytes = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                let wal_bytes = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
                if let Some(entry) = open_map.get(&name) {
                    let table_count = entry
                        .db
                        .table_names()
                        .into_iter()
                        .filter(|t| !t.starts_with(INTERNAL_TABLE_PREFIX))
                        .count() as u64;
                    let epoch = entry.db.superblock().epoch;
                    out.push(DatabaseInfo {
                        name,
                        is_open: true,
                        file_bytes,
                        wal_bytes,
                        table_count,
                        epoch,
                    });
                } else {
                    out.push(DatabaseInfo {
                        name,
                        is_open: false,
                        file_bytes,
                        wal_bytes,
                        table_count: 0,
                        epoch: 0,
                    });
                }
            }
            Ok(Response::Databases(out))
        }
        Request::ServerStatus => {
            let open_databases = shared.databases.read().unwrap().len() as u64;
            Ok(Response::ServerStatus(FleetServerStatus {
                version: env!("CARGO_PKG_VERSION").to_string(),
                uptime_secs: shared.started_at.elapsed().as_secs(),
                buffer_pool_mib: shared.total_buffer_pool_mib as u64,
                cached_pages: shared.frame_budget.cached_pages() as u64,
                capacity_pages: shared.frame_budget.total_capacity_pages() as u64,
                swizzled_nodes: shared.frame_budget.swizzled_nodes() as u64,
                max_swizzled_nodes: shared.frame_budget.max_swizzled_nodes() as u64,
                active_connections: shared.active_connections.load(Ordering::Acquire) as u64,
                max_connections: shared.max_connections as u64,
                total_connections: shared.total_connections.load(Ordering::Relaxed),
                rejected_connections: shared.rejected_connections.load(Ordering::Relaxed),
                total_queries: shared.total_queries.load(Ordering::Relaxed),
                checkpoints_run: shared.checkpoints_run.load(Ordering::Relaxed),
                open_databases,
                tls_enabled: shared.tls_identity.is_some(),
                tls_cert_sha256: shared
                    .tls_identity
                    .as_ref()
                    .map(|id| id.cert_sha256.clone()),
                auth_enabled: shared.auth_is_required(),
            }))
        }
        Request::CreateDb {
            name,
            if_not_exists,
        } => {
            if !session.principal.is_admin() {
                return Err(
                    "[SQLSTATE:42000] Access denied: admin role required for CreateDb".into(),
                );
            }
            let lower = shared
                .validate_db_name(&name)
                .map_err(format_rpc_wire_error)?;
            let existed = shared.db_exists(&lower).map_err(format_rpc_wire_error)?;
            if existed {
                if if_not_exists {
                    return Ok(Response::Ok);
                }
                return Err(format!(
                    "[SQLSTATE:HY000] Can't create database '{lower}'; database exists"
                ));
            }
            shared
                .open_or_create_db(&lower)
                .map_err(format_rpc_wire_error)?;
            Ok(Response::Ok)
        }
        Request::DropDb { name, if_exists } => {
            if !session.principal.is_admin() {
                return Err(
                    "[SQLSTATE:42000] Access denied: admin role required for DropDb".into(),
                );
            }
            let lower = shared
                .validate_db_name(&name)
                .map_err(format_rpc_wire_error)?;
            if session.active_db.as_deref() == Some(lower.as_str()) {
                session.active_db = None;
                session.db_entry = None;
                session.engine = None;
                session.prepared_stmts.clear();
                session.in_tx = false;
            }
            shared
                .drop_db(&lower, if_exists)
                .map_err(format_rpc_wire_error)?;
            Ok(Response::Ok)
        }
        Request::CloneDb { src, dst } => {
            if !session.principal.is_admin() {
                return Err(
                    "[SQLSTATE:42000] Access denied: admin role required for CloneDb".into(),
                );
            }
            let src_lower = shared
                .validate_db_name(&src)
                .map_err(format_rpc_wire_error)?;
            let dst_lower = shared
                .validate_db_name(&dst)
                .map_err(format_rpc_wire_error)?;
            let (tables, entries) = shared
                .clone_db(&src_lower, &dst_lower)
                .map_err(format_rpc_wire_error)?;
            Ok(Response::Cloned { tables, entries })
        }
        Request::ListSessions => {
            if !session.principal.is_admin() {
                return Err(
                    "[SQLSTATE:42000] Access denied: admin role required for ListSessions".into(),
                );
            }
            let mut list: Vec<SessionInfo> = shared
                .active_sessions
                .read()
                .map(|m| m.values().map(|e| e.snapshot()).collect())
                .unwrap_or_default();
            list.sort_by_key(|s| s.conn_id);
            Ok(Response::Sessions(list))
        }
        Request::KillSession { conn_id } => {
            if !session.principal.is_admin() {
                return Err(
                    "[SQLSTATE:42000] Access denied: admin role required for KillSession".into(),
                );
            }
            if conn_id == session.conn_id {
                return Err("cannot kill own admin session".to_string());
            }
            let killed = shared
                .active_sessions
                .read()
                .ok()
                .and_then(|m| m.get(&conn_id).cloned())
                .map(|e| {
                    e.killed.store(true, Ordering::Release);
                    true
                })
                .unwrap_or(false);
            Ok(Response::Killed(killed))
        }
        Request::ListUsers => {
            if !session.principal.is_admin() {
                return Err(
                    "[SQLSTATE:42000] Access denied: admin role required for ListUsers".into(),
                );
            }
            Ok(Response::Users(shared.auth_store.list_users()))
        }
        Request::CreateUser {
            username,
            password,
            role,
            databases,
        } => {
            if !session.principal.is_admin() {
                return Err(
                    "[SQLSTATE:42000] Access denied: admin role required for CreateUser".into(),
                );
            }
            shared
                .auth_store
                .create_user(&username, &password, role, databases, false)
                .map(|()| Response::Ok)
                .map_err(|e| format!("[SQLSTATE:42000] {e}"))
        }
        Request::DropUser {
            username,
            if_exists,
        } => {
            if !session.principal.is_admin() {
                return Err(
                    "[SQLSTATE:42000] Access denied: admin role required for DropUser".into(),
                );
            }
            shared
                .auth_store
                .drop_user(&username, if_exists)
                .map(|()| Response::Ok)
                .map_err(|e| format!("[SQLSTATE:42000] {e}"))
        }
        Request::SetPassword {
            username,
            new_password,
        } => {
            let target = username.unwrap_or_else(|| session.principal.username.clone());
            let is_self = target.eq_ignore_ascii_case(&session.principal.username);
            if !is_self && !session.principal.is_admin() {
                return Err(
                    "[SQLSTATE:42000] Access denied: admin role required to change another user's password"
                        .into(),
                );
            }
            shared
                .auth_store
                .set_password(&target, &new_password)
                .map(|()| Response::Ok)
                .map_err(|e| format!("[SQLSTATE:42000] {e}"))
        }
        Request::UpdateUserGrants {
            username,
            role,
            databases,
        } => {
            if !session.principal.is_admin() {
                return Err(
                    "[SQLSTATE:42000] Access denied: admin role required for UpdateUserGrants"
                        .into(),
                );
            }
            shared
                .auth_store
                .update_grants(&username, role, databases)
                .map(|()| Response::Ok)
                .map_err(|e| format!("[SQLSTATE:42000] {e}"))
        }
        Request::Ping | Request::SelectDb { .. } | Request::Authenticate { .. } => {
            unreachable!("handled in outer match")
        }
    }
}

fn outcome_to_sql_response(outcome: QueryOutcome) -> SqlResponse {
    match outcome {
        QueryOutcome::Ok {
            affected_rows,
            last_insert_id,
        } => SqlResponse::Affected {
            affected_rows,
            last_auto_id: last_insert_id,
        },
        QueryOutcome::Rows { columns, rows } => SqlResponse::Rows { columns, rows },
    }
}

fn format_rpc_wire_error(err: WireError) -> String {
    format!("[SQLSTATE:{}] {}", err.sql_state, err.message)
}

fn execute_prepared_rpc(
    session: &mut Session,
    shared: &ServerShared,
    stmt_id: u32,
    params: Vec<Value>,
) -> Result<QueryOutcome, String> {
    let (sql, expected_params, hints) = {
        let st = session.prepared_stmts.get(&stmt_id).ok_or_else(|| {
            format!("[SQLSTATE:HY000] Unknown prepared statement handler ({stmt_id})")
        })?;
        (st.sql.clone(), st.num_params, st.param_hints.clone())
    };
    if params.len() != expected_params {
        return Err(format!(
            "[SQLSTATE:HY093] Prepared statement expects {expected_params} parameters, got {}",
            params.len()
        ));
    }
    let coerced: Vec<Value> = params
        .into_iter()
        .enumerate()
        .map(|(idx, v)| {
            let hint = hints.get(idx).copied().flatten();
            coerce_rpc_param_value(v, hint)
        })
        .collect();
    execute_single_statement(session, shared, &sql, &coerced).map_err(format_rpc_wire_error)
}

fn coerce_adhoc_rpc_params(
    session: &mut Session,
    shared: &ServerShared,
    raw_sql: &str,
    params: Vec<Value>,
) -> Vec<Value> {
    if params.is_empty() {
        return params;
    }
    let trimmed = strip_leading_sql_comments(raw_sql).trim();
    let normalized = normalize_wire_sql(trimmed);
    let Ok(stmts) = dinkydb_sql::parse_sql(&normalized) else {
        return params;
    };
    if stmts.len() != 1 {
        return params;
    }
    let Ok(engine) = session.ensure_engine(shared) else {
        return params;
    };
    let catalog = engine.catalog_snapshot();
    let mut hints = vec![None; params.len()];
    infer_stmt_param_hints(&stmts[0], &catalog, &mut hints);
    params
        .into_iter()
        .enumerate()
        .map(|(idx, v)| {
            let hint = hints.get(idx).copied().flatten();
            coerce_rpc_param_value(v, hint)
        })
        .collect()
}

fn coerce_rpc_param_value(val: Value, hint: Option<DataType>) -> Value {
    match (hint, &val) {
        (Some(DataType::Text), Value::Int(i)) => Value::Text(i.to_string()),
        (Some(DataType::Text), Value::Float(f)) => Value::Text(f.to_string()),
        (Some(DataType::Text), Value::Bool(b)) => {
            Value::Text(if *b { "1".into() } else { "0".into() })
        }
        (Some(DataType::Decimal(_, scale)), Value::Float(f)) => {
            let s = format!("{f}");
            parse_decimal_str(s.trim())
                .and_then(|(m, vs)| {
                    rescale_decimal(m, vs, scale).map(|rm| Value::Decimal(rm, scale))
                })
                .unwrap_or(val)
        }
        _ => coerce_wire_param_value(val, WIRE_TYPE_VAR_STRING, hint),
    }
}

// ======================================================================
// Query Execution & Session Metadata Introspection
// ======================================================================

fn handle_com_query<W: Write>(
    writer: &mut W,
    session: &mut Session,
    shared: &ServerShared,
    raw_sql: &str,
    mut seq: u8,
) -> io::Result<()> {
    let stmts = split_top_level_statements(raw_sql);
    if stmts.is_empty() {
        return send_ok_packet(writer, seq, 0, 0, session.status_flags(false));
    }

    let allow_multi_results = (session.client_caps & CLIENT_MULTI_RESULTS) != 0;
    for (idx, stmt_sql) in stmts.iter().enumerate() {
        let more = allow_multi_results && (idx + 1 < stmts.len());
        match execute_single_statement(session, shared, stmt_sql, &[]) {
            Ok(QueryOutcome::Ok {
                affected_rows,
                last_insert_id,
            }) => {
                send_ok_packet(
                    writer,
                    seq,
                    affected_rows,
                    last_insert_id,
                    session.status_flags(more),
                )?;
                seq = seq.wrapping_add(1);
            }
            Ok(QueryOutcome::Rows { columns, rows }) => {
                let schema = session.active_db.as_deref().unwrap_or("");
                seq = send_text_resultset(
                    writer,
                    seq,
                    schema,
                    &columns,
                    &rows,
                    session.status_flags(more),
                )?;
            }
            Err(err) => {
                return send_err_packet(writer, seq, &err);
            }
        }
    }
    Ok(())
}

fn execute_single_statement(
    session: &mut Session,
    shared: &ServerShared,
    raw_sql: &str,
    params: &[Value],
) -> Result<QueryOutcome, WireError> {
    let trimmed = strip_leading_sql_comments(raw_sql).trim();
    if trimmed.is_empty() {
        return Ok(QueryOutcome::Ok {
            affected_rows: 0,
            last_insert_id: 0,
        });
    }
    shared.total_queries.fetch_add(1, Ordering::Relaxed);

    // 1. Intercept session/handshake/admin statements first.
    if let Some(outcome) = try_exec_admin_compat(session, shared, trimmed)? {
        return Ok(outcome);
    }

    // 1b. Intercept virtual `INFORMATION_SCHEMA.{TABLES,COLUMNS}` introspection queries.
    if let Some(outcome) = try_exec_information_schema(session, shared, trimmed, params)? {
        return Ok(outcome);
    }

    // 2. Normalize session transaction aliases (`START TRANSACTION`, `BEGIN WORK`) and
    //    enforce readonly RBAC before executing against the active `QueryEngine`.
    let exec_sql = normalize_wire_sql(trimmed);
    if !session.principal.can_write() && classify_sql(&exec_sql) != SqlSafetyClass::ReadOnly {
        return Err(WireError::new(
            1142,
            "42000",
            format!(
                "Access denied: user '{}' has readonly role",
                session.principal.username
            ),
        ));
    }
    let upper_head = first_two_words_upper(&exec_sql);
    let is_ddl = matches!(
        upper_head.as_str(),
        "CREATE TABLE"
            | "CREATE VIRTUAL"
            | "CREATE INDEX"
            | "CREATE UNIQUE"
            | "CREATE VIEW"
            | "CREATE LIVE"
            | "CREATE TRIGGER"
            | "DROP TABLE"
            | "DROP INDEX"
            | "DROP VIEW"
            | "DROP LIVE"
            | "DROP TRIGGER"
            | "ALTER TABLE"
    );
    let is_begin = upper_head.starts_with("BEGIN");
    let is_commit = upper_head.starts_with("COMMIT");
    let is_full_rollback = upper_head == "ROLLBACK"
        || (upper_head.starts_with("ROLLBACK") && !exec_sql.to_ascii_uppercase().contains(" TO "));
    let insert_target = if upper_head.starts_with("INSERT") {
        let catalog = session.ensure_engine(shared)?.catalog_snapshot();
        extract_insert_target_info(&exec_sql, params, &catalog)
    } else {
        None
    };

    // Under hard RSS pressure, fail new heavy queries fast with retryable SQLSTATE 53200 instead
    // of letting the Linux OOM killer terminate the daemon and drop all tenants. Always allow
    // COMMIT/ROLLBACK through so in-flight transactions can release locks & snapshots immediately.
    let pressure = shared.rss_pressure_level.load(Ordering::Acquire);
    if pressure >= 2 && !is_commit && !is_full_rollback {
        return Err(WireError::new(
            1041,
            "53200",
            "Server under high memory pressure; retry query shortly",
        ));
    }

    // Acquire bounded active-query execution permit and dynamically scale `work_mem_bytes` across
    // currently active queries (and halve under soft RSS pressure) so concurrent sorts/joins stay
    // inside `query_mem_pool_bytes`.
    let (_q_permit, active_q) = shared.query_gate.acquire();
    let mut dyn_work_mem = (shared.query_mem_pool_bytes / active_q.max(1))
        .clamp(1024 * 1024, shared.base_work_mem_bytes.max(1024 * 1024));
    if pressure >= 1 {
        dyn_work_mem = (dyn_work_mem / 2).max(512 * 1024);
    }

    // Ensure engine exists before running SQL.
    let (res, engine_last_id) = {
        let engine = session.ensure_engine(shared)?;
        engine.set_work_mem_bytes(dyn_work_mem);
        let res = if params.is_empty() {
            engine.execute_sql(&exec_sql)
        } else {
            engine.execute_sql_with_params(&exec_sql, params)
        };
        (res, engine.last_insert_id())
    };
    if let Some(ref entry) = session.db_entry {
        entry.touch(shared.elapsed_ms());
    }
    let res = res.map_err(WireError::from_exec)?;

    // Track transaction status flags and stamp dirty DB age for background auto-checkpointing.
    if is_begin {
        session.in_tx = true;
    } else if is_commit || is_full_rollback {
        session.in_tx = false;
    }
    if is_ddl || is_commit || matches!(res, ExecResult::Affected { count, .. } if count > 0) {
        if let Some(ref entry) = session.db_entry {
            entry.mark_dirty(shared.elapsed_ms());
        }
    }

    // Update `last_insert_id` and `affected_rows` after `INSERT`/`UPDATE`/`DELETE`.
    match res {
        ExecResult::Rows { columns, rows } => Ok(QueryOutcome::Rows { columns, rows }),
        ExecResult::Explain(plan) => {
            let rows: Vec<Vec<Value>> = plan
                .lines()
                .map(|line| vec![Value::Text(line.to_string())])
                .collect();
            Ok(QueryOutcome::Rows {
                columns: vec!["EXPLAIN".to_string()],
                rows,
            })
        }
        ExecResult::Affected { count, returning } => {
            session.affected_rows = count as u64;
            if let Some((table_lower, explicit_id)) = insert_target {
                if count > 0 {
                    if let Some(id) = explicit_id {
                        session.last_insert_id = id;
                    } else if engine_last_id > 0 {
                        session.last_insert_id = engine_last_id;
                    } else if let Some(rowid) = read_persisted_rowid(session, &table_lower) {
                        session.last_insert_id = rowid;
                    }
                }
            }
            if let Some((columns, rows)) = returning {
                Ok(QueryOutcome::Rows { columns, rows })
            } else {
                Ok(QueryOutcome::Ok {
                    affected_rows: count as u64,
                    last_insert_id: session.last_insert_id,
                })
            }
        }
        ExecResult::Ok(_) => Ok(QueryOutcome::Ok {
            affected_rows: 0,
            last_insert_id: 0,
        }),
    }
}

fn try_exec_admin_compat(
    session: &mut Session,
    shared: &ServerShared,
    sql: &str,
) -> Result<Option<QueryOutcome>, WireError> {
    let clean = sql.trim_end_matches(';').trim();
    let tokens = split_ascii_words(clean);
    if tokens.is_empty() {
        return Ok(None);
    }
    let w0 = tokens[0].to_ascii_uppercase();
    let w1 = tokens
        .get(1)
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_default();
    let w2 = tokens
        .get(2)
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_default();

    // 1. `SET PASSWORD [FOR <user>] [=] '<new_pw>'` OR generic `SET ...` (NAMES, autocommit, etc.)
    if w0 == "SET" {
        if w1 == "PASSWORD" {
            return handle_sql_set_password(session, shared, clean).map(Some);
        }
        let lower = clean.to_ascii_lowercase();
        if lower.contains("autocommit") {
            let wants_off = lower.contains("= 0")
                || lower.contains("=0")
                || lower.contains("= off")
                || lower.contains("=off")
                || lower.contains("= false")
                || lower.contains("=false");
            session.autocommit = !wants_off;
        }
        return Ok(Some(QueryOutcome::Ok {
            affected_rows: 0,
            last_insert_id: 0,
        }));
    }

    // 1b. Multi-user SQL statements (`CREATE USER`, `DROP USER`, `ALTER USER`, `GRANT`, `REVOKE`).
    if w0 == "CREATE" && w1 == "USER" {
        return handle_sql_create_user(session, shared, clean).map(Some);
    }
    if w0 == "DROP" && w1 == "USER" {
        return handle_sql_drop_user(session, shared, &tokens).map(Some);
    }
    if w0 == "ALTER" && w1 == "USER" {
        return handle_sql_alter_user(session, shared, clean).map(Some);
    }
    if w0 == "GRANT" {
        return handle_sql_grant(session, shared, &tokens).map(Some);
    }
    if w0 == "REVOKE" {
        return handle_sql_revoke(session, shared, &tokens).map(Some);
    }

    // 1c. `KILL [CONNECTION | QUERY] <conn_id>`
    if w0 == "KILL" {
        return handle_sql_kill(session, shared, &tokens).map(Some);
    }

    // 2. `USE <db>`
    if w0 == "USE" {
        let target = clean[3..].trim();
        if target.is_empty() {
            return Err(WireError::new(
                1064,
                "42000",
                "Expected database name after USE",
            ));
        }
        session.switch_database(shared, target)?;
        return Ok(Some(QueryOutcome::Ok {
            affected_rows: 0,
            last_insert_id: 0,
        }));
    }

    // 3. `CREATE DATABASE|SCHEMA [IF NOT EXISTS] <name>`
    if w0 == "CREATE" && (w1 == "DATABASE" || w1 == "SCHEMA") {
        if !session.principal.is_admin() {
            return Err(WireError::new(
                1044,
                "42000",
                "Access denied: admin role required for CREATE DATABASE",
            ));
        }
        let mut idx = 2usize;
        let mut if_not_exists = false;
        if tokens.len() >= 5
            && tokens[2].eq_ignore_ascii_case("IF")
            && tokens[3].eq_ignore_ascii_case("NOT")
            && tokens[4].eq_ignore_ascii_case("EXISTS")
        {
            if_not_exists = true;
            idx = 5;
        }
        let Some(raw_name) = tokens.get(idx) else {
            return Err(WireError::new(
                1064,
                "42000",
                "Expected database name in CREATE DATABASE",
            ));
        };
        let db_name = shared.validate_db_name(raw_name)?;
        if shared.db_exists(&db_name)? {
            if if_not_exists {
                return Ok(Some(QueryOutcome::Ok {
                    affected_rows: 0,
                    last_insert_id: 0,
                }));
            }
            return Err(WireError::new(
                1007,
                "HY000",
                format!("Can't create database '{db_name}'; database exists"),
            ));
        }
        let _ = shared.open_or_create_db(&db_name)?;
        return Ok(Some(QueryOutcome::Ok {
            affected_rows: 1,
            last_insert_id: 0,
        }));
    }

    // 4. `DROP DATABASE|SCHEMA [IF EXISTS] <name>`
    if w0 == "DROP" && (w1 == "DATABASE" || w1 == "SCHEMA") {
        if !session.principal.is_admin() {
            return Err(WireError::new(
                1044,
                "42000",
                "Access denied: admin role required for DROP DATABASE",
            ));
        }
        let mut idx = 2usize;
        let mut if_exists = false;
        if tokens.len() >= 4
            && tokens[2].eq_ignore_ascii_case("IF")
            && tokens[3].eq_ignore_ascii_case("EXISTS")
        {
            if_exists = true;
            idx = 4;
        }
        let Some(raw_name) = tokens.get(idx) else {
            return Err(WireError::new(
                1064,
                "42000",
                "Expected database name in DROP DATABASE",
            ));
        };
        let db_name = shared.validate_db_name(raw_name)?;
        shared.drop_db(&db_name, if_exists)?;
        if session.active_db.as_deref() == Some(db_name.as_str()) {
            session.active_db = None;
            session.db_entry = None;
            session.engine = None;
            session.in_tx = false;
        }
        return Ok(Some(QueryOutcome::Ok {
            affected_rows: 1,
            last_insert_id: 0,
        }));
    }

    // 5. `SHOW DATABASES | TABLES | FULL TABLES | USERS | PROCESSLIST | CREATE TABLE | INDEX | VARIABLES | STATUS | WARNINGS | COLLATION | COLUMNS`
    if w0 == "SHOW" {
        if w1 == "DATABASES" || w1 == "SCHEMAS" {
            let dbs: Vec<String> = shared
                .list_databases()
                .into_iter()
                .filter(|d| session.principal.can_access_db(d))
                .collect();
            let rows = dbs.into_iter().map(|d| vec![Value::Text(d)]).collect();
            return Ok(Some(QueryOutcome::Rows {
                columns: vec!["Database".to_string()],
                rows,
            }));
        }
        if w1 == "USERS" {
            if !session.principal.is_admin() {
                return Err(WireError::new(
                    1044,
                    "42000",
                    "Access denied: admin role required for SHOW USERS",
                ));
            }
            let users = shared.auth_store.list_users();
            let rows = users
                .into_iter()
                .map(|u| {
                    vec![
                        Value::Text(u.username),
                        Value::Text(u.role.as_str().to_string()),
                        Value::Text(u.databases.join(",")),
                        Value::Timestamp(u.created_at),
                        Value::Timestamp(u.updated_at),
                    ]
                })
                .collect();
            return Ok(Some(QueryOutcome::Rows {
                columns: vec![
                    "User".to_string(),
                    "Role".to_string(),
                    "Databases".to_string(),
                    "Created_at".to_string(),
                    "Updated_at".to_string(),
                ],
                rows,
            }));
        }
        if w1 == "PROCESSLIST" || (w1 == "FULL" && w2 == "PROCESSLIST") {
            return handle_show_processlist(session, shared).map(Some);
        }
        if w1 == "CREATE" && w2 == "TABLE" {
            if let Some(raw_tbl) = tokens.get(3) {
                return handle_show_create_table(session, shared, raw_tbl).map(Some);
            }
            return Err(WireError::new(
                1064,
                "42000",
                "Expected table name in SHOW CREATE TABLE",
            ));
        }
        if matches!(w1.as_str(), "INDEX" | "INDEXES" | "KEYS") && (w2 == "FROM" || w2 == "IN") {
            if let Some(raw_tbl) = tokens.get(3) {
                return handle_show_index(session, shared, raw_tbl).map(Some);
            }
            return Err(WireError::new(
                1064,
                "42000",
                "Expected table name in SHOW INDEX FROM",
            ));
        }
        if w1 == "TABLES" || (w1 == "FULL" && w2 == "TABLES") {
            let full = w1 == "FULL";
            let db_name = session
                .active_db
                .clone()
                .unwrap_or_else(|| DEFAULT_DB_NAME.to_string());
            let _ = session.ensure_engine(shared)?;
            let mut tbls: Vec<String> = session
                .db_entry
                .as_ref()
                .map(|e| e.db.table_names())
                .unwrap_or_default()
                .into_iter()
                .filter(|t| !t.starts_with(INTERNAL_TABLE_PREFIX))
                .collect();
            tbls.sort();
            let col_header = format!("Tables_in_{db_name}");
            if full {
                let rows = tbls
                    .into_iter()
                    .map(|t| vec![Value::Text(t), Value::Text("BASE TABLE".to_string())])
                    .collect();
                return Ok(Some(QueryOutcome::Rows {
                    columns: vec![col_header, "Table_type".to_string()],
                    rows,
                }));
            }
            let rows = tbls.into_iter().map(|t| vec![Value::Text(t)]).collect();
            return Ok(Some(QueryOutcome::Rows {
                columns: vec![col_header],
                rows,
            }));
        }

        let is_status = w1 == "STATUS" || ((w1 == "GLOBAL" || w1 == "SESSION") && w2 == "STATUS");
        let is_variables = w1 == "VARIABLES"
            || ((w1 == "GLOBAL" || w1 == "SESSION") && (w2 == "VARIABLES" || w2.is_empty()));
        if is_status {
            let like_pat = extract_show_like_pattern(clean);
            let rows = build_show_status_rows(shared, like_pat.as_deref());
            return Ok(Some(QueryOutcome::Rows {
                columns: vec!["Variable_name".to_string(), "Value".to_string()],
                rows,
            }));
        }
        if is_variables {
            let like_pat = extract_show_like_pattern(clean);
            let rows = build_show_variables_rows(session, shared, like_pat.as_deref());
            return Ok(Some(QueryOutcome::Rows {
                columns: vec!["Variable_name".to_string(), "Value".to_string()],
                rows,
            }));
        }
        if w1 == "WARNINGS" {
            return Ok(Some(QueryOutcome::Rows {
                columns: vec![
                    "Level".to_string(),
                    "Code".to_string(),
                    "Message".to_string(),
                ],
                rows: Vec::new(),
            }));
        }
        if w1 == "COLLATION" {
            return Ok(Some(QueryOutcome::Rows {
                columns: vec![
                    "Collation".to_string(),
                    "Charset".to_string(),
                    "Id".to_string(),
                    "Default".to_string(),
                ],
                rows: vec![vec![
                    Value::Text("utf8mb4_general_ci".to_string()),
                    Value::Text("utf8mb4".to_string()),
                    Value::Int(45),
                    Value::Text("Yes".to_string()),
                ]],
            }));
        }
        if (w1 == "COLUMNS" || w1 == "FIELDS") && (w2 == "FROM" || w2 == "IN") {
            if let Some(raw_tbl) = tokens.get(3) {
                return handle_show_columns(session, shared, raw_tbl).map(Some);
            }
        }
    }

    // 5b. `DESCRIBE <table>` / `DESC <table>`
    if (w0 == "DESCRIBE" || w0 == "DESC") && tokens.len() >= 2 {
        return handle_show_columns(session, shared, tokens[1]).map(Some);
    }

    // 6. `SELECT` metadata/session probes (`VERSION()`, `DATABASE()`, `LAST_INSERT_ID()`, `@@...`)
    //    when there is no `FROM` clause.
    if w0 == "SELECT" && !contains_keyword_outside_quotes(clean, "FROM") {
        if let Some(outcome) = try_eval_session_probes(session, shared, clean) {
            return Ok(Some(outcome));
        }
    }

    Ok(None)
}

fn extract_show_like_pattern(clean: &str) -> Option<String> {
    let upper = clean.to_ascii_uppercase();
    let pos = upper.rfind(" LIKE ")?;
    let raw = clean[pos + 6..].trim();
    if raw.len() >= 2
        && ((raw.starts_with('\'') && raw.ends_with('\''))
            || (raw.starts_with('"') && raw.ends_with('"')))
    {
        Some(raw[1..raw.len() - 1].to_string())
    } else {
        None
    }
}

fn build_show_status_rows(shared: &ServerShared, like_pat: Option<&str>) -> Vec<Vec<Value>> {
    let (open_dbs, total_hits, total_misses) = {
        let guard = shared.databases.read().unwrap();
        let mut hits = 0u64;
        let mut misses = 0u64;
        for entry in guard.values() {
            let st = entry.db.buffer_pool_stats();
            hits = hits.saturating_add(st.hits);
            misses = misses.saturating_add(st.misses);
        }
        (guard.len(), hits, misses)
    };
    let pages_used = shared.frame_budget.cached_pages();
    let pages_total = shared.frame_budget.total_capacity_pages();
    let pages_free = pages_total.saturating_sub(pages_used);

    let pairs: [(&str, String); 16] = [
        ("Uptime", shared.started_at.elapsed().as_secs().to_string()),
        (
            "Threads_connected",
            shared
                .active_connections
                .load(Ordering::Acquire)
                .to_string(),
        ),
        (
            "Connections",
            shared.total_connections.load(Ordering::Relaxed).to_string(),
        ),
        (
            "Connection_errors_max_connections",
            shared
                .rejected_connections
                .load(Ordering::Relaxed)
                .to_string(),
        ),
        (
            "Queries",
            shared.total_queries.load(Ordering::Relaxed).to_string(),
        ),
        ("Open_databases", open_dbs.to_string()),
        ("Buffer_pool_pages_data", pages_used.to_string()),
        ("Buffer_pool_pages_total", pages_total.to_string()),
        ("Buffer_pool_pages_free", pages_free.to_string()),
        (
            "Buffer_pool_read_requests",
            total_hits.saturating_add(total_misses).to_string(),
        ),
        ("Buffer_pool_reads", total_misses.to_string()),
        ("Buffer_pool_hits", total_hits.to_string()),
        (
            "Swizzled_btree_nodes",
            shared.frame_budget.swizzled_nodes().to_string(),
        ),
        (
            "Swizzled_btree_nodes_max",
            shared.frame_budget.max_swizzled_nodes().to_string(),
        ),
        (
            "Checkpoints_completed",
            shared.checkpoints_run.load(Ordering::Relaxed).to_string(),
        ),
        ("Dinkydb_version", env!("CARGO_PKG_VERSION").to_string()),
    ];

    pairs
        .into_iter()
        .filter(|(k, _)| like_pat.is_none_or(|p| sql_like_match_ci(k, p)))
        .map(|(k, v)| vec![Value::Text(k.to_string()), Value::Text(v)])
        .collect()
}

fn build_show_variables_rows(
    session: &Session,
    shared: &ServerShared,
    like_pat: Option<&str>,
) -> Vec<Vec<Value>> {
    let page_size = shared.db_config.page_size_bytes.max(4096);
    let pool_bytes = shared
        .frame_budget
        .total_capacity_pages()
        .saturating_mul(page_size);
    let pairs: [(&str, String); 16] = [
        ("version", DINKY_WIRE_HANDSHAKE_VERSION.to_string()),
        (
            "version_comment",
            format!("dinkydb {}", env!("CARGO_PKG_VERSION")),
        ),
        ("max_connections", shared.max_connections.to_string()),
        ("buffer_pool_size", pool_bytes.to_string()),
        ("page_size", page_size.to_string()),
        ("datadir", shared.data_dir.display().to_string()),
        ("character_set_client", "utf8mb4".to_string()),
        ("character_set_connection", "utf8mb4".to_string()),
        ("character_set_results", "utf8mb4".to_string()),
        ("character_set_server", "utf8mb4".to_string()),
        ("collation_connection", "utf8mb4_general_ci".to_string()),
        ("collation_server", "utf8mb4_general_ci".to_string()),
        ("max_allowed_packet", "16777216".to_string()),
        (
            "autocommit",
            if session.autocommit { "ON" } else { "OFF" }.to_string(),
        ),
        ("transaction_isolation", "REPEATABLE-READ".to_string()),
        ("time_zone", "UTC".to_string()),
    ];

    pairs
        .into_iter()
        .filter(|(k, _)| like_pat.is_none_or(|p| sql_like_match_ci(k, p)))
        .map(|(k, v)| vec![Value::Text(k.to_string()), Value::Text(v)])
        .collect()
}

/// Evaluates `SELECT` probes containing `@@var`, `VERSION()`, `DATABASE()`,
/// `LAST_INSERT_ID()`, `CONNECTION_ID()`, or `USER()` (also strips optional `LIMIT 1`).
fn try_eval_session_probes(
    session: &Session,
    shared: &ServerShared,
    sql: &str,
) -> Option<QueryOutcome> {
    let rest = sql[6..].trim();
    // Strip optional trailing `LIMIT <n>` appended by interactive SQL clients.
    let proj_str = strip_trailing_limit(rest).trim();
    let items = split_comma_top_level(proj_str);
    if items.is_empty() {
        return None;
    }

    let mut matched_any_probe = false;
    let mut columns = Vec::with_capacity(items.len());
    let mut row = Vec::with_capacity(items.len());

    for item in items {
        let (expr_part, alias_opt) = split_expr_alias(item.trim());
        let expr_trim = expr_part.trim();
        let expr_lower = expr_trim.to_ascii_lowercase();

        let (val, default_name) = if expr_lower == "version()" {
            matched_any_probe = true;
            (
                Value::Text(DINKY_WIRE_HANDSHAKE_VERSION.to_string()),
                "VERSION()",
            )
        } else if expr_lower == "database()" || expr_lower == "schema()" {
            matched_any_probe = true;
            let v = match &session.active_db {
                Some(name) => Value::Text(name.clone()),
                None => Value::Null,
            };
            (v, "DATABASE()")
        } else if expr_lower == "last_insert_id()" {
            matched_any_probe = true;
            (
                Value::Int(session.last_insert_id as i64),
                "LAST_INSERT_ID()",
            )
        } else if expr_lower == "row_count()" {
            matched_any_probe = true;
            (Value::Int(session.affected_rows as i64), "ROW_COUNT()")
        } else if expr_lower == "connection_id()" {
            matched_any_probe = true;
            (Value::Int(session.conn_id as i64), "CONNECTION_ID()")
        } else if expr_lower == "user()" || expr_lower == "current_user()" {
            matched_any_probe = true;
            (
                Value::Text(format!("{}@localhost", session.username)),
                "USER()",
            )
        } else if expr_lower.starts_with("@@") {
            matched_any_probe = true;
            let var = expr_lower
                .trim_start_matches("@@")
                .trim_start_matches("session.")
                .trim_start_matches("global.");
            let val = match var {
                "version_comment" => Value::Text(format!("dinkydb {}", env!("CARGO_PKG_VERSION"))),
                "version" => Value::Text(DINKY_WIRE_HANDSHAKE_VERSION.to_string()),
                "max_connections" => Value::Int(shared.max_connections as i64),
                "datadir" => Value::Text(shared.data_dir.display().to_string()),
                "max_allowed_packet" => Value::Int(16_777_216),
                "autocommit" => Value::Int(i64::from(session.autocommit)),
                "transaction_isolation" | "tx_isolation" => {
                    Value::Text("REPEATABLE-READ".to_string())
                }
                "sql_mode" => Value::Text("STRICT_TRANS_TABLES".to_string()),
                "character_set_client"
                | "character_set_connection"
                | "character_set_results"
                | "character_set_server" => Value::Text("utf8mb4".to_string()),
                "collation_connection" | "collation_server" => {
                    Value::Text("utf8mb4_general_ci".to_string())
                }
                "time_zone" | "system_time_zone" => Value::Text("UTC".to_string()),
                "lower_case_table_names" => Value::Int(1),
                "interactive_timeout" | "wait_timeout" => Value::Int(28_800),
                _ => Value::Text(String::new()),
            };
            (val, expr_trim)
        } else {
            // If any item is a general SQL expression, let QueryEngine handle it.
            return None;
        };

        let col_name = alias_opt.unwrap_or_else(|| default_name.to_string());
        columns.push(col_name);
        row.push(val);
    }

    if matched_any_probe {
        Some(QueryOutcome::Rows {
            columns,
            rows: vec![row],
        })
    } else {
        None
    }
}

/// Reads the persisted `rowid:<table_lower>` counter from `"_dinky_catalog"` (used for PK-less
/// tables so `LAST_INSERT_ID()` returns the exact auto-assigned synthetic rowid).
fn read_persisted_rowid(session: &Session, table_lower: &str) -> Option<u64> {
    let entry = session.db_entry.as_ref()?;
    let key = format!("rowid:{table_lower}");
    let val_opt = entry
        .db
        .run_tx(1, |tx| tx.get(CATALOG_TABLE, key.as_bytes()))
        .ok()
        .flatten()?;
    decode_u64_key(&val_opt)
}

/// Extracts `(table_name_lower, Option<explicit_int_id>)` for an `INSERT` statement so
/// `last_insert_id` updates accurately on both explicit integer PKs and PK-less synthetic rowids.
fn extract_insert_target_info(
    sql: &str,
    params: &[Value],
    catalog: &SchemaCatalog,
) -> Option<(String, Option<u64>)> {
    let stmts = dinkydb_sql::parse_sql(sql).ok()?;
    let stmt = stmts.last()?;
    let Statement::Insert(ins) = stmt else {
        return None;
    };
    let tbl = ins.table.to_ascii_lowercase();
    let schema_opt = catalog.get_table(&tbl);
    let pk_info: Option<(usize, String)> = schema_opt.and_then(|ts| {
        let pks: Vec<(usize, &str)> = ts
            .columns
            .iter()
            .enumerate()
            .filter(|(_, c)| c.primary_key && matches!(c.data_type, DataType::Int))
            .map(|(idx, c)| (idx, c.name.as_str()))
            .collect();
        if pks.len() == 1 {
            Some((pks[0].0, pks[0].1.to_string()))
        } else {
            None
        }
    });

    let mut explicit_id: Option<u64> = None;
    if let InsertSource::Values(rows) = &ins.source {
        if let Some(first_row) = rows.first() {
            // Match single-column integer PK (any column name) or fallback `id`/col 0.
            let id_pos = if ins.columns.is_empty() {
                pk_info.as_ref().map(|(idx, _)| *idx).or(Some(0usize))
            } else if let Some((_, ref pk_name)) = pk_info {
                ins.columns
                    .iter()
                    .position(|c| c.eq_ignore_ascii_case(pk_name))
            } else {
                ins.columns
                    .iter()
                    .position(|c| c.eq_ignore_ascii_case("id"))
            };
            if let Some(pos) = id_pos {
                if let Some(expr) = first_row.get(pos) {
                    match expr {
                        Expr::Literal(Literal::Int(i)) if *i > 0 => {
                            explicit_id = Some(*i as u64);
                        }
                        Expr::Param(ParamRef::Positional) => {
                            let param_idx: usize =
                                first_row[..pos].iter().map(count_positional_params).sum();
                            if let Some(Value::Int(i)) = params.get(param_idx) {
                                if *i > 0 {
                                    explicit_id = Some(*i as u64);
                                }
                            }
                        }
                        Expr::Param(ParamRef::Indexed(n)) if *n >= 1 => {
                            if let Some(Value::Int(i)) = params.get(*n - 1) {
                                if *i > 0 {
                                    explicit_id = Some(*i as u64);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    Some((tbl, explicit_id))
}

fn count_positional_params(expr: &Expr) -> usize {
    match expr {
        Expr::Param(ParamRef::Positional) => 1,
        Expr::Unary { expr: inner, .. }
        | Expr::IsNull { expr: inner, .. }
        | Expr::Cast { expr: inner, .. }
        | Expr::Nested(inner) => count_positional_params(inner),
        Expr::Binary { left, right, .. } => {
            count_positional_params(left) + count_positional_params(right)
        }
        Expr::Between {
            expr: target,
            low,
            high,
            ..
        } => {
            count_positional_params(target)
                + count_positional_params(low)
                + count_positional_params(high)
        }
        Expr::Like {
            expr: target,
            pattern,
            ..
        } => count_positional_params(target) + count_positional_params(pattern),
        Expr::InList {
            expr: target, list, ..
        } => {
            count_positional_params(target)
                + list.iter().map(count_positional_params).sum::<usize>()
        }
        Expr::FunctionCall { args, .. } => args
            .iter()
            .map(|a| match a {
                dinkydb_sql::FunctionArg::Wildcard => 0,
                dinkydb_sql::FunctionArg::Expr(e) => count_positional_params(e),
            })
            .sum(),
        _ => 0,
    }
}

// ======================================================================
// Binary Prepared Statements (`COM_STMT_PREPARE` / `COM_STMT_EXECUTE`)
// ======================================================================

fn handle_stmt_prepare<W: Write>(
    writer: &mut W,
    session: &mut Session,
    shared: &ServerShared,
    raw_sql: &str,
    mut seq: u8,
) -> io::Result<()> {
    let trimmed = strip_leading_sql_comments(raw_sql).trim();
    let normalized = normalize_wire_sql(trimmed);
    let num_params = count_sql_placeholders(&normalized);

    // Validate SQL syntax (unless it is a session probe like `SELECT LAST_INSERT_ID()`).
    let probe_res = if trimmed.to_ascii_uppercase().starts_with("SELECT ")
        && !contains_keyword_outside_quotes(trimmed, "FROM")
    {
        try_eval_session_probes(session, shared, trimmed)
    } else {
        None
    };

    let mut col_names: Vec<String> = Vec::new();
    let mut param_hints: Vec<Option<DataType>> = vec![None; num_params];
    if let Some(QueryOutcome::Rows { columns, .. }) = probe_res {
        col_names = columns;
    } else if let Some(is_cols) = prepare_information_schema_columns(trimmed) {
        col_names = is_cols;
    } else {
        match dinkydb_sql::parse_sql(&normalized) {
            Ok(stmts) if stmts.len() == 1 => {
                if let Ok(engine) = session.ensure_engine(shared) {
                    if matches!(stmts[0], Statement::Query(_)) {
                        if let Ok(plan) = engine.plan_query(&normalized) {
                            col_names = plan.schema().output_names();
                        }
                    }
                    let catalog = engine.catalog_snapshot();
                    infer_stmt_param_hints(&stmts[0], &catalog, &mut param_hints);
                }
            }
            Ok(_) => {
                let err = WireError::new(
                    1064,
                    "42000",
                    "Prepared statement must contain exactly one SQL statement",
                );
                return send_err_packet(writer, seq, &err);
            }
            Err(e) => {
                let err = WireError::new(1064, "42000", e.to_string());
                return send_err_packet(writer, seq, &err);
            }
        }
    }

    const MAX_PREPARED_STMTS_PER_SESSION: usize = 1024;
    if session.prepared_stmts.len() >= MAX_PREPARED_STMTS_PER_SESSION {
        let err = WireError::new(
            1461,
            "42000",
            format!(
                "Can't create more than max_prepared_stmt_count statements ({MAX_PREPARED_STMTS_PER_SESSION})"
            ),
        );
        return send_err_packet(writer, seq, &err);
    }

    let stmt_id = session.next_stmt_id;
    session.next_stmt_id = session.next_stmt_id.wrapping_add(1).max(1);
    let num_cols = col_names.len();

    session.prepared_stmts.insert(
        stmt_id,
        PreparedStmt {
            sql: normalized,
            num_params,
            param_types: vec![(WIRE_TYPE_VAR_STRING, 0); num_params],
            param_hints,
            long_data: HashMap::new(),
        },
    );

    // 1. Send `COM_STMT_PREPARE_OK` (12 bytes).
    let mut ok = Vec::with_capacity(12);
    ok.push(0x00);
    ok.extend_from_slice(&stmt_id.to_le_bytes());
    ok.extend_from_slice(&(num_cols as u16).to_le_bytes());
    ok.extend_from_slice(&(num_params as u16).to_le_bytes());
    ok.push(0x00); // filler
    ok.extend_from_slice(&0u16.to_le_bytes()); // warning_count
    write_packet(writer, seq, &ok)?;
    seq = seq.wrapping_add(1);

    let schema = session.active_db.as_deref().unwrap_or("");
    let status = session.status_flags(false);

    // 2. Send parameter definitions + EOF if `num_params > 0`.
    if num_params > 0 {
        for _ in 0..num_params {
            let def =
                encode_column_def41(schema, "?", WIRE_TYPE_VAR_STRING, CHARSET_UTF8MB4 as u16, 0);
            write_packet(writer, seq, &def)?;
            seq = seq.wrapping_add(1);
        }
        send_eof_packet_no_flush(writer, seq, status)?;
        seq = seq.wrapping_add(1);
    }

    // 3. Send column definitions + EOF if `num_cols > 0`.
    if num_cols > 0 {
        for cname in &col_names {
            let def = encode_column_def41(
                schema,
                cname,
                WIRE_TYPE_VAR_STRING,
                CHARSET_UTF8MB4 as u16,
                0,
            );
            write_packet(writer, seq, &def)?;
            seq = seq.wrapping_add(1);
        }
        send_eof_packet_no_flush(writer, seq, status)?;
    }

    writer.flush()
}

fn handle_stmt_send_long_data(session: &mut Session, body: &[u8]) {
    if body.len() < 6 {
        return;
    }
    let stmt_id = u32::from_le_bytes(body[0..4].try_into().unwrap());
    let param_id = u16::from_le_bytes(body[4..6].try_into().unwrap()) as usize;
    let chunk = &body[6..];
    if let Some(st) = session.prepared_stmts.get_mut(&stmt_id) {
        if param_id >= st.num_params {
            return;
        }
        let buf = st.long_data.entry(param_id).or_default();
        if buf.len().saturating_add(chunk.len()) <= MAX_PACKET_PAYLOAD {
            buf.extend_from_slice(chunk);
        }
    }
}

fn handle_stmt_execute<W: Write>(
    writer: &mut W,
    session: &mut Session,
    shared: &ServerShared,
    body: &[u8],
    seq: u8,
) -> io::Result<()> {
    if body.len() < 9 {
        return send_err_packet(
            writer,
            seq,
            &WireError::new(1210, "HY000", "Truncated COM_STMT_EXECUTE packet"),
        );
    }
    let stmt_id = u32::from_le_bytes(body[0..4].try_into().unwrap());
    // bytes 4 = flags, bytes 5..9 = iteration_count
    let (sql, params) = match decode_stmt_execute_params(session, stmt_id, &body[9..]) {
        Ok(pair) => pair,
        Err(err) => return send_err_packet(writer, seq, &err),
    };

    match execute_single_statement(session, shared, &sql, &params) {
        Ok(QueryOutcome::Ok {
            affected_rows,
            last_insert_id,
        }) => send_ok_packet(
            writer,
            seq,
            affected_rows,
            last_insert_id,
            session.status_flags(false),
        ),
        Ok(QueryOutcome::Rows { columns, rows }) => {
            let schema = session.active_db.as_deref().unwrap_or("");
            send_binary_resultset(
                writer,
                seq,
                schema,
                &columns,
                &rows,
                session.status_flags(false),
            )?;
            Ok(())
        }
        Err(err) => send_err_packet(writer, seq, &err),
    }
}

fn decode_stmt_execute_params(
    session: &mut Session,
    stmt_id: u32,
    mut buf: &[u8],
) -> Result<(String, Vec<Value>), WireError> {
    let st = session.prepared_stmts.get_mut(&stmt_id).ok_or_else(|| {
        WireError::new(
            1243,
            "HY000",
            format!("Unknown prepared statement handler ({stmt_id})"),
        )
    })?;
    let sql = st.sql.clone();
    let num_params = st.num_params;
    if num_params == 0 {
        return Ok((sql, Vec::new()));
    }

    let bitmap_len = num_params.div_ceil(8);
    if buf.len() < bitmap_len + 1 {
        return Err(WireError::new(
            1210,
            "HY000",
            "Truncated parameter null bitmap",
        ));
    }
    let null_bitmap = &buf[..bitmap_len];
    let new_params_flag = buf[bitmap_len];
    buf = &buf[bitmap_len + 1..];

    if new_params_flag == 1 {
        if buf.len() < num_params * 2 {
            return Err(WireError::new(
                1210,
                "HY000",
                "Truncated parameter type descriptors",
            ));
        }
        st.param_types.clear();
        for i in 0..num_params {
            let ftype = buf[i * 2];
            let unsigned = buf[i * 2 + 1];
            st.param_types.push((ftype, unsigned));
        }
        buf = &buf[num_params * 2..];
    }

    let mut values = Vec::with_capacity(num_params);
    for i in 0..num_params {
        if let Some(long_bytes) = st.long_data.remove(&i) {
            let (ftype, _) = st.param_types[i];
            if is_blob_type(ftype) {
                values.push(Value::Blob(long_bytes));
            } else {
                values.push(Value::Text(String::from_utf8(long_bytes).unwrap_or_else(
                    |e| String::from_utf8_lossy(e.as_bytes()).into_owned(),
                )));
            }
            continue;
        }
        let is_null = ((null_bitmap[i / 8] >> (i % 8)) & 1) != 0;
        let (ftype, unsigned_flag) = st.param_types[i];
        if is_null || ftype == WIRE_TYPE_NULL {
            values.push(Value::Null);
            continue;
        }
        let unsigned = (unsigned_flag & 0x80) != 0;
        let (raw_val, consumed) = decode_binary_param(ftype, unsigned, buf)?;
        buf = &buf[consumed..];
        let hint = st.param_hints.get(i).copied().flatten();
        values.push(coerce_wire_param_value(raw_val, ftype, hint));
    }

    Ok((sql, values))
}

/// Coerces string-encoded binary parameters (e.g., clients transmitting numeric scalars as
/// `WIRE_TYPE_VAR_STRING`) to the inferred target column's native `Value` type.
fn coerce_wire_param_value(val: Value, ftype: u8, hint: Option<DataType>) -> Value {
    let Some(target) = hint else {
        return val;
    };
    let is_text_wire = matches!(
        ftype,
        WIRE_TYPE_VAR_STRING
            | WIRE_TYPE_STRING
            | WIRE_TYPE_VARCHAR
            | WIRE_TYPE_DECIMAL
            | WIRE_TYPE_NEWDECIMAL
    );
    match (target, val) {
        (DataType::Int, Value::Text(s)) if is_text_wire => match s.trim().parse::<i64>() {
            Ok(i) => Value::Int(i),
            Err(_) => Value::Text(s),
        },
        (DataType::Timestamp, Value::Text(s)) => match parse_timestamp_value_secs(&s) {
            Some(ts) => Value::Timestamp(ts),
            None => Value::Text(s),
        },
        (DataType::Float, Value::Text(s)) if is_text_wire => match s.trim().parse::<f64>() {
            Ok(f) if f.is_finite() => Value::Float(f),
            _ => Value::Text(s),
        },
        (DataType::Decimal(_, scale), Value::Text(s)) if is_text_wire => {
            match parse_decimal_str(s.trim()).and_then(|(m, vs)| {
                rescale_decimal(m, vs, scale).map(|rm| Value::Decimal(rm, scale))
            }) {
                Some(d) => d,
                None => Value::Text(s),
            }
        }
        (DataType::Decimal(_, scale), Value::Int(i)) => {
            match rescale_decimal(i as i128, 0, scale) {
                Some(rm) => Value::Decimal(rm, scale),
                None => Value::Int(i),
            }
        }
        (DataType::Bool, Value::Text(s)) if is_text_wire => {
            match s.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "t" => Value::Bool(true),
                "0" | "false" | "f" => Value::Bool(false),
                _ => Value::Text(s),
            }
        }
        (DataType::Bool, Value::Int(i)) => Value::Bool(i != 0),
        (DataType::Blob, Value::Text(s)) if is_text_wire => Value::Blob(s.into_bytes()),
        (_, other) => other,
    }
}

fn infer_stmt_param_hints(
    stmt: &Statement,
    catalog: &SchemaCatalog,
    hints: &mut [Option<DataType>],
) {
    let mut next_pos = 0usize;
    match stmt {
        Statement::Insert(ins) => {
            let tbl = catalog.get_table(&ins.table);
            if let InsertSource::Values(rows) = &ins.source {
                for row in rows {
                    for (ci, expr) in row.iter().enumerate() {
                        let col_dt = tbl.and_then(|t| {
                            if ins.columns.is_empty() {
                                t.columns
                                    .iter()
                                    .filter(|c| c.generated.is_none())
                                    .nth(ci)
                                    .map(|c| c.data_type)
                            } else {
                                ins.columns
                                    .get(ci)
                                    .and_then(|name| t.column(name))
                                    .map(|c| c.data_type)
                            }
                        });
                        walk_expr_param_hints(expr, tbl, col_dt, &mut next_pos, hints);
                    }
                }
            } else if let InsertSource::Query(q) = &ins.source {
                infer_query_param_hints(q, catalog, &mut next_pos, hints);
            }
        }
        Statement::Update(upd) => {
            let tbl = catalog.get_table(&upd.table);
            for assign in &upd.assignments {
                let col_dt = tbl.and_then(|t| t.column(&assign.column).map(|c| c.data_type));
                walk_expr_param_hints(&assign.value, tbl, col_dt, &mut next_pos, hints);
            }
            if let Some(ref w) = upd.where_clause {
                walk_expr_param_hints(w, tbl, None, &mut next_pos, hints);
            }
        }
        Statement::Delete(del) => {
            let tbl = catalog.get_table(&del.table);
            if let Some(ref w) = del.where_clause {
                walk_expr_param_hints(w, tbl, None, &mut next_pos, hints);
            }
        }
        Statement::Query(q) => infer_query_param_hints(q, catalog, &mut next_pos, hints),
        _ => {}
    }
}

fn infer_query_param_hints(
    q: &Query,
    catalog: &SchemaCatalog,
    next_pos: &mut usize,
    hints: &mut [Option<DataType>],
) {
    if let SetExpr::Select(sel) = &q.body {
        infer_select_param_hints(sel, catalog, next_pos, hints);
    }
    if let Some(ref lim) = q.limit {
        walk_expr_param_hints(lim, None, Some(DataType::Int), next_pos, hints);
    }
    if let Some(ref off) = q.offset {
        walk_expr_param_hints(off, None, Some(DataType::Int), next_pos, hints);
    }
}

fn infer_select_param_hints(
    sel: &SelectStmt,
    catalog: &SchemaCatalog,
    next_pos: &mut usize,
    hints: &mut [Option<DataType>],
) {
    let primary_tbl = sel.from.first().and_then(|twj| match &twj.relation {
        TableFactor::Table { name, .. } => catalog.get_table(name),
        TableFactor::Derived { .. } => None,
    });
    for item in &sel.projection {
        if let dinkydb_sql::SelectItem::Expr { expr, .. } = item {
            walk_expr_param_hints(expr, primary_tbl, None, next_pos, hints);
        }
    }
    if let Some(ref w) = sel.where_clause {
        walk_expr_param_hints(w, primary_tbl, None, next_pos, hints);
    }
    if let Some(ref h) = sel.having {
        walk_expr_param_hints(h, primary_tbl, None, next_pos, hints);
    }
}

fn expr_col_type(expr: &Expr, tbl: Option<&TableSchema>) -> Option<DataType> {
    let t = tbl?;
    match expr {
        Expr::Column(cr) => t.column(&cr.column).map(|c| c.data_type),
        Expr::Nested(inner) => expr_col_type(inner, tbl),
        _ => None,
    }
}

fn walk_expr_param_hints(
    expr: &Expr,
    tbl: Option<&TableSchema>,
    expected: Option<DataType>,
    next_pos: &mut usize,
    hints: &mut [Option<DataType>],
) {
    match expr {
        Expr::Param(ParamRef::Positional) => {
            if let Some(slot) = hints.get_mut(*next_pos) {
                if slot.is_none() {
                    *slot = expected;
                }
            }
            *next_pos += 1;
        }
        Expr::Param(ParamRef::Indexed(idx)) if *idx >= 1 => {
            if let Some(slot) = hints.get_mut(*idx - 1) {
                if slot.is_none() {
                    *slot = expected;
                }
            }
        }
        Expr::Binary { left, right, .. } => {
            let l_ty = expr_col_type(left, tbl);
            let r_ty = expr_col_type(right, tbl);
            walk_expr_param_hints(left, tbl, r_ty.or(expected), next_pos, hints);
            walk_expr_param_hints(right, tbl, l_ty.or(expected), next_pos, hints);
        }
        Expr::Between {
            expr: target,
            low,
            high,
            ..
        } => {
            let t_ty = expr_col_type(target, tbl);
            walk_expr_param_hints(target, tbl, None, next_pos, hints);
            walk_expr_param_hints(low, tbl, t_ty, next_pos, hints);
            walk_expr_param_hints(high, tbl, t_ty, next_pos, hints);
        }
        Expr::InList {
            expr: target, list, ..
        } => {
            let t_ty = expr_col_type(target, tbl);
            walk_expr_param_hints(target, tbl, None, next_pos, hints);
            for item in list {
                walk_expr_param_hints(item, tbl, t_ty, next_pos, hints);
            }
        }
        Expr::Unary { expr: inner, .. }
        | Expr::IsNull { expr: inner, .. }
        | Expr::Nested(inner) => walk_expr_param_hints(inner, tbl, expected, next_pos, hints),
        Expr::Cast {
            expr: inner,
            data_type,
        } => walk_expr_param_hints(inner, tbl, Some(*data_type), next_pos, hints),
        Expr::Like {
            expr: target,
            pattern,
            ..
        } => {
            walk_expr_param_hints(target, tbl, None, next_pos, hints);
            walk_expr_param_hints(pattern, tbl, Some(DataType::Text), next_pos, hints);
        }
        Expr::FunctionCall { args, .. } => {
            for arg in args {
                if let dinkydb_sql::FunctionArg::Expr(e) = arg {
                    walk_expr_param_hints(e, tbl, None, next_pos, hints);
                }
            }
        }
        _ => {}
    }
}

fn is_blob_type(ftype: u8) -> bool {
    matches!(
        ftype,
        WIRE_TYPE_TINY_BLOB | WIRE_TYPE_MEDIUM_BLOB | WIRE_TYPE_LONG_BLOB | WIRE_TYPE_BLOB
    )
}

fn decode_binary_param(ftype: u8, unsigned: bool, buf: &[u8]) -> Result<(Value, usize), WireError> {
    let trunc = || WireError::new(1210, "HY000", "Truncated binary parameter value");
    match ftype {
        WIRE_TYPE_TINY => {
            let &b = buf.first().ok_or_else(trunc)?;
            let v = if unsigned { b as i64 } else { (b as i8) as i64 };
            Ok((Value::Int(v), 1))
        }
        WIRE_TYPE_SHORT | WIRE_TYPE_YEAR => {
            if buf.len() < 2 {
                return Err(trunc());
            }
            let raw = [buf[0], buf[1]];
            let v = if unsigned {
                u16::from_le_bytes(raw) as i64
            } else {
                i16::from_le_bytes(raw) as i64
            };
            Ok((Value::Int(v), 2))
        }
        WIRE_TYPE_LONG | WIRE_TYPE_INT24 => {
            if buf.len() < 4 {
                return Err(trunc());
            }
            let raw: [u8; 4] = buf[0..4].try_into().unwrap();
            let v = if unsigned {
                u32::from_le_bytes(raw) as i64
            } else {
                i32::from_le_bytes(raw) as i64
            };
            Ok((Value::Int(v), 4))
        }
        WIRE_TYPE_LONGLONG => {
            if buf.len() < 8 {
                return Err(trunc());
            }
            let raw: [u8; 8] = buf[0..8].try_into().unwrap();
            let v = if unsigned {
                u64::from_le_bytes(raw) as i64
            } else {
                i64::from_le_bytes(raw)
            };
            Ok((Value::Int(v), 8))
        }
        WIRE_TYPE_FLOAT => {
            if buf.len() < 4 {
                return Err(trunc());
            }
            let f = f32::from_le_bytes(buf[0..4].try_into().unwrap());
            Ok((Value::Float(f as f64), 4))
        }
        WIRE_TYPE_DOUBLE => {
            if buf.len() < 8 {
                return Err(trunc());
            }
            let f = f64::from_le_bytes(buf[0..8].try_into().unwrap());
            Ok((Value::Float(f), 8))
        }
        WIRE_TYPE_TINY_BLOB | WIRE_TYPE_MEDIUM_BLOB | WIRE_TYPE_LONG_BLOB | WIRE_TYPE_BLOB => {
            let (len, hdr) = read_lenenc_int(buf).ok_or_else(trunc)?;
            let total = usize::try_from(len)
                .ok()
                .and_then(|l| hdr.checked_add(l))
                .ok_or_else(trunc)?;
            if buf.len() < total {
                return Err(trunc());
            }
            Ok((Value::Blob(buf[hdr..total].to_vec()), total))
        }
        WIRE_TYPE_VAR_STRING | WIRE_TYPE_STRING | WIRE_TYPE_VARCHAR | WIRE_TYPE_DECIMAL
        | WIRE_TYPE_NEWDECIMAL | WIRE_TYPE_JSON => {
            let (len, hdr) = read_lenenc_int(buf).ok_or_else(trunc)?;
            let total = usize::try_from(len)
                .ok()
                .and_then(|l| hdr.checked_add(l))
                .ok_or_else(trunc)?;
            if buf.len() < total {
                return Err(trunc());
            }
            let slice = &buf[hdr..total];
            match std::str::from_utf8(slice) {
                Ok(s) => Ok((Value::Text(s.to_string()), total)),
                Err(_) => Ok((Value::Blob(slice.to_vec()), total)),
            }
        }
        WIRE_TYPE_DATE | WIRE_TYPE_DATETIME | WIRE_TYPE_TIMESTAMP => {
            let &len = buf.first().ok_or_else(trunc)?;
            let total = 1 + (len as usize);
            if buf.len() < total {
                return Err(trunc());
            }
            let formatted = match len {
                0 => "0000-00-00 00:00:00".to_string(),
                4 => {
                    let y = u16::from_le_bytes([buf[1], buf[2]]);
                    format!("{y:04}-{:02}-{:02}", buf[3], buf[4])
                }
                7 | 11 => {
                    let y = u16::from_le_bytes([buf[1], buf[2]]);
                    format!(
                        "{y:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                        buf[3], buf[4], buf[5], buf[6], buf[7]
                    )
                }
                _ => return Err(trunc()),
            };
            Ok((Value::Text(formatted), total))
        }
        WIRE_TYPE_TIME => {
            let &len = buf.first().ok_or_else(trunc)?;
            let total = 1 + (len as usize);
            if buf.len() < total {
                return Err(trunc());
            }
            Ok((Value::Text("00:00:00".to_string()), total))
        }
        other => Err(WireError::new(
            1210,
            "HY000",
            format!("Unsupported binary parameter type 0x{other:02X}"),
        )),
    }
}

// ======================================================================
// Wire Packet Encoding & Decoding
// ======================================================================

fn read_packet_blocking<R: Read>(
    reader: &mut R,
    shutdown: &AtomicBool,
    max_len: usize,
) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut header = [0u8; 4];
    loop {
        if shutdown.load(Ordering::Acquire) {
            return Ok(None);
        }
        match read_exact_or_eof(reader, &mut header) {
            Ok(false) => return Ok(None),
            Ok(true) => break,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }

    let len = (header[0] as usize) | ((header[1] as usize) << 8) | ((header[2] as usize) << 16);
    if len > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("wire packet length {len} exceeds limit {max_len}"),
        ));
    }
    let seq = header[3];
    let mut payload = vec![0u8; len];
    let mut filled = 0usize;
    while filled < len {
        if shutdown.load(Ordering::Acquire) {
            return Ok(None);
        }
        match reader.read(&mut payload[filled..]) {
            Ok(0) => return Ok(None),
            Ok(n) => filled += n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(Some((seq, payload)))
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let mut pos = 0usize;
    while pos < buf.len() {
        match reader.read(&mut buf[pos..]) {
            Ok(0) => {
                if pos == 0 {
                    return Ok(false);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated wire packet header",
                ));
            }
            Ok(n) => pos += n,
            Err(e) if pos == 0 => return Err(e),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn write_packet<W: Write>(writer: &mut W, seq: u8, payload: &[u8]) -> io::Result<()> {
    let mut offset = 0usize;
    let mut cur_seq = seq;
    loop {
        let chunk_len = (payload.len() - offset).min(MAX_PACKET_PAYLOAD);
        let hdr = [
            (chunk_len & 0xFF) as u8,
            ((chunk_len >> 8) & 0xFF) as u8,
            ((chunk_len >> 16) & 0xFF) as u8,
            cur_seq,
        ];
        writer.write_all(&hdr)?;
        writer.write_all(&payload[offset..offset + chunk_len])?;
        offset += chunk_len;
        if chunk_len < MAX_PACKET_PAYLOAD {
            break;
        }
        cur_seq = cur_seq.wrapping_add(1);
    }
    Ok(())
}

fn send_handshake_v10<W: Write>(
    writer: &mut W,
    conn_id: u32,
    scramble: &[u8; 20],
) -> io::Result<()> {
    let cap_lo = (SERVER_CAPABILITIES & 0xFFFF) as u16;
    let cap_hi = (SERVER_CAPABILITIES >> 16) as u16;

    let mut payload = Vec::with_capacity(96);
    payload.push(0x0A); // protocol version 10
    payload.extend_from_slice(DINKY_WIRE_HANDSHAKE_VERSION.as_bytes());
    payload.push(0x00);
    payload.extend_from_slice(&conn_id.to_le_bytes());
    payload.extend_from_slice(&scramble[0..8]);
    payload.push(0x00); // filler
    payload.extend_from_slice(&cap_lo.to_le_bytes());
    payload.push(CHARSET_UTF8MB4);
    payload.extend_from_slice(
        &(SERVER_STATUS_AUTOCOMMIT | SERVER_STATUS_NO_BACKSLASH_ESCAPES).to_le_bytes(),
    );
    payload.extend_from_slice(&cap_hi.to_le_bytes());
    payload.push(21); // auth_plugin_data_len = 8 + 12 + 1
    payload.extend_from_slice(&[0u8; 10]); // reserved
    payload.extend_from_slice(&scramble[8..20]);
    payload.push(0x00); // NUL terminator for auth_plugin_data_part_2
    payload.extend_from_slice(b"mysql_native_password\0");

    write_packet(writer, 0, &payload)?;
    writer.flush()
}

struct HandshakeResponse {
    client_caps: u32,
    username: String,
    auth_response: Vec<u8>,
    database: Option<String>,
}

fn parse_handshake_response(payload: &[u8]) -> Result<HandshakeResponse, WireError> {
    if payload.len() < 32 {
        return Err(WireError::new(1043, "08S01", "Bad handshake packet"));
    }
    let client_caps = u32::from_le_bytes(payload[0..4].try_into().unwrap());
    // bytes 4..8 = max_packet_size, byte 8 = charset, bytes 9..32 = 23 reserved bytes
    let mut pos = 32usize;

    let (username_bytes, next_pos) = read_nul_slice(payload, pos)
        .ok_or_else(|| WireError::new(1043, "08S01", "Malformed username in handshake"))?;
    let username = String::from_utf8_lossy(username_bytes).into_owned();
    pos = next_pos;

    let auth_response = if (client_caps & CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA) != 0 {
        if pos >= payload.len() {
            Vec::new()
        } else {
            let (len, hdr) = read_lenenc_int(&payload[pos..])
                .ok_or_else(|| WireError::new(1043, "08S01", "Malformed auth response length"))?;
            pos += hdr;
            let end = usize::try_from(len)
                .ok()
                .and_then(|l| pos.checked_add(l))
                .ok_or_else(|| WireError::new(1043, "08S01", "Truncated auth response"))?;
            if end > payload.len() {
                return Err(WireError::new(1043, "08S01", "Truncated auth response"));
            }
            let out = payload[pos..end].to_vec();
            pos = end;
            out
        }
    } else if (client_caps & CLIENT_SECURE_CONNECTION) != 0 {
        if pos >= payload.len() {
            Vec::new()
        } else {
            let len = payload[pos] as usize;
            pos += 1;
            let end = pos + len;
            if end > payload.len() {
                return Err(WireError::new(1043, "08S01", "Truncated auth response"));
            }
            let out = payload[pos..end].to_vec();
            pos = end;
            out
        }
    } else if pos < payload.len() {
        let (slice, next_pos) = read_nul_slice(payload, pos)
            .ok_or_else(|| WireError::new(1043, "08S01", "Malformed auth response"))?;
        pos = next_pos;
        slice.to_vec()
    } else {
        Vec::new()
    };

    let database = if (client_caps & CLIENT_CONNECT_WITH_DB) != 0 && pos < payload.len() {
        let (db_bytes, _next_pos) = read_nul_slice(payload, pos)
            .ok_or_else(|| WireError::new(1043, "08S01", "Malformed initial database name"))?;
        let s = String::from_utf8_lossy(db_bytes).into_owned();
        (!s.is_empty()).then_some(s)
    } else {
        None
    };

    Ok(HandshakeResponse {
        client_caps,
        username,
        auth_response,
        database,
    })
}

fn send_ok_packet<W: Write>(
    writer: &mut W,
    seq: u8,
    affected_rows: u64,
    last_insert_id: u64,
    status_flags: u16,
) -> io::Result<()> {
    let mut payload = Vec::with_capacity(16);
    payload.push(0x00); // OK header
    write_lenenc_int(&mut payload, affected_rows);
    write_lenenc_int(&mut payload, last_insert_id);
    payload.extend_from_slice(&status_flags.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes()); // warnings
    write_packet(writer, seq, &payload)?;
    writer.flush()
}

fn send_eof_packet<W: Write>(writer: &mut W, seq: u8, status_flags: u16) -> io::Result<()> {
    send_eof_packet_no_flush(writer, seq, status_flags)?;
    writer.flush()
}

fn send_eof_packet_no_flush<W: Write>(
    writer: &mut W,
    seq: u8,
    status_flags: u16,
) -> io::Result<()> {
    let mut payload = [0u8; 5];
    payload[0] = 0xFE;
    payload[1..3].copy_from_slice(&0u16.to_le_bytes()); // warnings
    payload[3..5].copy_from_slice(&status_flags.to_le_bytes());
    write_packet(writer, seq, &payload)
}

fn send_err_packet<W: Write>(writer: &mut W, seq: u8, err: &WireError) -> io::Result<()> {
    let mut payload = Vec::with_capacity(16 + err.message.len());
    payload.push(0xFF);
    payload.extend_from_slice(&err.code.to_le_bytes());
    payload.push(b'#');
    let state = err.sql_state.as_bytes();
    for i in 0..5 {
        payload.push(state.get(i).copied().unwrap_or(b'0'));
    }
    payload.extend_from_slice(err.message.as_bytes());
    write_packet(writer, seq, &payload)?;
    writer.flush()
}

fn infer_wire_column_type(rows: &[Vec<Value>], col_idx: usize) -> (u8, u16, u16) {
    let mut seen_type: Option<u8> = None;
    for row in rows {
        let Some(val) = row.get(col_idx) else {
            continue;
        };
        let t = match val {
            Value::Null => continue,
            Value::Int(_) => WIRE_TYPE_LONGLONG,
            Value::Float(_) => WIRE_TYPE_DOUBLE,
            Value::Decimal(_, _) => WIRE_TYPE_NEWDECIMAL,
            Value::Bool(_) => WIRE_TYPE_TINY,
            Value::Blob(_) => WIRE_TYPE_BLOB,
            Value::Text(_) | Value::Timestamp(_) | Value::Uuid(_) | Value::Ip(_) => {
                WIRE_TYPE_VAR_STRING
            }
        };
        match seen_type {
            None => seen_type = Some(t),
            Some(prev) if prev == t => {}
            Some(_) => return (WIRE_TYPE_VAR_STRING, CHARSET_UTF8MB4 as u16, 0),
        }
    }
    match seen_type {
        Some(WIRE_TYPE_LONGLONG) => (WIRE_TYPE_LONGLONG, CHARSET_BINARY, 0),
        Some(WIRE_TYPE_DOUBLE) => (WIRE_TYPE_DOUBLE, CHARSET_BINARY, 0),
        Some(WIRE_TYPE_NEWDECIMAL) => (WIRE_TYPE_NEWDECIMAL, CHARSET_BINARY, 0),
        Some(WIRE_TYPE_TINY) => (WIRE_TYPE_TINY, CHARSET_BINARY, 0),
        Some(WIRE_TYPE_BLOB) => (WIRE_TYPE_BLOB, CHARSET_BINARY, FIELD_FLAG_BINARY),
        _ => (WIRE_TYPE_VAR_STRING, CHARSET_UTF8MB4 as u16, 0),
    }
}

fn encode_column_def41(
    schema: &str,
    col_name: &str,
    field_type: u8,
    charset: u16,
    flags: u16,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(48 + schema.len() + col_name.len() * 2);
    write_lenenc_str(&mut out, b"def"); // catalog
    write_lenenc_str(&mut out, schema.as_bytes()); // schema
    write_lenenc_str(&mut out, b""); // table
    write_lenenc_str(&mut out, b""); // org_table
    write_lenenc_str(&mut out, col_name.as_bytes()); // name
    write_lenenc_str(&mut out, col_name.as_bytes()); // org_name
    out.push(0x0C); // length of fixed-length fields (12)
    out.extend_from_slice(&charset.to_le_bytes());
    let col_len: u32 = match field_type {
        WIRE_TYPE_TINY => 1,
        WIRE_TYPE_LONGLONG => 20,
        WIRE_TYPE_DOUBLE => 22,
        WIRE_TYPE_NEWDECIMAL => 40,
        WIRE_TYPE_BLOB => 65_535,
        _ => 1024,
    };
    out.extend_from_slice(&col_len.to_le_bytes());
    out.push(field_type);
    out.extend_from_slice(&flags.to_le_bytes());
    let decimals: u8 = if field_type == WIRE_TYPE_DOUBLE || field_type == WIRE_TYPE_FLOAT {
        0x1F
    } else {
        0x00
    };
    out.push(decimals);
    out.extend_from_slice(&[0x00, 0x00]); // filler
    out
}

fn send_text_resultset<W: Write>(
    writer: &mut W,
    mut seq: u8,
    schema: &str,
    columns: &[String],
    rows: &[Vec<Value>],
    status_flags: u16,
) -> io::Result<u8> {
    // 1. Column count packet.
    let mut cnt = Vec::with_capacity(9);
    write_lenenc_int(&mut cnt, columns.len() as u64);
    write_packet(writer, seq, &cnt)?;
    seq = seq.wrapping_add(1);

    // 2. ColumnDefinition41 packets.
    for (ci, col) in columns.iter().enumerate() {
        let (ftype, charset, flags) = infer_wire_column_type(rows, ci);
        let def = encode_column_def41(schema, col, ftype, charset, flags);
        write_packet(writer, seq, &def)?;
        seq = seq.wrapping_add(1);
    }

    // 3. Intermediate EOF packet.
    send_eof_packet_no_flush(writer, seq, status_flags)?;
    seq = seq.wrapping_add(1);

    // 4. Text resultset rows.
    let mut row_buf = Vec::with_capacity(128);
    for row in rows {
        row_buf.clear();
        for val in row {
            match val {
                Value::Null => row_buf.push(0xFB),
                Value::Bool(b) => write_lenenc_str(&mut row_buf, if *b { b"1" } else { b"0" }),
                Value::Int(i) => write_lenenc_str(&mut row_buf, i.to_string().as_bytes()),
                Value::Float(f) => write_lenenc_str(&mut row_buf, f.to_string().as_bytes()),
                Value::Decimal(m, s) => {
                    write_lenenc_str(&mut row_buf, format_decimal(*m, *s).as_bytes())
                }
                Value::Text(s) => write_lenenc_str(&mut row_buf, s.as_bytes()),
                Value::Blob(b) => write_lenenc_str(&mut row_buf, b),
                Value::Timestamp(ts) => {
                    write_lenenc_str(&mut row_buf, format_unix_utc(*ts, true).as_bytes())
                }
                Value::Uuid(u) => write_lenenc_str(&mut row_buf, format_uuid(u).as_bytes()),
                Value::Ip(ip) => write_lenenc_str(&mut row_buf, ip.to_string().as_bytes()),
            }
        }
        write_packet(writer, seq, &row_buf)?;
        seq = seq.wrapping_add(1);
    }

    // 5. Trailing EOF packet + flush.
    send_eof_packet(writer, seq, status_flags)?;
    Ok(seq.wrapping_add(1))
}

fn send_binary_resultset<W: Write>(
    writer: &mut W,
    mut seq: u8,
    schema: &str,
    columns: &[String],
    rows: &[Vec<Value>],
    status_flags: u16,
) -> io::Result<u8> {
    let col_specs: Vec<(u8, u16, u16)> = (0..columns.len())
        .map(|ci| infer_wire_column_type(rows, ci))
        .collect();

    // 1. Column count packet.
    let mut cnt = Vec::with_capacity(9);
    write_lenenc_int(&mut cnt, columns.len() as u64);
    write_packet(writer, seq, &cnt)?;
    seq = seq.wrapping_add(1);

    // 2. ColumnDefinition41 packets.
    for (col, &(ftype, charset, flags)) in columns.iter().zip(col_specs.iter()) {
        let def = encode_column_def41(schema, col, ftype, charset, flags);
        write_packet(writer, seq, &def)?;
        seq = seq.wrapping_add(1);
    }

    // 3. Intermediate EOF packet.
    send_eof_packet_no_flush(writer, seq, status_flags)?;
    seq = seq.wrapping_add(1);

    // 4. Binary protocol rows: `[0x00] + null_bitmap(offset +2) + typed binary fields`.
    let bitmap_len = (columns.len() + 7 + 2) / 8;
    let mut row_buf = Vec::with_capacity(64);
    for row in rows {
        row_buf.clear();
        row_buf.push(0x00); // Binary row packet header
        let bm_start = row_buf.len();
        row_buf.resize(bm_start + bitmap_len, 0u8);

        for (ci, val) in row.iter().enumerate() {
            if matches!(val, Value::Null) {
                let bit_idx = ci + 2;
                row_buf[bm_start + (bit_idx / 8)] |= 1u8 << (bit_idx % 8);
                continue;
            }
            let ftype = col_specs[ci].0;
            match (ftype, val) {
                (WIRE_TYPE_LONGLONG, Value::Int(i)) => row_buf.extend_from_slice(&i.to_le_bytes()),
                (WIRE_TYPE_DOUBLE, Value::Float(f)) => row_buf.extend_from_slice(&f.to_le_bytes()),
                (WIRE_TYPE_TINY, Value::Bool(b)) => row_buf.push(u8::from(*b)),
                (WIRE_TYPE_BLOB, Value::Blob(b)) => write_lenenc_str(&mut row_buf, b),
                (_, Value::Text(s)) => write_lenenc_str(&mut row_buf, s.as_bytes()),
                (_, Value::Blob(b)) => write_lenenc_str(&mut row_buf, b),
                (_, Value::Int(i)) => write_lenenc_str(&mut row_buf, i.to_string().as_bytes()),
                (_, Value::Float(f)) => write_lenenc_str(&mut row_buf, f.to_string().as_bytes()),
                (_, Value::Decimal(m, s)) => {
                    write_lenenc_str(&mut row_buf, format_decimal(*m, *s).as_bytes())
                }
                (_, Value::Bool(b)) => write_lenenc_str(&mut row_buf, if *b { b"1" } else { b"0" }),
                (_, Value::Timestamp(ts)) => {
                    write_lenenc_str(&mut row_buf, format_unix_utc(*ts, true).as_bytes())
                }
                (_, Value::Uuid(u)) => write_lenenc_str(&mut row_buf, format_uuid(u).as_bytes()),
                (_, Value::Ip(ip)) => write_lenenc_str(&mut row_buf, ip.to_string().as_bytes()),
                (_, Value::Null) => {}
            }
        }
        write_packet(writer, seq, &row_buf)?;
        seq = seq.wrapping_add(1);
    }

    // 5. Trailing EOF packet + flush.
    send_eof_packet(writer, seq, status_flags)?;
    Ok(seq.wrapping_add(1))
}

fn write_lenenc_int(out: &mut Vec<u8>, v: u64) {
    if v < 251 {
        out.push(v as u8);
    } else if v < 65_536 {
        out.push(0xFC);
        out.extend_from_slice(&(v as u16).to_le_bytes());
    } else if v < 16_777_216 {
        out.push(0xFD);
        out.push((v & 0xFF) as u8);
        out.push(((v >> 8) & 0xFF) as u8);
        out.push(((v >> 16) & 0xFF) as u8);
    } else {
        out.push(0xFE);
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn read_lenenc_int(buf: &[u8]) -> Option<(u64, usize)> {
    let &first = buf.first()?;
    match first {
        0..=250 => Some((first as u64, 1)),
        0xFC => {
            if buf.len() < 3 {
                return None;
            }
            Some((u16::from_le_bytes([buf[1], buf[2]]) as u64, 3))
        }
        0xFD => {
            if buf.len() < 4 {
                return None;
            }
            let v = (buf[1] as u64) | ((buf[2] as u64) << 8) | ((buf[3] as u64) << 16);
            Some((v, 4))
        }
        0xFE => {
            if buf.len() < 9 {
                return None;
            }
            Some((u64::from_le_bytes(buf[1..9].try_into().unwrap()), 9))
        }
        _ => None,
    }
}

fn write_lenenc_str(out: &mut Vec<u8>, bytes: &[u8]) {
    write_lenenc_int(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn read_nul_slice(buf: &[u8], start: usize) -> Option<(&[u8], usize)> {
    let rest = buf.get(start..)?;
    let rel_nul = rest.iter().position(|&b| b == 0)?;
    Some((&rest[..rel_nul], start + rel_nul + 1))
}

fn format_uuid(u: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
    )
}

// ======================================================================
// Challenge-Response Auth & Zero-Dep RFC 3174 SHA-1
// ======================================================================

/// Generates a 20-byte non-zero printable ASCII scramble using OS CSPRNG (`dinkydb_sec`).
fn generate_scramble() -> [u8; 20] {
    let mut raw = [0u8; 20];
    fill_entropy_bytes(&mut raw);
    for b in &mut raw {
        // Map uniformly into printable ASCII `0x21..=0x7E` (no NUL bytes).
        *b = 0x21 + (*b % 94);
    }
    raw
}

/// Computes the 20-byte `mysql_native_password` scramble token:
/// `SHA1(password) XOR SHA1(salt_20 || SHA1(SHA1(password)))`.
pub fn compute_native_password_token(password: &str, scramble: &[u8; 20]) -> [u8; 20] {
    let stage1 = sha1_digest(password.as_bytes());
    let stage2 = sha1_digest(&stage1);
    let mut input = [0u8; 40];
    input[..20].copy_from_slice(scramble);
    input[20..].copy_from_slice(&stage2);
    let mask = sha1_digest(&input);
    let mut token = [0u8; 20];
    for i in 0..20 {
        token[i] = stage1[i] ^ mask[i];
    }
    token
}

fn verify_native_password(auth_response: &[u8], expected_pw: &str, scramble: &[u8; 20]) -> bool {
    if expected_pw.is_empty() {
        return auth_response.is_empty();
    }
    let expected_token = compute_native_password_token(expected_pw, scramble);
    if auth_response.len() == 20 && ct_eq(auth_response, &expected_token) {
        return true;
    }
    std::str::from_utf8(auth_response).is_ok_and(|s| ct_eq_str(s, expected_pw))
}

/// Clean-room RFC 3174 SHA-1 digest used exclusively for `mysql_native_password` challenge-response.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let (chunks, _) = msg.as_chunks::<64>();
    for chunk in chunks {
        let mut w = [0u32; 80];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let off = i * 4;
            *word =
                u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// ======================================================================
// Lightweight SQL Splitting & Wire Syntax Normalization Helpers
// ======================================================================

fn strip_sql_ident_quotes(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('`') && s.ends_with('`')) || (s.starts_with('"') && s.ends_with('"')))
    {
        return &s[1..s.len() - 1];
    }
    s
}

fn strip_leading_sql_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("--") {
            match rest.find('\n') {
                Some(nl) => s = &rest[nl + 1..],
                None => return "",
            }
        } else if let Some(rest) = s.strip_prefix("/*") {
            match rest.find("*/") {
                Some(end) => s = &rest[end + 2..],
                None => return "",
            }
        } else {
            return s;
        }
    }
}

fn split_ascii_words(s: &str) -> Vec<&str> {
    s.split(|c: char| c.is_ascii_whitespace() || c == ';')
        .filter(|w| !w.is_empty())
        .collect()
}

fn first_two_words_upper(s: &str) -> String {
    let mut it = split_ascii_words(s).into_iter();
    match (it.next(), it.next()) {
        (Some(a), Some(b)) => format!("{} {}", a.to_ascii_uppercase(), b.to_ascii_uppercase()),
        (Some(a), None) => a.to_ascii_uppercase(),
        _ => String::new(),
    }
}

/// Normalizes session transaction aliases (`START TRANSACTION` -> `BEGIN`, `BEGIN WORK` -> `BEGIN`)
/// before delegating to `dinkydb`'s SQL parser.
fn normalize_wire_sql(sql: &str) -> String {
    let words = split_ascii_words(sql);
    if words.len() >= 2
        && words[0].eq_ignore_ascii_case("START")
        && words[1].eq_ignore_ascii_case("TRANSACTION")
    {
        return "BEGIN".to_string();
    }
    if words.len() == 2
        && words[0].eq_ignore_ascii_case("BEGIN")
        && words[1].eq_ignore_ascii_case("WORK")
    {
        return "BEGIN".to_string();
    }
    if words.len() == 2
        && words[0].eq_ignore_ascii_case("COMMIT")
        && words[1].eq_ignore_ascii_case("WORK")
    {
        return "COMMIT".to_string();
    }
    if words.len() == 2
        && words[0].eq_ignore_ascii_case("ROLLBACK")
        && words[1].eq_ignore_ascii_case("WORK")
    {
        return "ROLLBACK".to_string();
    }
    sql.to_string()
}

/// Splits semicolon-separated top-level SQL statements while honoring string/identifier quotes,
/// comments, and `CREATE TRIGGER ... BEGIN ...; END` blocks.
fn split_top_level_statements(sql: &str) -> Vec<String> {
    let bytes = sql.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut trigger_depth = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                if bytes.get(i + 1) == Some(&b'"') {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            if b == b'`' {
                if bytes.get(i + 1) == Some(&b'`') {
                    i += 2;
                    continue;
                }
                in_backtick = false;
            }
            i += 1;
            continue;
        }

        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }

        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'`' => in_backtick = true,
            b';' if trigger_depth == 0 => {
                let piece = sql[start..i].trim();
                if !piece.is_empty() {
                    out.push(piece.to_string());
                }
                start = i + 1;
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let word_start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &sql[word_start..i];
                let current_slice = sql[start..word_start].to_ascii_uppercase();
                if word.eq_ignore_ascii_case("BEGIN") && current_slice.contains("TRIGGER") {
                    trigger_depth += 1;
                } else if word.eq_ignore_ascii_case("END") && trigger_depth > 0 {
                    trigger_depth -= 1;
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }

    let tail = sql[start..].trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    out
}

/// Counts `?` positional placeholders outside string/identifier literals and comments.
fn count_sql_placeholders(sql: &str) -> usize {
    let bytes = sql.as_bytes();
    let mut count = 0usize;
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            if b == b'`' {
                in_backtick = false;
            }
            i += 1;
            continue;
        }
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'`' => in_backtick = true,
            b'?' => count += 1,
            _ => {}
        }
        i += 1;
    }
    count
}

fn contains_keyword_outside_quotes(sql: &str, keyword: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            if b == b'`' {
                in_backtick = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'`' => in_backtick = true,
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                if sql[start..i].eq_ignore_ascii_case(keyword) {
                    return true;
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn strip_trailing_limit(s: &str) -> &str {
    let upper = s.to_ascii_uppercase();
    if let Some(pos) = upper.rfind(" LIMIT ") {
        let tail = s[pos + 7..].trim();
        if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
            return &s[..pos];
        }
    }
    s
}

fn split_comma_top_level(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut in_single = false;
    for (i, b) in s.bytes().enumerate() {
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if start <= s.len() {
        out.push(&s[start..]);
    }
    out
}

fn split_expr_alias(item: &str) -> (&str, Option<String>) {
    let upper = item.to_ascii_uppercase();
    if let Some(pos) = upper.rfind(" AS ") {
        let expr = item[..pos].trim();
        let alias = strip_sql_ident_quotes(item[pos + 4..].trim()).to_string();
        if !alias.is_empty() {
            return (expr, Some(alias));
        }
    }
    (item, None)
}

// ======================================================================
// Virtual `INFORMATION_SCHEMA` Introspection & `SHOW COLUMNS`
// ======================================================================

const INFO_TABLES_COLS: &[&str] = &[
    "TABLE_CATALOG",
    "TABLE_SCHEMA",
    "TABLE_NAME",
    "TABLE_TYPE",
    "ENGINE",
    "VERSION",
    "ROW_FORMAT",
    "TABLE_ROWS",
    "TABLE_COLLATION",
    "TABLE_COMMENT",
];

const INFO_COLUMNS_COLS: &[&str] = &[
    "TABLE_CATALOG",
    "TABLE_SCHEMA",
    "TABLE_NAME",
    "COLUMN_NAME",
    "ORDINAL_POSITION",
    "COLUMN_DEFAULT",
    "IS_NULLABLE",
    "DATA_TYPE",
    "CHARACTER_MAXIMUM_LENGTH",
    "NUMERIC_PRECISION",
    "NUMERIC_SCALE",
    "CHARACTER_SET_NAME",
    "COLLATION_NAME",
    "COLUMN_TYPE",
    "COLUMN_KEY",
    "EXTRA",
    "COLUMN_COMMENT",
];

#[derive(Clone, Copy)]
enum InfoSchemaTarget {
    Tables,
    Columns,
}

fn dtype_to_info_schema_meta(dt: DataType) -> (&'static str, &'static str, bool, bool) {
    // Returns `(data_type, column_type, is_text_charset, is_int)`.
    match dt {
        DataType::Int => ("bigint", "bigint(20)", false, true),
        DataType::Float => ("double", "double", false, false),
        DataType::Decimal(p, s) => (
            "decimal",
            if p == 18 && s == 4 {
                "decimal(18,4)"
            } else {
                "decimal"
            },
            false,
            false,
        ),
        DataType::Text => ("text", "text", true, false),
        DataType::Blob => ("blob", "blob", false, false),
        DataType::Bool => ("tinyint", "tinyint(1)", false, true),
        DataType::Timestamp => ("timestamp", "timestamp", false, false),
        DataType::Uuid => ("varchar", "varchar(36)", true, false),
        DataType::Ip => ("varchar", "varchar(45)", true, false),
        DataType::Jsonb => ("json", "json", true, false),
        DataType::Vector(_) => ("blob", "blob", false, false),
    }
}

// ======================================================================
// SQL Multi-User Management & SQL Admin Sugar (`SHOW CREATE TABLE`, `SHOW INDEX`,
// `SHOW PROCESSLIST`, `KILL`)
// ======================================================================

/// Quote-aware token splitter for SQL admin/user statements (`'...'` and `"..."` literals
/// preserve embedded spaces/punctuation; `=` is emitted as its own token outside quotes).
fn split_sql_admin_tokens(sql: &str) -> Vec<String> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut out = Vec::new();

    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        let b = bytes[i];
        if b == b'\'' || b == b'"' || b == b'`' {
            let quote = b;
            i += 1;
            let mut buf = String::new();
            while i < len {
                if bytes[i] == b'\\' && quote != b'`' && i + 1 < len {
                    buf.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    if i < len && bytes[i] == quote {
                        buf.push(quote as char);
                        i += 1;
                        continue;
                    }
                    break;
                }
                let ch = sql[i..].chars().next().unwrap();
                buf.push(ch);
                i += ch.len_utf8();
            }
            out.push(buf);
            continue;
        }
        if b == b'=' {
            out.push("=".to_string());
            i += 1;
            continue;
        }
        let start = i;
        while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        out.push(sql[start..i].to_string());
    }
    out
}

fn handle_sql_create_user(
    session: &Session,
    shared: &ServerShared,
    sql: &str,
) -> Result<QueryOutcome, WireError> {
    if !session.principal.is_admin() {
        return Err(WireError::new(
            1044,
            "42000",
            "Access denied: admin role required for CREATE USER",
        ));
    }
    let toks = split_sql_admin_tokens(sql);
    let mut idx = 2usize; // after CREATE USER
    let mut if_not_exists = false;
    if toks.len() >= 5
        && toks[2].eq_ignore_ascii_case("IF")
        && toks[3].eq_ignore_ascii_case("NOT")
        && toks[4].eq_ignore_ascii_case("EXISTS")
    {
        if_not_exists = true;
        idx = 5;
    }
    let Some(username) = toks.get(idx).cloned() else {
        return Err(WireError::new(
            1064,
            "42000",
            "Expected username in CREATE USER",
        ));
    };
    idx += 1;

    let mut password: Option<String> = None;
    let mut role = UserRole::ReadWrite;
    let mut databases: Vec<String> = Vec::new();

    while idx < toks.len() {
        if toks[idx].eq_ignore_ascii_case("IDENTIFIED")
            && toks
                .get(idx + 1)
                .is_some_and(|s| s.eq_ignore_ascii_case("BY"))
        {
            let Some(pw) = toks.get(idx + 2) else {
                return Err(WireError::new(
                    1064,
                    "42000",
                    "Expected password after IDENTIFIED BY",
                ));
            };
            password = Some(pw.clone());
            idx += 3;
        } else if toks[idx].eq_ignore_ascii_case("ROLE") {
            let Some(r_str) = toks.get(idx + 1) else {
                return Err(WireError::new(
                    1064,
                    "42000",
                    "Expected role (admin|readwrite|readonly) after ROLE",
                ));
            };
            role = UserRole::parse_str(r_str).ok_or_else(|| {
                WireError::new(
                    1064,
                    "42000",
                    format!("Unknown role '{r_str}' (expected admin|readwrite|readonly)"),
                )
            })?;
            idx += 2;
        } else if toks[idx].eq_ignore_ascii_case("ON") {
            let Some(db_spec) = toks.get(idx + 1) else {
                return Err(WireError::new(
                    1064,
                    "42000",
                    "Expected database name or '*' after ON",
                ));
            };
            for part in db_spec.split(',') {
                let p = part.trim();
                if !p.is_empty() {
                    databases.push(p.to_string());
                }
            }
            idx += 2;
        } else {
            return Err(WireError::new(
                1064,
                "42000",
                format!("Unexpected token '{}' in CREATE USER", toks[idx]),
            ));
        }
    }

    let Some(pw) = password else {
        return Err(WireError::new(
            1064,
            "42000",
            "CREATE USER requires IDENTIFIED BY '<password>'",
        ));
    };

    shared
        .auth_store
        .create_user(&username, &pw, role, databases, if_not_exists)
        .map_err(|e| WireError::new(1396, "HY000", e))?;
    Ok(QueryOutcome::Ok {
        affected_rows: 1,
        last_insert_id: 0,
    })
}

fn handle_sql_drop_user(
    session: &Session,
    shared: &ServerShared,
    tokens: &[&str],
) -> Result<QueryOutcome, WireError> {
    if !session.principal.is_admin() {
        return Err(WireError::new(
            1044,
            "42000",
            "Access denied: admin role required for DROP USER",
        ));
    }
    let mut idx = 2usize;
    let mut if_exists = false;
    if tokens.len() >= 4
        && tokens[2].eq_ignore_ascii_case("IF")
        && tokens[3].eq_ignore_ascii_case("EXISTS")
    {
        if_exists = true;
        idx = 4;
    }
    let Some(username) = tokens.get(idx) else {
        return Err(WireError::new(
            1064,
            "42000",
            "Expected username in DROP USER",
        ));
    };
    shared
        .auth_store
        .drop_user(username, if_exists)
        .map_err(|e| WireError::new(1396, "HY000", e))?;
    Ok(QueryOutcome::Ok {
        affected_rows: 1,
        last_insert_id: 0,
    })
}

fn handle_sql_alter_user(
    session: &Session,
    shared: &ServerShared,
    sql: &str,
) -> Result<QueryOutcome, WireError> {
    if !session.principal.is_admin() {
        return Err(WireError::new(
            1044,
            "42000",
            "Access denied: admin role required for ALTER USER",
        ));
    }
    let toks = split_sql_admin_tokens(sql);
    let Some(username) = toks.get(2).cloned() else {
        return Err(WireError::new(
            1064,
            "42000",
            "Expected username in ALTER USER",
        ));
    };
    let mut idx = 3usize;
    let mut new_pw: Option<String> = None;
    let mut new_role: Option<UserRole> = None;

    while idx < toks.len() {
        if toks[idx].eq_ignore_ascii_case("IDENTIFIED")
            && toks
                .get(idx + 1)
                .is_some_and(|s| s.eq_ignore_ascii_case("BY"))
        {
            let Some(pw) = toks.get(idx + 2) else {
                return Err(WireError::new(
                    1064,
                    "42000",
                    "Expected password after IDENTIFIED BY",
                ));
            };
            new_pw = Some(pw.clone());
            idx += 3;
        } else if toks[idx].eq_ignore_ascii_case("ROLE") {
            let Some(r_str) = toks.get(idx + 1) else {
                return Err(WireError::new(1064, "42000", "Expected role after ROLE"));
            };
            let r = UserRole::parse_str(r_str).ok_or_else(|| {
                WireError::new(
                    1064,
                    "42000",
                    format!("Unknown role '{r_str}' (expected admin|readwrite|readonly)"),
                )
            })?;
            new_role = Some(r);
            idx += 2;
        } else {
            return Err(WireError::new(
                1064,
                "42000",
                format!("Unexpected token '{}' in ALTER USER", toks[idx]),
            ));
        }
    }

    if new_pw.is_none() && new_role.is_none() {
        return Err(WireError::new(
            1064,
            "42000",
            "ALTER USER requires IDENTIFIED BY '<pw>' and/or ROLE <role>",
        ));
    }
    shared
        .auth_store
        .alter_user(&username, new_pw.as_deref(), new_role)
        .map_err(|e| WireError::new(1396, "HY000", e))?;
    Ok(QueryOutcome::Ok {
        affected_rows: 1,
        last_insert_id: 0,
    })
}

fn handle_sql_set_password(
    session: &Session,
    shared: &ServerShared,
    sql: &str,
) -> Result<QueryOutcome, WireError> {
    let toks = split_sql_admin_tokens(sql);
    let mut idx = 2usize; // after SET PASSWORD
    let target_user = if toks.get(idx).is_some_and(|s| s.eq_ignore_ascii_case("FOR")) {
        let Some(u) = toks.get(idx + 1) else {
            return Err(WireError::new(
                1064,
                "42000",
                "Expected username after SET PASSWORD FOR",
            ));
        };
        idx += 2;
        u.clone()
    } else {
        session.principal.username.clone()
    };
    if toks.get(idx).is_some_and(|s| s == "=") {
        idx += 1;
    }
    let Some(new_pw) = toks.get(idx) else {
        return Err(WireError::new(
            1064,
            "42000",
            "Expected password string in SET PASSWORD",
        ));
    };

    let is_self = target_user.eq_ignore_ascii_case(&session.principal.username);
    if !is_self && !session.principal.is_admin() {
        return Err(WireError::new(
            1044,
            "42000",
            "Access denied: admin role required to change another user's password",
        ));
    }
    shared
        .auth_store
        .set_password(&target_user, new_pw)
        .map_err(|e| WireError::new(1396, "HY000", e))?;
    Ok(QueryOutcome::Ok {
        affected_rows: 1,
        last_insert_id: 0,
    })
}

fn handle_sql_grant(
    session: &Session,
    shared: &ServerShared,
    tokens: &[&str],
) -> Result<QueryOutcome, WireError> {
    if !session.principal.is_admin() {
        return Err(WireError::new(
            1044,
            "42000",
            "Access denied: admin role required for GRANT",
        ));
    }
    // Syntax: GRANT <ALL [PRIVILEGES] | ADMIN | READWRITE | READONLY | SELECT> ON <db|*> TO <user>
    let Some(on_pos) = tokens.iter().position(|t| t.eq_ignore_ascii_case("ON")) else {
        return Err(WireError::new(
            1064,
            "42000",
            "Expected ON <database> TO <user> in GRANT",
        ));
    };
    let Some(to_pos) = tokens.iter().position(|t| t.eq_ignore_ascii_case("TO")) else {
        return Err(WireError::new(1064, "42000", "Expected TO <user> in GRANT"));
    };
    if on_pos < 2 || to_pos <= on_pos + 1 || to_pos + 1 >= tokens.len() {
        return Err(WireError::new(
            1064,
            "42000",
            "Malformed GRANT syntax (expected: GRANT <role> ON <db|*> TO <user>)",
        ));
    }
    let priv_word = tokens[1];
    let role = UserRole::parse_str(priv_word).ok_or_else(|| {
        WireError::new(
            1064,
            "42000",
            format!("Unsupported privilege '{priv_word}' (expected ALL|ADMIN|READWRITE|READONLY|SELECT)"),
        )
    })?;
    let db_target = tokens[on_pos + 1];
    let user_target = tokens[to_pos + 1];
    shared
        .auth_store
        .grant_db(user_target, Some(role), db_target)
        .map_err(|e| WireError::new(1396, "HY000", e))?;
    Ok(QueryOutcome::Ok {
        affected_rows: 1,
        last_insert_id: 0,
    })
}

fn handle_sql_revoke(
    session: &Session,
    shared: &ServerShared,
    tokens: &[&str],
) -> Result<QueryOutcome, WireError> {
    if !session.principal.is_admin() {
        return Err(WireError::new(
            1044,
            "42000",
            "Access denied: admin role required for REVOKE",
        ));
    }
    // Syntax: REVOKE <priv...> ON <db|*> FROM <user>
    let Some(on_pos) = tokens.iter().position(|t| t.eq_ignore_ascii_case("ON")) else {
        return Err(WireError::new(
            1064,
            "42000",
            "Expected ON <database> FROM <user> in REVOKE",
        ));
    };
    let Some(from_pos) = tokens.iter().position(|t| t.eq_ignore_ascii_case("FROM")) else {
        return Err(WireError::new(
            1064,
            "42000",
            "Expected FROM <user> in REVOKE",
        ));
    };
    if on_pos < 2 || from_pos <= on_pos + 1 || from_pos + 1 >= tokens.len() {
        return Err(WireError::new(
            1064,
            "42000",
            "Malformed REVOKE syntax (expected: REVOKE <priv> ON <db|*> FROM <user>)",
        ));
    }
    let db_target = tokens[on_pos + 1];
    let user_target = tokens[from_pos + 1];
    shared
        .auth_store
        .revoke_db(user_target, db_target)
        .map_err(|e| WireError::new(1396, "HY000", e))?;
    Ok(QueryOutcome::Ok {
        affected_rows: 1,
        last_insert_id: 0,
    })
}

fn handle_sql_kill(
    session: &Session,
    shared: &ServerShared,
    tokens: &[&str],
) -> Result<QueryOutcome, WireError> {
    if !session.principal.is_admin() {
        return Err(WireError::new(
            1044,
            "42000",
            "Access denied: admin role required for KILL",
        ));
    }
    let id_token = match tokens.get(1).map(|s| s.to_ascii_uppercase()).as_deref() {
        Some("CONNECTION") | Some("QUERY") => tokens.get(2),
        Some(_) => tokens.get(1),
        None => None,
    };
    let Some(raw_id) = id_token else {
        return Err(WireError::new(
            1064,
            "42000",
            "Expected connection id after KILL",
        ));
    };
    let conn_id: u32 = raw_id.parse().map_err(|_| {
        WireError::new(
            1064,
            "42000",
            format!("Invalid connection id '{raw_id}' in KILL"),
        )
    })?;
    if conn_id == session.conn_id {
        return Err(WireError::new(1095, "HY000", "Cannot KILL own session"));
    }
    let killed = shared
        .active_sessions
        .read()
        .ok()
        .and_then(|m| m.get(&conn_id).cloned())
        .map(|e| {
            e.killed.store(true, Ordering::Release);
            true
        })
        .unwrap_or(false);
    if !killed {
        return Err(WireError::new(
            1094,
            "HY000",
            format!("Unknown thread id: {conn_id}"),
        ));
    }
    Ok(QueryOutcome::Ok {
        affected_rows: 1,
        last_insert_id: 0,
    })
}

fn handle_show_processlist(
    session: &Session,
    shared: &ServerShared,
) -> Result<QueryOutcome, WireError> {
    if !session.principal.is_admin() {
        return Err(WireError::new(
            1044,
            "42000",
            "Access denied: admin role required for SHOW PROCESSLIST",
        ));
    }
    let mut entries: Vec<Arc<ActiveSessionEntry>> = shared
        .active_sessions
        .read()
        .map(|m| m.values().cloned().collect())
        .unwrap_or_default();
    entries.sort_by_key(|e| e.conn_id);

    let rows = entries
        .into_iter()
        .map(|e| {
            let (user, db, state, query) = e.snapshot_with_user();
            let elapsed_secs = e.started_at.elapsed().as_secs() as i64;
            vec![
                Value::Int(i64::from(e.conn_id)),
                Value::Text(if user.is_empty() {
                    "anonymous".to_string()
                } else {
                    user
                }),
                Value::Text(e.protocol.to_string()),
                if db.is_empty() {
                    Value::Null
                } else {
                    Value::Text(db)
                },
                Value::Text(state.clone()),
                Value::Int(elapsed_secs),
                Value::Text(state),
                if query.is_empty() {
                    Value::Null
                } else {
                    Value::Text(query)
                },
            ]
        })
        .collect();

    Ok(QueryOutcome::Rows {
        columns: vec![
            "Id".to_string(),
            "User".to_string(),
            "Host".to_string(),
            "db".to_string(),
            "Command".to_string(),
            "Time".to_string(),
            "State".to_string(),
            "Info".to_string(),
        ],
        rows,
    })
}

fn handle_show_create_table(
    session: &mut Session,
    shared: &ServerShared,
    raw_tbl: &str,
) -> Result<QueryOutcome, WireError> {
    let catalog = session.ensure_engine(shared)?.catalog_snapshot();
    let tbl_name = strip_sql_ident_quotes(raw_tbl.trim());
    let Some(schema) = catalog.get_table(tbl_name) else {
        return Err(WireError::new(
            1146,
            "42S02",
            format!("Table '{tbl_name}' doesn't exist"),
        ));
    };

    // Prefer persisted DDL from `_dinky_catalog` (exact table creation / latest ALTER DDL),
    // falling back to canonical `TableSchema::to_create_table_sql()`.
    let mut catalog_ddl: Option<String> = None;
    if let Some(ref entry) = session.db_entry {
        if entry.db.table_names().iter().any(|t| t == CATALOG_TABLE) {
            let hi = vec![0xFFu8; 256];
            if let Ok(kvs) = entry
                .db
                .run_tx(8, |tx| tx.scan_range(CATALOG_TABLE, &[], &hi))
            {
                let mut best_seq = i64::MIN;
                for (_k, v) in kvs {
                    if let Ok(vals) = decode_row(&v) {
                        if let (Some(Value::Int(seq)), Some(Value::Text(ddl))) =
                            (vals.first(), vals.get(1))
                        {
                            if let Ok(stmts) = dinkydb_sql::parse_sql(ddl) {
                                if let Some(Statement::CreateTable(ct)) = stmts.first() {
                                    if ct.name.eq_ignore_ascii_case(&schema.name)
                                        && *seq >= best_seq
                                    {
                                        best_seq = *seq;
                                        catalog_ddl = Some(ddl.clone());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let ddl = catalog_ddl.unwrap_or_else(|| schema.to_create_table_sql());
    Ok(QueryOutcome::Rows {
        columns: vec!["Table".to_string(), "Create Table".to_string()],
        rows: vec![vec![Value::Text(schema.name.clone()), Value::Text(ddl)]],
    })
}

fn handle_show_index(
    session: &mut Session,
    shared: &ServerShared,
    raw_tbl: &str,
) -> Result<QueryOutcome, WireError> {
    let catalog = session.ensure_engine(shared)?.catalog_snapshot();
    let tbl_name = strip_sql_ident_quotes(raw_tbl.trim());
    let Some(schema) = catalog.get_table(tbl_name) else {
        return Err(WireError::new(
            1146,
            "42S02",
            format!("Table '{tbl_name}' doesn't exist"),
        ));
    };

    let mut rows: Vec<Vec<Value>> = Vec::new();
    let make_row = |non_unique: i64, key_name: &str, seq: i64, col_name: &str, idx_type: &str| {
        vec![
            Value::Text(schema.name.clone()),
            Value::Int(non_unique),
            Value::Text(key_name.to_string()),
            Value::Int(seq),
            Value::Text(col_name.to_string()),
            Value::Text("A".to_string()),
            Value::Null,
            Value::Text(idx_type.to_string()),
        ]
    };

    // 1. Primary key columns.
    let mut pk_seq = 1i64;
    for col in &schema.columns {
        if col.primary_key {
            rows.push(make_row(0, "PRIMARY", pk_seq, &col.name, "BTREE"));
            pk_seq += 1;
        }
    }

    // 2. Column-level UNIQUE constraints (non-PK).
    for col in &schema.columns {
        if col.unique && !col.primary_key {
            let key_name = format!("{}_{}_unique", schema.name, col.name);
            rows.push(make_row(0, &key_name, 1, &col.name, "BTREE"));
        }
    }

    // 3. Table-level UNIQUE constraints.
    for (ci, constraint) in schema.constraints.iter().enumerate() {
        if let TableConstraint::Unique { name, columns } = constraint {
            let key_name = name
                .clone()
                .unwrap_or_else(|| format!("{}_unique_{ci}", schema.name));
            for (si, col_name) in columns.iter().enumerate() {
                rows.push(make_row(0, &key_name, (si + 1) as i64, col_name, "BTREE"));
            }
        }
    }

    // 4. Secondary / Vector / BM25 indexes persisted in `_dinky_catalog`.
    if let Some(ref entry) = session.db_entry {
        if entry.db.table_names().iter().any(|t| t == CATALOG_TABLE) {
            let hi = vec![0xFFu8; 256];
            if let Ok(kvs) = entry
                .db
                .run_tx(8, |tx| tx.scan_range(CATALOG_TABLE, &[], &hi))
            {
                let mut catalog_indexes = Vec::new();
                for (_k, v) in kvs {
                    if let Ok(vals) = decode_row(&v) {
                        if let (Some(Value::Int(seq)), Some(Value::Text(ddl))) =
                            (vals.first(), vals.get(1))
                        {
                            if let Ok(stmts) = dinkydb_sql::parse_sql(ddl) {
                                if let Some(Statement::CreateIndex(ci)) = stmts.into_iter().next() {
                                    if ci.table.eq_ignore_ascii_case(&schema.name) {
                                        catalog_indexes.push((*seq, ci));
                                    }
                                }
                            }
                        }
                    }
                }
                catalog_indexes.sort_by_key(|(s, _)| *s);
                for (_, ci) in catalog_indexes {
                    let non_unique = if ci.unique { 0 } else { 1 };
                    let idx_type = match ci.using {
                        IndexMethod::BTree => "BTREE",
                        IndexMethod::Vamana => "VAMANA",
                        IndexMethod::Bm25 => "BM25",
                    };
                    for (si, col) in ci.columns.iter().enumerate() {
                        rows.push(make_row(
                            non_unique,
                            &ci.name,
                            (si + 1) as i64,
                            &col.name,
                            idx_type,
                        ));
                    }
                }
            }
        }
    }

    Ok(QueryOutcome::Rows {
        columns: vec![
            "Table".to_string(),
            "Non_unique".to_string(),
            "Key_name".to_string(),
            "Seq_in_index".to_string(),
            "Column_name".to_string(),
            "Collation".to_string(),
            "Cardinality".to_string(),
            "Index_type".to_string(),
        ],
        rows,
    })
}

fn handle_show_columns(
    session: &mut Session,
    shared: &ServerShared,
    raw_tbl: &str,
) -> Result<QueryOutcome, WireError> {
    let catalog = session.ensure_engine(shared)?.catalog_snapshot();
    let tbl_name = strip_sql_ident_quotes(raw_tbl.trim());
    let Some(schema) = catalog.get_table(tbl_name) else {
        return Err(WireError::new(
            1146,
            "42S02",
            format!("Table '{tbl_name}' doesn't exist"),
        ));
    };

    let rows = schema
        .columns
        .iter()
        .map(|col| {
            let (_, col_type, _, _) = dtype_to_info_schema_meta(col.data_type);
            let nullable = if col.not_null || col.primary_key {
                "NO"
            } else {
                "YES"
            };
            let key = if col.primary_key {
                "PRI"
            } else if col.unique {
                "UNI"
            } else {
                ""
            };
            let default_val = match &col.default_value {
                Some(v) => v.clone(),
                None => Value::Null,
            };
            let extra = if col.auto_increment {
                "auto_increment"
            } else {
                ""
            };
            vec![
                Value::Text(col.name.clone()),
                Value::Text(col_type.to_string()),
                Value::Text(nullable.to_string()),
                Value::Text(key.to_string()),
                default_val,
                Value::Text(extra.to_string()),
            ]
        })
        .collect();

    Ok(QueryOutcome::Rows {
        columns: vec![
            "Field".to_string(),
            "Type".to_string(),
            "Null".to_string(),
            "Key".to_string(),
            "Default".to_string(),
            "Extra".to_string(),
        ],
        rows,
    })
}

fn rewrite_info_schema_ref(sql: &str) -> Option<(InfoSchemaTarget, String)> {
    // Match unquoted/backtick-quoted `information_schema.tables` or `information_schema.columns`.
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
            i += 1;
            continue;
        }
        let rest = &bytes[i..];
        for (pat, target, placeholder) in [
            (
                "`information_schema`.`tables`",
                InfoSchemaTarget::Tables,
                "__dinky_is_tables",
            ),
            (
                "`information_schema`.tables",
                InfoSchemaTarget::Tables,
                "__dinky_is_tables",
            ),
            (
                "information_schema.`tables`",
                InfoSchemaTarget::Tables,
                "__dinky_is_tables",
            ),
            (
                "information_schema.tables",
                InfoSchemaTarget::Tables,
                "__dinky_is_tables",
            ),
            (
                "`information_schema`.`columns`",
                InfoSchemaTarget::Columns,
                "__dinky_is_columns",
            ),
            (
                "`information_schema`.columns",
                InfoSchemaTarget::Columns,
                "__dinky_is_columns",
            ),
            (
                "information_schema.`columns`",
                InfoSchemaTarget::Columns,
                "__dinky_is_columns",
            ),
            (
                "information_schema.columns",
                InfoSchemaTarget::Columns,
                "__dinky_is_columns",
            ),
        ] {
            let pat_bytes = pat.as_bytes();
            if rest.len() >= pat_bytes.len()
                && rest[..pat_bytes.len()].eq_ignore_ascii_case(pat_bytes)
            {
                let end = i + pat_bytes.len();
                let prev_ok = i == 0
                    || (sql.is_char_boundary(i)
                        && !(bytes[i - 1].is_ascii_alphanumeric()
                            || bytes[i - 1] == b'_'
                            || bytes[i - 1] == b'.'));
                let next_ok = end >= bytes.len()
                    || (sql.is_char_boundary(end)
                        && !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_'));
                if prev_ok && next_ok && sql.is_char_boundary(i) && sql.is_char_boundary(end) {
                    let mut rewritten = String::with_capacity(sql.len());
                    rewritten.push_str(&sql[..i]);
                    rewritten.push_str(placeholder);
                    rewritten.push_str(&sql[end..]);
                    return Some((target, rewritten));
                }
            }
        }
        i += 1;
    }
    None
}

fn prepare_information_schema_columns(sql: &str) -> Option<Vec<String>> {
    let (target, rewritten) = rewrite_info_schema_ref(sql)?;
    let stmts = dinkydb_sql::parse_sql(&rewritten).ok()?;
    let Statement::Query(query) = stmts.first()? else {
        return None;
    };
    let SetExpr::Select(sel) = &query.body else {
        return None;
    };
    let all_cols = match target {
        InfoSchemaTarget::Tables => INFO_TABLES_COLS,
        InfoSchemaTarget::Columns => INFO_COLUMNS_COLS,
    };
    let mut out = Vec::new();
    for item in &sel.projection {
        match item {
            SelectItem::Wildcard | SelectItem::QualifiedWildcard(_) => {
                out.extend(all_cols.iter().map(|c| c.to_string()));
            }
            SelectItem::Expr { expr, alias } => {
                let name = alias
                    .clone()
                    .unwrap_or_else(|| info_schema_expr_label(expr));
                out.push(name);
            }
        }
    }
    Some(out)
}

fn try_exec_information_schema(
    session: &Session,
    shared: &ServerShared,
    sql: &str,
    params: &[Value],
) -> Result<Option<QueryOutcome>, WireError> {
    let Some((target, rewritten)) = rewrite_info_schema_ref(sql) else {
        return Ok(None);
    };
    let stmts = dinkydb_sql::parse_sql(&rewritten)
        .map_err(|e| WireError::new(1064, "42000", e.to_string()))?;
    let Some(Statement::Query(query)) = stmts.into_iter().next() else {
        return Ok(None);
    };
    let SetExpr::Select(sel) = &query.body else {
        return Err(WireError::new(
            1064,
            "42000",
            "Unsupported INFORMATION_SCHEMA query form",
        ));
    };

    let target_dbs =
        resolve_info_schema_target_dbs(sel.where_clause.as_ref(), session, shared, params)?;

    let (all_cols, mut rows) = match target {
        InfoSchemaTarget::Tables => (
            INFO_TABLES_COLS,
            build_info_schema_tables(shared, &target_dbs)?,
        ),
        InfoSchemaTarget::Columns => (
            INFO_COLUMNS_COLS,
            build_info_schema_columns(shared, &target_dbs)?,
        ),
    };

    if let Some(where_expr) = &sel.where_clause {
        rows.retain(|row| {
            let mut param_cursor = 0usize;
            let val = eval_info_expr(
                where_expr,
                all_cols,
                row,
                session,
                params,
                &mut param_cursor,
            );
            matches!(val, Value::Bool(true))
        });
    }

    if !query.order_by.is_empty() {
        apply_info_order_by(&mut rows, &query.order_by, all_cols, session, params);
    }

    let offset = query
        .offset
        .as_ref()
        .and_then(|e| {
            let mut c = 0usize;
            match eval_info_expr(e, all_cols, &[], session, params, &mut c) {
                Value::Int(i) if i >= 0 => Some(i as usize),
                _ => None,
            }
        })
        .unwrap_or(0);
    if offset > 0 {
        if offset >= rows.len() {
            rows.clear();
        } else {
            rows.drain(0..offset);
        }
    }
    if let Some(limit_expr) = &query.limit {
        let mut c = 0usize;
        if let Value::Int(i) = eval_info_expr(limit_expr, all_cols, &[], session, params, &mut c) {
            if i >= 0 {
                rows.truncate(i as usize);
            }
        }
    }

    let outcome = project_info_schema_rows(sel, all_cols, &rows, session, params)?;
    Ok(Some(outcome))
}

fn is_table_schema_column_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Column(cr) => cr.column.eq_ignore_ascii_case("table_schema"),
        Expr::Nested(inner) => is_table_schema_column_expr(inner),
        Expr::FunctionCall { name, args, .. }
            if (name.eq_ignore_ascii_case("LOWER") || name.eq_ignore_ascii_case("UPPER"))
                && args.len() == 1 =>
        {
            matches!(args.first(), Some(FunctionArg::Expr(a)) if is_table_schema_column_expr(a))
        }
        _ => false,
    }
}

fn find_schema_eq_filter(
    expr: &Expr,
    session: &Session,
    params: &[Value],
    param_base: usize,
) -> Option<String> {
    match expr {
        Expr::Nested(inner) => find_schema_eq_filter(inner, session, params, param_base),
        Expr::Binary {
            left,
            op: BinaryOp::And,
            right,
        } => {
            let left_params = count_positional_params(left);
            find_schema_eq_filter(left, session, params, param_base)
                .or_else(|| find_schema_eq_filter(right, session, params, param_base + left_params))
        }
        Expr::Binary {
            left,
            op: BinaryOp::Eq,
            right,
        } => {
            if is_table_schema_column_expr(left) && !is_table_schema_column_expr(right) {
                let mut cursor = param_base + count_positional_params(left);
                match eval_info_expr(right, &[], &[], session, params, &mut cursor) {
                    Value::Text(s) => Some(s),
                    Value::Null => Some(String::new()),
                    _ => None,
                }
            } else if is_table_schema_column_expr(right) && !is_table_schema_column_expr(left) {
                let mut cursor = param_base;
                match eval_info_expr(left, &[], &[], session, params, &mut cursor) {
                    Value::Text(s) => Some(s),
                    Value::Null => Some(String::new()),
                    _ => None,
                }
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Resolves the exact list of `.dinky` databases to inspect for an `INFORMATION_SCHEMA` query.
/// When `WHERE` constrains `TABLE_SCHEMA = <literal | ? | DATABASE()>`, only that single target
/// database is opened instead of touching idle sibling databases in `data_dir`.
fn resolve_info_schema_target_dbs(
    where_clause: Option<&Expr>,
    session: &Session,
    shared: &ServerShared,
    params: &[Value],
) -> Result<Vec<String>, WireError> {
    if let Some(w) = where_clause {
        if let Some(raw_target) = find_schema_eq_filter(w, session, params, 0) {
            if raw_target.is_empty() {
                return Ok(Vec::new());
            }
            let Ok(validated) = shared.validate_db_name(&raw_target) else {
                return Ok(Vec::new());
            };
            if shared.db_exists(&validated)? {
                return Ok(vec![validated]);
            }
            return Ok(Vec::new());
        }
    }
    Ok(shared.list_databases())
}

fn build_info_schema_tables(
    shared: &ServerShared,
    target_dbs: &[String],
) -> Result<Vec<Vec<Value>>, WireError> {
    let mut rows = Vec::new();
    for db_name in target_dbs {
        let entry = shared.open_existing_db(db_name)?;
        let catalog = entry.db.catalog_snapshot();
        let mut table_names: Vec<String> = catalog.tables().map(|s| s.name.clone()).collect();
        table_names.sort();
        for tname in table_names {
            rows.push(vec![
                Value::Text("def".to_string()),
                Value::Text(db_name.clone()),
                Value::Text(tname),
                Value::Text("BASE TABLE".to_string()),
                Value::Text("dinkydb".to_string()),
                Value::Int(10),
                Value::Text("Dynamic".to_string()),
                Value::Int(0),
                Value::Text("utf8mb4_general_ci".to_string()),
                Value::Text(String::new()),
            ]);
        }
    }
    Ok(rows)
}

fn build_info_schema_columns(
    shared: &ServerShared,
    target_dbs: &[String],
) -> Result<Vec<Vec<Value>>, WireError> {
    let mut rows = Vec::new();
    for db_name in target_dbs {
        let entry = shared.open_existing_db(db_name)?;
        let catalog = entry.db.catalog_snapshot();
        let mut table_list: Vec<&TableSchema> = catalog.tables().collect();
        table_list.sort_by(|a, b| a.name.cmp(&b.name));
        for ts in table_list {
            for (ord, col) in ts.columns.iter().enumerate() {
                let (data_type, col_type, is_text, is_int) =
                    dtype_to_info_schema_meta(col.data_type);
                let nullable = if col.not_null || col.primary_key {
                    "NO"
                } else {
                    "YES"
                };
                let key = if col.primary_key {
                    "PRI"
                } else if col.unique {
                    "UNI"
                } else {
                    ""
                };
                let max_len = if is_text {
                    Value::Int(65_535)
                } else {
                    Value::Null
                };
                let (num_prec, num_scale) = if is_int {
                    (Value::Int(20), Value::Int(0))
                } else if matches!(col.data_type, DataType::Float) {
                    (Value::Int(22), Value::Null)
                } else if let DataType::Decimal(p, s) = col.data_type {
                    (Value::Int(i64::from(p)), Value::Int(i64::from(s)))
                } else {
                    (Value::Null, Value::Null)
                };
                let (charset, collation) = if is_text {
                    (
                        Value::Text("utf8mb4".to_string()),
                        Value::Text("utf8mb4_general_ci".to_string()),
                    )
                } else {
                    (Value::Null, Value::Null)
                };
                rows.push(vec![
                    Value::Text("def".to_string()),
                    Value::Text(db_name.clone()),
                    Value::Text(ts.name.clone()),
                    Value::Text(col.name.clone()),
                    Value::Int((ord + 1) as i64),
                    col.default_value.clone().unwrap_or(Value::Null),
                    Value::Text(nullable.to_string()),
                    Value::Text(data_type.to_string()),
                    max_len,
                    num_prec,
                    num_scale,
                    charset,
                    collation,
                    Value::Text(col_type.to_string()),
                    Value::Text(key.to_string()),
                    Value::Text(
                        if col.auto_increment {
                            "auto_increment"
                        } else {
                            ""
                        }
                        .to_string(),
                    ),
                    Value::Text(String::new()),
                ]);
            }
        }
    }
    Ok(rows)
}

fn project_info_schema_rows(
    sel: &SelectStmt,
    all_cols: &[&str],
    rows: &[Vec<Value>],
    session: &Session,
    params: &[Value],
) -> Result<QueryOutcome, WireError> {
    let mut columns = Vec::new();
    let has_count_agg = sel.projection.iter().any(|item| {
        matches!(
            item,
            SelectItem::Expr {
                expr: Expr::FunctionCall { name, .. },
                ..
            } if name.eq_ignore_ascii_case("COUNT")
        )
    });

    for item in &sel.projection {
        match item {
            SelectItem::Wildcard | SelectItem::QualifiedWildcard(_) => {
                columns.extend(all_cols.iter().map(|c| c.to_string()));
            }
            SelectItem::Expr { expr, alias } => {
                columns.push(
                    alias
                        .clone()
                        .unwrap_or_else(|| info_schema_expr_label(expr)),
                );
            }
        }
    }

    if has_count_agg {
        let mut out_row = Vec::new();
        for item in &sel.projection {
            if let SelectItem::Expr { expr, .. } = item {
                if let Expr::FunctionCall { name, args, .. } = expr {
                    if name.eq_ignore_ascii_case("COUNT") {
                        let cnt = match args.first() {
                            Some(FunctionArg::Wildcard) | None => rows.len(),
                            Some(FunctionArg::Expr(inner)) => rows
                                .iter()
                                .filter(|r| {
                                    let mut c = 0usize;
                                    !matches!(
                                        eval_info_expr(inner, all_cols, r, session, params, &mut c),
                                        Value::Null
                                    )
                                })
                                .count(),
                        };
                        out_row.push(Value::Int(cnt as i64));
                        continue;
                    }
                }
                let mut c = 0usize;
                let sample = rows.first().map(Vec::as_slice).unwrap_or(&[]);
                out_row.push(eval_info_expr(
                    expr, all_cols, sample, session, params, &mut c,
                ));
            }
        }
        return Ok(QueryOutcome::Rows {
            columns,
            rows: vec![out_row],
        });
    }

    let mut out_rows = Vec::with_capacity(rows.len());
    for row in rows {
        let mut out_row = Vec::with_capacity(columns.len());
        for item in &sel.projection {
            match item {
                SelectItem::Wildcard | SelectItem::QualifiedWildcard(_) => {
                    out_row.extend(row.iter().cloned());
                }
                SelectItem::Expr { expr, .. } => {
                    let mut c = 0usize;
                    out_row.push(eval_info_expr(expr, all_cols, row, session, params, &mut c));
                }
            }
        }
        out_rows.push(out_row);
    }

    Ok(QueryOutcome::Rows {
        columns,
        rows: out_rows,
    })
}

fn info_schema_expr_label(expr: &Expr) -> String {
    match expr {
        Expr::Column(col_ref) => col_ref.column.clone(),
        Expr::FunctionCall { name, .. } => format!("{name}()"),
        _ => "expr".to_string(),
    }
}

fn apply_info_order_by(
    rows: &mut [Vec<Value>],
    order_by: &[OrderByExpr],
    all_cols: &[&str],
    session: &Session,
    params: &[Value],
) {
    rows.sort_by(|a, b| {
        for ob in order_by {
            let mut ca = 0usize;
            let mut cb = 0usize;
            let va = eval_info_expr(&ob.expr, all_cols, a, session, params, &mut ca);
            let vb = eval_info_expr(&ob.expr, all_cols, b, session, params, &mut cb);
            let cmp = compare_info_values(&va, &vb);
            let ordered = if ob.order == Some(SortOrder::Desc) {
                cmp.reverse()
            } else {
                cmp
            };
            if ordered != std::cmp::Ordering::Equal {
                return ordered;
            }
        }
        std::cmp::Ordering::Equal
    });
}

fn eval_info_expr(
    expr: &Expr,
    all_cols: &[&str],
    row: &[Value],
    session: &Session,
    params: &[Value],
    param_cursor: &mut usize,
) -> Value {
    match expr {
        Expr::Literal(lit) => match lit {
            Literal::Null => Value::Null,
            Literal::Bool(b) => Value::Bool(*b),
            Literal::Int(i) => Value::Int(*i),
            Literal::Float(f) => Value::Float(*f),
            Literal::Text(s) => Value::Text(s.clone()),
            Literal::Blob(b) => Value::Blob(b.clone()),
        },
        Expr::Param(ParamRef::Positional) => {
            let val = params.get(*param_cursor).cloned().unwrap_or(Value::Null);
            *param_cursor = param_cursor.saturating_add(1);
            val
        }
        Expr::Param(ParamRef::Indexed(n)) if *n >= 1 => {
            params.get(*n - 1).cloned().unwrap_or(Value::Null)
        }
        Expr::Column(col_ref) => all_cols
            .iter()
            .position(|c| c.eq_ignore_ascii_case(&col_ref.column))
            .and_then(|idx| row.get(idx).cloned())
            .unwrap_or(Value::Null),
        Expr::Nested(inner) => eval_info_expr(inner, all_cols, row, session, params, param_cursor),
        Expr::Unary {
            op: UnaryOp::Not,
            expr: inner,
        } => match eval_info_expr(inner, all_cols, row, session, params, param_cursor) {
            Value::Bool(b) => Value::Bool(!b),
            _ => Value::Null,
        },
        Expr::IsNull {
            expr: inner,
            negated,
        } => {
            let is_null = matches!(
                eval_info_expr(inner, all_cols, row, session, params, param_cursor),
                Value::Null
            );
            Value::Bool(if *negated { !is_null } else { is_null })
        }
        Expr::Like {
            expr: target,
            pattern,
            negated,
            ..
        } => {
            let lhs = eval_info_expr(target, all_cols, row, session, params, param_cursor);
            let rhs = eval_info_expr(pattern, all_cols, row, session, params, param_cursor);
            match (lhs, rhs) {
                (Value::Text(s), Value::Text(p)) => {
                    let matched = sql_like_match_ci(&s, &p);
                    Value::Bool(if *negated { !matched } else { matched })
                }
                _ => Value::Bool(false),
            }
        }
        Expr::InList {
            expr: target,
            list,
            negated,
        } => {
            let lhs = eval_info_expr(target, all_cols, row, session, params, param_cursor);
            let mut matched = false;
            for item in list {
                let rhs = eval_info_expr(item, all_cols, row, session, params, param_cursor);
                if compare_info_values(&lhs, &rhs) == std::cmp::Ordering::Equal {
                    matched = true;
                    break;
                }
            }
            Value::Bool(if *negated { !matched } else { matched })
        }
        Expr::Binary { left, op, right } => {
            let lv = eval_info_expr(left, all_cols, row, session, params, param_cursor);
            let rv = eval_info_expr(right, all_cols, row, session, params, param_cursor);
            match op {
                BinaryOp::And => {
                    Value::Bool(matches!(lv, Value::Bool(true)) && matches!(rv, Value::Bool(true)))
                }
                BinaryOp::Or => {
                    Value::Bool(matches!(lv, Value::Bool(true)) || matches!(rv, Value::Bool(true)))
                }
                BinaryOp::Eq => {
                    if matches!(lv, Value::Null) || matches!(rv, Value::Null) {
                        Value::Bool(false)
                    } else {
                        Value::Bool(compare_info_values(&lv, &rv) == std::cmp::Ordering::Equal)
                    }
                }
                BinaryOp::NotEq => {
                    if matches!(lv, Value::Null) || matches!(rv, Value::Null) {
                        Value::Bool(false)
                    } else {
                        Value::Bool(compare_info_values(&lv, &rv) != std::cmp::Ordering::Equal)
                    }
                }
                BinaryOp::Lt => Value::Bool(compare_info_values(&lv, &rv).is_lt()),
                BinaryOp::LtEq => Value::Bool(compare_info_values(&lv, &rv).is_le()),
                BinaryOp::Gt => Value::Bool(compare_info_values(&lv, &rv).is_gt()),
                BinaryOp::GtEq => Value::Bool(compare_info_values(&lv, &rv).is_ge()),
                _ => Value::Null,
            }
        }
        Expr::FunctionCall { name, args, .. } => {
            let upper = name.to_ascii_uppercase();
            match upper.as_str() {
                "DATABASE" | "SCHEMA" => session
                    .active_db
                    .clone()
                    .map(Value::Text)
                    .unwrap_or(Value::Null),
                "LOWER" => match args.first() {
                    Some(FunctionArg::Expr(a)) => {
                        match eval_info_expr(a, all_cols, row, session, params, param_cursor) {
                            Value::Text(s) => Value::Text(s.to_ascii_lowercase()),
                            other => other,
                        }
                    }
                    _ => Value::Null,
                },
                "UPPER" => match args.first() {
                    Some(FunctionArg::Expr(a)) => {
                        match eval_info_expr(a, all_cols, row, session, params, param_cursor) {
                            Value::Text(s) => Value::Text(s.to_ascii_uppercase()),
                            other => other,
                        }
                    }
                    _ => Value::Null,
                },
                _ => Value::Null,
            }
        }
        _ => Value::Null,
    }
}

fn compare_info_values(a: &Value, b: &Value) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a, b) {
        (Value::Null, Value::Null) => Ordering::Equal,
        (Value::Null, _) => Ordering::Less,
        (_, Value::Null) => Ordering::Greater,
        (Value::Int(x), Value::Int(y)) => x.cmp(y),
        (Value::Text(x), Value::Text(y)) => x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase()),
        (Value::Bool(x), Value::Bool(y)) => x.cmp(y),
        (Value::Text(x), Value::Int(y)) => x.cmp(&y.to_string()),
        (Value::Int(x), Value::Text(y)) => x.to_string().cmp(y),
        _ => format!("{a:?}").cmp(&format!("{b:?}")),
    }
}

fn sql_like_match_ci(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '_' || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '%' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '%' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod info_schema_tests {
    use super::*;

    #[test]
    fn rewrite_info_schema_handles_multibyte_utf8_and_mixed_quoting() {
        assert!(rewrite_info_schema_ref("/* caf\u{00e9} */ SELECT 1").is_none());
        let (_, rewritten) = rewrite_info_schema_ref(
            "/* caf\u{00e9} \u{1f600} */ SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES",
        )
        .expect("should match INFORMATION_SCHEMA.TABLES after multi-byte UTF-8 comment");
        assert!(rewritten.contains("__dinky_is_tables"));

        let (_, mixed1) =
            rewrite_info_schema_ref("SELECT * FROM information_schema.`tables` WHERE 1=1")
                .expect("should match mixed-quoted right");
        assert!(mixed1.contains("__dinky_is_tables"));

        let (_, mixed2) =
            rewrite_info_schema_ref("SELECT * FROM `information_schema`.columns WHERE 1=1")
                .expect("should match mixed-quoted left");
        assert!(mixed2.contains("__dinky_is_columns"));

        assert!(rewrite_info_schema_ref("SELECT 'information_schema.tables'").is_none());
    }
}
