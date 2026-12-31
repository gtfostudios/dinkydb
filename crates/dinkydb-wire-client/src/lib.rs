#![forbid(unsafe_code)]
//! Persistent `DNKY` v2 binary wire client, W-TinyLFU plan cache, `BinaryFuse8` negative filter,
//! SSRF/socket confinement guards, and SIMD JSON/Vector domain helpers for `dinkydb.so`.
//!
//! Ownership: pure-Rust `#![forbid(unsafe_code)]` engine backing PHP-FPM worker connections;
//! Zend C-ABI pointer manipulation is strictly isolated in `crates/dinkydb-php`.

use std::collections::HashMap;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use dinkydb::{format_decimal, parse_decimal_str, rescale_decimal, Value};
use dinkydb_json_tape::{
    eval_jsonpath_with_limit, eval_pointer, to_canonical_jcs, validate_with_options, Document,
    ParseOptions, DEFAULT_JSONPATH_MAX_RESULTS,
};
use dinkydb_math::{
    simd_hash_bytes, BinaryFuse8, CountMinSketch, Log2Histogram, OnlineStats, SplitMix64,
};
use dinkydb_net::{connect_tuned_tcp, is_loopback_ip, CidrSet, SocketRole};
use dinkydb_sec::{ensure_confined_path, fill_entropy_bytes, validate_relative_path};
use dinkydb_server::{
    read_frame, write_frame_adaptive, ClientError, ColumnarMorsel, DatabaseInfo, FleetServerStatus,
    Request, Response, ServerError, SqlResponse, DEFAULT_DINKY_RPC_PORT, DEFAULT_DINKY_RPC_SOCKET,
    DEFAULT_DINKY_UNIX_SOCKET,
};
use thiserror::Error;
use zeroize::Zeroize;

/// Semantic error category mapped directly to `DinkyDb\*Error` PHP exception subclasses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    Connection,
    Syntax,
    Constraint,
    Conflict,
    Limit,
    General,
}

/// Typed client error carrying semantic [`ErrorKind`] and 5-char SQLSTATE diagnostic code.
#[derive(Debug, Clone, Error)]
#[error("{message}")]
pub struct WireClientError {
    pub kind: ErrorKind,
    pub sql_state: String,
    pub message: String,
}

impl WireClientError {
    pub fn new(kind: ErrorKind, sql_state: impl Into<String>, msg: impl Into<String>) -> Self {
        Self {
            kind,
            sql_state: sql_state.into(),
            message: redact_diagnostic(&msg.into()),
        }
    }

    pub fn from_remote(raw: &str) -> Self {
        if let Some(rest) = raw.strip_prefix("[SQLSTATE:") {
            if let Some(end) = rest.find(']') {
                let state = &rest[..end];
                let clean = rest[end + 1..].trim();
                let kind = classify_sql_state(state, clean);
                return Self::new(kind, state, clean);
            }
        }
        let kind = classify_sql_state("HY000", raw);
        let state = match kind {
            ErrorKind::Connection => "08001",
            ErrorKind::Syntax => "42000",
            ErrorKind::Constraint => "23000",
            ErrorKind::Conflict => "40001",
            ErrorKind::Limit => "54000",
            ErrorKind::General => "HY000",
        };
        Self::new(kind, state, raw)
    }

    pub fn from_client_err(err: ClientError) -> Self {
        Self::from_server_err(ServerError::from(err))
    }

    pub fn from_server_err(err: ServerError) -> Self {
        match err {
            ServerError::Io(ioe) => Self::new(
                ErrorKind::Connection,
                "08006",
                format!("transport I/O error: {ioe}"),
            ),
            ServerError::FrameTooLarge { len, max } => Self::new(
                ErrorKind::Limit,
                "54000",
                format!("frame payload {len} B exceeds limit {max} B"),
            ),
            ServerError::Remote(msg) => Self::from_remote(&msg),
            other => Self::new(ErrorKind::Connection, "08006", other.to_string()),
        }
    }
}

fn classify_sql_state(state: &str, msg: &str) -> ErrorKind {
    if state == "40001"
        || msg.contains("WriteConflict")
        || msg.contains("SerializationFailure")
        || msg.contains("conflict")
    {
        ErrorKind::Conflict
    } else if state.starts_with("23")
        || msg.contains("UNIQUE")
        || msg.contains("Duplicate entry")
        || msg.contains("NOT NULL")
        || msg.contains("FOREIGN KEY")
        || msg.contains("CHECK constraint")
    {
        ErrorKind::Constraint
    } else if state.starts_with("42")
        || state == "HY093"
        || msg.contains("syntax")
        || msg.contains("Unknown column")
        || msg.contains("doesn't exist")
    {
        ErrorKind::Syntax
    } else if state.starts_with("08") || msg.contains("Access denied") {
        ErrorKind::Connection
    } else if state.starts_with("54") || msg.contains("Too many") {
        ErrorKind::Limit
    } else {
        ErrorKind::General
    }
}

/// Scrubs accidental credential/token substrings from error diagnostics before throwing to PHP.
pub fn redact_diagnostic(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for word in input.split_inclusive(char::is_whitespace) {
        let lower = word.to_ascii_lowercase();
        if lower.starts_with("password=")
            || lower.starts_with("token=")
            || lower.starts_with("secret=")
            || lower.starts_with("bearer ")
        {
            if let Some(eq) = word.find('=') {
                out.push_str(&word[..=eq]);
                out.push_str("[REDACTED] ");
                continue;
            }
        }
        out.push_str(word);
    }
    out
}

/// Flags Unicode bidi-override / zero-width Trojan-Source characters in raw SQL strings.
pub fn contains_trojan_bidi_sql(sql: &str) -> bool {
    sql.chars().any(|c| {
        matches!(
            c,
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200B}'..='\u{200F}' | '\u{FEFF}'
        )
    })
}

/// Worker-level security and resource policy parsed from `php.ini` during `MINIT`.
#[derive(Debug, Clone)]
pub struct ClientPolicy {
    pub allowed_socket_dirs: Vec<PathBuf>,
    pub allowed_cidrs: CidrSet,
    pub plan_cache_capacity: usize,
    pub max_queries_per_request: u32,
    pub strict_trojan_sql_guard: bool,
}

impl Default for ClientPolicy {
    fn default() -> Self {
        Self::from_ini("/run/dinkydb,/tmp", "127.0.0.0/8,::1/128", 256, 0, true)
    }
}

impl ClientPolicy {
    pub fn from_ini(
        socket_dirs_csv: &str,
        cidrs_csv: &str,
        plan_cache_capacity: usize,
        max_queries_per_request: u32,
        strict_trojan_sql_guard: bool,
    ) -> Self {
        let allowed_socket_dirs: Vec<PathBuf> = socket_dirs_csv
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect();
        let cidr_tokens: Vec<&str> = cidrs_csv
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let allowed_cidrs = CidrSet::from_entries(&cidr_tokens).unwrap_or_else(|_| {
            CidrSet::from_entries(&["127.0.0.0/8", "::1/128"]).expect("loopback")
        });
        Self {
            allowed_socket_dirs,
            allowed_cidrs,
            plan_cache_capacity: plan_cache_capacity.clamp(16, 4096),
            max_queries_per_request,
            strict_trojan_sql_guard,
        }
    }

    pub fn validate_db_identifier(&self, db_name: &str) -> Result<String, WireClientError> {
        let trimmed = db_name.trim();
        if trimmed.is_empty() {
            return Ok(String::new());
        }
        if trimmed.len() > 64
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(WireClientError::new(
                ErrorKind::Syntax,
                "42000",
                format!("invalid database identifier '{trimmed}'"),
            ));
        }
        let file_probe = format!("{trimmed}.dinky");
        validate_relative_path(&file_probe).map_err(|_| {
            WireClientError::new(
                ErrorKind::Syntax,
                "42000",
                format!("rejected database identifier '{trimmed}'"),
            )
        })?;
        Ok(trimmed.to_ascii_lowercase())
    }

    pub fn validate_socket_path(&self, sock: &Path) -> Result<(), WireClientError> {
        let raw = sock.to_string_lossy();
        if raw.is_empty() || raw.contains('\0') || raw.contains("..") {
            return Err(WireClientError::new(
                ErrorKind::Connection,
                "08001",
                format!("rejected unsafe Unix socket path '{raw}'"),
            ));
        }
        if self.allowed_socket_dirs.is_empty() {
            return Ok(());
        }
        for root in &self.allowed_socket_dirs {
            if sock.starts_with(root) {
                if sock.exists() && root.exists() {
                    ensure_confined_path(root, sock).map_err(|e| {
                        WireClientError::new(
                            ErrorKind::Connection,
                            "08001",
                            format!("socket path confinement failed: {e}"),
                        )
                    })?;
                }
                return Ok(());
            }
        }
        Err(WireClientError::new(
            ErrorKind::Connection,
            "08001",
            format!("socket path '{raw}' is outside dinkydb.allowed_socket_dir"),
        ))
    }

    pub fn validate_tcp_ip(&self, ip: IpAddr) -> Result<(), WireClientError> {
        if is_loopback_ip(ip) || self.allowed_cidrs.contains(ip) {
            return Ok(());
        }
        Err(WireClientError::new(
            ErrorKind::Connection,
            "08001",
            format!("outbound TCP address {ip} blocked by dinkydb.allowed_cidrs"),
        ))
    }
}

/// Bind parameter slot discovered by [`compile_sql_template`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParamSlot {
    Positional(usize),
    Named(String),
}

/// SQL statement with `:named` placeholders compiled to positional `?` slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledSqlTemplate {
    pub normalized_sql: String,
    pub slots: Vec<ParamSlot>,
    pub is_single_preparable: bool,
}

/// Scans `sql` once, converting `:name` parameters outside quotes/comments into `?` while
/// preserving `'...'`, `"..."`, `` `...` ``, `--`, `/*...*/`, and `::` typecast syntax.
pub fn compile_sql_template(sql: &str) -> CompiledSqlTemplate {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut slots = Vec::new();
    let mut pos_idx = 0usize;
    let mut semicolons_outside = 0usize;
    let mut i = 0usize;

    // 1. Lex SQL string/comment states in a single O(n) pass.
    while i < len {
        let b = bytes[i];
        match b {
            b'\'' | b'"' | b'`' => {
                let quote = b;
                out.push(quote as char);
                i += 1;
                while i < len {
                    let c = bytes[i];
                    if c == b'\\' && quote != b'`' && i + 1 < len {
                        let ch_end = next_char_boundary(sql, i + 1);
                        out.push_str(&sql[i..ch_end]);
                        i = ch_end;
                        continue;
                    }
                    let ch_end = next_char_boundary(sql, i);
                    out.push_str(&sql[i..ch_end]);
                    i = ch_end;
                    if c == quote {
                        if i < len && bytes[i] == quote {
                            out.push(quote as char);
                            i += 1;
                            continue;
                        }
                        break;
                    }
                }
            }
            b'-' if i + 1 < len && bytes[i + 1] == b'-' => {
                let start = i;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
                out.push_str(&sql[start..i]);
            }
            b'#' => {
                let start = i;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
                out.push_str(&sql[start..i]);
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                let start = i;
                i += 2;
                while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(len);
                out.push_str(&sql[start..i]);
            }
            b'?' => {
                out.push('?');
                slots.push(ParamSlot::Positional(pos_idx));
                pos_idx += 1;
                i += 1;
            }
            b':' => {
                // Skip `::` casts or `:=` assignment operators.
                if i + 1 < len && (bytes[i + 1] == b':' || bytes[i + 1] == b'=') {
                    out.push(':');
                    out.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                if i + 1 < len && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_') {
                    let name_start = i + 1;
                    let mut name_end = name_start + 1;
                    while name_end < len
                        && (bytes[name_end].is_ascii_alphanumeric() || bytes[name_end] == b'_')
                    {
                        name_end += 1;
                    }
                    out.push('?');
                    slots.push(ParamSlot::Named(sql[name_start..name_end].to_string()));
                    i = name_end;
                } else {
                    out.push(':');
                    i += 1;
                }
            }
            b';' => {
                if sql[i + 1..].trim().is_empty() {
                    // Strip trailing semicolon for prepared-statement planner compatibility.
                    i += 1;
                } else {
                    semicolons_outside += 1;
                    out.push(';');
                    i += 1;
                }
            }
            _ => {
                let ch_end = next_char_boundary(sql, i);
                out.push_str(&sql[i..ch_end]);
                i = ch_end;
            }
        }
    }

    // 2. Classify whether the statement can be server-cached via PrepareSql.
    let trimmed = out.trim();
    let upper_prefix: String = trimmed
        .chars()
        .take(24)
        .collect::<String>()
        .to_ascii_uppercase();
    let is_preparable_verb = upper_prefix.starts_with("SELECT ")
        || upper_prefix.starts_with("SELECT\n")
        || upper_prefix.starts_with("SELECT\t")
        || upper_prefix.starts_with("WITH ")
        || upper_prefix.starts_with("INSERT ")
        || upper_prefix.starts_with("REPLACE ")
        || upper_prefix.starts_with("UPDATE ")
        || upper_prefix.starts_with("DELETE ");
    let is_single_preparable = semicolons_outside == 0 && is_preparable_verb;

    CompiledSqlTemplate {
        normalized_sql: trimmed.to_string(),
        slots,
        is_single_preparable,
    }
}

#[inline]
fn next_char_boundary(s: &str, idx: usize) -> usize {
    let mut end = idx + 1;
    while end < s.len() && !s.is_char_boundary(end) {
        end += 1;
    }
    end.min(s.len())
}

/// Resolves positional and/or named PHP parameters into the exact `Vec<Value>` order expected
/// by a [`CompiledSqlTemplate`].
pub fn bind_template_params(
    slots: &[ParamSlot],
    positional: &[Value],
    named: &[(String, Value)],
) -> Result<Vec<Value>, WireClientError> {
    if slots.is_empty() {
        if !positional.is_empty() || !named.is_empty() {
            return Err(WireClientError::new(
                ErrorKind::Syntax,
                "HY093",
                format!(
                    "SQL statement expects 0 parameters, got {}",
                    positional.len() + named.len()
                ),
            ));
        }
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(slots.len());
    for slot in slots {
        match slot {
            ParamSlot::Positional(idx) => {
                // Support both 0-indexed `[v0, v1]` and 1-indexed `[1 => v0, 2 => v1]` positional arrays.
                if let Some(v) = positional.get(*idx) {
                    out.push(v.clone());
                } else {
                    let key_1 = (idx + 1).to_string();
                    if let Some((_, v)) = named.iter().find(|(k, _)| k == &key_1) {
                        out.push(v.clone());
                    } else {
                        return Err(WireClientError::new(
                            ErrorKind::Syntax,
                            "HY093",
                            format!("missing positional parameter at index {idx}"),
                        ));
                    }
                }
            }
            ParamSlot::Named(name) => {
                let found = named.iter().find(|(k, _)| {
                    let stripped = k.strip_prefix(':').unwrap_or(k.as_str());
                    stripped == name
                });
                match found {
                    Some((_, v)) => out.push(v.clone()),
                    None => {
                        return Err(WireClientError::new(
                            ErrorKind::Syntax,
                            "HY093",
                            format!("missing named parameter ':{name}'"),
                        ));
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Cached compiled plan entry held inside a worker's W-TinyLFU plan table.
#[derive(Debug, Clone)]
pub struct CachedPlan {
    pub sql_hash: u64,
    pub raw_sql: String,
    pub template: CompiledSqlTemplate,
    pub stmt_id: u32,
    pub last_tick: u64,
}

/// Mutation receipt returned by `execute()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WriteOutcome {
    pub affected: u64,
    pub auto_id: u64,
}

/// Result returned by `query_morsel` (handles both SELECT morsels and INSERT/UPDATE returning affected counts).
#[derive(Debug, Clone, PartialEq)]
pub enum MorselOutcome {
    Morsel(ColumnarMorsel),
    Affected(WriteOutcome),
}

/// Lock-free / zero-alloc worker telemetry snapshot powered by `gtfo-math`.
#[derive(Debug, Clone, Copy, Default)]
pub struct WorkerStatsSnapshot {
    pub queries: u64,
    pub plan_hits: u64,
    pub plan_misses: u64,
    pub hit_ratio: f64,
    pub mean_us: f64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: f64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub reconnects: u64,
    pub rshutdown_resets: u64,
}

/// Connection endpoint specification for persistent worker sessions.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EndpointSpec {
    Unix {
        socket_path: PathBuf,
        timeout_ms: u64,
    },
    Tcp {
        host: String,
        port: u16,
        token: Option<String>,
        timeout_ms: u64,
    },
}

enum TransportStream {
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl TransportStream {
    fn try_clone(&self) -> io::Result<Self> {
        match self {
            Self::Unix(s) => s.try_clone().map(Self::Unix),
            Self::Tcp(s) => s.try_clone().map(Self::Tcp),
        }
    }

    fn is_tcp(&self) -> bool {
        matches!(self, Self::Tcp(_))
    }
}

impl Read for TransportStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Unix(s) => s.read(buf),
            Self::Tcp(s) => s.read(buf),
        }
    }
}

impl Write for TransportStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Unix(s) => s.write(buf),
            Self::Tcp(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Unix(s) => s.flush(),
            Self::Tcp(s) => s.flush(),
        }
    }
}

struct LiveTransport {
    reader: BufReader<TransportStream>,
    writer: BufWriter<TransportStream>,
    is_tcp: bool,
}

struct NegativeFilterEntry {
    epoch: u64,
    filter: BinaryFuse8,
}

/// Persistent per-FPM-worker `DNKY` v2 session with W-TinyLFU plan caching, `SplitMix64` jitter,
/// `BinaryFuse8` negative filters, and deterministic `RSHUTDOWN` anti-poisoning reset.
pub struct WorkerSession {
    endpoint: EndpointSpec,
    policy: ClientPolicy,
    active_db: String,
    auth_token: Option<String>,
    transport: Option<LiveTransport>,
    pub in_tx: bool,
    pub savepoint_depth: u32,
    pub last_auto_id: u64,
    pub request_queries: u32,
    // W-TinyLFU prepared plan cache
    cms: CountMinSketch,
    plans: HashMap<u64, CachedPlan>,
    tick: u64,
    // Optional BinaryFuse8 negative lookup filters keyed by table/tag
    neg_filters: HashMap<String, NegativeFilterEntry>,
    // Decorrelated full-jitter PRNG for MVCC conflict retries
    rng: SplitMix64,
    // Lock-free 3.7ns/op gtfo-math telemetry
    latency_stats: OnlineStats,
    latency_hist: Log2Histogram,
    plan_hits: u64,
    plan_misses: u64,
    bytes_sent: u64,
    bytes_received: u64,
    reconnects: u64,
    rshutdown_resets: u64,
}

impl Drop for WorkerSession {
    fn drop(&mut self) {
        if let Some(ref mut tok) = self.auth_token {
            tok.zeroize();
        }
    }
}

impl WorkerSession {
    pub fn connect(
        endpoint: EndpointSpec,
        database: &str,
        policy: ClientPolicy,
    ) -> Result<Self, WireClientError> {
        let clean_db = policy.validate_db_identifier(database)?;
        let auth_token = match &endpoint {
            EndpointSpec::Unix { .. } => None,
            EndpointSpec::Tcp { token, .. } => token.clone(),
        };
        let mut seed_bytes = [0u8; 8];
        fill_entropy_bytes(&mut seed_bytes);
        let seed = u64::from_le_bytes(seed_bytes) ^ 0xD14C_7DB0_2026_0402;

        let mut sess = Self {
            endpoint,
            policy,
            active_db: clean_db,
            auth_token,
            transport: None,
            in_tx: false,
            savepoint_depth: 0,
            last_auto_id: 0,
            request_queries: 0,
            cms: CountMinSketch::new(512, 4).expect("valid 512x4 CountMinSketch"),
            plans: HashMap::new(),
            tick: 0,
            neg_filters: HashMap::new(),
            rng: SplitMix64::new(seed),
            latency_stats: OnlineStats::default(),
            latency_hist: Log2Histogram::default(),
            plan_hits: 0,
            plan_misses: 0,
            bytes_sent: 0,
            bytes_received: 0,
            reconnects: 0,
            rshutdown_resets: 0,
        };
        sess.ensure_connected()?;
        Ok(sess)
    }

    #[inline]
    pub fn current_database(&self) -> &str {
        &self.active_db
    }

    #[inline]
    pub fn on_request_init(&mut self) {
        self.request_queries = 0;
    }

    #[inline]
    pub fn set_max_queries_per_request(&mut self, max_queries: u32) {
        self.policy.max_queries_per_request = max_queries;
    }

    /// Deterministic `RSHUTDOWN` anti-poisoning hook: rolls back any leaked transaction on this
    /// persistent worker socket while keeping compiled plans warm for the next HTTP request.
    pub fn on_request_shutdown(&mut self) {
        self.request_queries = 0;
        self.savepoint_depth = 0;
        if self.in_tx {
            self.rshutdown_resets = self.rshutdown_resets.saturating_add(1);
            self.in_tx = false;
            if self.send_raw_rpc(&Request::ResetSession).is_err() {
                self.drop_transport();
            }
        }
    }

    /// Closes the underlying transport if no transaction is active (freeing a server connection
    /// slot while allowing transparent lazy reconnect on the next call). Returns `true` if closed.
    pub fn disconnect_if_idle(&mut self) -> bool {
        if self.in_tx || self.transport.is_none() {
            return false;
        }
        self.drop_transport();
        true
    }

    /// Returns the monotonic last-activity tick for LRU idle-connection management.
    #[inline]
    pub fn last_tick(&self) -> u64 {
        self.tick
    }

    /// Returns `true` if a network/Unix transport is currently open.
    #[inline]
    pub fn is_connected(&self) -> bool {
        self.transport.is_some()
    }

    /// Returns the endpoint spec used by this worker session.
    #[inline]
    pub fn endpoint(&self) -> &EndpointSpec {
        &self.endpoint
    }

    pub fn use_database(&mut self, database: &str) -> Result<(), WireClientError> {
        let clean_db = self.policy.validate_db_identifier(database)?;
        if clean_db == self.active_db && self.transport.is_some() {
            return Ok(());
        }
        self.ensure_connected()?;
        if self.in_tx {
            self.in_tx = false;
            self.savepoint_depth = 0;
            if self.send_raw_rpc(&Request::ResetSession).is_err() {
                self.drop_transport();
                self.ensure_connected()?;
            }
        }
        let req = Request::SelectDb {
            db_name: clean_db.clone(),
            auth_token: self.auth_token.clone(),
        };
        match self.rpc_with_retry(&req)? {
            Response::Ok => {
                if self.active_db != clean_db {
                    self.active_db = clean_db;
                    self.clear_plans(true);
                    self.neg_filters.clear();
                }
                Ok(())
            }
            Response::Err(msg) => Err(WireClientError::from_remote(&msg)),
            _ => Err(WireClientError::new(
                ErrorKind::Connection,
                "08006",
                "unexpected SelectDb response",
            )),
        }
    }

    /// Compiles (or hits W-TinyLFU plan cache) and returns the cached `sql_hash` key.
    pub fn prepare_cached(&mut self, sql: &str) -> Result<u64, WireClientError> {
        let (hash, _) = self.prepare_or_compile(sql)?;
        Ok(hash)
    }

    /// Resolves a SQL query through the W-TinyLFU plan cache; when a one-hit scan query is
    /// rejected from the cache, returns `Some((0, template))` so the caller executes it cleanly
    /// via ad-hoc `QuerySql` without panicking or polluting hot plans.
    fn prepare_or_compile(
        &mut self,
        sql: &str,
    ) -> Result<(u64, Option<(u32, CompiledSqlTemplate)>), WireClientError> {
        self.check_query_guardrails(sql)?;
        let hash = simd_hash_bytes(sql.as_bytes());
        self.tick = self.tick.wrapping_add(1);
        // Periodically age CMS counters so historical bursts cannot lock out new workloads.
        if self.tick.is_multiple_of(4096) {
            self.cms.clear();
        }
        self.cms.add_u64(hash, 1);

        if let Some(entry) = self.plans.get_mut(&hash) {
            if entry.raw_sql == sql {
                entry.last_tick = self.tick;
                self.plan_hits = self.plan_hits.saturating_add(1);
                return Ok((hash, None));
            }
        }

        self.plan_misses = self.plan_misses.saturating_add(1);
        let template = compile_sql_template(sql);
        let mut stmt_id = 0u32;
        if template.is_single_preparable {
            match self.rpc_with_retry(&Request::PrepareSql {
                sql: template.normalized_sql.clone(),
            }) {
                Ok(Response::Prepared {
                    stmt_id: sid,
                    num_params: _,
                }) => {
                    stmt_id = sid;
                }
                Ok(Response::Err(_)) | Err(_) => {
                    // Fall back cleanly to QuerySql for statements rejected by single-stmt preparer.
                    stmt_id = 0;
                }
                _ => {}
            }
        }

        let transient = self.admit_plan(CachedPlan {
            sql_hash: hash,
            raw_sql: sql.to_string(),
            template,
            stmt_id,
            last_tick: self.tick,
        });
        Ok((hash, transient))
    }

    /// Executes a SQL query returning a columnar dictionary morsel (or write receipt for DML/DDL).
    pub fn query_morsel(
        &mut self,
        sql: &str,
        positional: &[Value],
        named: &[(String, Value)],
    ) -> Result<MorselOutcome, WireClientError> {
        let t0 = Instant::now();
        let (hash, transient) = self.prepare_or_compile(sql)?;
        self.bump_request_counter()?;

        let (stmt_id, norm_sql, bound) = if let Some((sid, tpl)) = transient {
            let params = bind_template_params(&tpl.slots, positional, named)?;
            (sid, tpl.normalized_sql, params)
        } else {
            let entry = self.plans.get(&hash).expect("plan admitted into cache");
            let params = bind_template_params(&entry.template.slots, positional, named)?;
            (entry.stmt_id, entry.template.normalized_sql.clone(), params)
        };

        let outcome = if stmt_id != 0 {
            let resp = self.exec_plan_rpc_or_reprepare(
                hash, stmt_id, &norm_sql, &bound, /* scalar */ false,
            )?;
            self.decode_morsel_response(sql, resp)?
        } else {
            let resp = self.rpc_with_retry(&Request::QuerySql {
                sql: norm_sql,
                params: bound,
            })?;
            self.decode_adhoc_response(sql, resp)?
        };

        self.record_latency(t0.elapsed());
        Ok(outcome)
    }

    /// Fast-path single-cell scalar query (`Opcode::QueryScalar`) skipping column names and row vectors.
    pub fn query_scalar(
        &mut self,
        sql: &str,
        positional: &[Value],
        named: &[(String, Value)],
    ) -> Result<Option<Value>, WireClientError> {
        let t0 = Instant::now();
        let (hash, transient) = self.prepare_or_compile(sql)?;
        self.bump_request_counter()?;

        let (stmt_id, norm_sql, bound) = if let Some((sid, tpl)) = transient {
            let params = bind_template_params(&tpl.slots, positional, named)?;
            (sid, tpl.normalized_sql, params)
        } else {
            let entry = self.plans.get(&hash).expect("plan admitted into cache");
            let params = bind_template_params(&entry.template.slots, positional, named)?;
            (entry.stmt_id, entry.template.normalized_sql.clone(), params)
        };

        let result = if stmt_id != 0 {
            let resp = self.exec_plan_rpc_or_reprepare(
                hash, stmt_id, &norm_sql, &bound, /* scalar */ true,
            )?;
            match resp {
                Response::SqlScalar(opt) => opt,
                Response::Err(msg) => return Err(WireClientError::from_remote(&msg)),
                _ => None,
            }
        } else {
            let resp = self.rpc_with_retry(&Request::QuerySql {
                sql: norm_sql,
                params: bound,
            })?;
            match resp {
                Response::SqlResult(SqlResponse::Rows { rows, .. }) => {
                    rows.into_iter().next().and_then(|r| r.into_iter().next())
                }
                Response::SqlResult(SqlResponse::Affected { affected_rows, .. }) => {
                    Some(Value::Int(affected_rows as i64))
                }
                Response::Err(msg) => return Err(WireClientError::from_remote(&msg)),
                _ => None,
            }
        };

        self.record_latency(t0.elapsed());
        Ok(result)
    }

    /// Executes DML / DDL and returns `(affected_rows, last_auto_id)`.
    pub fn execute_write(
        &mut self,
        sql: &str,
        positional: &[Value],
        named: &[(String, Value)],
    ) -> Result<WriteOutcome, WireClientError> {
        match self.query_morsel(sql, positional, named)? {
            MorselOutcome::Affected(w) => Ok(w),
            MorselOutcome::Morsel(m) => Ok(WriteOutcome {
                affected: u64::from(m.row_count),
                auto_id: self.last_auto_id,
            }),
        }
    }

    pub fn begin(&mut self, _serializable: bool) -> Result<(), WireClientError> {
        let _ = self.execute_write("BEGIN", &[], &[])?;
        self.in_tx = true;
        Ok(())
    }

    pub fn commit(&mut self) -> Result<(), WireClientError> {
        let res = self.execute_write("COMMIT", &[], &[]);
        self.in_tx = false;
        self.savepoint_depth = 0;
        res.map(|_| ())
    }

    pub fn rollback(&mut self) -> Result<(), WireClientError> {
        let res = self.execute_write("ROLLBACK", &[], &[]);
        self.in_tx = false;
        self.savepoint_depth = 0;
        res.map(|_| ())
    }

    pub fn server_status(&mut self) -> Result<FleetServerStatus, WireClientError> {
        match self.rpc_with_retry(&Request::ServerStatus)? {
            Response::ServerStatus(st) => Ok(st),
            Response::Err(msg) => Err(WireClientError::from_remote(&msg)),
            _ => Err(WireClientError::new(
                ErrorKind::General,
                "HY000",
                "unexpected ServerStatus response",
            )),
        }
    }

    pub fn list_databases(&mut self) -> Result<Vec<DatabaseInfo>, WireClientError> {
        match self.rpc_with_retry(&Request::ListDatabases)? {
            Response::Databases(dbs) => Ok(dbs),
            Response::Err(msg) => Err(WireClientError::from_remote(&msg)),
            _ => Err(WireClientError::new(
                ErrorKind::General,
                "HY000",
                "unexpected ListDatabases response",
            )),
        }
    }

    /// Computes decorrelated full-jitter backoff in microseconds (`40 us .. 2,560 us`) via `SplitMix64`.
    pub fn next_conflict_backoff_us(&mut self, attempt: u32) -> u64 {
        let shift = attempt.min(6);
        let cap = (80u64 << shift).min(2_560);
        40 + (self.rng.next_usize(cap as usize) as u64)
    }

    /// Builds and caches a `gtfo-math` `BinaryFuse8` negative lookup filter (`9.5 bits/key`).
    pub fn register_negative_filter(
        &mut self,
        tag: &str,
        key_hashes: &[u64],
        epoch: u64,
    ) -> Result<(), WireClientError> {
        let mut dedup = key_hashes.to_vec();
        dedup.sort_unstable();
        dedup.dedup();
        let filter = BinaryFuse8::from_u64_keys(&dedup).map_err(|e| {
            WireClientError::new(
                ErrorKind::General,
                "HY000",
                format!("BinaryFuse8 build failed: {e}"),
            )
        })?;
        self.neg_filters
            .insert(tag.to_string(), NegativeFilterEntry { epoch, filter });
        Ok(())
    }

    /// Probes a registered `BinaryFuse8` negative filter in `~15 ns` (`false` = guaranteed absent!).
    pub fn might_contain_key(&self, tag: &str, key_bytes: &[u8], current_epoch: u64) -> bool {
        let Some(entry) = self.neg_filters.get(tag) else {
            return true;
        };
        if current_epoch != 0 && entry.epoch != current_epoch {
            return true;
        }
        let h = simd_hash_bytes(key_bytes);
        entry.filter.contains_u64(h)
    }

    pub fn stats_snapshot(&self) -> WorkerStatsSnapshot {
        let queries = self.latency_stats.count();
        let total_lookups = self.plan_hits + self.plan_misses;
        let hit_ratio = if total_lookups > 0 {
            (self.plan_hits as f64) / (total_lookups as f64)
        } else {
            0.0
        };
        WorkerStatsSnapshot {
            queries,
            plan_hits: self.plan_hits,
            plan_misses: self.plan_misses,
            hit_ratio,
            mean_us: self.latency_stats.mean().unwrap_or(0.0),
            p50_us: self.latency_hist.percentile_upper(0.50),
            p95_us: self.latency_hist.percentile_upper(0.95),
            p99_us: self.latency_hist.percentile_upper(0.99),
            max_us: self.latency_stats.max().unwrap_or(0.0),
            bytes_sent: self.bytes_sent,
            bytes_received: self.bytes_received,
            reconnects: self.reconnects,
            rshutdown_resets: self.rshutdown_resets,
        }
    }

    // ======================================================================
    // Internal Transport, Plan Cache Admission, & State Sync
    // ======================================================================

    fn check_query_guardrails(&self, sql: &str) -> Result<(), WireClientError> {
        if self.policy.strict_trojan_sql_guard && contains_trojan_bidi_sql(sql) {
            return Err(WireClientError::new(
                ErrorKind::Syntax,
                "42000",
                "rejected SQL containing Trojan-Source bidirectional/zero-width control characters",
            ));
        }
        Ok(())
    }

    fn bump_request_counter(&mut self) -> Result<(), WireClientError> {
        let cap = self.policy.max_queries_per_request;
        if cap > 0 && self.request_queries >= cap {
            return Err(WireClientError::new(
                ErrorKind::Limit,
                "54000",
                format!(
                    "per-request query circuit breaker tripped ({cap} queries; check for N+1 loop)"
                ),
            ));
        }
        self.request_queries = self.request_queries.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn record_latency(&mut self, elapsed: Duration) {
        let us = (elapsed.as_nanos() as f64) / 1_000.0;
        self.latency_stats.push(us);
        self.latency_hist.record((us.round() as u64).max(1));
    }

    fn admit_plan(&mut self, candidate: CachedPlan) -> Option<(u32, CompiledSqlTemplate)> {
        let cap = self.policy.plan_cache_capacity;
        if self.plans.len() >= cap && !self.plans.contains_key(&candidate.sql_hash) {
            // Sample up to 8 entries and evict the lowest W-TinyLFU frequency victim (ties broken by LRU tick).
            let cand_freq = self.cms.estimate_u64(candidate.sql_hash);
            let victim = self
                .plans
                .values()
                .take(8)
                .min_by_key(|p| (self.cms.estimate_u64(p.sql_hash), p.last_tick))
                .map(|p| (p.sql_hash, self.cms.estimate_u64(p.sql_hash), p.stmt_id));

            if let Some((v_hash, v_freq, v_stmt)) = victim {
                if cand_freq >= v_freq {
                    self.plans.remove(&v_hash);
                    if v_stmt != 0 {
                        let _ = self.send_raw_rpc(&Request::CloseStmt { stmt_id: v_stmt });
                    }
                } else {
                    // Reject one-hit scan pollution without panicking: close server-side prepared
                    // statement and hand back `(0, template)` for one-off ad-hoc `QuerySql`.
                    if candidate.stmt_id != 0 {
                        let _ = self.send_raw_rpc(&Request::CloseStmt {
                            stmt_id: candidate.stmt_id,
                        });
                    }
                    return Some((0, candidate.template));
                }
            }
        }
        self.plans.insert(candidate.sql_hash, candidate);
        None
    }

    fn clear_plans(&mut self, close_remote: bool) {
        if close_remote && self.transport.is_some() {
            let stmt_ids: Vec<u32> = self
                .plans
                .values()
                .filter_map(|p| (p.stmt_id != 0).then_some(p.stmt_id))
                .collect();
            for stmt_id in stmt_ids {
                let _ = self.send_raw_rpc(&Request::CloseStmt { stmt_id });
            }
        }
        self.plans.clear();
    }

    fn drop_transport(&mut self) {
        self.transport = None;
        self.clear_plans(false);
    }

    fn ensure_connected(&mut self) -> Result<(), WireClientError> {
        if self.transport.is_some() {
            return Ok(());
        }
        let live = self.open_fresh_transport()?;
        self.transport = Some(live);
        let sel = Request::SelectDb {
            db_name: self.active_db.clone(),
            auth_token: self.auth_token.clone(),
        };
        match self.send_raw_rpc(&sel) {
            Ok(Response::Ok) => Ok(()),
            Ok(Response::Err(msg)) => {
                self.drop_transport();
                Err(WireClientError::from_remote(&msg))
            }
            Ok(_) => {
                self.drop_transport();
                Err(WireClientError::new(
                    ErrorKind::Connection,
                    "08006",
                    "unexpected handshake response during SelectDb",
                ))
            }
            Err(e) => {
                self.drop_transport();
                Err(e)
            }
        }
    }

    fn open_fresh_transport(&self) -> Result<LiveTransport, WireClientError> {
        match &self.endpoint {
            EndpointSpec::Unix {
                socket_path,
                timeout_ms,
            } => {
                self.policy.validate_socket_path(socket_path)?;
                let timeout = Some(Duration::from_millis((*timeout_ms).max(100)));
                // 1. Primary configured Unix RPC socket.
                if let Ok(s) = UnixStream::connect(socket_path) {
                    let _ = s.set_read_timeout(timeout);
                    let _ = s.set_write_timeout(timeout);
                    let raw = TransportStream::Unix(s);
                    let cloned = raw.try_clone().map_err(|e| {
                        WireClientError::new(ErrorKind::Connection, "08006", e.to_string())
                    })?;
                    return Ok(LiveTransport {
                        reader: BufReader::new(raw),
                        writer: BufWriter::new(cloned),
                        is_tcp: false,
                    });
                }
                // 2. Sibling default Unix socket when `--no-legacy-wire` serves DNKY v2 on `/run/dinkydb/dinkydb.sock`.
                let alt_sock = if socket_path == Path::new(DEFAULT_DINKY_RPC_SOCKET) {
                    Some(Path::new(DEFAULT_DINKY_UNIX_SOCKET))
                } else if socket_path == Path::new(DEFAULT_DINKY_UNIX_SOCKET) {
                    Some(Path::new(DEFAULT_DINKY_RPC_SOCKET))
                } else {
                    None
                };
                if let Some(alt) = alt_sock {
                    if self.policy.validate_socket_path(alt).is_ok() {
                        if let Ok(s) = UnixStream::connect(alt) {
                            let _ = s.set_read_timeout(timeout);
                            let _ = s.set_write_timeout(timeout);
                            let raw = TransportStream::Unix(s);
                            let cloned = raw.try_clone().map_err(|e| {
                                WireClientError::new(ErrorKind::Connection, "08006", e.to_string())
                            })?;
                            return Ok(LiveTransport {
                                reader: BufReader::new(raw),
                                writer: BufWriter::new(cloned),
                                is_tcp: false,
                            });
                        }
                    }
                }
                // 3. Local CLI fallback to loopback `127.0.0.1:3466` when process lacks `dinkydb` socket group.
                let fallback_addr =
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_DINKY_RPC_PORT);
                self.policy.validate_tcp_ip(fallback_addr.ip())?;
                let dur = Duration::from_millis((*timeout_ms).max(100));
                let tcp = connect_tuned_tcp(fallback_addr, SocketRole::Control, 256 * 1024, dur)
                    .map_err(|e| {
                        WireClientError::new(
                            ErrorKind::Connection,
                            "08001",
                            format!(
                                "failed connecting to DinkyDB via {} or {fallback_addr}: {e}",
                                socket_path.display()
                            ),
                        )
                    })?;
                let _ = tcp.set_read_timeout(timeout);
                let _ = tcp.set_write_timeout(timeout);
                let raw = TransportStream::Tcp(tcp);
                let cloned = raw.try_clone().map_err(|e| {
                    WireClientError::new(ErrorKind::Connection, "08006", e.to_string())
                })?;
                Ok(LiveTransport {
                    reader: BufReader::new(raw),
                    writer: BufWriter::new(cloned),
                    is_tcp: true,
                })
            }
            EndpointSpec::Tcp {
                host,
                port,
                timeout_ms,
                ..
            } => {
                let dur = Duration::from_millis((*timeout_ms).max(100));
                let timeout = Some(dur);
                let addrs: Vec<SocketAddr> = (host.as_str(), *port)
                    .to_socket_addrs()
                    .map_err(|e| {
                        WireClientError::new(
                            ErrorKind::Connection,
                            "08001",
                            format!("failed resolving DinkyDB endpoint '{host}:{port}': {e}"),
                        )
                    })?
                    .collect();
                let Some(&target) = addrs.first() else {
                    return Err(WireClientError::new(
                        ErrorKind::Connection,
                        "08001",
                        format!("no addresses resolved for '{host}:{port}'"),
                    ));
                };
                self.policy.validate_tcp_ip(target.ip())?;
                let tcp = connect_tuned_tcp(target, SocketRole::Control, 256 * 1024, dur).map_err(
                    |e| {
                        WireClientError::new(
                            ErrorKind::Connection,
                            "08001",
                            format!("failed connecting to DinkyDB at {target}: {e}"),
                        )
                    },
                )?;
                let _ = tcp.set_read_timeout(timeout);
                let _ = tcp.set_write_timeout(timeout);
                let raw = TransportStream::Tcp(tcp);
                let is_tcp = raw.is_tcp();
                let cloned = raw.try_clone().map_err(|e| {
                    WireClientError::new(ErrorKind::Connection, "08006", e.to_string())
                })?;
                Ok(LiveTransport {
                    reader: BufReader::new(raw),
                    writer: BufWriter::new(cloned),
                    is_tcp,
                })
            }
        }
    }

    fn send_raw_rpc(&mut self, req: &Request) -> Result<Response, WireClientError> {
        let (op, payload) = req.encode().map_err(WireClientError::from_client_err)?;
        let sent_bytes = (28 + payload.len()) as u64;
        let (resp_op, resp_payload) = {
            let Some(ref mut live) = self.transport else {
                return Err(WireClientError::new(
                    ErrorKind::Connection,
                    "08003",
                    "transport is not connected",
                ));
            };
            write_frame_adaptive(&mut live.writer, op, &payload, live.is_tcp)
                .map_err(WireClientError::from_client_err)?;
            let (rop, _flags, rbuf) =
                read_frame(&mut live.reader).map_err(WireClientError::from_client_err)?;
            (rop, rbuf)
        };
        self.bytes_sent = self.bytes_sent.saturating_add(sent_bytes);
        self.bytes_received = self
            .bytes_received
            .saturating_add((28 + resp_payload.len()) as u64);
        Response::decode(resp_op, &resp_payload).map_err(WireClientError::from_client_err)
    }

    fn rpc_with_retry(&mut self, req: &Request) -> Result<Response, WireClientError> {
        self.ensure_connected()?;
        match self.send_raw_rpc(req) {
            Ok(resp) => Ok(resp),
            Err(err) if err.kind == ErrorKind::Connection && !self.in_tx => {
                // Transparent 1-shot reconnect when an idle FPM socket survived a server restart.
                self.drop_transport();
                self.reconnects = self.reconnects.saturating_add(1);
                self.ensure_connected()?;
                self.send_raw_rpc(req)
            }
            Err(err) => {
                if err.kind == ErrorKind::Connection {
                    self.drop_transport();
                }
                Err(err)
            }
        }
    }

    fn exec_plan_rpc_or_reprepare(
        &mut self,
        sql_hash: u64,
        stmt_id: u32,
        norm_sql: &str,
        bound: &[Value],
        scalar: bool,
    ) -> Result<Response, WireClientError> {
        let req = if scalar {
            Request::QueryScalar {
                stmt_id,
                params: bound.to_vec(),
            }
        } else {
            Request::ExecMorsel {
                stmt_id,
                params: bound.to_vec(),
            }
        };
        let resp = self.rpc_with_retry(&req)?;
        if let Response::Err(ref msg) = resp {
            if msg.contains("Unknown prepared statement handler") {
                // Server restarted and reset stmt_ids: transparently re-prepare once!
                if let Ok(Response::Prepared {
                    stmt_id: new_id, ..
                }) = self.rpc_with_retry(&Request::PrepareSql {
                    sql: norm_sql.to_string(),
                }) {
                    if let Some(entry) = self.plans.get_mut(&sql_hash) {
                        entry.stmt_id = new_id;
                    }
                    let retry_req = if scalar {
                        Request::QueryScalar {
                            stmt_id: new_id,
                            params: bound.to_vec(),
                        }
                    } else {
                        Request::ExecMorsel {
                            stmt_id: new_id,
                            params: bound.to_vec(),
                        }
                    };
                    return self.rpc_with_retry(&retry_req);
                }
            }
        }
        Ok(resp)
    }

    fn decode_morsel_response(
        &mut self,
        raw_sql: &str,
        resp: Response,
    ) -> Result<MorselOutcome, WireClientError> {
        self.sync_tx_state_from_sql(raw_sql, resp.is_err_variant());
        match resp {
            Response::SqlMorsel(m) => Ok(MorselOutcome::Morsel(m)),
            Response::SqlResult(SqlResponse::Rows { columns, rows }) => Ok(MorselOutcome::Morsel(
                ColumnarMorsel::from_rows(columns, rows),
            )),
            Response::SqlResult(SqlResponse::Affected {
                affected_rows,
                last_auto_id,
            }) => {
                if last_auto_id != 0 {
                    self.last_auto_id = last_auto_id;
                }
                Ok(MorselOutcome::Affected(WriteOutcome {
                    affected: affected_rows,
                    auto_id: self.last_auto_id,
                }))
            }
            Response::Err(msg) => Err(WireClientError::from_remote(&msg)),
            _ => Err(WireClientError::new(
                ErrorKind::General,
                "HY000",
                "unexpected SQL morsel response variant",
            )),
        }
    }

    fn decode_adhoc_response(
        &mut self,
        raw_sql: &str,
        resp: Response,
    ) -> Result<MorselOutcome, WireClientError> {
        self.decode_morsel_response(raw_sql, resp)
    }

    fn sync_tx_state_from_sql(&mut self, raw_sql: &str, failed: bool) {
        if failed {
            return;
        }
        let trimmed = raw_sql.trim();
        let upper: String = trimmed
            .chars()
            .take(32)
            .collect::<String>()
            .to_ascii_uppercase();
        if upper == "BEGIN" || upper.starts_with("BEGIN ") || upper.starts_with("START TRANSACTION")
        {
            self.in_tx = true;
        } else if upper == "COMMIT"
            || upper.starts_with("COMMIT ")
            || (upper.starts_with("ROLLBACK") && !upper.starts_with("ROLLBACK TO"))
        {
            self.in_tx = false;
            self.savepoint_depth = 0;
        } else if let Some(rest) = trimmed.get(4..) {
            if upper.starts_with("USE ") {
                let db = rest
                    .trim()
                    .trim_end_matches(';')
                    .trim_matches('`')
                    .to_ascii_lowercase();
                if !db.is_empty() && db != self.active_db {
                    self.active_db = db;
                    self.clear_plans(false);
                    self.neg_filters.clear();
                }
            }
        }
    }
}

trait ResponseErrCheck {
    fn is_err_variant(&self) -> bool;
}

impl ResponseErrCheck for Response {
    #[inline]
    fn is_err_variant(&self) -> bool {
        matches!(self, Response::Err(_))
    }
}

// ======================================================================
// Native HTAP Domain Helpers: Vector, Decimal, & Lazy SIMD JsonDoc
// ======================================================================

/// IEEE-754 `f32` embedding vector with 4-lane unrolled cosine similarity and L2 distance.
#[derive(Debug, Clone, PartialEq)]
pub struct VectorF32 {
    lanes: Vec<f32>,
}

impl VectorF32 {
    pub fn from_vec(lanes: Vec<f32>) -> Result<Self, WireClientError> {
        if lanes.is_empty() {
            return Err(WireClientError::new(
                ErrorKind::Syntax,
                "22000",
                "Vector cannot be empty",
            ));
        }
        if lanes.iter().any(|v| !v.is_finite()) {
            return Err(WireClientError::new(
                ErrorKind::Syntax,
                "22003",
                "Vector elements must be finite IEEE-754 numbers",
            ));
        }
        Ok(Self { lanes })
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, WireClientError> {
        if bytes.is_empty() || bytes.len() % 4 != 0 {
            return Err(WireClientError::new(
                ErrorKind::Syntax,
                "22000",
                format!(
                    "packed f32 vector byte length ({}) must be a positive multiple of 4",
                    bytes.len()
                ),
            ));
        }
        let mut lanes = Vec::with_capacity(bytes.len() / 4);
        for chunk in bytes.as_chunks::<4>().0 {
            let v = f32::from_le_bytes(*chunk);
            if !v.is_finite() {
                return Err(WireClientError::new(
                    ErrorKind::Syntax,
                    "22003",
                    "packed f32 vector contains NaN or Infinity",
                ));
            }
            lanes.push(v);
        }
        Ok(Self { lanes })
    }

    #[inline]
    pub fn dimension(&self) -> usize {
        self.lanes.len()
    }

    #[inline]
    pub fn as_slice(&self) -> &[f32] {
        &self.lanes
    }

    pub fn to_le_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.lanes.len() * 4);
        for &v in &self.lanes {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }

    pub fn cosine_similarity(&self, other: &Self) -> Result<f64, WireClientError> {
        if self.lanes.len() != other.lanes.len() {
            return Err(WireClientError::new(
                ErrorKind::Syntax,
                "22000",
                format!(
                    "vector dimension mismatch ({} vs {})",
                    self.lanes.len(),
                    other.lanes.len()
                ),
            ));
        }
        // Runtime-dispatched SIMD (`gtfo-hw`: AVX2+FMA / SSE2 / ARMv8 NEON 4-acc).
        Ok(f64::from(dinkydb_hw::cosine_f32(&self.lanes, &other.lanes)))
    }

    pub fn l2_distance(&self, other: &Self) -> Result<f64, WireClientError> {
        if self.lanes.len() != other.lanes.len() {
            return Err(WireClientError::new(
                ErrorKind::Syntax,
                "22000",
                format!(
                    "vector dimension mismatch ({} vs {})",
                    self.lanes.len(),
                    other.lanes.len()
                ),
            ));
        }
        Ok(f64::from(dinkydb_hw::l2_sq_f32(&self.lanes, &other.lanes)).sqrt())
    }
}

/// Exact 128-bit scaled fixed-point decimal value (`mantissa * 10^-scale`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecimalVal {
    pub mantissa: i128,
    pub scale: u8,
}

impl DecimalVal {
    pub fn parse(raw: &str) -> Result<Self, WireClientError> {
        let (mantissa, scale) = parse_decimal_str(raw.trim()).ok_or_else(|| {
            WireClientError::new(
                ErrorKind::Syntax,
                "22003",
                format!("invalid exact decimal string '{raw}'"),
            )
        })?;
        Ok(Self { mantissa, scale })
    }

    pub fn checked_add(self, other: Self) -> Result<Self, WireClientError> {
        let target_scale = self.scale.max(other.scale);
        let a = rescale_decimal(self.mantissa, self.scale, target_scale).ok_or_else(|| {
            WireClientError::new(ErrorKind::Limit, "22003", "decimal rescale overflow")
        })?;
        let b = rescale_decimal(other.mantissa, other.scale, target_scale).ok_or_else(|| {
            WireClientError::new(ErrorKind::Limit, "22003", "decimal rescale overflow")
        })?;
        let sum = a
            .checked_add(b)
            .ok_or_else(|| WireClientError::new(ErrorKind::Limit, "22003", "decimal overflow"))?;
        Ok(Self {
            mantissa: sum,
            scale: target_scale,
        })
    }

    pub fn checked_sub(self, other: Self) -> Result<Self, WireClientError> {
        let target_scale = self.scale.max(other.scale);
        let a = rescale_decimal(self.mantissa, self.scale, target_scale).ok_or_else(|| {
            WireClientError::new(ErrorKind::Limit, "22003", "decimal rescale overflow")
        })?;
        let b = rescale_decimal(other.mantissa, other.scale, target_scale).ok_or_else(|| {
            WireClientError::new(ErrorKind::Limit, "22003", "decimal rescale overflow")
        })?;
        let diff = a
            .checked_sub(b)
            .ok_or_else(|| WireClientError::new(ErrorKind::Limit, "22003", "decimal overflow"))?;
        Ok(Self {
            mantissa: diff,
            scale: target_scale,
        })
    }

    pub fn mul(self, other: Self, round_scale: Option<u8>) -> Result<Self, WireClientError> {
        let prod = self
            .mantissa
            .checked_mul(other.mantissa)
            .ok_or_else(|| WireClientError::new(ErrorKind::Limit, "22003", "decimal overflow"))?;
        let combined_scale = self.scale.saturating_add(other.scale);
        if let Some(ts) = round_scale {
            if ts < combined_scale {
                let diff = u32::from(combined_scale - ts);
                let factor = 10i128.checked_pow(diff).ok_or_else(|| {
                    WireClientError::new(ErrorKind::Limit, "22003", "decimal scale overflow")
                })?;
                let half = factor / 2;
                let rounded = if prod >= 0 {
                    (prod + half) / factor
                } else {
                    (prod - half) / factor
                };
                return Ok(Self {
                    mantissa: rounded,
                    scale: ts,
                });
            } else if ts > combined_scale {
                let rescaled = rescale_decimal(prod, combined_scale, ts).ok_or_else(|| {
                    WireClientError::new(ErrorKind::Limit, "22003", "decimal rescale overflow")
                })?;
                return Ok(Self {
                    mantissa: rescaled,
                    scale: ts,
                });
            }
        }
        Ok(Self {
            mantissa: prod,
            scale: combined_scale,
        })
    }

    pub fn format_scaled(self, opt_scale: Option<u8>) -> Result<String, WireClientError> {
        match opt_scale {
            None => Ok(format_decimal(self.mantissa, self.scale)),
            Some(ts) if ts == self.scale => Ok(format_decimal(self.mantissa, self.scale)),
            Some(ts) if ts > self.scale => {
                let m = rescale_decimal(self.mantissa, self.scale, ts).ok_or_else(|| {
                    WireClientError::new(ErrorKind::Limit, "22003", "decimal rescale overflow")
                })?;
                Ok(format_decimal(m, ts))
            }
            Some(ts) => {
                let diff = u32::from(self.scale - ts);
                let factor = 10i128.checked_pow(diff).unwrap_or(1);
                let half = factor / 2;
                let rounded = if self.mantissa >= 0 {
                    (self.mantissa + half) / factor
                } else {
                    (self.mantissa - half) / factor
                };
                Ok(format_decimal(rounded, ts))
            }
        }
    }
}

/// Structured JSON tree materialized from `jarrah-json` SIMD tape without calling PHP `ext/json`.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonNode {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<JsonNode>),
    Object(Vec<(String, JsonNode)>),
}

/// Scalar/sub-document JSON value extracted lazily from `jarrah-json` tape without full PHP decode.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonExtracted {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Node(JsonNode),
}

/// Validated `jarrah-json` SIMD document wrapper backing `DinkyDb\JsonDoc`.
#[derive(Debug, Clone)]
pub struct JsonTapeDoc {
    raw: String,
}

impl JsonTapeDoc {
    pub fn parse(raw: impl Into<String>) -> Result<Self, WireClientError> {
        let s = raw.into();
        validate_with_options(&s, ParseOptions::default()).map_err(|e| {
            WireClientError::new(ErrorKind::Syntax, "22032", format!("invalid JSON: {e}"))
        })?;
        Ok(Self { raw: s })
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn to_canonical_jcs(&self) -> Result<String, WireClientError> {
        let doc = Document::parse(&self.raw)
            .map_err(|e| WireClientError::new(ErrorKind::Syntax, "22032", e.to_string()))?;
        to_canonical_jcs(doc.root()).map_err(|e| {
            WireClientError::new(
                ErrorKind::Syntax,
                "22032",
                format!("JCS canonicalization failed: {e}"),
            )
        })
    }

    pub fn at_pointer(&self, pointer: &str) -> Result<Option<JsonExtracted>, WireClientError> {
        let doc = Document::parse(&self.raw)
            .map_err(|e| WireClientError::new(ErrorKind::Syntax, "22032", e.to_string()))?;
        let Some(vref) = eval_pointer(doc.root(), pointer)
            .map_err(|e| WireClientError::new(ErrorKind::Syntax, "22032", e.to_string()))?
        else {
            return Ok(None);
        };
        Ok(Some(extract_value_ref(vref)))
    }

    pub fn select_path(&self, json_path: &str) -> Result<Vec<JsonExtracted>, WireClientError> {
        let doc = Document::parse(&self.raw)
            .map_err(|e| WireClientError::new(ErrorKind::Syntax, "22032", e.to_string()))?;
        let hits = eval_jsonpath_with_limit(doc.root(), json_path, DEFAULT_JSONPATH_MAX_RESULTS)
            .map_err(|e| WireClientError::new(ErrorKind::Syntax, "22032", e.to_string()))?;
        Ok(hits.into_iter().map(extract_value_ref).collect())
    }

    pub fn to_tree(&self) -> Result<JsonNode, WireClientError> {
        let doc = Document::parse(&self.raw)
            .map_err(|e| WireClientError::new(ErrorKind::Syntax, "22032", e.to_string()))?;
        Ok(value_ref_to_node(doc.root()))
    }
}

fn value_ref_to_node(vref: dinkydb_json_tape::ValueRef<'_, '_>) -> JsonNode {
    use dinkydb_json_tape::ValueKind;
    match vref.kind() {
        ValueKind::Null => JsonNode::Null,
        ValueKind::Bool => JsonNode::Bool(vref.as_bool().unwrap_or(false)),
        ValueKind::Number => {
            if let Some(i) = vref.as_i64() {
                JsonNode::Int(i)
            } else {
                JsonNode::Float(vref.as_f64().unwrap_or(0.0))
            }
        }
        ValueKind::String => JsonNode::Str(vref.as_str().unwrap_or("").to_string()),
        ValueKind::Array => JsonNode::Array(vref.elements().map(value_ref_to_node).collect()),
        ValueKind::Object => JsonNode::Object(
            vref.entries()
                .map(|(k, v)| (k.to_string(), value_ref_to_node(v)))
                .collect(),
        ),
    }
}

fn extract_value_ref(vref: dinkydb_json_tape::ValueRef<'_, '_>) -> JsonExtracted {
    use dinkydb_json_tape::ValueKind;
    match vref.kind() {
        ValueKind::Null => JsonExtracted::Null,
        ValueKind::Bool => JsonExtracted::Bool(vref.as_bool().unwrap_or(false)),
        ValueKind::Number => {
            if let Some(i) = vref.as_i64() {
                JsonExtracted::Int(i)
            } else {
                JsonExtracted::Float(vref.as_f64().unwrap_or(0.0))
            }
        }
        ValueKind::String => JsonExtracted::Str(vref.as_str().unwrap_or("").to_string()),
        ValueKind::Array | ValueKind::Object => JsonExtracted::Node(value_ref_to_node(vref)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_and_positional_sql_template_compilation() {
        let tpl = compile_sql_template(
            "SELECT id, ':not_a_param', col::text FROM users WHERE slug = :slug AND age >= ?; ",
        );
        assert!(tpl.is_single_preparable);
        assert_eq!(
            tpl.normalized_sql,
            "SELECT id, ':not_a_param', col::text FROM users WHERE slug = ? AND age >= ?"
        );
        assert_eq!(
            tpl.slots,
            vec![ParamSlot::Named("slug".into()), ParamSlot::Positional(0)]
        );

        let bound = bind_template_params(
            &tpl.slots,
            &[Value::Int(21)],
            &[(":slug".into(), Value::Text("ian".into()))],
        )
        .expect("bind");
        assert_eq!(bound, vec![Value::Text("ian".into()), Value::Int(21)]);
    }

    #[test]
    fn vector_decimal_and_jsondoc_primitives() {
        let a = VectorF32::from_vec(vec![1.0, 0.0, 0.0, 0.0, 0.0]).unwrap();
        let b = VectorF32::from_le_bytes(&a.to_le_bytes()).unwrap();
        assert!((a.cosine_similarity(&b).unwrap() - 1.0).abs() < 1e-9);
        assert!(a.l2_distance(&b).unwrap().abs() < 1e-9);

        let d1 = DecimalVal::parse("19.95").unwrap();
        let d2 = DecimalVal::parse("0.05").unwrap();
        assert_eq!(
            d1.checked_add(d2).unwrap().format_scaled(Some(2)).unwrap(),
            "20.00"
        );

        let doc = JsonTapeDoc::parse(r#"{"b":2,"a":{"name":"DinkyDB","items":[10,20]}}"#).unwrap();
        assert_eq!(
            doc.to_canonical_jcs().unwrap(),
            r#"{"a":{"items":[10,20],"name":"DinkyDB"},"b":2}"#
        );
        assert_eq!(
            doc.at_pointer("/a/name").unwrap(),
            Some(JsonExtracted::Str("DinkyDB".into()))
        );
        assert_eq!(
            doc.select_path("$.a.items[*]").unwrap(),
            vec![JsonExtracted::Int(10), JsonExtracted::Int(20)]
        );
    }

    #[test]
    fn policy_blocks_external_cidrs_and_trojan_sql() {
        let policy = ClientPolicy::default();
        assert!(policy.validate_tcp_ip("127.0.0.1".parse().unwrap()).is_ok());
        assert!(policy
            .validate_tcp_ip("93.184.216.34".parse().unwrap())
            .is_err());
        assert!(contains_trojan_bidi_sql(
            "SELECT * FROM users /* \u{202E} */"
        ));
    }
}
