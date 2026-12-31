#![forbid(unsafe_code)]
//! # `dinky-shell` — Shared Interactive SQL Shell Core for `lemmein` & `dinky-client`
//!
//! Ownership: provides the `#![forbid(unsafe_code)]` VT100/ANSI SQL REPL engine, cross-OS
//! `DNKY` v2 / embedded `.dinky` backend abstraction, SIMD-sanitized result formatters,
//! SQL syntax highlighter/completer (`dinkydb-sql`), and TOML v1.1 profile config (`gtfo-config`).
//!
//! Consumers:
//! - `lemmein-web` streams raw browser keystrokes (`LMI1` `KIND_TERM`) into [`ShellSession`]
//!   with `allow_file_io = false` so DinkyDB tabs work identically to SSH tabs.
//! - `dinky-client` wraps [`ShellSession`] with native Linux/Windows/macOS raw TTY + piped batch mode.

pub mod ai;
pub mod config;
pub mod format;
pub mod session;
pub mod sql_util;

use std::net::{SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

use dinkydb::{decode_row, Database, DinkyConfig, ExecResult, IsolationMode, NamedProfile};
use dinkydb_server::{
    ClientError, DatabaseInfo, DinkyCancelHandle, DinkyClient, FleetServerStatus, ServerError,
    SqlResponse, DEFAULT_DINKY_RPC_PORT,
};
use dinkydb_sql::{parse_one, Statement, TableConstraint};
use thiserror::Error;

pub use config::{ClientConfig, ProfileConfig};
pub use dinkydb::Value;
pub use format::{format_value, sanitize_terminal_cell, OutputFormat};
pub use session::{ShellOptions, ShellSession, ShellTick};
pub use sql_util::{complete_token, highlight_sql_line, split_statements, ParsedStatement};

/// Unified error type for shell connection, execution, configuration, and I/O operations.
#[derive(Debug, Error)]
pub enum ShellError {
    #[error("server/wire error: {0}")]
    Server(#[from] ServerError),
    #[error("client/wire error: {0}")]
    Client(#[from] ClientError),
    #[error("database error: {0}")]
    Core(#[from] dinkydb::CoreError),
    #[error("SQL error: {0}")]
    Sql(String),
    #[error("config error: {0}")]
    Config(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid target '{0}': {1}")]
    InvalidTarget(String, String),
}

/// Unified SQL query outcome produced by either a remote `DNKY` v2 daemon or a local `.dinky` file.
#[derive(Debug, Clone)]
pub enum QueryOutcome {
    Rows {
        columns: Vec<String>,
        rows: Vec<Vec<Value>>,
    },
    Affected {
        count: u64,
        last_auto_id: u64,
    },
    Message(String),
}

/// Structured column metadata extracted from `_dinky_catalog` DDL (or fallback row schema).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnInfo {
    pub name: String,
    pub data_type: String,
    pub primary_key: bool,
    pub not_null: bool,
    pub unique: bool,
    pub auto_increment: bool,
}

/// Structured table schema returned by [`ShellBackend::describe_table`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableSchemaInfo {
    pub table: String,
    pub columns: Vec<ColumnInfo>,
    pub ddl: Option<String>,
}

/// Target connection specification for opening a [`ShellBackend`].
#[derive(Debug, Clone)]
pub enum ConnectTarget {
    /// Connect to a remote `dinky serve` `DNKY` v2 RPC TCP endpoint (`host:port`).
    Tcp {
        host: String,
        port: u16,
        database: Option<String>,
        password: Option<String>,
        connect_timeout: Duration,
        io_timeout: Option<Duration>,
    },
    /// Connect to a local Unix-domain `DNKY` v2 RPC socket (Unix/macOS only).
    UnixSocket {
        path: PathBuf,
        database: Option<String>,
        password: Option<String>,
        io_timeout: Option<Duration>,
    },
    /// Open a local `.dinky` file directly in embedded mode (no daemon required).
    LocalFile { path: PathBuf },
}

/// Active SQL execution backend behind a [`ShellSession`].
pub enum ShellBackend {
    Remote {
        client: DinkyClient,
        endpoint_label: String,
        password: Option<String>,
    },
    Local {
        db: Database,
        path: PathBuf,
    },
}

impl ShellBackend {
    /// Connects to a remote `DNKY` v2 server or opens a local `.dinky` file.
    pub fn connect(target: &ConnectTarget) -> Result<Self, ShellError> {
        match target {
            ConnectTarget::Tcp {
                host,
                port,
                database,
                password,
                connect_timeout,
                io_timeout,
            } => {
                let addr = resolve_tcp_addr(host, *port)?;
                let mut client = DinkyClient::connect_tcp_timeout(addr, *connect_timeout)?;
                let _ = client.set_timeout(*io_timeout);
                let pw = password.as_deref().filter(|s| !s.is_empty());
                if let Some(db) = database.as_deref().filter(|s| !s.is_empty()) {
                    client.select_db(db, pw)?;
                } else if let Some(tok) = pw {
                    client.select_db("", Some(tok))?;
                } else {
                    client.ping()?;
                }
                Ok(Self::Remote {
                    client,
                    endpoint_label: format!("{host}:{port}"),
                    password: password.clone(),
                })
            }
            ConnectTarget::UnixSocket {
                path,
                database,
                password,
                io_timeout,
            } => {
                let mut client = DinkyClient::connect(path)?;
                let _ = client.set_timeout(*io_timeout);
                let pw = password.as_deref().filter(|s| !s.is_empty());
                if let Some(db) = database.as_deref().filter(|s| !s.is_empty()) {
                    client.select_db(db, pw)?;
                } else if let Some(tok) = pw {
                    client.select_db("", Some(tok))?;
                } else {
                    client.ping()?;
                }
                Ok(Self::Remote {
                    client,
                    endpoint_label: format!("unix://{}", path.display()),
                    password: password.clone(),
                })
            }
            ConnectTarget::LocalFile { path } => {
                let cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
                let db = Database::open(path, cfg)?;
                Ok(Self::Local {
                    db,
                    path: path.clone(),
                })
            }
        }
    }

    /// Wraps an already-connected [`DinkyClient`] (for callers that perform custom policy/DNS checks).
    pub fn from_remote(
        client: DinkyClient,
        endpoint_label: impl Into<String>,
        password: Option<String>,
    ) -> Self {
        Self::Remote {
            client,
            endpoint_label: endpoint_label.into(),
            password,
        }
    }

    /// Human-readable target label shown in the prompt and banner.
    pub fn endpoint_label(&self) -> String {
        match self {
            Self::Remote { endpoint_label, .. } => endpoint_label.clone(),
            Self::Local { path, .. } => path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("local.dinky")
                .to_string(),
        }
    }

    /// Currently selected database name, if any.
    pub fn active_db(&self) -> Option<&str> {
        match self {
            Self::Remote { client, .. } => client.active_db(),
            Self::Local { path, .. } => path.file_stem().and_then(|s| s.to_str()),
        }
    }

    /// Returns `true` when connected to a remote `dinky serve` daemon.
    pub const fn is_remote(&self) -> bool {
        matches!(self, Self::Remote { .. })
    }

    /// Returns a cross-thread cancellation handle for interrupting an in-flight remote RPC call.
    pub fn cancel_handle(&self) -> Option<DinkyCancelHandle> {
        match self {
            Self::Remote { client, .. } => client.cancel_handle().ok(),
            Self::Local { .. } => None,
        }
    }

    /// Swaps the underlying remote [`DinkyClient`] (e.g., after cancelling a slow query and
    /// reconnecting cleanly to the same server/database).
    pub fn replace_remote_client(&mut self, new_client: DinkyClient) {
        if let Self::Remote { client, .. } = self {
            *client = new_client;
        }
    }

    /// Switches active database on remote servers.
    pub fn select_db(&mut self, db_name: &str) -> Result<(), ShellError> {
        match self {
            Self::Remote {
                client, password, ..
            } => {
                let pw = password.as_deref().filter(|s| !s.is_empty());
                client.select_db(db_name, pw)?;
                Ok(())
            }
            Self::Local { path, .. } => Err(ShellError::Sql(format!(
                "local file mode ({}) has a single database; open another .dinky file instead",
                path.display()
            ))),
        }
    }

    /// Lists databases on a remote server (or the single file in local mode).
    pub fn list_databases(&mut self) -> Result<Vec<DatabaseInfo>, ShellError> {
        match self {
            Self::Remote { client, .. } => Ok(client.list_databases()?),
            Self::Local { db, path } => {
                let file_bytes = std::fs::metadata(&*path).map(|m| m.len()).unwrap_or(0);
                let sb = db.superblock();
                Ok(vec![DatabaseInfo {
                    name: path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("main")
                        .to_string(),
                    is_open: true,
                    file_bytes,
                    wal_bytes: 0,
                    table_count: db.table_names().len() as u64,
                    epoch: sb.epoch,
                }])
            }
        }
    }

    /// Lists user tables in the active database (hiding internal `_dinky_*` catalog tables).
    pub fn list_tables(&mut self) -> Result<Vec<String>, ShellError> {
        let mut names = match self {
            Self::Remote { client, .. } => {
                // Prefer SQL `SHOW TABLES` when a DB is active; fall back to KV `list_tables`.
                let mut found: Option<Vec<String>> = None;
                if client.active_db().is_some() {
                    if let Ok(SqlResponse::Rows { rows, .. }) =
                        client.execute_sql_raw("SHOW TABLES", &[])
                    {
                        found = Some(
                            rows.into_iter()
                                .filter_map(|r| match r.into_iter().next() {
                                    Some(Value::Text(t)) => Some(t),
                                    _ => None,
                                })
                                .collect(),
                        );
                    }
                }
                match found {
                    Some(v) => v,
                    None => client.list_tables()?,
                }
            }
            Self::Local { db, .. } => db.table_names(),
        };
        names.retain(|n| !n.starts_with("_dinky_"));
        names.sort();
        names.dedup();
        Ok(names)
    }

    /// Inspects a table's columns and `CREATE TABLE` DDL via `_dinky_catalog` (with `LIMIT 0` fallback).
    pub fn describe_table(&mut self, table: &str) -> Result<TableSchemaInfo, ShellError> {
        let trimmed = table.trim();
        if trimmed.is_empty() {
            return Err(ShellError::Sql("table name cannot be empty".into()));
        }

        // 1. Look up the table's canonical DDL entry in `_dinky_catalog`.
        let ddl = self.lookup_catalog_ddl(trimmed)?;
        if let Some(ref ddl_sql) = ddl {
            if let Ok(Statement::CreateTable(ct)) = parse_one(ddl_sql) {
                let mut pk_cols: Vec<String> = Vec::new();
                let mut uniq_cols: Vec<String> = Vec::new();
                for c in &ct.constraints {
                    match c {
                        TableConstraint::PrimaryKey { columns, .. } => {
                            pk_cols.extend(columns.iter().cloned())
                        }
                        TableConstraint::Unique { columns, .. } if columns.len() == 1 => {
                            uniq_cols.push(columns[0].clone());
                        }
                        _ => {}
                    }
                }
                let columns = ct
                    .columns
                    .iter()
                    .map(|col| {
                        let is_pk = col.primary_key
                            || pk_cols.iter().any(|p| p.eq_ignore_ascii_case(&col.name));
                        let is_uniq = col.unique
                            || uniq_cols.iter().any(|u| u.eq_ignore_ascii_case(&col.name));
                        ColumnInfo {
                            name: col.name.clone(),
                            data_type: col.data_type.canonical_name(),
                            primary_key: is_pk,
                            not_null: col.not_null || is_pk,
                            unique: is_uniq,
                            auto_increment: col.auto_increment,
                        }
                    })
                    .collect();
                return Ok(TableSchemaInfo {
                    table: ct.name,
                    columns,
                    ddl,
                });
            }
        }

        // 2. Fallback for raw KV / virtual tables without a `CREATE TABLE` AST entry.
        let safe = trimmed.replace('"', "\"\"");
        let probe_sql = format!("SELECT * FROM \"{safe}\" LIMIT 0");
        match self.execute_sql(&probe_sql) {
            Ok(QueryOutcome::Rows { columns, .. }) => Ok(TableSchemaInfo {
                table: trimmed.to_string(),
                columns: columns
                    .into_iter()
                    .map(|name| ColumnInfo {
                        name,
                        data_type: "ANY".to_string(),
                        primary_key: false,
                        not_null: false,
                        unique: false,
                        auto_increment: false,
                    })
                    .collect(),
                ddl,
            }),
            Ok(_) => Ok(TableSchemaInfo {
                table: trimmed.to_string(),
                columns: Vec::new(),
                ddl,
            }),
            Err(err) => {
                if ddl.is_some() {
                    Ok(TableSchemaInfo {
                        table: trimmed.to_string(),
                        columns: Vec::new(),
                        ddl,
                    })
                } else {
                    Err(err)
                }
            }
        }
    }

    fn lookup_catalog_ddl(&mut self, table: &str) -> Result<Option<String>, ShellError> {
        const CATALOG: &str = "_dinky_catalog";
        let entries: Vec<(Vec<u8>, Vec<u8>)> = match self {
            Self::Remote { client, .. } => {
                let hi = vec![0xFFu8; 512];
                match client.scan_range(CATALOG, &[], &hi) {
                    Ok(pairs) => pairs,
                    Err(_) => return Ok(None),
                }
            }
            Self::Local { db, .. } => {
                if !db.table_names().iter().any(|t| t == CATALOG) {
                    return Ok(None);
                }
                let mut tx = db.begin_with(IsolationMode::Si);
                let hi = vec![0xFFu8; 512];
                let rows = tx.scan_range(CATALOG, &[], &hi).unwrap_or_default();
                tx.rollback();
                rows
            }
        };
        for (k, v) in entries {
            let Ok(key_str) = std::str::from_utf8(&k) else {
                continue;
            };
            let matched = key_str
                .strip_prefix("table:")
                .or_else(|| key_str.strip_prefix("vtable:"))
                .is_some_and(|name| name.eq_ignore_ascii_case(table));
            if !matched {
                continue;
            }
            if let Ok(vals) = decode_row(&v) {
                if let Some(Value::Text(ddl)) = vals.get(1) {
                    return Ok(Some(ddl.clone()));
                }
            }
        }
        Ok(None)
    }

    /// Queries server-wide fleet telemetry when connected to `dinky serve`.
    pub fn server_status(&mut self) -> Result<Option<FleetServerStatus>, ShellError> {
        match self {
            Self::Remote { client, .. } => Ok(Some(client.server_status()?)),
            Self::Local { .. } => Ok(None),
        }
    }

    /// Executes one SQL statement against the active database.
    pub fn execute_sql(&mut self, sql: &str) -> Result<QueryOutcome, ShellError> {
        match self {
            Self::Remote { client, .. } => match client.execute_sql_raw(sql, &[])? {
                SqlResponse::Rows { columns, rows } => Ok(QueryOutcome::Rows { columns, rows }),
                SqlResponse::Affected {
                    affected_rows,
                    last_auto_id,
                } => Ok(QueryOutcome::Affected {
                    count: affected_rows,
                    last_auto_id,
                }),
            },
            Self::Local { db, .. } => {
                let engine = db.query_engine();
                match engine
                    .execute_sql(sql)
                    .map_err(|e| ShellError::Sql(e.to_string()))?
                {
                    ExecResult::Rows { columns, rows } => Ok(QueryOutcome::Rows { columns, rows }),
                    ExecResult::Affected { count, returning } => {
                        if let Some((columns, rows)) = returning {
                            Ok(QueryOutcome::Rows { columns, rows })
                        } else {
                            Ok(QueryOutcome::Affected {
                                count: count as u64,
                                last_auto_id: 0,
                            })
                        }
                    }
                    ExecResult::Explain(plan) => Ok(QueryOutcome::Message(plan)),
                    ExecResult::Ok(msg) => Ok(QueryOutcome::Message(msg)),
                }
            }
        }
    }
}

/// Resolves `host` and `port` into a concrete [`SocketAddr`] (IPv4 preferred when dual-stack).
pub fn resolve_tcp_addr(host: &str, port: u16) -> Result<SocketAddr, ShellError> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let mut addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| ShellError::InvalidTarget(format!("{host}:{port}"), e.to_string()))?
        .collect();
    if addrs.is_empty() {
        return Err(ShellError::InvalidTarget(
            format!("{host}:{port}"),
            "DNS returned no addresses".into(),
        ));
    }
    addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
    Ok(addrs[0])
}

/// Parses a `host[:port]` string using [`DEFAULT_DINKY_RPC_PORT`] (`3466`) when omitted.
pub fn parse_host_port(spec: &str, default_port: u16) -> (String, u16) {
    let trimmed = spec.trim();
    // IPv6 bracket form: `[::1]:3466`
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }
    // Single `:` means `host:port`; multiple `:` without brackets means bare IPv6 literal.
    if trimmed.matches(':').count() == 1 {
        if let Some((host, port_str)) = trimmed.rsplit_once(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                return (host.to_string(), port);
            }
        }
    }
    (trimmed.to_string(), default_port)
}

/// Default RPC port (`3466`) re-exported for CLI and UI callers.
pub const DEFAULT_RPC_PORT: u16 = DEFAULT_DINKY_RPC_PORT;

/// Returns the default local `.dinky` history file path under the user's data dir.
pub fn default_history_path() -> Option<PathBuf> {
    dinkydb_config::user_data_dir("dinky").map(|d| d.join("history.txt"))
}

/// Loads persisted command history safely (ignores missing or unreadable files).
pub fn load_history_file(path: &Path, max_entries: usize) -> Vec<String> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut lines: Vec<String> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    if lines.len() > max_entries {
        let drop_n = lines.len() - max_entries;
        lines.drain(..drop_n);
    }
    lines
}

/// Persists scrubbed command history atomically using `gtfo-sec` (secrets redacted, symlink-safe).
pub fn save_history_file(
    path: &Path,
    entries: &[String],
    max_entries: usize,
) -> Result<(), ShellError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let start = entries.len().saturating_sub(max_entries);
    let mut out = String::new();
    for line in &entries[start..] {
        let clean = dinkydb_sec::redact_secrets(line.trim());
        if !clean.is_empty() {
            out.push_str(&clean);
            out.push('\n');
        }
    }
    dinkydb_sec::atomic_write_file(path, out.as_bytes(), 0o600)?;
    Ok(())
}
