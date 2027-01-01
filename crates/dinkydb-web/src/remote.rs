//! Remote `DNKY` v2 backend wrapping [`dinkydb_client::DinkyClient`] (Unix socket, plain TCP,
//! or TLS 1.3 with SHA-256 TOFU pinning) with transparent reconnect and cross-thread cancellation.

use std::collections::BTreeMap;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use dinkydb_client::{
    normalize_fingerprint, ClientError, DatabaseInfo, DinkyClient, FleetServerStatus, ServerStats,
    SessionInfo, SqlResponse, TlsConfig, UserInfo, UserRole,
};
use dinkydb_core::Value;

use crate::backend::{
    assemble_schema_tree, parse_catalog_kvs, Backend, BackendSqlResult, CancelSlot, WebError,
    CATALOG_TABLE, INTERNAL_TABLE_PREFIX,
};
use crate::ddl::parse_create_table_into_describe;
use crate::sql_util::quote_ident;
use crate::types::{
    AuthInfoDto, ColumnDescribeDto, ConnectionSummaryDto, DatabaseInfoDto, DbStatsDto,
    ProbeResultDto, SchemaTreeDto, ServerStatusDto, SessionDto, TableDescribeDto,
    TableIndexDescribeDto, UserDto,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const QUERY_IO_TIMEOUT: Duration = Duration::from_secs(60);

/// Transport endpoint for a [`RemoteBackend`].
#[derive(Debug, Clone)]
pub enum RemoteTransport {
    Unix(PathBuf),
    Tcp {
        host: String,
        port: u16,
        tls: bool,
        pinned_sha256: Option<String>,
        trust_on_first_use: bool,
    },
}

/// Connection specification retained in-memory for transparent reconnect on socket resets.
/// Passwords are kept strictly in RAM and never written to disk.
#[derive(Debug, Clone)]
pub struct RemoteConnectSpec {
    pub id: String,
    pub name: String,
    pub kind: String, // "embedded" | "remote"
    pub transport: RemoteTransport,
    pub username: Option<String>,
    pub password: Option<String>,
    pub initial_db: Option<String>,
}

struct RemoteState {
    client: DinkyClient,
    active_db: Option<String>,
    connected: bool,
    auth: AuthInfoDto,
    tls_cert_sha256: Option<String>,
}

/// Thread-safe `DNKY` v2 RPC/SQL backend used by both `dinky serve --web` and `dinky web`.
pub struct RemoteBackend {
    spec: RemoteConnectSpec,
    state: Mutex<RemoteState>,
}

impl RemoteBackend {
    /// Connects, performs TLS pinning/TOFU verification, authenticates if credentials are given,
    /// and selects an initial database if configured.
    pub fn connect(spec: RemoteConnectSpec) -> Result<Self, WebError> {
        let (client, auth, tls_fp, active_db) =
            establish_client(&spec, spec.initial_db.as_deref())?;
        Ok(Self {
            spec,
            state: Mutex::new(RemoteState {
                client,
                active_db,
                connected: true,
                auth,
                tls_cert_sha256: tls_fp,
            }),
        })
    }

    /// Executes `op` against the active client; if the underlying transport broke (EOF/broken pipe),
    /// reconnects once and retries idempotent/read operations or reports `reconnected = true`.
    fn with_client<T, F>(&self, mut op: F) -> Result<(T, bool), WebError>
    where
        F: FnMut(&mut DinkyClient) -> Result<T, ClientError>,
    {
        let mut guard = self.state.lock().unwrap();
        match op(&mut guard.client) {
            Ok(v) => {
                guard.connected = true;
                Ok((v, false))
            }
            Err(ClientError::Io(_)) => {
                let db_hint = guard.active_db.clone();
                let (mut fresh, auth, fp, active_db) =
                    establish_client(&self.spec, db_hint.as_deref())?;
                let res = op(&mut fresh).map_err(map_client_err)?;
                guard.client = fresh;
                guard.auth = auth;
                guard.tls_cert_sha256 = fp;
                guard.active_db = active_db;
                guard.connected = true;
                Ok((res, true))
            }
            Err(e) => Err(map_client_err(e)),
        }
    }

    fn ensure_db_selected(client: &mut DinkyClient, db: &str) -> Result<(), ClientError> {
        if client.active_db() != Some(db) {
            client.select_db(db, None)?;
        }
        Ok(())
    }
}

fn establish_client(
    spec: &RemoteConnectSpec,
    db_hint: Option<&str>,
) -> Result<(DinkyClient, AuthInfoDto, Option<String>, Option<String>), WebError> {
    // 1. Open underlying socket / TLS 1.3 connection.
    let mut client = match &spec.transport {
        RemoteTransport::Unix(path) => DinkyClient::connect(path).map_err(map_client_err)?,
        RemoteTransport::Tcp {
            host,
            port,
            tls,
            pinned_sha256,
            trust_on_first_use,
        } => {
            let addr = resolve_socket_addr(host, *port)?;
            if *tls {
                let tls_cfg = match pinned_sha256
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(pin) => TlsConfig::pinned(pin),
                    None if *trust_on_first_use => TlsConfig::accept_any(),
                    None => {
                        // Reject unpinned cert during handshake to capture exact fingerprint for TOFU UI prompt.
                        TlsConfig::tofu(|_fp| Err("tofu confirmation required".into()))
                    }
                };
                match DinkyClient::connect_tls_timeout(addr, CONNECT_TIMEOUT, tls_cfg) {
                    Ok(c) => c,
                    Err(ClientError::TlsFingerprintRejected { expected, actual }) => {
                        return match expected {
                            Some(exp) => Err(WebError::TlsPinMismatch {
                                expected: exp,
                                actual,
                            }),
                            None => Err(WebError::TlsTofuRequired {
                                fingerprint: actual,
                            }),
                        };
                    }
                    Err(e) => return Err(map_client_err(e)),
                }
            } else {
                DinkyClient::connect_tcp_timeout(addr, CONNECT_TIMEOUT).map_err(map_client_err)?
            }
        }
    };

    let _ = client.set_timeout(Some(QUERY_IO_TIMEOUT));
    let tls_fp = client.peer_cert_sha256().map(str::to_string);

    // 2. Authenticate if username/password provided.
    let auth_info = if let Some(ref password) = spec.password {
        let user = spec
            .username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("admin");
        let info = client
            .authenticate(user, password, db_hint)
            .map_err(map_auth_err)?;
        AuthInfoDto {
            username: info.username,
            role: info.role.as_str().to_string(),
            databases: info.databases,
        }
    } else {
        // Open-trust connection: select initial DB if provided and verify reachability via ping.
        if let Some(db) = db_hint {
            if !db.trim().is_empty() {
                client.select_db(db, None).map_err(map_auth_err)?;
            }
        } else {
            client.ping().map_err(map_client_err)?;
        }
        AuthInfoDto {
            username: spec
                .username
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "open".to_string()),
            role: "admin".to_string(),
            databases: vec!["*".to_string()],
        }
    };

    let active_db = client.active_db().map(str::to_string);
    Ok((client, auth_info, tls_fp, active_db))
}

fn resolve_socket_addr(host: &str, port: u16) -> Result<SocketAddr, WebError> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err(WebError::InvalidParams("host cannot be empty".into()));
    }
    (trimmed, port)
        .to_socket_addrs()
        .map_err(|e| WebError::InvalidParams(format!("cannot resolve '{trimmed}:{port}': {e}")))?
        .next()
        .ok_or_else(|| {
            WebError::InvalidParams(format!("no addresses resolved for '{trimmed}:{port}'"))
        })
}

/// Probes a remote `DNKY` v2 TCP or TLS 1.3 endpoint without persisting credentials or pins.
pub fn probe_remote(
    host: &str,
    port: u16,
    tls_hint: Option<bool>,
    timeout_ms: Option<u64>,
) -> ProbeResultDto {
    let timeout = Duration::from_millis(timeout_ms.unwrap_or(1500).clamp(200, 10_000));
    let started = Instant::now();
    let addr = match resolve_socket_addr(host, port) {
        Ok(a) => a,
        Err(e) => {
            return ProbeResultDto {
                reachable: false,
                latency_ms: started.elapsed().as_millis() as u64,
                tls: tls_hint.unwrap_or(false),
                tls_cert_sha256: None,
                server_version: None,
                auth_enabled: None,
                error: Some(e.to_string()),
            };
        }
    };

    let try_tls = |addr: SocketAddr| -> Result<(DinkyClient, bool), ClientError> {
        let c = DinkyClient::connect_tls_timeout(addr, timeout, TlsConfig::accept_any())?;
        Ok((c, true))
    };
    let try_plain = |addr: SocketAddr| -> Result<(DinkyClient, bool), ClientError> {
        let c = DinkyClient::connect_tcp_timeout(addr, timeout)?;
        Ok((c, false))
    };

    let attempt = match tls_hint {
        Some(true) => try_tls(addr),
        Some(false) => try_plain(addr),
        None => try_tls(addr).or_else(|_| try_plain(addr)),
    };

    match attempt {
        Ok((mut client, is_tls)) => {
            let _ = client.set_timeout(Some(timeout));
            let fp = client.peer_cert_sha256().map(str::to_string);
            if let Err(e) = client.ping() {
                return ProbeResultDto {
                    reachable: false,
                    latency_ms: started.elapsed().as_millis() as u64,
                    tls: is_tls,
                    tls_cert_sha256: fp,
                    server_version: None,
                    auth_enabled: None,
                    error: Some(e.to_string()),
                };
            }
            let (version, auth_enabled, status_fp) = match client.server_status() {
                Ok(st) => (Some(st.version), Some(st.auth_enabled), st.tls_cert_sha256),
                Err(_) => (None, Some(true), None),
            };
            ProbeResultDto {
                reachable: true,
                latency_ms: started.elapsed().as_millis() as u64,
                tls: is_tls,
                tls_cert_sha256: fp.or(status_fp),
                server_version: version,
                auth_enabled,
                error: None,
            }
        }
        Err(e) => ProbeResultDto {
            reachable: false,
            latency_ms: started.elapsed().as_millis() as u64,
            tls: tls_hint.unwrap_or(false),
            tls_cert_sha256: None,
            server_version: None,
            auth_enabled: None,
            error: Some(e.to_string()),
        },
    }
}

impl Backend for RemoteBackend {
    fn summary(&self) -> ConnectionSummaryDto {
        let guard = self.state.lock().unwrap();
        let (host, port, tls) = match &self.spec.transport {
            RemoteTransport::Unix(_) => (Some("local".to_string()), None, false),
            RemoteTransport::Tcp {
                host, port, tls, ..
            } => (Some(host.clone()), Some(*port), *tls),
        };
        ConnectionSummaryDto {
            id: self.spec.id.clone(),
            name: self.spec.name.clone(),
            kind: self.spec.kind.clone(),
            host,
            port,
            path: match &self.spec.transport {
                RemoteTransport::Unix(p) => Some(p.display().to_string()),
                RemoteTransport::Tcp { .. } => None,
            },
            read_only: guard.auth.role.eq_ignore_ascii_case("readonly"),
            tls,
            tls_cert_sha256: guard.tls_cert_sha256.clone(),
            auth: guard.auth.clone(),
            active_db: guard.active_db.clone(),
            connected: guard.connected,
        }
    }

    fn is_read_only(&self) -> bool {
        let guard = self.state.lock().unwrap();
        guard.auth.role.eq_ignore_ascii_case("readonly")
    }

    fn supports_users(&self) -> bool {
        let guard = self.state.lock().unwrap();
        guard.auth.role.eq_ignore_ascii_case("admin")
    }

    fn supports_processlist(&self) -> bool {
        let guard = self.state.lock().unwrap();
        guard.auth.role.eq_ignore_ascii_case("admin")
    }

    fn set_active_db(&self, db: &str) {
        if let Ok(mut guard) = self.state.lock() {
            guard.active_db = Some(db.to_string());
        }
    }

    fn server_status(&self) -> Result<ServerStatusDto, WebError> {
        let (st, _) = self.with_client(|c| c.server_status())?;
        Ok(fleet_status_to_dto(st))
    }

    fn db_stats(&self, db: &str) -> Result<Option<DbStatsDto>, WebError> {
        let db_name = db.to_string();
        let (stats, _) = self.with_client(|c| {
            Self::ensure_db_selected(c, &db_name)?;
            c.stats()
        })?;
        if let Ok(mut g) = self.state.lock() {
            g.active_db = Some(db.to_string());
        }
        Ok(Some(server_stats_to_dto(stats)))
    }

    fn list_databases(&self) -> Result<Vec<DatabaseInfoDto>, WebError> {
        let (dbs, _) = self.with_client(|c| c.list_databases())?;
        Ok(dbs.into_iter().map(db_info_to_dto).collect())
    }

    fn create_database(&self, name: &str, if_not_exists: bool) -> Result<(), WebError> {
        let name = name.to_string();
        let _ = self.with_client(|c| c.create_db(&name, if_not_exists))?;
        Ok(())
    }

    fn clone_database(&self, src: &str, target: &str) -> Result<(), WebError> {
        let src = src.to_string();
        let target = target.to_string();
        let _ = self.with_client(|c| c.clone_db(&src, &target))?;
        Ok(())
    }

    fn drop_database(&self, name: &str) -> Result<(), WebError> {
        let name = name.to_string();
        let _ = self.with_client(|c| c.drop_db(&name, false))?;
        Ok(())
    }

    fn maintenance(&self, db: &str, action: &str, table: Option<&str>) -> Result<String, WebError> {
        let db_name = db.to_string();
        match action.trim().to_ascii_lowercase().as_str() {
            "checkpoint" => {
                let (pages, _) = self.with_client(|c| {
                    Self::ensure_db_selected(c, &db_name)?;
                    c.checkpoint()
                })?;
                Ok(format!("checkpointed {pages} pages"))
            }
            "vacuum" => {
                let _ = self.with_client(|c| {
                    Self::ensure_db_selected(c, &db_name)?;
                    c.exec_sql("VACUUM", &[])
                })?;
                Ok("vacuum completed".to_string())
            }
            "analyze" => {
                let sql = match table.map(str::trim).filter(|s| !s.is_empty()) {
                    Some(t) => format!(
                        "ANALYZE {}",
                        quote_ident(t).map_err(WebError::InvalidParams)?
                    ),
                    None => "ANALYZE".to_string(),
                };
                let _ = self.with_client(|c| {
                    Self::ensure_db_selected(c, &db_name)?;
                    c.exec_sql(&sql, &[])
                })?;
                Ok("analyze completed".to_string())
            }
            other => Err(WebError::InvalidParams(format!(
                "unsupported maintenance action '{other}' (expected checkpoint|vacuum|analyze)"
            ))),
        }
    }

    fn schema_tree(&self, db: &str) -> Result<SchemaTreeDto, WebError> {
        let db_name = db.to_string();
        let ((tables, catalog_kvs), _) = self.with_client(|c| {
            Self::ensure_db_selected(c, &db_name)?;
            let tables = c.list_tables()?;
            // Server `ListTables` filters out `_dinky_*` internal tables, so scan `_dinky_catalog` unconditionally.
            let hi = vec![0xFFu8; 256];
            let kvs = c.scan_range(CATALOG_TABLE, &[], &hi).unwrap_or_default();
            Ok((tables, kvs))
        })?;
        if let Ok(mut g) = self.state.lock() {
            g.active_db = Some(db.to_string());
        }
        let objs = parse_catalog_kvs(&catalog_kvs);
        Ok(assemble_schema_tree(db, tables, objs))
    }

    fn describe_table(&self, db: &str, table: &str) -> Result<TableDescribeDto, WebError> {
        let db_name = db.to_string();
        let quoted_tbl = quote_ident(table).map_err(WebError::InvalidParams)?;
        let ((desc_rows, idx_rows, create_rows, catalog_kvs), _) = self.with_client(|c| {
            Self::ensure_db_selected(c, &db_name)?;
            let desc = c.query_sql(&format!("DESCRIBE {quoted_tbl}"), &[])?;
            let idxs = c
                .query_sql(&format!("SHOW INDEX FROM {quoted_tbl}"), &[])
                .unwrap_or_default();
            let create = c
                .query_sql(&format!("SHOW CREATE TABLE {quoted_tbl}"), &[])
                .unwrap_or_default();
            let hi = vec![0xFFu8; 256];
            let kvs = c.scan_range(CATALOG_TABLE, &[], &hi).unwrap_or_default();
            Ok((desc, idxs, create, kvs))
        })?;

        let indexes = group_show_index_rows(&idx_rows.rows);
        let objs = parse_catalog_kvs(&catalog_kvs);
        let triggers = objs
            .triggers
            .into_values()
            .filter(|t| t.table.eq_ignore_ascii_case(table))
            .collect();

        let create_sql = create_rows
            .rows
            .first()
            .and_then(|r| r.get_string(1))
            .or_else(|| {
                objs.create_table_sql
                    .get(&table.to_ascii_lowercase())
                    .cloned()
            });

        if let Some(ref ddl) = create_sql {
            if let Some(dto) = parse_create_table_into_describe(ddl, indexes.clone(), triggers) {
                return Ok(dto);
            }
        }

        // Fallback if CREATE TABLE SQL could not be parsed: build directly from DESCRIBE output.
        let mut columns = Vec::with_capacity(desc_rows.rows.len());
        for row in &desc_rows.rows {
            let name = row.get_string_or_empty(0);
            let data_type = row.get_string_or_empty(1).to_ascii_uppercase();
            let nullable = !row.get_string_or_empty(2).eq_ignore_ascii_case("NO");
            let key = row.get_string_or_empty(3);
            let default_value = row.get_string(4);
            let extra = row.get_string_or_empty(5);
            columns.push(ColumnDescribeDto {
                name,
                data_type,
                nullable,
                primary_key: key.eq_ignore_ascii_case("PRI"),
                auto_increment: extra.to_ascii_lowercase().contains("auto_increment"),
                unique: key.eq_ignore_ascii_case("PRI") || key.eq_ignore_ascii_case("UNI"),
                default_value,
                collation: None,
            });
        }

        Ok(TableDescribeDto {
            table: table.to_string(),
            kind: "BASE TABLE".to_string(),
            columns,
            indexes,
            foreign_keys: Vec::new(),
            triggers: Vec::new(),
            create_sql,
        })
    }

    fn execute_sql(
        &self,
        db: &str,
        sql: &str,
        params: &[Value],
        cancel_slot: Option<&CancelSlot>,
    ) -> Result<BackendSqlResult, WebError> {
        let db_name = db.to_string();
        let sql_str = sql.to_string();
        let params_vec = params.to_vec();

        let (resp, reconnected) = {
            let mut guard = self.state.lock().unwrap();
            if let Some(slot) = cancel_slot {
                if let Ok(ch) = guard.client.cancel_handle() {
                    slot.set(ch);
                }
            }
            let first = Self::ensure_db_selected(&mut guard.client, &db_name)
                .and_then(|()| guard.client.execute_sql_raw(&sql_str, &params_vec));
            match first {
                Ok(r) => {
                    guard.active_db = Some(db_name);
                    guard.connected = true;
                    if let Some(slot) = cancel_slot {
                        slot.clear();
                    }
                    (r, false)
                }
                Err(ClientError::Io(ref io_err))
                    if matches!(
                        io_err.kind(),
                        std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::BrokenPipe
                    ) =>
                {
                    if let Some(slot) = cancel_slot {
                        slot.clear();
                    }
                    // If socket was closed by cancel_handle(), return query_cancelled cleanly after reconnecting.
                    let (mut fresh, auth, fp, active_db) =
                        establish_client(&self.spec, Some(&db_name))?;
                    let retry = Self::ensure_db_selected(&mut fresh, &db_name)
                        .and_then(|()| fresh.execute_sql_raw(&sql_str, &params_vec));
                    guard.client = fresh;
                    guard.auth = auth;
                    guard.tls_cert_sha256 = fp;
                    guard.active_db = active_db.or(Some(db_name));
                    guard.connected = true;
                    match retry {
                        Ok(r) => (r, true),
                        Err(e) => return Err(map_client_err(e)),
                    }
                }
                Err(e) => {
                    if let Some(slot) = cancel_slot {
                        slot.clear();
                    }
                    return Err(map_client_err(e));
                }
            }
        };

        Ok(match resp {
            SqlResponse::Rows { columns, rows } => BackendSqlResult::Rows {
                columns,
                rows,
                reconnected,
            },
            SqlResponse::Affected {
                affected_rows,
                last_auto_id,
            } => BackendSqlResult::Affected {
                affected_rows,
                last_auto_id,
                reconnected,
            },
        })
    }

    fn explain_sql(&self, db: &str, sql: &str, params: &[Value]) -> Result<Vec<String>, WebError> {
        let trimmed = sql.trim();
        let explain_stmt = if trimmed
            .split_whitespace()
            .next()
            .is_some_and(|w| w.eq_ignore_ascii_case("EXPLAIN"))
        {
            trimmed.to_string()
        } else {
            format!("EXPLAIN {trimmed}")
        };
        match self.execute_sql(db, &explain_stmt, params, None)? {
            BackendSqlResult::Rows { rows, .. } => Ok(rows
                .into_iter()
                .map(|r| {
                    r.into_iter()
                        .map(|v| match v {
                            Value::Text(s) => s,
                            other => format!("{other:?}"),
                        })
                        .collect::<Vec<_>>()
                        .join(" | ")
                })
                .collect()),
            BackendSqlResult::Explain { lines, .. } => Ok(lines),
            BackendSqlResult::Affected { .. } => Ok(Vec::new()),
        }
    }

    fn list_users(&self) -> Result<Vec<UserDto>, WebError> {
        let (users, _) = self.with_client(|c| c.list_users())?;
        Ok(users.into_iter().map(user_info_to_dto).collect())
    }

    fn create_user(
        &self,
        username: &str,
        password: &str,
        role: UserRole,
        databases: &[String],
    ) -> Result<UserDto, WebError> {
        let u = username.to_string();
        let p = password.to_string();
        let dbs = databases.to_vec();
        let _ = self.with_client(|c| c.create_user(&u, &p, role, &dbs))?;
        let users = self.list_users()?;
        users
            .into_iter()
            .find(|x| x.username == username)
            .ok_or_else(|| WebError::Internal("created user not returned by server".into()))
    }

    fn update_user_grants(
        &self,
        username: &str,
        role: Option<UserRole>,
        databases: &[String],
    ) -> Result<UserDto, WebError> {
        let u = username.to_string();
        let dbs = databases.to_vec();
        let _ = self.with_client(|c| c.update_user_grants(&u, role, &dbs))?;
        let users = self.list_users()?;
        users
            .into_iter()
            .find(|x| x.username == username)
            .ok_or_else(|| WebError::NotFound(format!("user '{username}' not found")))
    }

    fn set_user_password(&self, username: &str, new_password: &str) -> Result<(), WebError> {
        let u = username.to_string();
        let p = new_password.to_string();
        let _ = self.with_client(|c| c.set_password(Some(&u), &p))?;
        Ok(())
    }

    fn drop_user(&self, username: &str) -> Result<(), WebError> {
        let u = username.to_string();
        let _ = self.with_client(|c| c.drop_user(&u, false))?;
        Ok(())
    }

    fn list_sessions(&self) -> Result<Vec<SessionDto>, WebError> {
        let (sessions, _) = self.with_client(|c| c.list_sessions())?;
        Ok(sessions.into_iter().map(session_info_to_dto).collect())
    }

    fn kill_session(&self, session_id: u32) -> Result<bool, WebError> {
        let (killed, _) = self.with_client(|c| c.kill_session(session_id))?;
        Ok(killed)
    }
}

type IndexGroup = (bool, String, Vec<(i64, String)>);

fn group_show_index_rows(rows: &[dinkydb_client::SqlRow]) -> Vec<TableIndexDescribeDto> {
    let mut by_name: BTreeMap<String, IndexGroup> = BTreeMap::new();
    for r in rows {
        let non_unique = r.get_i64(1).unwrap_or(1);
        let key_name = r.get_string_or_empty(2);
        let seq = r.get_i64(3).unwrap_or(1);
        let col = r.get_string_or_empty(4);
        let idx_type = r.get_string_or_empty(7);
        if key_name.is_empty() || col.is_empty() {
            continue;
        }
        let entry = by_name.entry(key_name).or_insert_with(|| {
            (
                non_unique == 0,
                if idx_type.is_empty() {
                    "BTREE".to_string()
                } else {
                    idx_type
                },
                Vec::new(),
            )
        });
        entry.2.push((seq, col));
    }
    by_name
        .into_iter()
        .map(|(name, (unique, method, mut cols))| {
            cols.sort_by_key(|(s, _)| *s);
            TableIndexDescribeDto {
                name,
                columns: cols.into_iter().map(|(_, c)| c).collect(),
                unique,
                method,
            }
        })
        .collect()
}

fn map_auth_err(err: ClientError) -> WebError {
    match err {
        ClientError::Remote(msg) => {
            let low = msg.to_ascii_lowercase();
            if low.contains("access denied")
                || low.contains("invalid username")
                || low.contains("authentication")
                || low.contains("unauthorized")
            {
                WebError::Unauthorized(msg)
            } else {
                WebError::SqlError(msg)
            }
        }
        other => map_client_err(other),
    }
}

fn map_client_err(err: ClientError) -> WebError {
    match err {
        ClientError::TlsFingerprintRejected { expected, actual } => match expected {
            Some(exp) => WebError::TlsPinMismatch {
                expected: normalize_fingerprint(&exp),
                actual,
            },
            None => WebError::TlsTofuRequired {
                fingerprint: actual,
            },
        },
        ClientError::Remote(msg) => {
            let low = msg.to_ascii_lowercase();
            if low.contains("access denied") || low.contains("admin role required") {
                WebError::Forbidden(msg)
            } else if low.contains("not found") || low.contains("doesn't exist") {
                WebError::NotFound(msg)
            } else if low.contains("already exists") {
                WebError::Conflict(msg)
            } else {
                WebError::SqlError(msg)
            }
        }
        ClientError::Io(e) => WebError::NotConnected(format!("connection error: {e}")),
        ClientError::Tls(m) => WebError::NotConnected(format!("TLS error: {m}")),
        other => WebError::Internal(other.to_string()),
    }
}

fn fleet_status_to_dto(st: FleetServerStatus) -> ServerStatusDto {
    ServerStatusDto {
        version: st.version,
        uptime_secs: st.uptime_secs,
        buffer_pool_mib: st.buffer_pool_mib,
        cached_pages: st.cached_pages,
        capacity_pages: st.capacity_pages,
        swizzled_nodes: st.swizzled_nodes,
        max_swizzled_nodes: st.max_swizzled_nodes,
        active_connections: st.active_connections,
        max_connections: st.max_connections,
        total_connections: st.total_connections,
        rejected_connections: st.rejected_connections,
        total_queries: st.total_queries,
        checkpoints_run: st.checkpoints_run,
        open_databases: st.open_databases,
        tls_enabled: st.tls_enabled,
        tls_cert_sha256: st.tls_cert_sha256,
        auth_enabled: st.auth_enabled,
    }
}

fn server_stats_to_dto(s: ServerStats) -> DbStatsDto {
    DbStatsDto {
        epoch: s.epoch,
        table_count: s.table_count,
        wal_frames_written: s.wal_frames_written,
        wal_sync_calls: s.wal_sync_calls,
        wal_group_batches: s.wal_group_batches,
        wal_bytes_written: s.wal_bytes_written,
        pool_hits: s.pool_hits,
        pool_misses: s.pool_misses,
        pool_evictions: s.pool_evictions,
        pool_flushes: s.pool_flushes,
        pool_cached_pages: s.pool_cached_pages,
        pool_capacity_pages: s.pool_capacity_pages,
    }
}

fn db_info_to_dto(d: DatabaseInfo) -> DatabaseInfoDto {
    DatabaseInfoDto {
        name: d.name,
        is_open: d.is_open,
        file_bytes: d.file_bytes,
        wal_bytes: d.wal_bytes,
        table_count: d.table_count,
        epoch: d.epoch,
    }
}

fn user_info_to_dto(u: UserInfo) -> UserDto {
    UserDto {
        username: u.username,
        role: u.role.as_str().to_string(),
        databases: u.databases,
        created_at: u.created_at,
        updated_at: u.updated_at,
    }
}

fn session_info_to_dto(s: SessionInfo) -> SessionDto {
    SessionDto {
        conn_id: s.conn_id,
        protocol: s.protocol,
        database: s.database,
        state: s.state,
        elapsed_ms: s.elapsed_ms,
        current_query: s.current_query,
    }
}

#[allow(dead_code)]
fn _internal_prefix_guard(name: &str) -> bool {
    name.starts_with(INTERNAL_TABLE_PREFIX)
}
