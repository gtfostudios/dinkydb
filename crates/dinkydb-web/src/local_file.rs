//! Direct local `.dinky` file backend for `dinky web` hub mode.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use dinkydb::{Database, DinkyConfig, ExecResult, NamedProfile, QueryEngine, Value};
use dinkydb_client::UserRole;

use crate::backend::{
    assemble_schema_tree, parse_catalog_kvs, Backend, BackendSqlResult, CancelSlot, WebError,
    CATALOG_TABLE, INTERNAL_TABLE_PREFIX,
};
use crate::ddl::parse_create_table_into_describe;
use crate::sql_util::quote_ident;
use crate::types::{
    AuthInfoDto, ColumnDescribeDto, ConnectionSummaryDto, DatabaseInfoDto, DbStatsDto,
    SchemaTreeDto, ServerStatusDto, SessionDto, TableDescribeDto, TableIndexDescribeDto, UserDto,
};

pub const LOCAL_FILE_DB_NAME: &str = "main";

/// Direct embedded `dinkydb::Database` backend opened from a local filesystem path.
pub struct LocalFileBackend {
    id: String,
    name: String,
    path: PathBuf,
    read_only: bool,
    db: Arc<Database>,
    engine: Mutex<QueryEngine>,
    opened_at: Instant,
    total_queries: AtomicU64,
    checkpoints_run: AtomicU64,
}

impl LocalFileBackend {
    pub fn open(
        id: String,
        name: Option<String>,
        path: PathBuf,
        read_only: bool,
    ) -> Result<Self, WebError> {
        if !path.is_file() {
            return Err(WebError::NotFound(format!(
                "local database file '{}' not found",
                path.display()
            )));
        }
        let cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
        let db = if read_only {
            Database::open_read_only(&path, cfg)
        } else {
            Database::open(&path, cfg)
        }
        .map_err(|e| WebError::Internal(format!("failed opening '{}': {e}", path.display())))?;

        let display_name = name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                path.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("local.dinky")
                    .to_string()
            });

        let engine = db.query_engine();
        Ok(Self {
            id,
            name: display_name,
            path,
            read_only,
            db: Arc::new(db),
            engine: Mutex::new(engine),
            opened_at: Instant::now(),
            total_queries: AtomicU64::new(0),
            checkpoints_run: AtomicU64::new(0),
        })
    }

    fn read_catalog_kvs(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        if !self.db.table_names().iter().any(|t| t == CATALOG_TABLE) {
            return Vec::new();
        }
        let hi = vec![0xFFu8; 256];
        self.db
            .run_tx(4, |tx| tx.scan_range(CATALOG_TABLE, &[], &hi))
            .unwrap_or_default()
    }
}

impl Backend for LocalFileBackend {
    fn summary(&self) -> ConnectionSummaryDto {
        ConnectionSummaryDto {
            id: self.id.clone(),
            name: self.name.clone(),
            kind: "local_file".to_string(),
            host: None,
            port: None,
            path: Some(self.path.display().to_string()),
            read_only: self.read_only,
            tls: false,
            tls_cert_sha256: None,
            auth: AuthInfoDto {
                username: "local".to_string(),
                role: if self.read_only {
                    "readonly".to_string()
                } else {
                    "admin".to_string()
                },
                databases: vec![LOCAL_FILE_DB_NAME.to_string()],
            },
            active_db: Some(LOCAL_FILE_DB_NAME.to_string()),
            connected: true,
        }
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn supports_users(&self) -> bool {
        false
    }

    fn supports_processlist(&self) -> bool {
        false
    }

    fn set_active_db(&self, _db: &str) {}

    fn server_status(&self) -> Result<ServerStatusDto, WebError> {
        let pool = self.db.buffer_pool_stats();
        Ok(ServerStatusDto {
            version: env!("CARGO_PKG_VERSION").to_string(),
            uptime_secs: self.opened_at.elapsed().as_secs(),
            buffer_pool_mib: self.db.config().buffer_pool_mib as u64,
            cached_pages: pool.cached_pages as u64,
            capacity_pages: pool.capacity_pages as u64,
            swizzled_nodes: 0,
            max_swizzled_nodes: 0,
            active_connections: 1,
            max_connections: 1,
            total_connections: 1,
            rejected_connections: 0,
            total_queries: self.total_queries.load(Ordering::Relaxed),
            checkpoints_run: self.checkpoints_run.load(Ordering::Relaxed),
            open_databases: 1,
            tls_enabled: false,
            tls_cert_sha256: None,
            auth_enabled: false,
        })
    }

    fn db_stats(&self, _db: &str) -> Result<Option<DbStatsDto>, WebError> {
        let sb = self.db.superblock();
        let wal = self.db.wal_stats();
        let pool = self.db.buffer_pool_stats();
        let tables = self
            .db
            .table_names()
            .into_iter()
            .filter(|t| !t.starts_with(INTERNAL_TABLE_PREFIX))
            .count() as u64;
        Ok(Some(DbStatsDto {
            epoch: sb.epoch,
            table_count: tables,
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

    fn list_databases(&self) -> Result<Vec<DatabaseInfoDto>, WebError> {
        let sb = self.db.superblock();
        let file_bytes = fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        let mut wal_os = self.path.as_os_str().to_os_string();
        wal_os.push(".wal");
        let wal_bytes = fs::metadata(PathBuf::from(wal_os))
            .map(|m| m.len())
            .unwrap_or(0);
        let table_count = self
            .db
            .table_names()
            .into_iter()
            .filter(|t| !t.starts_with(INTERNAL_TABLE_PREFIX))
            .count() as u64;
        Ok(vec![DatabaseInfoDto {
            name: LOCAL_FILE_DB_NAME.to_string(),
            is_open: true,
            file_bytes,
            wal_bytes,
            table_count,
            epoch: sb.epoch,
        }])
    }

    fn create_database(&self, _name: &str, _if_not_exists: bool) -> Result<(), WebError> {
        Err(WebError::Forbidden(
            "cannot create additional databases on a single local .dinky file".into(),
        ))
    }

    fn clone_database(&self, _src: &str, _target: &str) -> Result<(), WebError> {
        Err(WebError::Forbidden(
            "cannot clone databases on a single local .dinky file".into(),
        ))
    }

    fn drop_database(&self, _name: &str) -> Result<(), WebError> {
        Err(WebError::Forbidden(
            "cannot drop a local .dinky file from the web bridge".into(),
        ))
    }

    fn maintenance(
        &self,
        _db: &str,
        action: &str,
        table: Option<&str>,
    ) -> Result<String, WebError> {
        if self.read_only {
            return Err(WebError::Forbidden("local file is opened read-only".into()));
        }
        match action.trim().to_ascii_lowercase().as_str() {
            "checkpoint" => {
                let pages = self
                    .db
                    .checkpoint()
                    .map_err(|e| WebError::Internal(e.to_string()))?;
                self.checkpoints_run.fetch_add(1, Ordering::Relaxed);
                Ok(format!("checkpointed {pages} pages"))
            }
            "vacuum" => {
                let (before, after) = self
                    .db
                    .vacuum()
                    .map_err(|e| WebError::Internal(e.to_string()))?;
                Ok(format!("vacuumed {before} B -> {after} B"))
            }
            "analyze" => {
                let sql = match table.map(str::trim).filter(|s| !s.is_empty()) {
                    Some(t) => format!(
                        "ANALYZE {}",
                        quote_ident(t).map_err(WebError::InvalidParams)?
                    ),
                    None => "ANALYZE".to_string(),
                };
                let eng = self.engine.lock().unwrap();
                eng.execute_sql(&sql)
                    .map_err(|e| WebError::SqlError(e.to_string()))?;
                Ok("analyze completed".to_string())
            }
            other => Err(WebError::InvalidParams(format!(
                "unsupported maintenance action '{other}'"
            ))),
        }
    }

    fn schema_tree(&self, db: &str) -> Result<SchemaTreeDto, WebError> {
        let tables = self.db.table_names();
        let kvs = self.read_catalog_kvs();
        let objs = parse_catalog_kvs(&kvs);
        Ok(assemble_schema_tree(db, tables, objs))
    }

    fn describe_table(&self, _db: &str, table: &str) -> Result<TableDescribeDto, WebError> {
        let catalog = self.db.catalog_snapshot();
        let Some(schema) = catalog.get_table(table) else {
            return Err(WebError::NotFound(format!("table '{table}' not found")));
        };
        let kvs = self.read_catalog_kvs();
        let objs = parse_catalog_kvs(&kvs);
        let mut indexes: Vec<TableIndexDescribeDto> = objs
            .indexes
            .into_values()
            .filter(|i| i.table.eq_ignore_ascii_case(&schema.name))
            .map(|i| TableIndexDescribeDto {
                name: i.name,
                columns: i.columns,
                unique: i.unique,
                method: i.method,
            })
            .collect();
        // Prepend PRIMARY index summary when PK columns exist.
        let pk_cols: Vec<String> = schema
            .columns
            .iter()
            .filter(|c| c.primary_key)
            .map(|c| c.name.clone())
            .collect();
        if !pk_cols.is_empty() {
            indexes.insert(
                0,
                TableIndexDescribeDto {
                    name: "PRIMARY".to_string(),
                    columns: pk_cols,
                    unique: true,
                    method: "BTREE".to_string(),
                },
            );
        }
        let triggers = objs
            .triggers
            .into_values()
            .filter(|t| t.table.eq_ignore_ascii_case(&schema.name))
            .collect();

        let create_sql = objs
            .create_table_sql
            .get(&schema.name.to_ascii_lowercase())
            .cloned();

        if let Some(ref ddl) = create_sql {
            if let Some(dto) = parse_create_table_into_describe(ddl, indexes.clone(), triggers) {
                return Ok(dto);
            }
        }

        let columns = schema
            .columns
            .iter()
            .map(|c| ColumnDescribeDto {
                name: c.name.clone(),
                data_type: c.data_type.canonical_name(),
                nullable: !(c.not_null || c.primary_key),
                primary_key: c.primary_key,
                auto_increment: c.auto_increment,
                unique: c.unique || c.primary_key,
                default_value: c.default_value.as_ref().map(|v| format!("{v:?}")),
                collation: c.collation.clone(),
            })
            .collect();

        Ok(TableDescribeDto {
            table: schema.name.clone(),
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
        _db: &str,
        sql: &str,
        params: &[Value],
        _cancel_slot: Option<&CancelSlot>,
    ) -> Result<BackendSqlResult, WebError> {
        self.total_queries.fetch_add(1, Ordering::Relaxed);
        let eng = self.engine.lock().unwrap();
        let res = eng
            .execute_sql_with_params(sql, params)
            .map_err(|e| WebError::SqlError(e.to_string()))?;
        let last_auto_id = eng.last_insert_id();
        Ok(match res {
            ExecResult::Rows { columns, rows } => BackendSqlResult::Rows {
                columns,
                rows,
                reconnected: false,
            },
            ExecResult::Affected {
                count,
                returning: Some((columns, rows)),
            } => {
                let _ = count;
                BackendSqlResult::Rows {
                    columns,
                    rows,
                    reconnected: false,
                }
            }
            ExecResult::Affected {
                count,
                returning: None,
            } => BackendSqlResult::Affected {
                affected_rows: count as u64,
                last_auto_id,
                reconnected: false,
            },
            ExecResult::Explain(plan) => BackendSqlResult::Explain {
                lines: plan.lines().map(str::to_string).collect(),
                reconnected: false,
            },
            ExecResult::Ok(_) => BackendSqlResult::Affected {
                affected_rows: 0,
                last_auto_id,
                reconnected: false,
            },
        })
    }

    fn explain_sql(&self, _db: &str, sql: &str, params: &[Value]) -> Result<Vec<String>, WebError> {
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
        match self.execute_sql(LOCAL_FILE_DB_NAME, &explain_stmt, params, None)? {
            BackendSqlResult::Explain { lines, .. } => Ok(lines),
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
            BackendSqlResult::Affected { .. } => Ok(Vec::new()),
        }
    }

    fn list_users(&self) -> Result<Vec<UserDto>, WebError> {
        Err(WebError::Forbidden(
            "user management is only available on server connections".into(),
        ))
    }

    fn create_user(
        &self,
        _username: &str,
        _password: &str,
        _role: UserRole,
        _databases: &[String],
    ) -> Result<UserDto, WebError> {
        Err(WebError::Forbidden(
            "user management is only available on server connections".into(),
        ))
    }

    fn update_user_grants(
        &self,
        _username: &str,
        _role: Option<UserRole>,
        _databases: &[String],
    ) -> Result<UserDto, WebError> {
        Err(WebError::Forbidden(
            "user management is only available on server connections".into(),
        ))
    }

    fn set_user_password(&self, _username: &str, _new_password: &str) -> Result<(), WebError> {
        Err(WebError::Forbidden(
            "user management is only available on server connections".into(),
        ))
    }

    fn drop_user(&self, _username: &str) -> Result<(), WebError> {
        Err(WebError::Forbidden(
            "user management is only available on server connections".into(),
        ))
    }

    fn list_sessions(&self) -> Result<Vec<SessionDto>, WebError> {
        Ok(Vec::new())
    }

    fn kill_session(&self, _session_id: u32) -> Result<bool, WebError> {
        Err(WebError::Forbidden(
            "session KILL is only available on server connections".into(),
        ))
    }
}
