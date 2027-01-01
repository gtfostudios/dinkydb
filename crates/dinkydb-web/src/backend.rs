//! Unified `Backend` trait, structured `WebError`, and shared `_dinky_catalog` DDL introspection.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use dinkydb_client::{DinkyCancelHandle, UserRole};
use dinkydb_core::{decode_row, Value};
use dinkydb_sql::{
    parse_sql, IndexMethod, SetExpr, Statement, TableFactor, TriggerEvent, TriggerTiming,
};
use serde_json::{json, Value as JsonValue};
use thiserror::Error;

use crate::types::{
    ConnectionSummaryDto, DatabaseInfoDto, DbStatsDto, IndexSummaryDto, LiveViewSummaryDto,
    SchemaTreeDto, ServerStatusDto, SessionDto, TableDescribeDto, TableSummaryDto,
    TriggerSummaryDto, UserDto, ViewSummaryDto,
};

pub const CATALOG_TABLE: &str = "_dinky_catalog";
pub const INTERNAL_TABLE_PREFIX: &str = "_dinky_";

/// Cross-thread cancellation slot registered before executing a potentially long query.
#[derive(Clone, Default)]
pub struct CancelSlot {
    inner: Arc<Mutex<Option<DinkyCancelHandle>>>,
}

impl CancelSlot {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&self, handle: DinkyCancelHandle) {
        if let Ok(mut g) = self.inner.lock() {
            *g = Some(handle);
        }
    }

    pub fn clear(&self) {
        if let Ok(mut g) = self.inner.lock() {
            *g = None;
        }
    }

    pub fn cancel(&self) -> bool {
        if let Ok(g) = self.inner.lock() {
            if let Some(ref h) = *g {
                h.cancel();
                return true;
            }
        }
        false
    }
}

/// Normalized SQL execution outcome returned by any [`Backend`].
#[derive(Debug, Clone)]
pub enum BackendSqlResult {
    Rows {
        columns: Vec<String>,
        rows: Vec<Vec<Value>>,
        reconnected: bool,
    },
    Affected {
        affected_rows: u64,
        last_auto_id: u64,
        reconnected: bool,
    },
    Explain {
        lines: Vec<String>,
        reconnected: bool,
    },
}

/// Unified HTTP/API error mapping cleanly to `#86` Section C status codes and error envelopes.
#[derive(Debug, Error)]
pub enum WebError {
    #[error("{0}")]
    Unauthorized(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    CsrfInvalid(String),
    #[error("{0}")]
    OriginDenied(String),
    #[error("{0}")]
    InvalidParams(String),
    #[error("{0}")]
    NotConnected(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    SafetyBlocked(String),
    #[error("{0}")]
    ConfirmRequired(String),
    #[error("TLS certificate is not pinned (fingerprint: {fingerprint})")]
    TlsTofuRequired { fingerprint: String },
    #[error("TLS certificate fingerprint mismatch (expected {expected}, got {actual})")]
    TlsPinMismatch { expected: String, actual: String },
    #[error("{0}")]
    QueryCancelled(String),
    #[error("{0}")]
    SqlError(String),
    #[error("{0}")]
    Internal(String),
}

impl WebError {
    pub fn status_and_code(&self) -> (u16, &'static str, Option<JsonValue>) {
        match self {
            Self::Unauthorized(_) => (401, "unauthorized", None),
            Self::Forbidden(_) => (403, "forbidden", None),
            Self::CsrfInvalid(_) => (403, "csrf_invalid", None),
            Self::OriginDenied(_) => (403, "origin_denied", None),
            Self::InvalidParams(_) => (400, "invalid_params", None),
            Self::NotConnected(_) => (404, "not_connected", None),
            Self::NotFound(_) => (404, "not_found", None),
            Self::Conflict(_) => (409, "conflict", None),
            Self::SafetyBlocked(_) => (403, "safety_blocked", None),
            Self::ConfirmRequired(_) => (409, "confirm_required", None),
            Self::TlsTofuRequired { fingerprint } => (
                409,
                "tls_tofu_required",
                Some(json!({ "fingerprint": fingerprint })),
            ),
            Self::TlsPinMismatch { expected, actual } => (
                409,
                "tls_pin_mismatch",
                Some(json!({ "expected": expected, "actual": actual })),
            ),
            Self::QueryCancelled(_) => (409, "query_cancelled", None),
            Self::SqlError(_) => (400, "sql_error", None),
            Self::Internal(_) => (500, "internal_error", None),
        }
    }
}

/// Unified database connection backend implemented by [`crate::remote::RemoteBackend`] and
/// [`crate::local_file::LocalFileBackend`].
pub trait Backend: Send + Sync {
    fn summary(&self) -> ConnectionSummaryDto;
    fn is_read_only(&self) -> bool;
    fn supports_users(&self) -> bool;
    fn supports_processlist(&self) -> bool;
    fn set_active_db(&self, db: &str);

    fn server_status(&self) -> Result<ServerStatusDto, WebError>;
    fn db_stats(&self, db: &str) -> Result<Option<DbStatsDto>, WebError>;
    fn list_databases(&self) -> Result<Vec<DatabaseInfoDto>, WebError>;
    fn create_database(&self, name: &str, if_not_exists: bool) -> Result<(), WebError>;
    fn clone_database(&self, src: &str, target: &str) -> Result<(), WebError>;
    fn drop_database(&self, name: &str) -> Result<(), WebError>;
    fn maintenance(&self, db: &str, action: &str, table: Option<&str>) -> Result<String, WebError>;

    fn schema_tree(&self, db: &str) -> Result<SchemaTreeDto, WebError>;
    fn describe_table(&self, db: &str, table: &str) -> Result<TableDescribeDto, WebError>;

    fn execute_sql(
        &self,
        db: &str,
        sql: &str,
        params: &[Value],
        cancel_slot: Option<&CancelSlot>,
    ) -> Result<BackendSqlResult, WebError>;

    fn explain_sql(&self, db: &str, sql: &str, params: &[Value]) -> Result<Vec<String>, WebError>;

    fn list_users(&self) -> Result<Vec<UserDto>, WebError>;
    fn create_user(
        &self,
        username: &str,
        password: &str,
        role: UserRole,
        databases: &[String],
    ) -> Result<UserDto, WebError>;
    fn update_user_grants(
        &self,
        username: &str,
        role: Option<UserRole>,
        databases: &[String],
    ) -> Result<UserDto, WebError>;
    fn set_user_password(&self, username: &str, new_password: &str) -> Result<(), WebError>;
    fn drop_user(&self, username: &str) -> Result<(), WebError>;

    fn list_sessions(&self) -> Result<Vec<SessionDto>, WebError>;
    fn kill_session(&self, session_id: u32) -> Result<bool, WebError>;
}

/// Decoded persisted DDL objects extracted from `_dinky_catalog` key-value rows.
#[derive(Debug, Default)]
pub struct CatalogObjects {
    pub create_table_sql: BTreeMap<String, String>,
    pub views: BTreeMap<String, ViewSummaryDto>,
    pub live_views: BTreeMap<String, LiveViewSummaryDto>,
    pub indexes: BTreeMap<String, IndexSummaryDto>,
    pub triggers: BTreeMap<String, TriggerSummaryDto>,
}

/// Replays `_dinky_catalog` `(key, encoded_row)` pairs in sequence order to derive active
/// views, live views, secondary/vector/BM25 indexes, triggers, and table `CREATE TABLE` DDL.
pub fn parse_catalog_kvs(kvs: &[(Vec<u8>, Vec<u8>)]) -> CatalogObjects {
    let mut seq_entries: Vec<(i64, String)> = Vec::new();
    for (_k, v) in kvs {
        if let Ok(vals) = decode_row(v) {
            if let (Some(Value::Int(seq)), Some(Value::Text(ddl))) = (vals.first(), vals.get(1)) {
                seq_entries.push((*seq, ddl.clone()));
            }
        }
    }
    seq_entries.sort_by_key(|(seq, _)| *seq);

    let mut objs = CatalogObjects::default();
    for (_seq, ddl) in seq_entries {
        let Ok(stmts) = parse_sql(&ddl) else {
            continue;
        };
        for stmt in stmts {
            match stmt {
                Statement::CreateTable(ct) => {
                    objs.create_table_sql
                        .insert(ct.name.to_ascii_lowercase(), ddl.clone());
                }
                Statement::DropTable(dt) => {
                    let key = dt.name.to_ascii_lowercase();
                    objs.create_table_sql.remove(&key);
                    objs.indexes
                        .retain(|_, idx| !idx.table.eq_ignore_ascii_case(&dt.name));
                    objs.triggers
                        .retain(|_, tr| !tr.table.eq_ignore_ascii_case(&dt.name));
                }
                Statement::CreateView(cv) => {
                    let key = cv.name.to_ascii_lowercase();
                    if cv.live {
                        let source_table = extract_first_table(&cv.query.body);
                        objs.live_views.insert(
                            key,
                            LiveViewSummaryDto {
                                name: cv.name,
                                source_table,
                                sql: Some(ddl.clone()),
                            },
                        );
                    } else {
                        objs.views.insert(
                            key,
                            ViewSummaryDto {
                                name: cv.name,
                                sql: Some(ddl.clone()),
                            },
                        );
                    }
                }
                Statement::DropView(dv) => {
                    let key = dv.name.to_ascii_lowercase();
                    if dv.live {
                        objs.live_views.remove(&key);
                    } else {
                        objs.views.remove(&key);
                    }
                }
                Statement::CreateIndex(ci) => {
                    let method = match ci.using {
                        IndexMethod::BTree => "BTREE",
                        IndexMethod::Vamana => "VAMANA",
                        IndexMethod::Bm25 => "BM25",
                    };
                    objs.indexes.insert(
                        ci.name.to_ascii_lowercase(),
                        IndexSummaryDto {
                            name: ci.name,
                            table: ci.table,
                            columns: ci.columns.into_iter().map(|c| c.name).collect(),
                            unique: ci.unique,
                            method: method.to_string(),
                        },
                    );
                }
                Statement::DropIndex(di) => {
                    objs.indexes.remove(&di.name.to_ascii_lowercase());
                }
                Statement::CreateTrigger(tr) => {
                    let timing = match tr.timing {
                        TriggerTiming::Before => "BEFORE",
                        TriggerTiming::After => "AFTER",
                    };
                    let event = match tr.event {
                        TriggerEvent::Insert => "INSERT",
                        TriggerEvent::Update => "UPDATE",
                        TriggerEvent::Delete => "DELETE",
                    };
                    objs.triggers.insert(
                        tr.name.to_ascii_lowercase(),
                        TriggerSummaryDto {
                            name: tr.name,
                            table: tr.table,
                            timing: timing.to_string(),
                            event: event.to_string(),
                            sql: Some(ddl.clone()),
                        },
                    );
                }
                Statement::DropTrigger(dt) => {
                    objs.triggers.remove(&dt.name.to_ascii_lowercase());
                }
                _ => {}
            }
        }
    }
    objs
}

fn extract_first_table(body: &SetExpr) -> Option<String> {
    match body {
        SetExpr::Select(sel) => sel.from.first().and_then(|twj| match &twj.relation {
            TableFactor::Table { name, .. } => Some(name.clone()),
            _ => None,
        }),
        SetExpr::SetOperation { left, .. } => extract_first_table(left),
        SetExpr::Query(q) => extract_first_table(&q.body),
    }
}

/// Builds a [`SchemaTreeDto`] from a base table list and parsed [`CatalogObjects`].
pub fn assemble_schema_tree(
    db: &str,
    mut table_names: Vec<String>,
    objs: CatalogObjects,
) -> SchemaTreeDto {
    table_names.retain(|t| !t.starts_with(INTERNAL_TABLE_PREFIX));
    table_names.sort_by_key(|a| a.to_ascii_lowercase());
    table_names.dedup_by(|a, b| a.eq_ignore_ascii_case(b));

    let tables = table_names
        .into_iter()
        .map(|name| TableSummaryDto {
            name,
            kind: "BASE TABLE".to_string(),
        })
        .collect();

    let mut views: Vec<ViewSummaryDto> = objs.views.into_values().collect();
    views.sort_by_key(|v| v.name.to_ascii_lowercase());

    let mut live_views: Vec<LiveViewSummaryDto> = objs.live_views.into_values().collect();
    live_views.sort_by_key(|v| v.name.to_ascii_lowercase());

    let mut indexes: Vec<IndexSummaryDto> = objs.indexes.into_values().collect();
    indexes.sort_by(|a, b| {
        a.table
            .to_ascii_lowercase()
            .cmp(&b.table.to_ascii_lowercase())
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
    });

    let mut triggers: Vec<TriggerSummaryDto> = objs.triggers.into_values().collect();
    triggers.sort_by(|a, b| {
        a.table
            .to_ascii_lowercase()
            .cmp(&b.table.to_ascii_lowercase())
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
    });

    SchemaTreeDto {
        database: db.to_string(),
        tables,
        views,
        live_views,
        indexes,
        triggers,
    }
}
