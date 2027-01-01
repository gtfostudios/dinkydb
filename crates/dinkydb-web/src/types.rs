//! JSON API request/response DTOs matching the DinkyDB Desktop Web UI & PWA contract.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

// ======================================================================
// Envelopes & Common Enums
// ======================================================================

#[derive(Debug, Clone, Serialize)]
pub struct ApiOk<T: Serialize> {
    pub ok: bool,
    pub data: T,
}

impl<T: Serialize> ApiOk<T> {
    pub fn new(data: T) -> Self {
        Self { ok: true, data }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiErrorBody {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<JsonValue>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiErr {
    pub ok: bool,
    pub error: ApiErrorBody,
}

impl ApiErr {
    pub fn new(
        code: impl Into<String>,
        message: impl Into<String>,
        details: Option<JsonValue>,
    ) -> Self {
        Self {
            ok: false,
            error: ApiErrorBody {
                code: code.into(),
                message: message.into(),
                details,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SafetyMode {
    Readonly,
    #[default]
    Safe,
    Unrestricted,
}

impl SafetyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Readonly => "readonly",
            Self::Safe => "safe",
            Self::Unrestricted => "unrestricted",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "readonly" | "read_only" => Some(Self::Readonly),
            "safe" => Some(Self::Safe),
            "unrestricted" => Some(Self::Unrestricted),
            _ => None,
        }
    }
}

// ======================================================================
// 1. Bootstrap & Auth
// ======================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthInfoDto {
    pub username: String,
    pub role: String,
    pub databases: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilitiesDto {
    pub multi_server: bool,
    pub local_files: bool,
    pub lan_discover: bool,
    pub users: bool,
    pub processlist: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BootstrapDto {
    pub mode: String,
    pub version: String,
    pub authenticated: bool,
    pub auth_enabled: bool,
    pub csrf_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_connection_id: Option<String>,
    pub safety_mode: SafetyMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthInfoDto>,
    pub capabilities: CapabilitiesDto,
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct LoginResponse {
    pub authenticated: bool,
    pub csrf_token: String,
    pub auth: AuthInfoDto,
    pub connection_id: String,
}

#[derive(Debug, Deserialize)]
pub struct SafetyModeRequest {
    pub safety_mode: SafetyMode,
}

// ======================================================================
// 2. Connections, Profiles, LAN Discovery & Local `.dinky` Files
// ======================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionSummaryDto {
    pub id: String,
    pub name: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub read_only: bool,
    pub tls: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_cert_sha256: Option<String>,
    pub auth: AuthInfoDto,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_db: Option<String>,
    pub connected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedProfileDto {
    pub id: String,
    pub name: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    #[serde(default)]
    pub tls: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_sha256: Option<String>,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Deserialize)]
pub struct SaveProfileRequest {
    pub id: Option<String>,
    pub name: String,
    pub kind: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub path: Option<String>,
    pub username: Option<String>,
    pub database: Option<String>,
    #[serde(default)]
    pub tls: bool,
    pub pinned_sha256: Option<String>,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Deserialize)]
pub struct ProbeRequest {
    pub host: String,
    pub port: u16,
    pub tls: Option<bool>,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeResultDto {
    pub reachable: bool,
    pub latency_ms: u64,
    pub tls: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_cert_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct DiscoverRequest {
    pub port: Option<u16>,
    pub mdns_window_ms: Option<u64>,
    pub sweep_timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredServerDto {
    pub host: String,
    pub port: u16,
    pub instance_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub tls: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoverResultDto {
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_ip: Option<String>,
    pub servers: Vec<DiscoveredServerDto>,
}

#[derive(Debug, Deserialize)]
pub struct ConnectRequest {
    pub profile_id: Option<String>,
    pub name: Option<String>,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub database: Option<String>,
    #[serde(default)]
    pub tls: bool,
    pub pinned_sha256: Option<String>,
    #[serde(default)]
    pub trust_on_first_use: bool,
    #[serde(default)]
    pub save_profile: bool,
}

#[derive(Debug, Deserialize)]
pub struct OpenFileRequest {
    pub path: String,
    #[serde(default)]
    pub read_only: bool,
    pub name: Option<String>,
    #[serde(default)]
    pub save_profile: bool,
}

// ======================================================================
// 3. Databases & Telemetry
// ======================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatabaseInfoDto {
    pub name: String,
    pub is_open: bool,
    pub file_bytes: u64,
    pub wal_bytes: u64,
    pub table_count: u64,
    pub epoch: u64,
}

#[derive(Debug, Deserialize)]
pub struct CreateDatabaseRequest {
    pub name: String,
    #[serde(default)]
    pub if_not_exists: bool,
}

#[derive(Debug, Deserialize)]
pub struct CloneDatabaseRequest {
    pub target: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct ConfirmRequest {
    #[serde(default)]
    pub confirmed: bool,
}

#[derive(Debug, Deserialize)]
pub struct MaintenanceRequest {
    pub action: String,
    pub table: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerStatusDto {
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_cert_sha256: Option<String>,
    pub auth_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbStatsDto {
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionDto {
    pub conn_id: u32,
    pub protocol: String,
    pub database: String,
    pub state: String,
    pub elapsed_ms: u64,
    pub current_query: String,
}

// ======================================================================
// 4. Schema Tree, Describe & Visual DDL Designer
// ======================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableSummaryDto {
    pub name: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViewSummaryDto {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sql: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveViewSummaryDto {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_table: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sql: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexSummaryDto {
    pub name: String,
    pub table: String,
    pub columns: Vec<String>,
    pub unique: bool,
    pub method: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriggerSummaryDto {
    pub name: String,
    pub table: String,
    pub timing: String,
    pub event: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sql: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaTreeDto {
    pub database: String,
    pub tables: Vec<TableSummaryDto>,
    pub views: Vec<ViewSummaryDto>,
    pub live_views: Vec<LiveViewSummaryDto>,
    pub indexes: Vec<IndexSummaryDto>,
    pub triggers: Vec<TriggerSummaryDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColumnDescribeDto {
    pub name: String,
    pub data_type: String,
    pub nullable: bool,
    pub primary_key: bool,
    pub auto_increment: bool,
    pub unique: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableIndexDescribeDto {
    pub name: String,
    pub columns: Vec<String>,
    pub unique: bool,
    pub method: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForeignKeyDescribeDto {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub column: String,
    pub ref_table: String,
    pub ref_column: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_delete: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_update: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deferrable: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableDescribeDto {
    pub table: String,
    pub kind: String,
    pub columns: Vec<ColumnDescribeDto>,
    pub indexes: Vec<TableIndexDescribeDto>,
    pub foreign_keys: Vec<ForeignKeyDescribeDto>,
    pub triggers: Vec<TriggerSummaryDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub create_sql: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DdlPreviewRequest {
    pub op: String,
    pub table: String,
    #[serde(default)]
    pub spec: JsonValue,
}

#[derive(Debug, Deserialize)]
pub struct DdlApplyRequest {
    pub op: String,
    pub table: String,
    #[serde(default)]
    pub spec: JsonValue,
    #[serde(default)]
    pub confirmed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DdlPreviewDto {
    pub sql: Vec<String>,
    pub safety_class: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DdlApplyDto {
    pub applied_sql: Vec<String>,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub describe: Option<TableDescribeDto>,
}

// ======================================================================
// 5. Data Grid, Inline Edit, Row CRUD & Full Cell Fetch
// ======================================================================

#[derive(Debug, Clone, Serialize)]
pub struct GridColumnDto {
    pub name: String,
    pub data_type: String,
    pub primary_key: bool,
    pub nullable: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TruncatedCellDto {
    pub row: usize,
    pub col: usize,
    pub full_len: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct TableRowsDto {
    pub table: String,
    pub columns: Vec<GridColumnDto>,
    pub primary_key_cols: Vec<String>,
    pub rows: Vec<Vec<JsonValue>>,
    pub truncated_cells: Vec<TruncatedCellDto>,
    pub total_rows: u64,
    pub limit: usize,
    pub offset: usize,
    pub elapsed_ms: u64,
}

#[derive(Debug, Deserialize)]
pub struct CellFetchRequest {
    pub column: String,
    pub pk: BTreeMap<String, JsonValue>,
}

#[derive(Debug, Serialize)]
pub struct CellValueDto {
    pub value: JsonValue,
    pub truncated: bool,
    pub length: usize,
    pub data_type: String,
}

#[derive(Debug, Deserialize)]
pub struct InsertRowRequest {
    pub values: BTreeMap<String, JsonValue>,
}

#[derive(Debug, Deserialize)]
pub struct PatchRowRequest {
    pub pk: BTreeMap<String, JsonValue>,
    pub updates: BTreeMap<String, JsonValue>,
    #[serde(default)]
    pub confirmed: bool,
}

#[derive(Debug, Deserialize)]
pub struct DeleteRowsRequest {
    pub pks: Vec<BTreeMap<String, JsonValue>>,
    #[serde(default)]
    pub confirmed: bool,
}

// ======================================================================
// 6. SQL Execution, EXPLAIN, Snippets & History
// ======================================================================

#[derive(Debug, Deserialize)]
pub struct SqlClassifyRequest {
    pub sql: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SqlClassifyDto {
    pub safety_class: String,
    pub reasons: Vec<String>,
    pub params: Vec<String>,
    pub statement_count: usize,
    pub is_select_without_limit: bool,
}

#[derive(Debug, Deserialize)]
pub struct SqlExecuteRequest {
    pub query_id: Option<String>,
    pub sql: String,
    #[serde(default)]
    pub params: BTreeMap<String, JsonValue>,
    #[serde(default)]
    pub confirmed: bool,
    #[serde(default)]
    pub apply_limit_guard: bool,
    pub default_limit: Option<usize>,
    pub max_cell_chars: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SqlExecuteResultDto {
    pub query_id: String,
    pub kind: String,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<JsonValue>>,
    pub truncated_cells: Vec<TruncatedCellDto>,
    pub affected_rows: u64,
    pub last_auto_id: u64,
    pub elapsed_ms: u64,
    pub safety_class: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit_applied: Option<usize>,
    pub reconnected: bool,
}

#[derive(Debug, Deserialize)]
pub struct SqlExplainRequest {
    pub sql: String,
    #[serde(default)]
    pub params: BTreeMap<String, JsonValue>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExplainResultDto {
    pub lines: Vec<String>,
    pub plan_text: String,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnippetDto {
    pub id: String,
    pub title: String,
    pub sql: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    pub updated_at: i64,
}

#[derive(Debug, Deserialize)]
pub struct SaveSnippetRequest {
    pub id: Option<String>,
    pub title: String,
    pub sql: String,
    pub database: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryItemDto {
    pub id: String,
    pub conn_name: String,
    pub database: String,
    pub sql: String,
    pub elapsed_ms: u64,
    pub rows_or_affected: u64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub ran_at: i64,
}

// ======================================================================
// 7. Import / Export
// ======================================================================

#[derive(Debug, Clone, Serialize)]
pub struct ImportErrorDto {
    pub line: usize,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportResultDto {
    pub rows_imported: u64,
    pub statements_executed: u64,
    pub errors: Vec<ImportErrorDto>,
    pub elapsed_ms: u64,
}

// ======================================================================
// 8. Users & Grants
// ======================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserDto {
    pub username: String,
    pub role: String,
    pub databases: Vec<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    pub password: String,
    pub role: String,
    #[serde(default)]
    pub databases: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateGrantsRequest {
    pub role: Option<String>,
    #[serde(default)]
    pub databases: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdatePasswordRequest {
    pub new_password: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct GeneratePasswordRequest {
    pub length: Option<usize>,
}

// ======================================================================
// 9 & 10. Overview & WebSocket Telemetry
// ======================================================================

#[derive(Debug, Clone, Serialize)]
pub struct OverviewDto {
    pub server_status: ServerStatusDto,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_db: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub db_stats: Option<DbStatsDto>,
    pub databases: Vec<DatabaseInfoDto>,
    pub sessions: Vec<SessionDto>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TelemetryClientMsg {
    Subscribe {
        interval_ms: Option<u64>,
        db: Option<String>,
        include_sessions: Option<bool>,
    },
    Ping,
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetryDeltasDto {
    pub qps: f64,
    pub pool_hit_ratio: f64,
    pub wal_bytes_per_sec: f64,
}
