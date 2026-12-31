//! Pure-Rust stdio JSON-RPC 2.0 MCP (Model Context Protocol) server (`dinky mcp`).
//!
//! Exposes 8 strictly read-only tools for offline documentation queries, TOML configuration
//! validation, synthetic AutoTune planning, SQL AST inspection, and in-memory `EXPLAIN` planning.
//!
//! Ownership & invariants:
//! - Strictly `#![forbid(unsafe_code)]`, zero new external dependencies, zero network calls,
//!   zero shell execution, zero host filesystem reads or writes.
//! - Stdout carries ONLY newline-delimited JSON-RPC 2.0 responses; diagnostics go to stderr only.
//! - `sql_parse` and `sql_explain` explicitly reject `ATTACH DATABASE`, `DETACH DATABASE`, and
//!   `VACUUM` / `VACUUM INTO` statements and execute `EXPLAIN` exclusively over in-memory storage.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::io::{self, BufRead, Write};
use std::process::ExitCode;
use std::sync::{Arc, RwLock};

use dinkydb::{
    compute_autotune_plan, AutoTuneMode, AutoTuneOverrides, Database, DinkyConfig, DurabilityMode,
    ExecResult, HostResources, IoEngineMode, IoError, NamedProfile, StorageClass, StorageIo,
    Tpm2Mode, WalIo, WorkloadSnapshot,
};
use dinkydb_sql::{
    parse_sql, AlterTableAction, Assignment, Expr, FunctionArg, InsertSource, Join, ParamRef,
    Query, SelectItem, SelectStmt, SetExpr, Statement, TableFactor, WindowFrameBound,
};
use serde::Serialize;
use serde_json::{json, Value};

use crate::docs_cmd::{embedded_catalog, github_doc_url, TopicDetail};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const JSONRPC_PARSE_ERROR: i64 = -32700;
const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;
const DEFAULT_LIMIT: usize = 25;
const MIB: u64 = 1024 * 1024;
const MCP_USAGE: &str = "usage: dinky mcp\n\nStarts the read-only stdio JSON-RPC 2.0 MCP server.";

/// CLI entrypoint for `dinky mcp`.
pub fn run_mcp(args: &[String]) -> ExitCode {
    if let Some(first) = args.first().map(String::as_str) {
        if first == "-h" || first == "--help" {
            println!("{MCP_USAGE}");
            return ExitCode::SUCCESS;
        }
        eprintln!("error: unexpected argument '{first}'\n{MCP_USAGE}");
        return ExitCode::FAILURE;
    }
    match run_mcp_stdio() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("dinky mcp: fatal I/O error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Runs the blocking newline-delimited JSON-RPC 2.0 MCP loop over stdin/stdout.
pub fn run_mcp_stdio() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(e) => {
                eprintln!("dinky mcp: stdin read error: {e}");
                break;
            }
        };
        if let Some(resp) = handle_jsonrpc_line(&line) {
            if let Err(e) = writeln!(out, "{resp}").and_then(|()| out.flush()) {
                if e.kind() == io::ErrorKind::BrokenPipe {
                    return Ok(());
                }
                return Err(e);
            }
        }
    }
    Ok(())
}

/// Processes a single newline-delimited JSON-RPC 2.0 message purely in-memory.
/// Returns `None` for blank lines and JSON-RPC notifications (messages without `id`).
pub(crate) fn handle_jsonrpc_line(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 1. Parse JSON envelope.
    let msg: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(e) => {
            return Some(error_response(
                Value::Null,
                JSONRPC_PARSE_ERROR,
                format!("Parse error: {e}"),
            ));
        }
    };

    let Some(obj) = msg.as_object() else {
        return Some(error_response(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "Invalid Request: expected JSON object",
        ));
    };

    let id = obj.get("id").cloned();
    let version_ok = obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
    let method = obj.get("method").and_then(Value::as_str);

    if !version_ok || method.is_none() {
        return Some(error_response(
            id.unwrap_or(Value::Null),
            JSONRPC_INVALID_REQUEST,
            "Invalid Request: requires jsonrpc=\"2.0\" and string method",
        ));
    }
    let method = method.unwrap_or_default();

    // 2. Notifications carry no `id` and never produce a response.
    let Some(req_id) = id else {
        if method != "notifications/initialized" && method != "notifications/cancelled" {
            eprintln!("dinky mcp: ignoring unknown notification '{method}'");
        }
        return None;
    };

    let params = obj.get("params").unwrap_or(&Value::Null);

    // 3. Dispatch supported MCP methods.
    let response = match method {
        "initialize" => ok_response(
            req_id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "dinkydb",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        ),
        "ping" => ok_response(req_id, json!({})),
        "tools/list" => ok_response(req_id, json!({ "tools": tool_definitions() })),
        "tools/call" => dispatch_tool_call(req_id, params),
        other => error_response(
            req_id,
            JSONRPC_METHOD_NOT_FOUND,
            format!("Method not found: {other}"),
        ),
    };

    Some(response)
}

fn ok_response(id: Value, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
    .to_string()
}

fn error_response(id: Value, code: i64, message: impl Into<String>) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        },
    })
    .to_string()
}

fn tool_text_result(text: impl Into<String>, is_error: bool) -> Value {
    json!({
        "content": [
            {
                "type": "text",
                "text": text.into(),
            }
        ],
        "isError": is_error,
    })
}

fn tool_json_result<T: Serialize>(value: &T) -> Value {
    match serde_json::to_string_pretty(value) {
        Ok(text) => tool_text_result(text, false),
        Err(e) => tool_text_result(format!("Failed to serialize result: {e}"), true),
    }
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "docs_list_topics",
            "description": "List dinkydb documentation topics from the embedded offline index.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "kind": { "type": "string", "description": "Optional case-insensitive kind substring filter." },
                    "limit": { "type": "integer", "minimum": 0, "description": "Maximum number of topics to return (0 = all)." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "docs_get_topic",
            "description": "Get topic metadata, doc path, and indexed items for a dinkydb documentation topic.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Topic name (case-insensitive exact match)." },
                    "limit": { "type": "integer", "minimum": 0, "description": "Maximum number of items to return (0 = all)." }
                },
                "required": ["name"],
                "additionalProperties": false
            }
        },
        {
            "name": "docs_get_item",
            "description": "Get syntax, scope, default, TOML key, and summary for a documented item.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Item name (case-insensitive exact match)." }
                },
                "required": ["name"],
                "additionalProperties": false
            }
        },
        {
            "name": "docs_search",
            "description": "Search embedded topic and item documentation by case-insensitive substring.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Search text." },
                    "limit": { "type": "integer", "minimum": 0, "description": "Maximum rows per section (0 = all)." }
                },
                "required": ["query"],
                "additionalProperties": false
            }
        },
        {
            "name": "config_validate",
            "description": "Parse and validate a dinkydb TOML configuration in-memory and report resolved settings plus static warnings.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "toml": { "type": "string", "description": "TOML v1.1 configuration text." }
                },
                "required": ["toml"],
                "additionalProperties": false
            }
        },
        {
            "name": "config_autotune_plan",
            "description": "Compute a dinkydb AutoTunePlan purely in-memory from optional TOML and synthetic host/workload parameters.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "toml": { "type": "string", "description": "Optional TOML configuration text." },
                    "ram_mib": { "type": "integer", "minimum": 1, "description": "Synthetic host RAM in MiB (default: 4096)." },
                    "cpus": { "type": "integer", "minimum": 1, "description": "Synthetic logical CPU count (default: 4)." },
                    "db_count": { "type": "integer", "minimum": 0, "description": "Synthetic database count (default: 1)." },
                    "storage_class": { "type": "string", "enum": ["nvme", "ssd", "hdd", "unknown"], "description": "Synthetic storage media class (default: unknown)." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "sql_parse",
            "description": "Parse dinkydb SQL in-memory, returning statement counts, kinds, referenced objects, and parameter count while rejecting host-path clauses.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sql": { "type": "string", "description": "One or more SQL statements to parse." }
                },
                "required": ["sql"],
                "additionalProperties": false
            }
        },
        {
            "name": "sql_explain",
            "description": "Execute optional schema DDL and EXPLAIN a SQL query inside an isolated in-memory database with zero host filesystem access.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "schema_sql": { "type": "string", "description": "Optional DDL statements to define tables and indexes in memory." },
                    "query_sql": { "type": "string", "description": "SQL SELECT query to EXPLAIN." }
                },
                "required": ["query_sql"],
                "additionalProperties": false
            }
        }
    ])
}

fn dispatch_tool_call(id: Value, params: &Value) -> String {
    let Some(params_obj) = params.as_object() else {
        return error_response(
            id,
            JSONRPC_INVALID_PARAMS,
            "Invalid params: expected object",
        );
    };
    let Some(tool_name) = params_obj.get("name").and_then(Value::as_str) else {
        return error_response(
            id,
            JSONRPC_INVALID_PARAMS,
            "Invalid params: missing string field 'name'",
        );
    };
    let args = match params_obj.get("arguments") {
        None | Some(Value::Null) => serde_json::Map::new(),
        Some(Value::Object(map)) => map.clone(),
        Some(_) => {
            return error_response(
                id,
                JSONRPC_INVALID_PARAMS,
                "Invalid params: 'arguments' must be an object",
            );
        }
    };

    let result = match tool_name {
        "docs_list_topics" => call_docs_list_topics(&args),
        "docs_get_topic" => call_docs_get_topic(&args),
        "docs_get_item" => call_docs_get_item(&args),
        "docs_search" => call_docs_search(&args),
        "config_validate" => call_config_validate(&args),
        "config_autotune_plan" => call_config_autotune_plan(&args),
        "sql_parse" => call_sql_parse(&args),
        "sql_explain" => call_sql_explain(&args),
        unknown => {
            return error_response(
                id,
                JSONRPC_INVALID_PARAMS,
                format!("Unknown tool: {unknown}"),
            );
        }
    };

    ok_response(id, result)
}

// ============================================================================
// Tools 1-4: Offline Documentation Catalog
// ============================================================================

fn call_docs_list_topics(args: &serde_json::Map<String, Value>) -> Value {
    let kind = match parse_optional_string(args, "kind") {
        Ok(k) => k,
        Err(msg) => return tool_text_result(msg, true),
    };
    let limit = match parse_optional_limit(args) {
        Ok(l) => l.or(Some(DEFAULT_LIMIT)),
        Err(msg) => return tool_text_result(msg, true),
    };
    let (topics, total) = embedded_catalog().list_topics(kind, limit);
    let payload = json!({
        "total": total,
        "shown": topics.len(),
        "kind": kind,
        "topics": topics,
    });
    tool_json_result(&payload)
}

fn call_docs_get_topic(args: &serde_json::Map<String, Value>) -> Value {
    let name = match require_non_empty_string(args, "name") {
        Ok(s) => s,
        Err(msg) => return tool_text_result(msg, true),
    };
    let limit = match parse_optional_limit(args) {
        Ok(l) => l,
        Err(msg) => return tool_text_result(msg, true),
    };
    let catalog = embedded_catalog();
    match catalog.find_topic(name) {
        Ok(topic) => {
            let (items, total_items) = catalog.items_for_topic(&topic.name, limit);
            let detail = TopicDetail {
                topic,
                github_url: github_doc_url(&topic.doc_path),
                total_items,
                shown_items: items.len(),
                items,
            };
            tool_json_result(&detail)
        }
        Err(err) => tool_text_result(err.to_string(), true),
    }
}

fn call_docs_get_item(args: &serde_json::Map<String, Value>) -> Value {
    let name = match require_non_empty_string(args, "name") {
        Ok(s) => s,
        Err(msg) => return tool_text_result(msg, true),
    };
    match embedded_catalog().find_item(name) {
        Ok(item) => tool_json_result(item),
        Err(err) => tool_text_result(err.to_string(), true),
    }
}

fn call_docs_search(args: &serde_json::Map<String, Value>) -> Value {
    let query = match require_non_empty_string(args, "query") {
        Ok(s) => s,
        Err(msg) => return tool_text_result(msg, true),
    };
    let limit = match parse_optional_limit(args) {
        Ok(l) => l.or(Some(DEFAULT_LIMIT)),
        Err(msg) => return tool_text_result(msg, true),
    };
    let results = embedded_catalog().search(query, limit);
    tool_json_result(&results)
}

// ============================================================================
// Tool 5: `config_validate`
// ============================================================================

fn call_config_validate(args: &serde_json::Map<String, Value>) -> Value {
    let toml_src = match require_string(args, "toml") {
        Ok(s) => s,
        Err(msg) => return tool_text_result(msg, true),
    };

    let cfg = match DinkyConfig::from_toml_str(toml_src) {
        Ok(c) => c,
        Err(e) => return tool_text_result(format!("TOML validation failed: {e}"), true),
    };

    let warnings = collect_config_warnings(toml_src, &cfg);
    let payload = json!({
        "valid": true,
        "config": cfg,
        "warnings": warnings,
    });
    tool_json_result(&payload)
}

/// Scans raw TOML lines plus resolved `DinkyConfig` fields for static operational warnings.
pub(crate) fn collect_config_warnings(raw_toml: &str, cfg: &DinkyConfig) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut section = String::new();
    let mut saw_hot_tier = false;
    let mut raw_small_pool: Option<usize> = None;

    // 1. Inspect raw TOML assignments that `from_toml_str` silently discards or clamps.
    for line in raw_toml.lines() {
        let stripped = strip_toml_comment(line).trim();
        if stripped.is_empty() {
            continue;
        }
        if stripped.starts_with('[') && stripped.ends_with(']') {
            section = stripped[1..stripped.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let Some((k, v)) = stripped.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        let in_memory = section == "memory" || section.ends_with(".memory");
        if in_memory && key == "hot_record_tier_mib" {
            saw_hot_tier = true;
        }
        if in_memory && key == "buffer_pool_mib" {
            if let Ok(parsed) = val.replace('_', "").parse::<usize>() {
                if parsed < 4 {
                    raw_small_pool = Some(parsed);
                }
            }
        }
    }

    if saw_hot_tier {
        warnings.push(
            "memory.hot_record_tier_mib is reserved and currently a no-op at runtime".to_string(),
        );
    }
    if let Some(mb) = raw_small_pool {
        warnings.push(format!(
            "memory.buffer_pool_mib ({mb}) is below the 4 MiB minimum and will be clamped to 4 MiB"
        ));
    } else if cfg.buffer_pool_mib < 4 {
        warnings.push(format!(
            "memory.buffer_pool_mib ({}) is below the 4 MiB minimum",
            cfg.buffer_pool_mib
        ));
    }

    // 2. Check resolved runtime safety and durability invariants.
    if !cfg.verify_checksums_on_read {
        warnings.push(
            "storage.verify_checksums_on_read is false; BLAKE3 page checksum verification on read is disabled"
                .to_string(),
        );
    }
    if cfg.encryption.enabled {
        let has_primary_provider = cfg.encryption.tpm2 != Tpm2Mode::Off
            || cfg.encryption.systemd_cred_name.is_some()
            || cfg.encryption.key_file.is_some();
        if !has_primary_provider {
            if cfg.encryption.recovery_slot {
                warnings.push(
                    "encryption.enabled is true with no primary key provider (tpm2=off, no systemd_cred_name, no key_file); unlocking depends on Slot 1 recovery passphrase"
                        .to_string(),
                );
            } else {
                warnings.push(
                    "encryption.enabled is true with no configured key provider and recovery_slot=false; database cannot be unlocked"
                        .to_string(),
                );
            }
        }
        if cfg.encryption.tpm2 == Tpm2Mode::Required && cfg.encryption.tpm2_pcrs.is_empty() {
            warnings.push("encryption.tpm2 is required with an empty tpm2_pcrs list".to_string());
        }
    }
    if cfg.durability == DurabilityMode::StrictFsync && cfg.group_commit_window_us > 0 {
        warnings.push(
            "concurrency.group_commit_window_us > 0 has no effect when durability.mode is strict_fsync"
                .to_string(),
        );
    }

    warnings
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

// ============================================================================
// Tool 6: `config_autotune_plan`
// ============================================================================

fn call_config_autotune_plan(args: &serde_json::Map<String, Value>) -> Value {
    let mut cfg = match parse_optional_string(args, "toml") {
        Ok(Some(toml_src)) => match DinkyConfig::from_toml_str(toml_src) {
            Ok(c) => c,
            Err(e) => return tool_text_result(format!("TOML parse error: {e}"), true),
        },
        Ok(None) => {
            let mut c = DinkyConfig::for_profile(NamedProfile::HtapFast);
            c.auto_tune.mode = AutoTuneMode::Server;
            c
        }
        Err(msg) => return tool_text_result(msg, true),
    };

    let ram_mib = match parse_optional_u64(args, "ram_mib", 1) {
        Ok(v) => v.unwrap_or(4096),
        Err(msg) => return tool_text_result(msg, true),
    };
    let cpus = match parse_optional_u64(args, "cpus", 1) {
        Ok(v) => v.unwrap_or(4) as usize,
        Err(msg) => return tool_text_result(msg, true),
    };
    let db_count = match parse_optional_u64(args, "db_count", 0) {
        Ok(v) => v.unwrap_or(1) as usize,
        Err(msg) => return tool_text_result(msg, true),
    };
    let storage_class = match parse_optional_string(args, "storage_class") {
        Ok(None) => StorageClass::Unknown,
        Ok(Some(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "nvme" => StorageClass::Nvme,
            "ssd" => StorageClass::Ssd,
            "hdd" => StorageClass::Hdd,
            "unknown" => StorageClass::Unknown,
            other => {
                return tool_text_result(
                    format!(
                        "Invalid argument 'storage_class' ('{other}'): expected nvme, ssd, hdd, or unknown"
                    ),
                    true,
                );
            }
        },
        Err(msg) => return tool_text_result(msg, true),
    };

    if cfg.auto_tune.mode == AutoTuneMode::Off {
        cfg.auto_tune.mode = AutoTuneMode::Server;
    }

    // Purely synthetic host and workload snapshots (never probes host /proc or scans disk).
    let ram_bytes = ram_mib.saturating_mul(MIB);
    let resources = HostResources {
        host_ram_bytes: ram_bytes,
        available_ram_bytes: ram_bytes,
        cgroup_ram_limit_bytes: None,
        effective_ram_bytes: ram_bytes,
        cgroup_capped: false,
        logical_cpus: cpus,
        effective_cpus: cpus,
        rlimit_nofile: 65_536,
        rlimit_memlock_bytes: Some(64 * MIB),
        storage_class,
    };
    let workload = WorkloadSnapshot {
        db_count,
        total_db_bytes: 0,
        largest_db_bytes: 0,
    };
    let overrides = AutoTuneOverrides {
        io_engine: (cfg.io_engine != IoEngineMode::Auto).then_some(cfg.io_engine),
        work_mem_bytes: cfg.work_mem_bytes,
        ..AutoTuneOverrides::default()
    };

    let plan = compute_autotune_plan(
        &cfg.auto_tune,
        resources,
        workload,
        cfg.page_size_bytes,
        cfg.durability,
        overrides,
    );
    let payload = json!({
        "summary": plan.summary_line(),
        "plan": plan,
    });
    tool_json_result(&payload)
}

// ============================================================================
// Tool 7: `sql_parse`
// ============================================================================

fn call_sql_parse(args: &serde_json::Map<String, Value>) -> Value {
    let sql = match require_non_empty_string(args, "sql") {
        Ok(s) => s,
        Err(msg) => return tool_text_result(msg, true),
    };

    let stmts = match parse_sql(sql) {
        Ok(s) => s,
        Err(e) => return tool_text_result(format!("SQL parse error: {e}"), true),
    };

    // Security sandbox: reject any statement that reads or writes host filesystem paths.
    for stmt in &stmts {
        if let Some(reason) = forbidden_host_path_reason(stmt, false) {
            return tool_text_result(
                format!("Rejected in read-only offline MCP mode: {reason}"),
                true,
            );
        }
    }

    let mut all_objects = BTreeSet::new();
    let mut statement_kinds = Vec::with_capacity(stmts.len());
    let mut statements_detail = Vec::with_capacity(stmts.len());
    let mut total_params = 0usize;

    for stmt in &stmts {
        let kind = statement_kind_name(stmt);
        statement_kinds.push(kind);
        let mut objs = BTreeSet::new();
        let mut params = ParamCounter::default();
        inspect_statement(stmt, &mut objs, &mut params);
        let pcount = params.total();
        total_params += pcount;
        for o in &objs {
            all_objects.insert(o.clone());
        }
        statements_detail.push(json!({
            "kind": kind,
            "objects": objs.into_iter().collect::<Vec<_>>(),
            "parameter_count": pcount,
        }));
    }

    let payload = json!({
        "statement_count": stmts.len(),
        "statement_kinds": statement_kinds,
        "objects": all_objects.into_iter().collect::<Vec<_>>(),
        "parameter_count": total_params,
        "statements": statements_detail,
    });
    tool_json_result(&payload)
}

// ============================================================================
// Tool 8: `sql_explain` (purely in-memory `MemStorageIo` + `MemWalIo`)
// ============================================================================

/// Purely in-memory [`StorageIo`] backed by `RwLock<Vec<u8>>` (zero host filesystem access).
struct MemStorageIo {
    page_size: usize,
    data: RwLock<Vec<u8>>,
}

impl MemStorageIo {
    fn new(page_size: usize) -> Self {
        Self {
            page_size,
            data: RwLock::new(Vec::new()),
        }
    }
}

impl StorageIo for MemStorageIo {
    fn page_size(&self) -> usize {
        self.page_size
    }

    fn read_page_raw(&self, page_id: u64, buf: &mut [u8]) -> Result<(), IoError> {
        if buf.len() != self.page_size {
            return Err(IoError::PageSizeMismatch {
                expected: self.page_size,
                got: buf.len(),
            });
        }
        let start = usize::try_from(
            page_id
                .checked_mul(self.page_size as u64)
                .ok_or(IoError::OutOfBounds { page_id })?,
        )
        .map_err(|_| IoError::OutOfBounds { page_id })?;
        let end = start
            .checked_add(self.page_size)
            .ok_or(IoError::OutOfBounds { page_id })?;
        let guard = self.data.read().unwrap_or_else(|e| e.into_inner());
        if end > guard.len() {
            return Err(IoError::OutOfBounds { page_id });
        }
        buf.copy_from_slice(&guard[start..end]);
        Ok(())
    }

    fn write_page_raw(&self, page_id: u64, buf: &[u8]) -> Result<(), IoError> {
        if buf.len() != self.page_size {
            return Err(IoError::PageSizeMismatch {
                expected: self.page_size,
                got: buf.len(),
            });
        }
        let start = usize::try_from(
            page_id
                .checked_mul(self.page_size as u64)
                .ok_or(IoError::OutOfBounds { page_id })?,
        )
        .map_err(|_| IoError::OutOfBounds { page_id })?;
        let end = start
            .checked_add(self.page_size)
            .ok_or(IoError::OutOfBounds { page_id })?;
        let mut guard = self.data.write().unwrap_or_else(|e| e.into_inner());
        if guard.len() < end {
            guard.resize(end, 0);
        }
        guard[start..end].copy_from_slice(buf);
        Ok(())
    }

    fn sync_data(&self) -> Result<(), IoError> {
        Ok(())
    }

    fn file_len(&self) -> Result<u64, IoError> {
        Ok(self.data.read().unwrap_or_else(|e| e.into_inner()).len() as u64)
    }

    fn truncate_pages(&self, num_pages: u64) -> Result<(), IoError> {
        let target =
            usize::try_from(num_pages.saturating_mul(self.page_size as u64)).unwrap_or(usize::MAX);
        self.data
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .truncate(target);
        Ok(())
    }
}

/// Purely in-memory [`WalIo`] backed by `RwLock<Vec<u8>>` (zero host filesystem access).
struct MemWalIo {
    data: RwLock<Vec<u8>>,
}

impl MemWalIo {
    fn new() -> Self {
        Self {
            data: RwLock::new(Vec::new()),
        }
    }
}

impl WalIo for MemWalIo {
    fn append(&self, bytes: &[u8]) -> Result<u64, IoError> {
        let mut guard = self.data.write().unwrap_or_else(|e| e.into_inner());
        guard.extend_from_slice(bytes);
        Ok(guard.len() as u64)
    }

    fn sync_data(&self) -> Result<(), IoError> {
        Ok(())
    }

    fn read_all(&self) -> Result<Vec<u8>, IoError> {
        Ok(self.data.read().unwrap_or_else(|e| e.into_inner()).clone())
    }

    fn truncate_to(&self, new_len: u64) -> Result<(), IoError> {
        let target = usize::try_from(new_len).unwrap_or(usize::MAX);
        let mut guard = self.data.write().unwrap_or_else(|e| e.into_inner());
        guard.truncate(target);
        Ok(())
    }

    fn len_bytes(&self) -> Result<u64, IoError> {
        Ok(self.data.read().unwrap_or_else(|e| e.into_inner()).len() as u64)
    }
}

fn call_sql_explain(args: &serde_json::Map<String, Value>) -> Value {
    let schema_sql = match parse_optional_string(args, "schema_sql") {
        Ok(s) => s.map(str::trim).filter(|s| !s.is_empty()),
        Err(msg) => return tool_text_result(msg, true),
    };
    let query_sql = match require_non_empty_string(args, "query_sql") {
        Ok(s) => s,
        Err(msg) => return tool_text_result(msg, true),
    };

    // 1. Statically parse & sandbox-validate optional `schema_sql` before opening the engine.
    if let Some(ddl) = schema_sql {
        let ddl_stmts = match parse_sql(ddl) {
            Ok(s) => s,
            Err(e) => return tool_text_result(format!("schema_sql parse error: {e}"), true),
        };
        for stmt in &ddl_stmts {
            if let Some(reason) = forbidden_host_path_reason(stmt, true) {
                return tool_text_result(
                    format!("Rejected in schema_sql (offline MCP sandbox): {reason}"),
                    true,
                );
            }
        }
    }

    // 2. Statically parse & sandbox-validate `query_sql` (must be a single safe statement).
    let query_stmts = match parse_sql(query_sql) {
        Ok(s) => s,
        Err(e) => return tool_text_result(format!("query_sql parse error: {e}"), true),
    };
    if query_stmts.is_empty() {
        return tool_text_result("query_sql must contain a SQL statement", true);
    }
    for stmt in &query_stmts {
        if let Some(reason) = forbidden_host_path_reason(stmt, true) {
            return tool_text_result(
                format!("Rejected in query_sql (offline MCP sandbox): {reason}"),
                true,
            );
        }
    }
    if query_stmts.len() != 1 {
        return tool_text_result("query_sql must contain exactly one SQL statement", true);
    }

    // 3. Open an ephemeral purely in-memory database (zero host files) with attach disabled.
    let mut cfg = DinkyConfig::for_profile(NamedProfile::EphemeralCache);
    cfg.page_size_bytes = 4096;
    cfg.buffer_pool_mib = 4;
    cfg.durability = DurabilityMode::CheckpointSync;
    cfg.auto_tune.mode = AutoTuneMode::Off;

    let io: Arc<dyn StorageIo> = Arc::new(MemStorageIo::new(cfg.page_size_bytes));
    let wal_io: Arc<dyn WalIo> = Arc::new(MemWalIo::new());
    let db = match Database::open_with_io(io, wal_io, cfg) {
        Ok(d) => d,
        Err(e) => return tool_text_result(format!("Failed to initialize in-memory DB: {e}"), true),
    };
    let engine = db.query_engine();
    // Defense-in-depth: also disable ATTACH/DETACH/VACUUM INTO at the execution layer.
    engine.set_allow_attach(false);

    if let Some(ddl) = schema_sql {
        if let Err(e) = engine.execute_sql(ddl) {
            return tool_text_result(format!("schema_sql execution error: {e}"), true);
        }
    }

    // 4. Execute `EXPLAIN <query_sql>` and return the physical plan text.
    let explain_sql = if matches!(query_stmts[0], Statement::Explain(_)) {
        query_sql.to_string()
    } else {
        let stripped = query_sql.trim().trim_end_matches(';').trim();
        format!("EXPLAIN {stripped}")
    };

    match engine.execute_sql(&explain_sql) {
        Ok(ExecResult::Explain(plan)) => {
            let payload = json!({
                "query": query_sql,
                "plan": plan,
            });
            tool_json_result(&payload)
        }
        Ok(other) => tool_text_result(
            format!("Expected EXPLAIN plan output, got unexpected result: {other:?}"),
            true,
        ),
        Err(e) => tool_text_result(format!("EXPLAIN failed: {e}"), true),
    }
}

// ============================================================================
// SQL Sandbox & AST Inspection Helpers
// ============================================================================

/// Returns a rejection reason if `stmt` (or any nested statement inside `EXPLAIN` or a trigger)
/// touches host filesystem paths (`ATTACH DATABASE`, `DETACH DATABASE`, `VACUUM INTO`, or any
/// `VACUUM` when `reject_all_vacuum` is true).
fn forbidden_host_path_reason(stmt: &Statement, reject_all_vacuum: bool) -> Option<&'static str> {
    match stmt {
        Statement::AttachDatabase { .. } => {
            Some("ATTACH DATABASE is forbidden in read-only offline MCP mode")
        }
        Statement::DetachDatabase { .. } => {
            Some("DETACH DATABASE is forbidden in read-only offline MCP mode")
        }
        Statement::Vacuum { into: Some(_) } => {
            Some("VACUUM INTO is forbidden in read-only offline MCP mode")
        }
        Statement::Vacuum { into: None } if reject_all_vacuum => {
            Some("VACUUM is forbidden in sql_explain offline MCP sandbox")
        }
        Statement::Explain(inner) => forbidden_host_path_reason(inner, reject_all_vacuum),
        Statement::CreateTrigger(ct) => ct
            .body
            .iter()
            .find_map(|s| forbidden_host_path_reason(s, reject_all_vacuum)),
        _ => None,
    }
}

fn statement_kind_name(stmt: &Statement) -> &'static str {
    match stmt {
        Statement::CreateTable(_) => "CREATE TABLE",
        Statement::CreateVirtualTable(_) => "CREATE VIRTUAL TABLE",
        Statement::DropTable(_) => "DROP TABLE",
        Statement::CreateIndex(_) => "CREATE INDEX",
        Statement::DropIndex(_) => "DROP INDEX",
        Statement::CreateView(v) if v.live => "CREATE LIVE VIEW",
        Statement::CreateView(_) => "CREATE VIEW",
        Statement::DropView(v) if v.live => "DROP LIVE VIEW",
        Statement::DropView(_) => "DROP VIEW",
        Statement::CreateTrigger(_) => "CREATE TRIGGER",
        Statement::DropTrigger(_) => "DROP TRIGGER",
        Statement::AlterTable(_) => "ALTER TABLE",
        Statement::AlterDatabase(_) => "ALTER DATABASE",
        Statement::Insert(_) => "INSERT",
        Statement::Update(_) => "UPDATE",
        Statement::Delete(_) => "DELETE",
        Statement::Query(_) => "SELECT",
        Statement::Begin(_) => "BEGIN",
        Statement::Commit => "COMMIT",
        Statement::Rollback(_) => "ROLLBACK",
        Statement::Savepoint(_) => "SAVEPOINT",
        Statement::ReleaseSavepoint(_) => "RELEASE SAVEPOINT",
        Statement::SetConstraints { .. } => "SET CONSTRAINTS",
        Statement::AttachDatabase { .. } => "ATTACH DATABASE",
        Statement::DetachDatabase { .. } => "DETACH DATABASE",
        Statement::Vacuum { into: Some(_) } => "VACUUM INTO",
        Statement::Vacuum { into: None } => "VACUUM",
        Statement::Analyze { .. } => "ANALYZE",
        Statement::Explain(_) => "EXPLAIN",
    }
}

#[derive(Default)]
struct ParamCounter {
    positional: usize,
    max_indexed: usize,
}

impl ParamCounter {
    fn visit(&mut self, p: ParamRef) {
        match p {
            ParamRef::Positional => self.positional += 1,
            ParamRef::Indexed(idx) => {
                if idx > self.max_indexed {
                    self.max_indexed = idx;
                }
            }
        }
    }

    fn total(&self) -> usize {
        self.positional.max(self.max_indexed)
    }
}

fn inspect_statement(stmt: &Statement, objects: &mut BTreeSet<String>, params: &mut ParamCounter) {
    match stmt {
        Statement::CreateTable(ct) => {
            objects.insert(ct.name.clone());
            for col in &ct.columns {
                if let Some(d) = &col.default {
                    inspect_expr(d, objects, params);
                }
                if let Some(c) = &col.check {
                    inspect_expr(c, objects, params);
                }
                if let Some(fk) = &col.references {
                    objects.insert(fk.table.clone());
                }
                if let Some(g) = &col.generated {
                    inspect_expr(&g.expr, objects, params);
                }
            }
            for tc in &ct.constraints {
                match tc {
                    dinkydb_sql::TableConstraint::Check { expr, .. } => {
                        inspect_expr(expr, objects, params);
                    }
                    dinkydb_sql::TableConstraint::ForeignKey {
                        references_table, ..
                    } => {
                        objects.insert(references_table.clone());
                    }
                    _ => {}
                }
            }
        }
        Statement::CreateVirtualTable(vt) => {
            objects.insert(vt.name.clone());
        }
        Statement::DropTable(dt) => {
            objects.insert(dt.name.clone());
        }
        Statement::CreateIndex(ci) => {
            objects.insert(ci.name.clone());
            objects.insert(ci.table.clone());
            if let Some(w) = &ci.where_clause {
                inspect_expr(w, objects, params);
            }
        }
        Statement::DropIndex(di) => {
            objects.insert(di.name.clone());
        }
        Statement::CreateView(cv) => {
            objects.insert(cv.name.clone());
            inspect_query(&cv.query, objects, params);
        }
        Statement::DropView(dv) => {
            objects.insert(dv.name.clone());
        }
        Statement::CreateTrigger(ct) => {
            objects.insert(ct.name.clone());
            objects.insert(ct.table.clone());
            if let Some(w) = &ct.when {
                inspect_expr(w, objects, params);
            }
            for s in &ct.body {
                inspect_statement(s, objects, params);
            }
        }
        Statement::DropTrigger(dt) => {
            objects.insert(dt.name.clone());
        }
        Statement::AlterTable(at) => {
            objects.insert(at.table.clone());
            match &at.action {
                AlterTableAction::AddColumn(col) => {
                    if let Some(d) = &col.default {
                        inspect_expr(d, objects, params);
                    }
                    if let Some(c) = &col.check {
                        inspect_expr(c, objects, params);
                    }
                    if let Some(fk) = &col.references {
                        objects.insert(fk.table.clone());
                    }
                }
                AlterTableAction::RenameTable(new_name) => {
                    objects.insert(new_name.clone());
                }
                AlterTableAction::AlterColumnDefault {
                    default: Some(expr),
                    ..
                } => inspect_expr(expr, objects, params),
                AlterTableAction::AddIndex { name, .. }
                | AlterTableAction::DropIndex { name, .. } => {
                    objects.insert(name.clone());
                }
                _ => {}
            }
        }
        Statement::AlterDatabase(ad) => {
            inspect_expr(&ad.value, objects, params);
        }
        Statement::Insert(ins) => {
            objects.insert(ins.table.clone());
            match &ins.source {
                InsertSource::Values(rows) => {
                    for row in rows {
                        for expr in row {
                            inspect_expr(expr, objects, params);
                        }
                    }
                }
                InsertSource::Query(q) => inspect_query(q, objects, params),
            }
            if let Some(oc) = &ins.on_conflict {
                if let dinkydb_sql::ConflictAction::DoUpdate {
                    assignments,
                    where_clause,
                } = &oc.action
                {
                    inspect_assignments(assignments, objects, params);
                    if let Some(w) = where_clause {
                        inspect_expr(w, objects, params);
                    }
                }
            }
            inspect_select_items(&ins.returning, objects, params);
        }
        Statement::Update(upd) => {
            objects.insert(upd.table.clone());
            for j in &upd.joins {
                inspect_join(j, objects, params);
            }
            inspect_assignments(&upd.assignments, objects, params);
            if let Some(w) = &upd.where_clause {
                inspect_expr(w, objects, params);
            }
            inspect_select_items(&upd.returning, objects, params);
        }
        Statement::Delete(del) => {
            objects.insert(del.table.clone());
            if let Some(w) = &del.where_clause {
                inspect_expr(w, objects, params);
            }
            for o in &del.order_by {
                inspect_expr(&o.expr, objects, params);
            }
            if let Some(l) = &del.limit {
                inspect_expr(l, objects, params);
            }
            inspect_select_items(&del.returning, objects, params);
        }
        Statement::Query(q) => inspect_query(q, objects, params),
        Statement::Analyze { table: Some(t) } => {
            objects.insert(t.clone());
        }
        Statement::Explain(inner) => inspect_statement(inner, objects, params),
        Statement::Begin(_)
        | Statement::Commit
        | Statement::Rollback(_)
        | Statement::Savepoint(_)
        | Statement::ReleaseSavepoint(_)
        | Statement::SetConstraints { .. }
        | Statement::AttachDatabase { .. }
        | Statement::DetachDatabase { .. }
        | Statement::Vacuum { .. }
        | Statement::Analyze { table: None } => {}
    }
}

fn inspect_assignments(
    assignments: &[Assignment],
    objects: &mut BTreeSet<String>,
    params: &mut ParamCounter,
) {
    for a in assignments {
        inspect_expr(&a.value, objects, params);
    }
}

fn inspect_query(q: &Query, objects: &mut BTreeSet<String>, params: &mut ParamCounter) {
    if let Some(with) = &q.with {
        for cte in &with.ctes {
            inspect_query(&cte.query, objects, params);
        }
    }
    inspect_set_expr(&q.body, objects, params);
    for o in &q.order_by {
        inspect_expr(&o.expr, objects, params);
    }
    if let Some(l) = &q.limit {
        inspect_expr(l, objects, params);
    }
    if let Some(off) = &q.offset {
        inspect_expr(off, objects, params);
    }
}

fn inspect_set_expr(se: &SetExpr, objects: &mut BTreeSet<String>, params: &mut ParamCounter) {
    match se {
        SetExpr::Select(sel) => inspect_select(sel, objects, params),
        SetExpr::SetOperation { left, right, .. } => {
            inspect_set_expr(left, objects, params);
            inspect_set_expr(right, objects, params);
        }
        SetExpr::Query(q) => inspect_query(q, objects, params),
    }
}

fn inspect_select(sel: &SelectStmt, objects: &mut BTreeSet<String>, params: &mut ParamCounter) {
    inspect_select_items(&sel.projection, objects, params);
    for twj in &sel.from {
        inspect_table_factor(&twj.relation, objects, params);
        for j in &twj.joins {
            inspect_join(j, objects, params);
        }
    }
    if let Some(w) = &sel.where_clause {
        inspect_expr(w, objects, params);
    }
    for g in &sel.group_by {
        inspect_expr(g, objects, params);
    }
    if let Some(h) = &sel.having {
        inspect_expr(h, objects, params);
    }
}

fn inspect_select_items(
    items: &[SelectItem],
    objects: &mut BTreeSet<String>,
    params: &mut ParamCounter,
) {
    for item in items {
        if let SelectItem::Expr { expr, .. } = item {
            inspect_expr(expr, objects, params);
        }
    }
}

fn inspect_table_factor(
    tf: &TableFactor,
    objects: &mut BTreeSet<String>,
    params: &mut ParamCounter,
) {
    match tf {
        TableFactor::Table { name, .. } => {
            objects.insert(name.clone());
        }
        TableFactor::Derived { query, .. } => inspect_query(query, objects, params),
    }
}

fn inspect_join(j: &Join, objects: &mut BTreeSet<String>, params: &mut ParamCounter) {
    inspect_table_factor(&j.relation, objects, params);
    if let Some(on) = &j.on {
        inspect_expr(on, objects, params);
    }
}

fn inspect_expr(expr: &Expr, objects: &mut BTreeSet<String>, params: &mut ParamCounter) {
    match expr {
        Expr::Literal(_) | Expr::Column(_) => {}
        Expr::Param(p) => params.visit(*p),
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::Cast { expr, .. }
        | Expr::Collate { expr, .. }
        | Expr::Nested(expr) => inspect_expr(expr, objects, params),
        Expr::Binary { left, right, .. } => {
            inspect_expr(left, objects, params);
            inspect_expr(right, objects, params);
        }
        Expr::InList { expr, list, .. } => {
            inspect_expr(expr, objects, params);
            for item in list {
                inspect_expr(item, objects, params);
            }
        }
        Expr::InSubquery { expr, subquery, .. } => {
            inspect_expr(expr, objects, params);
            inspect_query(subquery, objects, params);
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            inspect_expr(expr, objects, params);
            inspect_expr(low, objects, params);
            inspect_expr(high, objects, params);
        }
        Expr::Like { expr, pattern, .. } => {
            inspect_expr(expr, objects, params);
            inspect_expr(pattern, objects, params);
        }
        Expr::Case {
            operand,
            when_clauses,
            else_clause,
        } => {
            if let Some(op) = operand {
                inspect_expr(op, objects, params);
            }
            for (w, t) in when_clauses {
                inspect_expr(w, objects, params);
                inspect_expr(t, objects, params);
            }
            if let Some(el) = else_clause {
                inspect_expr(el, objects, params);
            }
        }
        Expr::FunctionCall { args, over, .. } => {
            for a in args {
                if let FunctionArg::Expr(e) = a {
                    inspect_expr(e, objects, params);
                }
            }
            if let Some(w) = over {
                for p in &w.partition_by {
                    inspect_expr(p, objects, params);
                }
                for o in &w.order_by {
                    inspect_expr(&o.expr, objects, params);
                }
                if let Some(frame) = &w.frame {
                    inspect_frame_bound(&frame.start, objects, params);
                    if let Some(end) = &frame.end {
                        inspect_frame_bound(end, objects, params);
                    }
                }
            }
        }
        Expr::Exists { subquery, .. } | Expr::Subquery(subquery) => {
            inspect_query(subquery, objects, params);
        }
    }
}

fn inspect_frame_bound(
    bound: &WindowFrameBound,
    objects: &mut BTreeSet<String>,
    params: &mut ParamCounter,
) {
    match bound {
        WindowFrameBound::Preceding(e) | WindowFrameBound::Following(e) => {
            inspect_expr(e, objects, params);
        }
        WindowFrameBound::UnboundedPreceding
        | WindowFrameBound::CurrentRow
        | WindowFrameBound::UnboundedFollowing => {}
    }
}

// ============================================================================
// JSON Argument Validation Helpers
// ============================================================================

fn require_string<'a>(
    args: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("Missing or invalid string argument '{key}'"))
}

fn require_non_empty_string<'a>(
    args: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<&'a str, String> {
    let s = require_string(args, key)?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(format!("Argument '{key}' must not be empty"));
    }
    Ok(trimmed)
}

fn parse_optional_string<'a>(
    args: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(format!("Invalid argument '{key}': expected string")),
    }
}

fn parse_optional_limit(args: &serde_json::Map<String, Value>) -> Result<Option<usize>, String> {
    match args.get("limit") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(|n| Some(n as usize))
            .ok_or_else(|| "Invalid argument 'limit': expected non-negative integer".to_string()),
    }
}

fn parse_optional_u64(
    args: &serde_json::Map<String, Value>,
    key: &str,
    min: u64,
) -> Result<Option<u64>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => match v.as_u64() {
            Some(n) if n >= min => Ok(Some(n)),
            _ => Err(format!(
                "Invalid argument '{key}': expected integer >= {min}"
            )),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(req: Value) -> Value {
        let raw = handle_jsonrpc_line(&req.to_string()).expect("expected response");
        serde_json::from_str(&raw).expect("valid JSON response")
    }

    #[test]
    fn initialize_ping_and_notification_lifecycle() {
        let init = call(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "0.1" }
            }
        }));
        assert_eq!(init["jsonrpc"], "2.0");
        assert_eq!(init["id"], 1);
        assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(init["result"]["capabilities"]["tools"], json!({}));
        assert_eq!(init["result"]["serverInfo"]["name"], "dinkydb");
        assert_eq!(
            init["result"]["serverInfo"]["version"],
            env!("CARGO_PKG_VERSION")
        );

        assert!(handle_jsonrpc_line(
            &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }).to_string()
        )
        .is_none());
        assert!(handle_jsonrpc_line(
            &json!({ "jsonrpc": "2.0", "method": "notifications/cancelled" }).to_string()
        )
        .is_none());
        assert!(handle_jsonrpc_line("   ").is_none());

        let ping = call(json!({ "jsonrpc": "2.0", "id": "p-1", "method": "ping" }));
        assert_eq!(ping["id"], "p-1");
        assert_eq!(ping["result"], json!({}));
    }

    #[test]
    fn tools_list_exposes_all_eight_read_only_tools() {
        let resp = call(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }));
        let tools = resp["result"]["tools"].as_array().expect("tools array");
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            vec![
                "docs_list_topics",
                "docs_get_topic",
                "docs_get_item",
                "docs_search",
                "config_validate",
                "config_autotune_plan",
                "sql_parse",
                "sql_explain",
            ]
        );
        for t in tools {
            assert_eq!(t["inputSchema"]["type"], "object");
        }
    }

    #[test]
    fn docs_tools_work_against_embedded_tsv() {
        let list = call(json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": { "name": "docs_list_topics", "arguments": { "limit": 10 } }
        }));
        assert_eq!(list["result"]["isError"], false);
        let list_payload: Value =
            serde_json::from_str(list["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert!(list_payload["total"].as_u64().unwrap() >= 1);

        let first_topic = list_payload["topics"][0]["name"].as_str().unwrap();
        let topic_resp = call(json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": "docs_get_topic", "arguments": { "name": first_topic, "limit": 2 } }
        }));
        assert_eq!(topic_resp["result"]["isError"], false);
        let topic_payload: Value =
            serde_json::from_str(topic_resp["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(topic_payload["topic"]["name"], first_topic);

        let first_item = embedded_catalog().items[0].item.as_str();
        let item_resp = call(json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": { "name": "docs_get_item", "arguments": { "name": first_item } }
        }));
        assert_eq!(item_resp["result"]["isError"], false);
        assert!(item_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains(first_item));

        let search_resp = call(json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": { "name": "docs_search", "arguments": { "query": "buffer", "limit": 5 } }
        }));
        assert_eq!(search_resp["result"]["isError"], false);
    }

    #[test]
    fn config_validate_and_autotune_plan_work_in_memory() {
        let toml = r#"
profile = "htap-fast"

[storage]
verify_checksums_on_read = false

[memory]
buffer_pool_mib = 2
hot_record_tier_mib = 32

[encryption]
enabled = true
tpm2 = "off"
recovery_slot = false
"#;
        let val_resp = call(json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": { "name": "config_validate", "arguments": { "toml": toml } }
        }));
        assert_eq!(val_resp["result"]["isError"], false);
        let payload: Value =
            serde_json::from_str(val_resp["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(payload["valid"], true);
        let warnings: Vec<&str> = payload["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(warnings.iter().any(|w| w.contains("hot_record_tier_mib")));
        assert!(warnings.iter().any(|w| w.contains("buffer_pool_mib")));
        assert!(warnings
            .iter()
            .any(|w| w.contains("verify_checksums_on_read")));
        assert!(warnings.iter().any(|w| w.contains("encryption.enabled")));

        // Invalid TOML returns tool error
        let bad_toml = call(json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": { "name": "config_validate", "arguments": { "toml": "unknown_key = 123\n" } }
        }));
        assert_eq!(bad_toml["result"]["isError"], true);

        // Synthetic autotune plan (zero host scanning)
        let plan_resp = call(json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": {
                "name": "config_autotune_plan",
                "arguments": {
                    "ram_mib": 8192,
                    "cpus": 8,
                    "db_count": 3,
                    "storage_class": "nvme"
                }
            }
        }));
        assert_eq!(plan_resp["result"]["isError"], false);
        let plan_json: Value =
            serde_json::from_str(plan_resp["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(plan_json["plan"]["resources"]["storage_class"], "nvme");
        assert_eq!(plan_json["plan"]["resources"]["logical_cpus"], 8);
        assert_eq!(plan_json["plan"]["workload"]["db_count"], 3);
        assert!(plan_json["summary"].as_str().unwrap().contains("disk=nvme"));
    }

    #[test]
    fn sql_parse_and_sql_explain_work_in_memory() {
        let parse_resp = call(json!({
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {
                "name": "sql_parse",
                "arguments": {
                    "sql": "SELECT u.id, o.total FROM users u JOIN orders o ON u.id = o.user_id WHERE u.id = ? AND o.total > ?;"
                }
            }
        }));
        assert_eq!(parse_resp["result"]["isError"], false);
        let parsed: Value =
            serde_json::from_str(parse_resp["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(parsed["statement_count"], 1);
        assert_eq!(parsed["statement_kinds"], json!(["SELECT"]));
        assert_eq!(parsed["objects"], json!(["orders", "users"]));
        assert_eq!(parsed["parameter_count"], 2);

        let explain_resp = call(json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "sql_explain",
                "arguments": {
                    "schema_sql": "CREATE TABLE users (id INT PRIMARY KEY, email TEXT); CREATE INDEX idx_users_email ON users (email);",
                    "query_sql": "SELECT id FROM users WHERE email = 'alice@example.com'"
                }
            }
        }));
        assert_eq!(explain_resp["result"]["isError"], false);
        let explained: Value = serde_json::from_str(
            explain_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let plan_text = explained["plan"].as_str().unwrap();
        assert!(!plan_text.trim().is_empty());
        assert!(plan_text.contains("users") || plan_text.contains("idx_users_email"));
    }

    #[test]
    fn sandbox_rejects_attach_detach_and_vacuum_into() {
        // 1. sql_parse rejects ATTACH DATABASE '/etc/passwd' AS x
        let attach_parse = call(json!({
            "jsonrpc": "2.0",
            "id": 40,
            "method": "tools/call",
            "params": {
                "name": "sql_parse",
                "arguments": { "sql": "ATTACH DATABASE '/etc/passwd' AS x" }
            }
        }));
        assert_eq!(attach_parse["result"]["isError"], true);
        assert!(attach_parse["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("ATTACH DATABASE"));

        // 2. sql_parse rejects DETACH DATABASE and VACUUM INTO
        let detach_parse = call(json!({
            "jsonrpc": "2.0",
            "id": 41,
            "method": "tools/call",
            "params": { "name": "sql_parse", "arguments": { "sql": "DETACH DATABASE x" } }
        }));
        assert_eq!(detach_parse["result"]["isError"], true);

        let vacuum_parse = call(json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": {
                "name": "sql_parse",
                "arguments": { "sql": "VACUUM INTO '/tmp/escape.dinky'" }
            }
        }));
        assert_eq!(vacuum_parse["result"]["isError"], true);
        assert!(vacuum_parse["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("VACUUM INTO"));

        // 3. sql_explain rejects ATTACH in schema_sql and query_sql and VACUUM INTO
        let attach_schema = call(json!({
            "jsonrpc": "2.0",
            "id": 43,
            "method": "tools/call",
            "params": {
                "name": "sql_explain",
                "arguments": {
                    "schema_sql": "ATTACH DATABASE '/etc/passwd' AS x;",
                    "query_sql": "SELECT 1"
                }
            }
        }));
        assert_eq!(attach_schema["result"]["isError"], true);

        let attach_query = call(json!({
            "jsonrpc": "2.0",
            "id": 44,
            "method": "tools/call",
            "params": {
                "name": "sql_explain",
                "arguments": {
                    "query_sql": "ATTACH DATABASE '/etc/passwd' AS x"
                }
            }
        }));
        assert_eq!(attach_query["result"]["isError"], true);

        let vacuum_explain = call(json!({
            "jsonrpc": "2.0",
            "id": 45,
            "method": "tools/call",
            "params": {
                "name": "sql_explain",
                "arguments": {
                    "schema_sql": "VACUUM INTO '/tmp/out.dinky';",
                    "query_sql": "SELECT 1"
                }
            }
        }));
        assert_eq!(vacuum_explain["result"]["isError"], true);
    }

    #[test]
    fn jsonrpc_errors_are_well_formed() {
        let parse_err: Value =
            serde_json::from_str(&handle_jsonrpc_line("{not json").unwrap()).unwrap();
        assert_eq!(parse_err["error"]["code"], JSONRPC_PARSE_ERROR);
        assert_eq!(parse_err["id"], Value::Null);

        let invalid_req = call(json!({ "jsonrpc": "1.0", "id": 3, "method": "ping" }));
        assert_eq!(invalid_req["error"]["code"], JSONRPC_INVALID_REQUEST);

        let bad_method = call(json!({ "jsonrpc": "2.0", "id": 4, "method": "nope/nope" }));
        assert_eq!(bad_method["error"]["code"], JSONRPC_METHOD_NOT_FOUND);

        let missing_name =
            call(json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {} }));
        assert_eq!(missing_name["error"]["code"], JSONRPC_INVALID_PARAMS);

        let unknown_tool = call(json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": { "name": "shell_exec", "arguments": {} }
        }));
        assert_eq!(unknown_tool["error"]["code"], JSONRPC_INVALID_PARAMS);
    }
}
