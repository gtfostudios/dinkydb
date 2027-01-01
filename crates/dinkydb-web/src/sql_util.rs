//! SQL safety classification, `{{param}}` extraction & typed binding, `SELECT` auto-LIMIT guard,
//! identifier allowlisting/quoting, JSON <-> `Value` codecs, and quote-aware statement splitting.

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

use base64::Engine as _;
use dinkydb::{format_unix_utc, parse_timestamp_value_secs};
use dinkydb_client::{classify_sql_report, SqlSafetyClass};
use dinkydb_core::{decimal_to_f64, format_decimal, parse_decimal_str, Value};
use serde_json::{Map as JsonMap, Number as JsonNumber, Value as JsonValue};

use crate::types::{SqlClassifyDto, TruncatedCellDto};

/// Maximum valid SQL identifier length accepted by DDL and grid helpers.
const MAX_IDENT_LEN: usize = 128;

/// Converts [`SqlSafetyClass`] into its canonical wire string (`readonly` | `safe_write` | `destructive`).
pub fn safety_class_str(class: SqlSafetyClass) -> &'static str {
    match class {
        SqlSafetyClass::ReadOnly => "readonly",
        SqlSafetyClass::SafeWrite => "safe_write",
        SqlSafetyClass::Destructive => "destructive",
    }
}

/// Validates that `name` is a safe SQL identifier (non-empty, bounded length, no NUL/control chars).
pub fn validate_ident(name: &str) -> Result<&str, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_IDENT_LEN {
        return Err(format!(
            "invalid SQL identifier length (must be 1..={MAX_IDENT_LEN})"
        ));
    }
    if trimmed
        .bytes()
        .any(|b| b == 0 || (b < 0x20 && b != b' ') || b == 0x7f)
    {
        return Err("identifier contains forbidden control characters".into());
    }
    Ok(trimmed)
}

/// Double-quotes a validated SQL identifier, doubling any embedded `"` characters.
pub fn quote_ident(name: &str) -> Result<String, String> {
    let valid = validate_ident(name)?;
    let escaped = valid.replace('"', "\"\"");
    Ok(format!("\"{escaped}\""))
}

/// Validates a database name matching `dinkydb-server` naming rules (ASCII alphanumeric, `_`, `-`).
pub fn validate_db_name(name: &str) -> Result<&str, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("database name must be 1..=64 characters".into());
    }
    if trimmed.starts_with('_') || trimmed.starts_with('-') {
        return Err("database name cannot start with '_' or '-'".into());
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("database name may only contain ASCII letters, digits, '_' or '-'".into());
    }
    Ok(trimmed)
}

/// Escapes a SQL single-quoted string literal (`'` -> `''`).
pub fn quote_sql_string(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Classifies SQL, extracts `{{param}}` placeholder names, and checks for bare `SELECT` without `LIMIT`.
pub fn inspect_sql(sql: &str) -> SqlClassifyDto {
    let report = classify_sql_report(sql);
    let params = extract_template_params(sql);
    let is_select_without_limit = is_bare_select_without_limit(sql);
    SqlClassifyDto {
        safety_class: safety_class_str(report.class).to_string(),
        reasons: vec![report.reason.to_string()],
        params,
        statement_count: report.statement_count,
        is_select_without_limit,
    }
}

/// Extracts unique `{{param_name}}` placeholders outside string literals and comments,
/// preserving first-seen order.
pub fn extract_template_params(sql: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    scan_sql_template(sql, |name| {
        if seen.insert(name.to_string()) {
            out.push(name.to_string());
        }
    });
    out
}

/// Rewrites `{{param_name}}` placeholders outside quotes/comments into positional `?` markers
/// and returns the bound [`Value`] vector in exact positional order.
pub fn bind_template_params(
    sql: &str,
    params: &BTreeMap<String, JsonValue>,
) -> Result<(String, Vec<Value>), String> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut out_sql = String::with_capacity(sql.len());
    let mut bound = Vec::new();

    while i < len {
        // 1. Copy line comments verbatim (`-- ...` or `# ...`).
        if (bytes[i] == b'-' && i + 1 < len && bytes[i + 1] == b'-') || bytes[i] == b'#' {
            let start = i;
            i += if bytes[i] == b'-' { 2 } else { 1 };
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            out_sql.push_str(&sql[start..i]);
            continue;
        }
        // 2. Copy block comments verbatim (`/* ... */`).
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            let mut nest = 1usize;
            while i < len && nest > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    nest += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    nest -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            out_sql.push_str(&sql[start..i]);
            continue;
        }
        // 3. Copy single/double/backtick quoted literals verbatim.
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            let quote = bytes[i];
            let start = i;
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && quote != b'`' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    if i < len && bytes[i] == quote {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            out_sql.push_str(&sql[start..i]);
            continue;
        }
        // 4. Match `{{ident}}` outside quotes/comments.
        if bytes[i] == b'{' && i + 1 < len && bytes[i + 1] == b'{' {
            if let Some((name, end_idx)) = parse_mustache_at(sql, i) {
                let raw_val = params
                    .get(name)
                    .ok_or_else(|| format!("missing SQL parameter '{{{{{name}}}}}'"))?;
                bound.push(json_to_value(raw_val, None)?);
                out_sql.push('?');
                i = end_idx;
                continue;
            }
        }
        let ch = sql[i..].chars().next().unwrap();
        out_sql.push(ch);
        i += ch.len_utf8();
    }

    Ok((out_sql, bound))
}

fn scan_sql_template<F: FnMut(&str)>(sql: &str, mut on_param: F) {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        if (bytes[i] == b'-' && i + 1 < len && bytes[i + 1] == b'-') || bytes[i] == b'#' {
            i += if bytes[i] == b'-' { 2 } else { 1 };
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut nest = 1usize;
            while i < len && nest > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    nest += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    nest -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            let quote = bytes[i];
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && quote != b'`' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    if i < len && bytes[i] == quote {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'{' && i + 1 < len && bytes[i + 1] == b'{' {
            if let Some((name, end_idx)) = parse_mustache_at(sql, i) {
                on_param(name);
                i = end_idx;
                continue;
            }
        }
        i += 1;
    }
}

fn parse_mustache_at(sql: &str, start: usize) -> Option<(&str, usize)> {
    let rest = &sql[start + 2..];
    let close = rest.find("}}")?;
    let inner = rest[..close].trim();
    if inner.is_empty()
        || inner.len() > 64
        || !inner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    Some((inner, start + 2 + close + 2))
}

/// Returns `true` when `sql` is a single top-level `SELECT` (or `WITH ... SELECT`) statement
/// lacking a top-level `LIMIT` clause.
pub fn is_bare_select_without_limit(sql: &str) -> bool {
    let stmts = split_sql_statements(sql);
    if stmts.len() != 1 {
        return false;
    }
    let words = top_level_words(&stmts[0]);
    let Some(first) = words.first().map(String::as_str) else {
        return false;
    };
    let is_select = if first == "SELECT" {
        true
    } else if first == "WITH" {
        words
            .iter()
            .skip(1)
            .find(|w| {
                matches!(
                    w.as_str(),
                    "SELECT" | "INSERT" | "UPDATE" | "DELETE" | "REPLACE" | "MERGE"
                )
            })
            .is_some_and(|w| w == "SELECT")
    } else {
        false
    };
    if !is_select {
        return false;
    }
    // Single-row probes without FROM (`SELECT 1`, `SELECT VERSION()`) do not need auto-LIMIT.
    if !words.iter().any(|w| w == "FROM") {
        return false;
    }
    !words.iter().any(|w| w == "LIMIT")
}

/// Appends `LIMIT <limit>` to a single bare `SELECT` statement when missing, returning
/// `(effective_sql, Some(limit))` if rewritten or `(original, None)` otherwise.
pub fn apply_select_limit_guard(sql: &str, limit: usize) -> (String, Option<usize>) {
    let limit = limit.clamp(1, 50_000);
    if !is_bare_select_without_limit(sql) {
        return (sql.to_string(), None);
    }
    let trimmed = sql.trim_end();
    let without_semi = trimmed.trim_end_matches(';').trim_end();
    (format!("{without_semi} LIMIT {limit}"), Some(limit))
}

fn top_level_words(sql: &str) -> Vec<String> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut out = Vec::new();
    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if (b == b'-' && i + 1 < len && bytes[i + 1] == b'-') || b == b'#' {
            i += if b == b'-' { 2 } else { 1 };
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut nest = 1usize;
            while i < len && nest > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    nest += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    nest -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if matches!(b, b'\'' | b'"' | b'`') {
            let q = b;
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && q != b'`' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    if i < len && bytes[i] == q {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            depth = depth.saturating_add(1);
            i += 1;
            continue;
        }
        if b == b')' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if depth == 0 {
                out.push(sql[start..i].to_ascii_uppercase());
            }
            continue;
        }
        i += 1;
    }
    out
}

/// Splits a multi-statement SQL script on top-level `;` outside quotes and comments.
pub fn split_sql_statements(sql: &str) -> Vec<String> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut stmt_start = 0usize;
    let mut depth = 0usize;
    let mut out = Vec::new();

    while i < len {
        let b = bytes[i];
        if (b == b'-' && i + 1 < len && bytes[i + 1] == b'-') || b == b'#' {
            i += if b == b'-' { 2 } else { 1 };
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut nest = 1usize;
            while i < len && nest > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    nest += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    nest -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if matches!(b, b'\'' | b'"' | b'`') {
            let q = b;
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && q != b'`' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    if i < len && bytes[i] == q {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            depth = depth.saturating_add(1);
        } else if b == b')' {
            depth = depth.saturating_sub(1);
        } else if b == b';' && depth == 0 {
            let piece = sql[stmt_start..i].trim();
            if !piece.is_empty() && has_non_comment_sql(piece) {
                out.push(piece.to_string());
            }
            stmt_start = i + 1;
        }
        i += 1;
    }

    let tail = sql[stmt_start..].trim();
    if !tail.is_empty() && has_non_comment_sql(tail) {
        out.push(tail.to_string());
    }
    out
}

fn has_non_comment_sql(sql: &str) -> bool {
    !top_level_words(sql).is_empty()
}

/// Converts a [`Value`] to a JSON representation suitable for the desktop grid, optionally
/// truncating long text/blob previews to `max_cell_chars` and returning `(json, full_len_if_truncated)`.
pub fn value_to_json(v: &Value, max_cell_chars: Option<usize>) -> (JsonValue, Option<usize>) {
    match v {
        Value::Null => (JsonValue::Null, None),
        Value::Int(i) => (JsonValue::Number(JsonNumber::from(*i)), None),
        Value::Float(f) => match JsonNumber::from_f64(*f) {
            Some(n) => (JsonValue::Number(n), None),
            None => (JsonValue::String(f.to_string()), None),
        },
        Value::Decimal(m, s) => {
            let formatted = format_decimal(*m, *s);
            let _ = decimal_to_f64(*m, *s);
            (JsonValue::String(formatted), None)
        }
        Value::Bool(b) => (JsonValue::Bool(*b), None),
        Value::Timestamp(ts) => (JsonValue::String(format_unix_utc(*ts, true)), None),
        Value::Uuid(u) => (
            JsonValue::String(format!(
                "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
            )),
            None,
        ),
        Value::Ip(ip) => (JsonValue::String(ip.to_string()), None),
        Value::Text(s) => {
            let char_len = s.chars().count();
            if let Some(cap) = max_cell_chars {
                if cap > 0 && char_len > cap {
                    let preview: String = s.chars().take(cap).collect();
                    return (JsonValue::String(preview), Some(char_len));
                }
            }
            (JsonValue::String(s.clone()), None)
        }
        Value::Blob(bytes) => {
            let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
            let full_len = b64.len();
            if let Some(cap) = max_cell_chars {
                if cap > 0 && full_len > cap {
                    let preview = format!("base64:{}", &b64[..cap.min(full_len)]);
                    return (JsonValue::String(preview), Some(bytes.len()));
                }
            }
            (JsonValue::String(format!("base64:{b64}")), None)
        }
    }
}

/// Converts a matrix of [`Value`] rows into JSON rows and collects truncated cell descriptors.
pub fn rows_to_json(
    rows: &[Vec<Value>],
    max_cell_chars: Option<usize>,
) -> (Vec<Vec<JsonValue>>, Vec<TruncatedCellDto>) {
    let mut json_rows = Vec::with_capacity(rows.len());
    let mut truncated = Vec::new();
    for (r_idx, row) in rows.iter().enumerate() {
        let mut out_row = Vec::with_capacity(row.len());
        for (c_idx, cell) in row.iter().enumerate() {
            let (jv, trunc_len) = value_to_json(cell, max_cell_chars);
            if let Some(full_len) = trunc_len {
                truncated.push(TruncatedCellDto {
                    row: r_idx,
                    col: c_idx,
                    full_len,
                });
            }
            out_row.push(jv);
        }
        json_rows.push(out_row);
    }
    (json_rows, truncated)
}

/// Converts a JSON value into a typed [`Value`], using an optional SQL column `data_type` hint.
pub fn json_to_value(v: &JsonValue, type_hint: Option<&str>) -> Result<Value, String> {
    if v.is_null() {
        return Ok(Value::Null);
    }
    let hint = type_hint.map(|s| s.trim().to_ascii_uppercase());
    match hint.as_deref() {
        Some(h) if h.starts_with("INT") || h.starts_with("BIGINT") => match v {
            JsonValue::Number(n) => n
                .as_i64()
                .map(Value::Int)
                .ok_or_else(|| format!("invalid integer value: {v}")),
            JsonValue::String(s) => s
                .trim()
                .parse::<i64>()
                .map(Value::Int)
                .map_err(|_| format!("invalid integer string '{s}'")),
            JsonValue::Bool(b) => Ok(Value::Int(i64::from(*b))),
            _ => Err(format!("expected integer value, got {v}")),
        },
        Some(h) if h.starts_with("FLOAT") || h.starts_with("DOUBLE") => match v {
            JsonValue::Number(n) => n
                .as_f64()
                .map(Value::Float)
                .ok_or_else(|| format!("invalid float value: {v}")),
            JsonValue::String(s) => s
                .trim()
                .parse::<f64>()
                .map(Value::Float)
                .map_err(|_| format!("invalid float string '{s}'")),
            _ => Err(format!("expected float value, got {v}")),
        },
        Some(h) if h.starts_with("DECIMAL") => {
            let raw = match v {
                JsonValue::String(s) => s.clone(),
                JsonValue::Number(n) => n.to_string(),
                _ => return Err(format!("expected decimal value, got {v}")),
            };
            let (m, s) =
                parse_decimal_str(raw.trim()).ok_or_else(|| format!("invalid decimal '{raw}'"))?;
            Ok(Value::Decimal(m, s))
        }
        Some(h) if h.starts_with("BOOL") || h.starts_with("TINYINT") => match v {
            JsonValue::Bool(b) => Ok(Value::Bool(*b)),
            JsonValue::Number(n) => Ok(Value::Bool(n.as_i64().unwrap_or(0) != 0)),
            JsonValue::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" | "on" => Ok(Value::Bool(true)),
                "false" | "0" | "no" | "off" => Ok(Value::Bool(false)),
                _ => Err(format!("invalid boolean string '{s}'")),
            },
            _ => Err(format!("expected boolean value, got {v}")),
        },
        Some(h) if h.starts_with("TIMESTAMP") => match v {
            JsonValue::Number(n) => n
                .as_i64()
                .map(Value::Timestamp)
                .ok_or_else(|| format!("invalid timestamp number: {v}")),
            JsonValue::String(s) => parse_timestamp_value_secs(s)
                .or_else(|| s.trim().parse::<i64>().ok())
                .map(Value::Timestamp)
                .ok_or_else(|| format!("invalid timestamp '{s}'")),
            _ => Err(format!("expected timestamp value, got {v}")),
        },
        Some("UUID") => match v {
            JsonValue::String(s) => parse_uuid_bytes(s).map(Value::Uuid),
            _ => Err(format!("expected UUID string, got {v}")),
        },
        Some("IP") => match v {
            JsonValue::String(s) => s
                .trim()
                .parse::<IpAddr>()
                .map(Value::Ip)
                .map_err(|_| format!("invalid IP address '{s}'")),
            _ => Err(format!("expected IP string, got {v}")),
        },
        Some("BLOB") => match v {
            JsonValue::String(s) => {
                let raw = s.strip_prefix("base64:").unwrap_or(s);
                base64::engine::general_purpose::STANDARD
                    .decode(raw)
                    .map(Value::Blob)
                    .map_err(|e| format!("invalid base64 blob: {e}"))
            }
            _ => Err(format!("expected base64 blob string, got {v}")),
        },
        Some("JSONB") | Some("JSON") => match v {
            JsonValue::String(s) => Ok(Value::Text(s.clone())),
            other => Ok(Value::Text(other.to_string())),
        },
        _ => match v {
            JsonValue::Null => Ok(Value::Null),
            JsonValue::Bool(b) => Ok(Value::Bool(*b)),
            JsonValue::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Ok(Value::Int(i))
                } else if let Some(f) = n.as_f64() {
                    Ok(Value::Float(f))
                } else {
                    Ok(Value::Text(n.to_string()))
                }
            }
            JsonValue::String(s) => {
                if let Some(b64) = s.strip_prefix("base64:") {
                    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64) {
                        return Ok(Value::Blob(bytes));
                    }
                }
                Ok(Value::Text(s.clone()))
            }
            JsonValue::Array(_) | JsonValue::Object(_) => Ok(Value::Text(v.to_string())),
        },
    }
}

fn parse_uuid_bytes(raw: &str) -> Result<[u8; 16], String> {
    let hex: String = raw.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return Err(format!("invalid UUID '{raw}'"));
    }
    let mut out = [0u8; 16];
    let (chunks, _) = hex.as_bytes().as_chunks::<2>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let pair = std::str::from_utf8(chunk).map_err(|_| "invalid UUID")?;
        out[idx] = u8::from_str_radix(pair, 16).map_err(|_| format!("invalid UUID '{raw}'"))?;
    }
    Ok(out)
}

/// Converts a single [`Value`] into a SQL literal string (used exclusively by SQL export).
pub fn value_to_sql_literal(v: &Value) -> String {
    match v {
        Value::Null => "NULL".to_string(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => {
            if f.is_finite() {
                f.to_string()
            } else {
                "NULL".to_string()
            }
        }
        Value::Decimal(m, s) => format_decimal(*m, *s),
        Value::Bool(b) => {
            if *b {
                "TRUE".to_string()
            } else {
                "FALSE".to_string()
            }
        }
        Value::Timestamp(ts) => quote_sql_string(&format_unix_utc(*ts, true)),
        Value::Text(s) => quote_sql_string(s),
        Value::Blob(b) => {
            let mut hex = String::with_capacity(b.len() * 2 + 3);
            hex.push_str("X'");
            for byte in b {
                hex.push_str(&format!("{byte:02x}"));
            }
            hex.push('\'');
            hex
        }
        Value::Uuid(u) => quote_sql_string(&format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
        )),
        Value::Ip(ip) => quote_sql_string(&ip.to_string()),
    }
}

/// Helper for turning a JSON object row into a typed `(columns, values)` tuple using schema column types.
pub fn extract_typed_row_map(
    map: &JsonMap<String, JsonValue>,
    col_types: &BTreeMap<String, String>,
) -> Result<Vec<(String, Value)>, String> {
    let mut out = Vec::with_capacity(map.len());
    for (k, v) in map {
        let matched = col_types
            .iter()
            .find(|(cname, _)| cname.eq_ignore_ascii_case(k))
            .ok_or_else(|| format!("unknown column '{k}'"))?;
        let val = json_to_value(v, Some(matched.1.as_str()))?;
        out.push((matched.0.clone(), val));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_and_binds_mustache_params_skipping_quotes_and_comments() {
        let sql = "SELECT * FROM users -- {{ignored_comment}}\nWHERE email = {{email}} AND note != '{{literal}}' AND age >= {{min_age}} AND alt = {{email}}";
        let params = extract_template_params(sql);
        assert_eq!(params, vec!["email".to_string(), "min_age".to_string()]);

        let mut map = BTreeMap::new();
        map.insert("email".into(), JsonValue::String("a@b.test".into()));
        map.insert("min_age".into(), JsonValue::Number(21.into()));
        let (rewritten, vals) = bind_template_params(sql, &map).unwrap();
        assert!(rewritten
            .contains("WHERE email = ? AND note != '{{literal}}' AND age >= ? AND alt = ?"));
        assert_eq!(
            vals,
            vec![
                Value::Text("a@b.test".into()),
                Value::Int(21),
                Value::Text("a@b.test".into()),
            ]
        );
    }

    #[test]
    fn classifies_sql_and_applies_select_limit_guard() {
        let ro = inspect_sql("SELECT id, name FROM items WHERE active = 1;");
        assert_eq!(ro.safety_class, "readonly");
        assert!(ro.is_select_without_limit);
        let (limited, applied) = apply_select_limit_guard("SELECT id FROM items;", 100);
        assert_eq!(limited, "SELECT id FROM items LIMIT 100");
        assert_eq!(applied, Some(100));

        let already = inspect_sql("SELECT id FROM items LIMIT 10");
        assert!(!already.is_select_without_limit);

        let sw = inspect_sql("DELETE FROM items WHERE id = 1");
        assert_eq!(sw.safety_class, "safe_write");

        let dest = inspect_sql("DELETE FROM items");
        assert_eq!(dest.safety_class, "destructive");
    }

    #[test]
    fn splits_multi_statement_sql_respecting_quotes() {
        let stmts = split_sql_statements(
            "INSERT INTO t VALUES ('a;b'); -- comment;\nUPDATE t SET v = 'x' WHERE id = 1;",
        );
        assert_eq!(stmts.len(), 2);
        assert_eq!(stmts[0], "INSERT INTO t VALUES ('a;b')");
        assert!(stmts[1].ends_with("WHERE id = 1"));
    }
}
