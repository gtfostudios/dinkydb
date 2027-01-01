//! Streaming CSV, JSON, NDJSON, and SQL import/export helpers.

use std::collections::BTreeMap;
use std::time::Instant;

use dinkydb_core::Value;
use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::backend::{Backend, BackendSqlResult, WebError};
use crate::sql_util::{
    json_to_value, quote_ident, split_sql_statements, value_to_json, value_to_sql_literal,
};
use crate::types::{ImportErrorDto, ImportResultDto};

/// Rendered export attachment ready for chunked HTTP download.
pub struct ExportedPayload {
    pub content_type: &'static str,
    pub filename: String,
    pub body: Vec<u8>,
}

/// Exports either a table (`SELECT * FROM "<table>"`) or custom read-only `sql` into CSV, JSON,
/// NDJSON, or SQL `INSERT` format.
pub fn export_data(
    backend: &dyn Backend,
    db: &str,
    format: &str,
    table: Option<&str>,
    sql: Option<&str>,
) -> Result<ExportedPayload, WebError> {
    let fmt = format.trim().to_ascii_lowercase();
    if !matches!(fmt.as_str(), "csv" | "json" | "ndjson" | "sql") {
        return Err(WebError::InvalidParams(format!(
            "unsupported export format '{format}' (expected csv|json|ndjson|sql)"
        )));
    }

    let (query, base_name, target_table) = match (
        table.map(str::trim).filter(|s| !s.is_empty()),
        sql.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(t), None) => {
            // Verify table exists in schema before querying (strict allowlist).
            let desc = backend.describe_table(db, t)?;
            let qt = quote_ident(&desc.table).map_err(WebError::InvalidParams)?;
            (
                format!("SELECT * FROM {qt}"),
                desc.table.clone(),
                desc.table,
            )
        }
        (_, Some(q)) => {
            let tbl = table
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("export")
                .to_string();
            (q.to_string(), format!("{db}_query"), tbl)
        }
        (None, None) => {
            return Err(WebError::InvalidParams(
                "export requires either 'table' or 'sql' query parameter".into(),
            ));
        }
    };

    let (columns, rows) = match backend.execute_sql(db, &query, &[], None)? {
        BackendSqlResult::Rows { columns, rows, .. } => (columns, rows),
        _ => (Vec::new(), Vec::new()),
    };

    let safe_base: String = base_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();

    match fmt.as_str() {
        "csv" => {
            let body = encode_csv(&columns, &rows);
            Ok(ExportedPayload {
                content_type: "text/csv; charset=utf-8",
                filename: format!("{safe_base}.csv"),
                body,
            })
        }
        "json" => {
            let body = encode_json_array(&columns, &rows);
            Ok(ExportedPayload {
                content_type: "application/json; charset=utf-8",
                filename: format!("{safe_base}.json"),
                body,
            })
        }
        "ndjson" => {
            let body = encode_ndjson(&columns, &rows);
            Ok(ExportedPayload {
                content_type: "application/x-ndjson; charset=utf-8",
                filename: format!("{safe_base}.ndjson"),
                body,
            })
        }
        "sql" => {
            let body = encode_sql_inserts(&target_table, &columns, &rows)?;
            Ok(ExportedPayload {
                content_type: "application/sql; charset=utf-8",
                filename: format!("{safe_base}.sql"),
                body,
            })
        }
        _ => unreachable!(),
    }
}

/// Imports CSV, JSON array, NDJSON, or SQL script payload into `db` with batched inserts and
/// per-line error collection.
#[allow(clippy::too_many_arguments)]
pub fn import_data(
    backend: &dyn Backend,
    db: &str,
    format: &str,
    table: Option<&str>,
    has_header: bool,
    delimiter: char,
    batch_size: usize,
    raw_body: &[u8],
) -> Result<ImportResultDto, WebError> {
    let started = Instant::now();
    let fmt = format.trim().to_ascii_lowercase();
    let batch_size = batch_size.clamp(1, 5000);
    let text = std::str::from_utf8(raw_body)
        .map_err(|_| WebError::InvalidParams("import body must be valid UTF-8".into()))?;

    let mut rows_imported = 0u64;
    let mut statements_executed = 0u64;
    let mut errors: Vec<ImportErrorDto> = Vec::new();

    match fmt.as_str() {
        "sql" => {
            let stmts = split_sql_statements(text);
            for (idx, stmt) in stmts.iter().enumerate() {
                match backend.execute_sql(db, stmt, &[], None) {
                    Ok(BackendSqlResult::Affected { affected_rows, .. }) => {
                        statements_executed += 1;
                        rows_imported = rows_imported.saturating_add(affected_rows);
                    }
                    Ok(_) => {
                        statements_executed += 1;
                    }
                    Err(e) => {
                        errors.push(ImportErrorDto {
                            line: idx + 1,
                            message: e.to_string(),
                        });
                    }
                }
            }
        }
        "csv" => {
            let tbl = table
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    WebError::InvalidParams("CSV import requires 'table' parameter".into())
                })?;
            let desc = backend.describe_table(db, tbl)?;
            let col_types: BTreeMap<String, String> = desc
                .columns
                .iter()
                .map(|c| (c.name.to_ascii_lowercase(), c.data_type.clone()))
                .collect();
            let parsed_rows = parse_csv(text, delimiter);
            if parsed_rows.is_empty() {
                return Ok(ImportResultDto {
                    rows_imported: 0,
                    statements_executed: 0,
                    errors,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                });
            }

            let (headers, start_idx) = if has_header {
                (parsed_rows[0].clone(), 1usize)
            } else {
                (
                    desc.columns.iter().map(|c| c.name.clone()).collect(),
                    0usize,
                )
            };

            // Validate every header against the table's schema allowlist.
            let mut canonical_cols = Vec::with_capacity(headers.len());
            for h in &headers {
                let matched = desc
                    .columns
                    .iter()
                    .find(|c| c.name.eq_ignore_ascii_case(h.trim()))
                    .ok_or_else(|| {
                        WebError::InvalidParams(format!(
                            "CSV column '{h}' does not exist on table '{}'",
                            desc.table
                        ))
                    })?;
                canonical_cols.push(matched.name.clone());
            }

            let mut pending: Vec<(usize, Vec<Value>)> = Vec::with_capacity(batch_size);
            for (offset, fields) in parsed_rows[start_idx..].iter().enumerate() {
                let line_no = start_idx + offset + 1;
                if fields.len() == 1 && fields[0].is_empty() {
                    continue;
                }
                if fields.len() != canonical_cols.len() {
                    errors.push(ImportErrorDto {
                        line: line_no,
                        message: format!(
                            "expected {} fields, got {}",
                            canonical_cols.len(),
                            fields.len()
                        ),
                    });
                    continue;
                }
                let mut vals = Vec::with_capacity(canonical_cols.len());
                let mut row_ok = true;
                for (col, raw_cell) in canonical_cols.iter().zip(fields.iter()) {
                    let hint = col_types.get(&col.to_ascii_lowercase()).map(String::as_str);
                    let jv = if raw_cell.is_empty() {
                        JsonValue::Null
                    } else {
                        JsonValue::String(raw_cell.clone())
                    };
                    match json_to_value(&jv, hint) {
                        Ok(v) => vals.push(v),
                        Err(e) => {
                            errors.push(ImportErrorDto {
                                line: line_no,
                                message: format!("column '{col}': {e}"),
                            });
                            row_ok = false;
                            break;
                        }
                    }
                }
                if row_ok {
                    pending.push((line_no, vals));
                    if pending.len() >= batch_size {
                        flush_batch_insert(
                            backend,
                            db,
                            &desc.table,
                            &canonical_cols,
                            &mut pending,
                            &mut rows_imported,
                            &mut statements_executed,
                            &mut errors,
                        );
                    }
                }
            }
            if !pending.is_empty() {
                flush_batch_insert(
                    backend,
                    db,
                    &desc.table,
                    &canonical_cols,
                    &mut pending,
                    &mut rows_imported,
                    &mut statements_executed,
                    &mut errors,
                );
            }
        }
        "json" | "ndjson" => {
            let tbl = table
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    WebError::InvalidParams(format!("{fmt} import requires 'table' parameter"))
                })?;
            let desc = backend.describe_table(db, tbl)?;
            let objects: Vec<(usize, JsonMap<String, JsonValue>)> = if fmt == "json" {
                let parsed: JsonValue = serde_json::from_str(text)
                    .map_err(|e| WebError::InvalidParams(format!("invalid JSON body: {e}")))?;
                let arr = parsed.as_array().ok_or_else(|| {
                    WebError::InvalidParams(
                        "JSON import expects a top-level array of objects".into(),
                    )
                })?;
                let mut out = Vec::with_capacity(arr.len());
                for (i, item) in arr.iter().enumerate() {
                    match item.as_object() {
                        Some(obj) => out.push((i + 1, obj.clone())),
                        None => errors.push(ImportErrorDto {
                            line: i + 1,
                            message: "expected JSON object element".into(),
                        }),
                    }
                }
                out
            } else {
                let mut out = Vec::new();
                for (idx, line) in text.lines().enumerate() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<JsonValue>(trimmed) {
                        Ok(JsonValue::Object(obj)) => out.push((idx + 1, obj)),
                        Ok(_) => errors.push(ImportErrorDto {
                            line: idx + 1,
                            message: "NDJSON line must be a JSON object".into(),
                        }),
                        Err(e) => errors.push(ImportErrorDto {
                            line: idx + 1,
                            message: format!("invalid NDJSON: {e}"),
                        }),
                    }
                }
                out
            };

            let col_order: Vec<String> = desc.columns.iter().map(|c| c.name.clone()).collect();
            let col_types: BTreeMap<String, String> = desc
                .columns
                .iter()
                .map(|c| (c.name.to_ascii_lowercase(), c.data_type.clone()))
                .collect();

            for (line_no, obj) in objects {
                let mut cols = Vec::new();
                let mut vals = Vec::new();
                let mut ok = true;
                for col_name in &col_order {
                    if let Some((_, raw_val)) =
                        obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(col_name))
                    {
                        let hint = col_types
                            .get(&col_name.to_ascii_lowercase())
                            .map(String::as_str);
                        match json_to_value(raw_val, hint) {
                            Ok(v) => {
                                cols.push(col_name.clone());
                                vals.push(v);
                            }
                            Err(e) => {
                                errors.push(ImportErrorDto {
                                    line: line_no,
                                    message: format!("column '{col_name}': {e}"),
                                });
                                ok = false;
                                break;
                            }
                        }
                    }
                }
                if !ok || cols.is_empty() {
                    continue;
                }
                let q_tbl = quote_ident(&desc.table).map_err(WebError::InvalidParams)?;
                let q_cols: Vec<String> = cols.iter().filter_map(|c| quote_ident(c).ok()).collect();
                let phs = vec!["?"; q_cols.len()].join(", ");
                let stmt = format!("INSERT INTO {q_tbl} ({}) VALUES ({phs})", q_cols.join(", "));
                match backend.execute_sql(db, &stmt, &vals, None) {
                    Ok(_) => {
                        rows_imported += 1;
                        statements_executed += 1;
                    }
                    Err(e) => {
                        errors.push(ImportErrorDto {
                            line: line_no,
                            message: e.to_string(),
                        });
                    }
                }
            }
        }
        other => {
            return Err(WebError::InvalidParams(format!(
                "unsupported import format '{other}' (expected csv|json|ndjson|sql)"
            )));
        }
    }

    Ok(ImportResultDto {
        rows_imported,
        statements_executed,
        errors,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

#[allow(clippy::too_many_arguments)]
fn flush_batch_insert(
    backend: &dyn Backend,
    db: &str,
    table: &str,
    cols: &[String],
    pending: &mut Vec<(usize, Vec<Value>)>,
    rows_imported: &mut u64,
    statements_executed: &mut u64,
    errors: &mut Vec<ImportErrorDto>,
) {
    let Ok(q_tbl) = quote_ident(table) else {
        pending.clear();
        return;
    };
    let q_cols: Vec<String> = cols.iter().filter_map(|c| quote_ident(c).ok()).collect();
    let row_ph = format!("({})", vec!["?"; q_cols.len()].join(", "));
    let all_phs = vec![row_ph.as_str(); pending.len()].join(", ");
    let sql = format!(
        "INSERT INTO {q_tbl} ({}) VALUES {all_phs}",
        q_cols.join(", ")
    );
    let mut flat_params = Vec::with_capacity(pending.len() * q_cols.len());
    for (_, vals) in pending.iter() {
        flat_params.extend(vals.iter().cloned());
    }

    match backend.execute_sql(db, &sql, &flat_params, None) {
        Ok(_) => {
            *rows_imported += pending.len() as u64;
            *statements_executed += 1;
        }
        Err(_) => {
            // Fall back to row-by-row inserts so exact bad line numbers are reported accurately.
            let single_sql = format!(
                "INSERT INTO {q_tbl} ({}) VALUES {row_ph}",
                q_cols.join(", ")
            );
            for (line_no, vals) in pending.iter() {
                match backend.execute_sql(db, &single_sql, vals, None) {
                    Ok(_) => {
                        *rows_imported += 1;
                        *statements_executed += 1;
                    }
                    Err(e) => {
                        errors.push(ImportErrorDto {
                            line: *line_no,
                            message: e.to_string(),
                        });
                    }
                }
            }
        }
    }
    pending.clear();
}

pub fn encode_csv(columns: &[String], rows: &[Vec<Value>]) -> Vec<u8> {
    let mut out = String::new();
    for (i, c) in columns.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_csv_field(&mut out, c);
    }
    out.push('\n');
    for row in rows {
        for (i, val) in row.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let (jv, _) = value_to_json(val, None);
            let s = match jv {
                JsonValue::Null => String::new(),
                JsonValue::String(s) => s,
                other => other.to_string(),
            };
            push_csv_field(&mut out, &s);
        }
        out.push('\n');
    }
    out.into_bytes()
}

fn push_csv_field(out: &mut String, s: &str) {
    if s.contains([',', '"', '\n', '\r']) {
        out.push('"');
        out.push_str(&s.replace('"', "\"\""));
        out.push('"');
    } else {
        out.push_str(s);
    }
}

pub fn encode_json_array(columns: &[String], rows: &[Vec<Value>]) -> Vec<u8> {
    let mut arr = Vec::with_capacity(rows.len());
    for row in rows {
        let mut obj = JsonMap::with_capacity(columns.len());
        for (col, val) in columns.iter().zip(row.iter()) {
            let (jv, _) = value_to_json(val, None);
            obj.insert(col.clone(), jv);
        }
        arr.push(JsonValue::Object(obj));
    }
    serde_json::to_vec_pretty(&arr).unwrap_or_else(|_| b"[]".to_vec())
}

pub fn encode_ndjson(columns: &[String], rows: &[Vec<Value>]) -> Vec<u8> {
    let mut out = Vec::new();
    for row in rows {
        let mut obj = JsonMap::with_capacity(columns.len());
        for (col, val) in columns.iter().zip(row.iter()) {
            let (jv, _) = value_to_json(val, None);
            obj.insert(col.clone(), jv);
        }
        if let Ok(line) = serde_json::to_vec(&JsonValue::Object(obj)) {
            out.extend_from_slice(&line);
            out.push(b'\n');
        }
    }
    out
}

pub fn encode_sql_inserts(
    table: &str,
    columns: &[String],
    rows: &[Vec<Value>],
) -> Result<Vec<u8>, WebError> {
    let q_tbl = quote_ident(table).map_err(WebError::InvalidParams)?;
    let q_cols: Result<Vec<String>, String> = columns.iter().map(|c| quote_ident(c)).collect();
    let q_cols = q_cols.map_err(WebError::InvalidParams)?;
    let mut out = String::new();
    for row in rows {
        let vals: Vec<String> = row.iter().map(value_to_sql_literal).collect();
        out.push_str(&format!(
            "INSERT INTO {q_tbl} ({}) VALUES ({});\n",
            q_cols.join(", "),
            vals.join(", ")
        ));
    }
    Ok(out.into_bytes())
}

/// RFC 4180 compliant CSV parser supporting quoted fields, doubled quotes, and CRLF/LF newlines.
pub fn parse_csv(input: &str, delimiter: char) -> Vec<Vec<String>> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut chars = input.chars().peekable();
    let mut in_quotes = false;

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else if c == '"' && field.is_empty() {
            in_quotes = true;
        } else if c == delimiter {
            row.push(std::mem::take(&mut field));
        } else if c == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            row.push(std::mem::take(&mut field));
            rows.push(std::mem::take(&mut row));
        } else if c == '\n' {
            row.push(std::mem::take(&mut field));
            rows.push(std::mem::take(&mut row));
        } else {
            field.push(c);
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_and_json_and_sql_roundtrip_encoding() {
        let cols = vec!["id".to_string(), "note".to_string()];
        let rows = vec![
            vec![Value::Int(1), Value::Text("hello, \"world\"".into())],
            vec![Value::Int(2), Value::Null],
        ];
        let csv_bytes = encode_csv(&cols, &rows);
        let parsed = parse_csv(std::str::from_utf8(&csv_bytes).unwrap(), ',');
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0], vec!["id", "note"]);
        assert_eq!(parsed[1], vec!["1", "hello, \"world\""]);
        assert_eq!(parsed[2], vec!["2", ""]);

        let json_bytes = encode_json_array(&cols, &rows);
        let arr: Vec<JsonValue> = serde_json::from_slice(&json_bytes).unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["id"], 1);
        assert!(arr[1]["note"].is_null());

        let sql_bytes = encode_sql_inserts("notes", &cols, &rows).unwrap();
        let sql_str = String::from_utf8(sql_bytes).unwrap();
        assert!(sql_str
            .contains("INSERT INTO \"notes\" (\"id\", \"note\") VALUES (1, 'hello, \"world\"');"));
    }
}
