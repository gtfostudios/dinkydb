//! Pure-Rust, `#![forbid(unsafe_code)]` offline legacy v10 wire -> `.dinky` lossless importer
//! (`legacy-wire-import` feature).
//!
//! Ownership: connects read-only over a Unix domain socket or TCP stream using the v10 client
//! wire protocol (`mysql_native_password` or empty/`unix_socket` auth), inspects base tables,
//! columns, and indexes, emits equivalent `dinkydb` DDL, streams rows in bounded MVCC batches,
//! checkpoints the `.dinky` file, and verifies exact per-table row count parity.
//!
//! Zero external SQL client crate dependencies; reuses [`compute_native_password_token`] from
//! `crate::wire_sql`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Instant;

use dinkydb::{
    encode_u64_key, parse_decimal_str, rescale_decimal, Database, DinkyConfig, ExecResult,
    QueryEngine, Value,
};
use dinkydb_sql::DataType;

use crate::wire_sql::compute_native_password_token;
use crate::ServerError;

type WireRow = Vec<Option<Vec<u8>>>;

/// Default rows buffered and committed per MVCC batch during import.
pub const DEFAULT_WIRE_IMPORT_BATCH_SIZE: usize = 512;

/// Maximum bind parameters emitted in a single multi-row `INSERT` statement.
const MAX_INSERT_PARAMS: usize = 2048;

/// Maximum payload bytes accepted in a single wire packet (16 MiB - 1).
const MAX_PACKET_PAYLOAD: usize = 0x00FF_FFFF;

/// Safety cap for a single reassembled multi-packet wire frame (64 MiB).
const MAX_MULTI_PACKET_BYTES: usize = 64 * 1024 * 1024;

/// Internal `dinkydb` catalog table holding persisted `rowid:<table>` counters.
const CATALOG_TABLE: &str = "_dinky_catalog";

// Client capability flags (omit `CLIENT_DEPRECATE_EOF` so servers send classic `0xFE` EOF
// terminators after column definitions and result rows).
const CLIENT_LONG_PASSWORD: u32 = 0x0000_0001;
const CLIENT_FOUND_ROWS: u32 = 0x0000_0002;
const CLIENT_LONG_FLAG: u32 = 0x0000_0004;
const CLIENT_CONNECT_WITH_DB: u32 = 0x0000_0008;
const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
const CLIENT_TRANSACTIONS: u32 = 0x0000_2000;
const CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
const CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;
const CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA: u32 = 0x0020_0000;

const CHARSET_UTF8MB4: u8 = 45;
const COM_QUIT: u8 = 0x01;
const COM_QUERY: u8 = 0x03;

/// Configuration for [`import_from_legacy_wire`].
#[derive(Debug, Clone)]
pub struct LegacyWireImportConfig {
    /// Path to a Unix domain socket (preferred when both socket and TCP are set).
    pub socket: Option<PathBuf>,
    /// TCP socket address (`host:port`) for the remote wire endpoint.
    pub tcp_addr: Option<SocketAddr>,
    /// Username used to authenticate against the remote wire endpoint.
    pub user: String,
    /// Optional password for challenge-response authentication (`None`/empty for `unix_socket`).
    pub password: Option<String>,
    /// Source database name to export.
    pub database: String,
    /// Rows buffered per MVCC batch (`0` selects [`DEFAULT_WIRE_IMPORT_BATCH_SIZE`]).
    pub batch_size: usize,
}

/// Summary report returned by [`import_from_legacy_wire`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyWireImportReport {
    pub database: String,
    pub tables: usize,
    pub total_rows: u64,
    pub dinky_bytes: u64,
    pub elapsed_ms: u64,
    pub table_counts: Vec<(String, u64)>,
}

#[derive(Debug, Clone)]
struct RemoteColumnMeta {
    name: String,
    remote_type: String,
    dinky_type: DataType,
    nullable: bool,
    is_primary: bool,
    auto_increment: bool,
    default_sql: Option<String>,
}

#[derive(Debug, Clone)]
struct RemoteIndexMeta {
    name: String,
    unique: bool,
    columns: Vec<String>,
}

/// Connects read-only to a legacy wire SQL database, imports all base tables (schema, indexes,
/// and rows) into a fresh checkpointed `.dinky` database at `dinky_path`, and verifies exact
/// per-table row count parity.
pub fn import_from_legacy_wire(
    cfg: &LegacyWireImportConfig,
    dinky_path: &Path,
    dinky_config: DinkyConfig,
) -> Result<LegacyWireImportReport, ServerError> {
    let start = Instant::now();
    let batch_size = if cfg.batch_size == 0 {
        DEFAULT_WIRE_IMPORT_BATCH_SIZE
    } else {
        cfg.batch_size
    };
    if cfg.database.trim().is_empty() {
        return Err(ServerError::Conversion(
            "source database name cannot be empty".to_string(),
        ));
    }

    // 1. Connect read-only via Unix socket or TCP using v10 wire protocol.
    let mut client = LegacyWireReadClient::connect(cfg)?;
    let _ = client.exec_ok("SET NAMES utf8mb4");
    let _ = client.exec_ok("SET SESSION TRANSACTION READ ONLY");

    // 2. Discover base tables in deterministic sorted order.
    let mut tables = client.list_base_tables()?;
    tables.sort();

    // 3. Open destination `.dinky` database and prepare its SQL engine.
    let db = Database::open(dinky_path, dinky_config)?;
    let engine = db.query_engine();

    let mut total_rows = 0u64;
    let mut table_counts = Vec::with_capacity(tables.len());
    let mut used_index_names: BTreeMap<String, usize> = BTreeMap::new();

    // 4. For each table: translate DDL, stream rows in bounded MVCC batches, build indexes,
    //    advance persisted rowid counter if integer PK, and verify exact row count parity.
    for table in &tables {
        let columns = client.describe_columns(table)?;
        if columns.is_empty() {
            continue;
        }
        let indexes = client.list_indexes(table)?;
        let expected_count = client.count_rows(table)?;

        let create_sql = build_create_table_sql(table, &columns);
        engine
            .execute_sql(&create_sql)
            .map_err(|e| ServerError::Conversion(format!("DDL failed for '{table}': {e}")))?;

        let (imported_rows, max_pk_id) =
            stream_table_rows(&mut client, &engine, table, &columns, batch_size)?;

        // Advance `rowid:<table_lower>` in `_dinky_catalog` so future inserts never collide with
        // migrated explicit integer PKs.
        if let Some(max_id) = max_pk_id {
            if max_id > 0 {
                advance_persisted_rowid(&db, table, max_id)?;
            }
        }

        // Create secondary indexes after loading rows for fast bulk ingestion + uniqueness check.
        for idx in &indexes {
            let dinky_idx_name =
                allocate_unique_index_name(&mut used_index_names, table, &idx.name);
            let idx_sql = build_create_index_sql(table, &dinky_idx_name, idx);
            engine.execute_sql(&idx_sql).map_err(|e| {
                ServerError::Conversion(format!(
                    "CREATE INDEX failed for '{table}.{}': {e}",
                    idx.name
                ))
            })?;
        }

        // Verify exact row count parity against the source table's COUNT(*).
        let dinky_count = query_dinky_count(&engine, table)?;
        if imported_rows != expected_count || dinky_count != expected_count {
            return Err(ServerError::Conversion(format!(
                "row count mismatch on table '{table}': source={expected_count}, streamed={imported_rows}, dinky={dinky_count}"
            )));
        }

        total_rows = total_rows.saturating_add(dinky_count);
        table_counts.push((table.clone(), dinky_count));
    }

    // 5. Close wire session cleanly, checkpoint `.dinky` file, and measure total on-disk bytes.
    client.quit();
    db.checkpoint()?;
    let dinky_bytes = dinky_total_bytes(dinky_path);

    Ok(LegacyWireImportReport {
        database: cfg.database.clone(),
        tables: table_counts.len(),
        total_rows,
        dinky_bytes,
        elapsed_ms: start.elapsed().as_millis() as u64,
        table_counts,
    })
}

fn stream_table_rows(
    client: &mut LegacyWireReadClient,
    engine: &QueryEngine,
    table: &str,
    columns: &[RemoteColumnMeta],
    batch_size: usize,
) -> Result<(u64, Option<u64>), ServerError> {
    let col_list_wire = columns
        .iter()
        .map(|c| quote_backtick_ident(&c.name))
        .collect::<Vec<_>>()
        .join(", ");
    let select_sql = format!(
        "SELECT {col_list_wire} FROM {}",
        quote_backtick_ident(table)
    );

    let pk_int_col_idx = {
        let pks: Vec<(usize, &RemoteColumnMeta)> = columns
            .iter()
            .enumerate()
            .filter(|(_, c)| c.is_primary)
            .collect();
        if pks.len() == 1 && matches!(pks[0].1.dinky_type, DataType::Int) {
            Some(pks[0].0)
        } else {
            None
        }
    };

    let col_count = columns.len().max(1);
    let max_rows_per_stmt = (MAX_INSERT_PARAMS / col_count).max(1);
    let insert_prefix = format!(
        "INSERT INTO {} ({}) VALUES ",
        quote_dinky_ident(table),
        columns
            .iter()
            .map(|c| quote_dinky_ident(&c.name))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let row_placeholders = format!(
        "({})",
        std::iter::repeat_n("?", columns.len())
            .collect::<Vec<_>>()
            .join(", ")
    );

    let mut batch: Vec<Vec<Value>> = Vec::with_capacity(batch_size);
    let mut streamed = 0u64;
    let mut max_pk_id: Option<u64> = None;

    client.query_stream(&select_sql, |raw_row| {
        if raw_row.len() != columns.len() {
            return Err(ServerError::Conversion(format!(
                "column count mismatch streaming '{table}': expected {}, got {}",
                columns.len(),
                raw_row.len()
            )));
        }

        let mut row = Vec::with_capacity(columns.len());
        for (idx, (col, raw_opt)) in columns.iter().zip(raw_row).enumerate() {
            let val = convert_remote_value(col, raw_opt)?;
            if Some(idx) == pk_int_col_idx {
                if let Value::Int(i) = val {
                    if i > 0 {
                        let u = i as u64;
                        max_pk_id = Some(max_pk_id.map_or(u, |prev| prev.max(u)));
                    }
                }
            }
            row.push(val);
        }

        batch.push(row);
        streamed = streamed.saturating_add(1);

        if batch.len() >= batch_size {
            flush_row_batch(
                engine,
                &insert_prefix,
                &row_placeholders,
                max_rows_per_stmt,
                &mut batch,
            )?;
        }
        Ok(())
    })?;

    if !batch.is_empty() {
        flush_row_batch(
            engine,
            &insert_prefix,
            &row_placeholders,
            max_rows_per_stmt,
            &mut batch,
        )?;
    }

    Ok((streamed, max_pk_id))
}

fn flush_row_batch(
    engine: &QueryEngine,
    insert_prefix: &str,
    row_placeholders: &str,
    max_rows_per_stmt: usize,
    batch: &mut Vec<Vec<Value>>,
) -> Result<(), ServerError> {
    if batch.is_empty() {
        return Ok(());
    }
    engine
        .execute_sql("BEGIN")
        .map_err(|e| ServerError::Conversion(format!("BEGIN failed: {e}")))?;

    let result = (|| -> Result<(), ServerError> {
        for chunk in batch.chunks(max_rows_per_stmt) {
            let mut sql = String::with_capacity(
                insert_prefix.len() + chunk.len() * (row_placeholders.len() + 2),
            );
            sql.push_str(insert_prefix);
            let mut params = Vec::with_capacity(chunk.len() * chunk[0].len());
            for (i, row) in chunk.iter().enumerate() {
                if i > 0 {
                    sql.push_str(", ");
                }
                sql.push_str(row_placeholders);
                params.extend(row.iter().cloned());
            }
            engine
                .execute_sql_with_params(&sql, &params)
                .map_err(|e| ServerError::Conversion(format!("INSERT batch failed: {e}")))?;
        }
        Ok(())
    })();

    if let Err(err) = result {
        let _ = engine.execute_sql("ROLLBACK");
        return Err(err);
    }

    engine
        .execute_sql("COMMIT")
        .map_err(|e| ServerError::Conversion(format!("COMMIT failed: {e}")))?;
    batch.clear();
    Ok(())
}

fn advance_persisted_rowid(db: &Database, table: &str, max_pk_id: u64) -> Result<(), ServerError> {
    let key = format!("rowid:{}", table.to_ascii_lowercase());
    db.run_tx(4, |tx| {
        tx.create_table(CATALOG_TABLE);
        let existing = tx
            .get(CATALOG_TABLE, key.as_bytes())?
            .and_then(|bytes| dinkydb_core::decode_u64_key(&bytes))
            .unwrap_or(0);
        if max_pk_id > existing {
            tx.put(CATALOG_TABLE, key.as_bytes(), &encode_u64_key(max_pk_id))?;
        }
        Ok(())
    })?;
    Ok(())
}

fn query_dinky_count(engine: &QueryEngine, table: &str) -> Result<u64, ServerError> {
    let sql = format!("SELECT COUNT(*) FROM {}", quote_dinky_ident(table));
    match engine.execute_sql(&sql) {
        Ok(ExecResult::Rows { rows, .. }) => match rows.first().and_then(|r| r.first()) {
            Some(Value::Int(n)) if *n >= 0 => Ok(*n as u64),
            other => Err(ServerError::Conversion(format!(
                "unexpected COUNT(*) result for '{table}': {other:?}"
            ))),
        },
        Ok(other) => Err(ServerError::Conversion(format!(
            "unexpected COUNT(*) response for '{table}': {other:?}"
        ))),
        Err(e) => Err(ServerError::Conversion(format!(
            "COUNT(*) failed for '{table}': {e}"
        ))),
    }
}

fn build_create_table_sql(table: &str, columns: &[RemoteColumnMeta]) -> String {
    let pk_cols: Vec<&RemoteColumnMeta> = columns.iter().filter(|c| c.is_primary).collect();
    let single_pk = pk_cols.len() == 1;

    let mut defs = Vec::with_capacity(columns.len() + usize::from(pk_cols.len() > 1));
    for col in columns {
        let mut part = format!(
            "{} {}",
            quote_dinky_ident(&col.name),
            col.dinky_type.canonical_name()
        );
        if single_pk && col.is_primary {
            part.push_str(" PRIMARY KEY");
            if col.auto_increment && matches!(col.dinky_type, DataType::Int) {
                part.push_str(" AUTO_INCREMENT");
            }
        } else if !col.nullable {
            part.push_str(" NOT NULL");
        }
        if let Some(ref def_sql) = col.default_sql {
            part.push_str(" DEFAULT ");
            part.push_str(def_sql);
        }
        defs.push(part);
    }

    if pk_cols.len() > 1 {
        let cols_sql = pk_cols
            .iter()
            .map(|c| quote_dinky_ident(&c.name))
            .collect::<Vec<_>>()
            .join(", ");
        defs.push(format!("PRIMARY KEY ({cols_sql})"));
    }

    format!(
        "CREATE TABLE {} ({})",
        quote_dinky_ident(table),
        defs.join(", ")
    )
}

fn build_create_index_sql(table: &str, index_name: &str, idx: &RemoteIndexMeta) -> String {
    let unique = if idx.unique { "UNIQUE " } else { "" };
    let cols = idx
        .columns
        .iter()
        .map(|c| quote_dinky_ident(c))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "CREATE {unique}INDEX {} ON {} ({cols})",
        quote_dinky_ident(index_name),
        quote_dinky_ident(table)
    )
}

fn allocate_unique_index_name(
    used: &mut BTreeMap<String, usize>,
    table: &str,
    raw_idx_name: &str,
) -> String {
    let base = format!("idx_{table}_{raw_idx_name}");
    let key = base.to_ascii_lowercase();
    let count = used.entry(key).or_insert(0);
    *count += 1;
    if *count == 1 {
        base
    } else {
        format!("{base}_{count}")
    }
}

/// Maps a `SHOW COLUMNS` type declaration (e.g. `int(11) unsigned`, `tinyint(1)`,
/// `varchar(255)`, `longblob`, `datetime(6)`, `json`) into a strict [`dinkydb_sql::DataType`].
fn map_remote_wire_type(raw_type: &str) -> DataType {
    let lower = raw_type.trim().to_ascii_lowercase();
    let base = lower
        .split(|c: char| c == '(' || c.is_ascii_whitespace())
        .next()
        .unwrap_or("");

    // Wire SQL servers encode `BOOL`/`BOOLEAN` as `tinyint(1)`.
    if lower.starts_with("tinyint(1)") || base == "bool" || base == "boolean" {
        return DataType::Bool;
    }

    match base {
        "tinyint" | "smallint" | "mediumint" | "int" | "integer" | "bigint" | "year" | "bit" => {
            DataType::Int
        }
        "float" | "double" | "real" => DataType::Float,
        "decimal" | "numeric" | "dec" | "fixed" => parse_remote_decimal_spec(&lower),
        "vector" => parse_remote_vector_spec(&lower),
        "blob" | "tinyblob" | "mediumblob" | "longblob" | "binary" | "varbinary" | "geometry"
        | "point" | "linestring" | "polygon" | "multipoint" | "multilinestring"
        | "multipolygon" | "geometrycollection" | "geomcollection" => DataType::Blob,
        "timestamp" | "datetime" | "date" => DataType::Timestamp,
        "json" => DataType::Jsonb,
        _ => DataType::Text,
    }
}

fn parse_remote_vector_spec(lower: &str) -> DataType {
    if let Some(start) = lower.find('(') {
        if let Some(end) = lower[start + 1..].find(')') {
            if let Ok(dim) = lower[start + 1..start + 1 + end].trim().parse::<usize>() {
                if dim > 0 {
                    return DataType::Vector(dim);
                }
            }
        }
    }
    // Bare or malformed VECTOR falls back to raw BLOB so binary bytes never fail UTF-8 decoding.
    DataType::Blob
}

fn parse_remote_decimal_spec(lower: &str) -> DataType {
    let Some(start) = lower.find('(') else {
        return DataType::Decimal(18, 4);
    };
    let Some(end) = lower[start + 1..].find(')') else {
        return DataType::Decimal(18, 4);
    };
    let inner = &lower[start + 1..start + 1 + end];
    let mut parts = inner.split(',');
    let p = parts
        .next()
        .and_then(|s| s.trim().parse::<u8>().ok())
        .unwrap_or(18)
        .clamp(1, 38);
    let s = parts
        .next()
        .and_then(|s| s.trim().parse::<u8>().ok())
        .unwrap_or(0)
        .min(p)
        .min(28);
    DataType::Decimal(p, s)
}

fn convert_remote_value(
    col: &RemoteColumnMeta,
    raw: Option<Vec<u8>>,
) -> Result<Value, ServerError> {
    let Some(bytes) = raw else {
        return Ok(Value::Null);
    };

    match col.dinky_type {
        DataType::Blob => Ok(Value::Blob(bytes)),
        DataType::Vector(dim) => {
            // Wire SQL protocols transmit VECTOR(dim) as raw little-endian f32 bytes
            // (`dim * 4`), matching dinkydb's native packed Value::Blob representation.
            let expected = dim.checked_mul(4).ok_or_else(|| {
                ServerError::Conversion(format!(
                    "VECTOR({dim}) byte length overflow in column '{}'",
                    col.name
                ))
            })?;
            if bytes.len() != expected {
                return Err(ServerError::Conversion(format!(
                    "invalid VECTOR({dim}) byte length {} in column '{}' (expected {expected})",
                    bytes.len(),
                    col.name
                )));
            }
            Ok(Value::Blob(bytes))
        }
        DataType::Bool => {
            let s = bytes_to_utf8(&bytes, &col.name)?;
            match s.trim() {
                "0" | "false" | "FALSE" | "" => Ok(Value::Bool(false)),
                "1" | "true" | "TRUE" => Ok(Value::Bool(true)),
                other => {
                    let parsed = other.parse::<i64>().map_err(|_| {
                        ServerError::Conversion(format!(
                            "invalid BOOL value '{other}' in column '{}'",
                            col.name
                        ))
                    })?;
                    Ok(Value::Bool(parsed != 0))
                }
            }
        }
        DataType::Int => {
            // Wire SQL servers send BIT columns as raw big-endian bytes over COM_QUERY; decode
            // before UTF-8 parsing so high-bit bytes (>= 0x80) and ASCII digits (e.g. 0x31)
            // never fail or misparse.
            if col
                .remote_type
                .trim()
                .to_ascii_lowercase()
                .starts_with("bit")
            {
                let mut acc = 0u64;
                for &b in bytes.iter().take(8) {
                    acc = (acc << 8) | u64::from(b);
                }
                return Ok(Value::Int(acc.min(i64::MAX as u64) as i64));
            }
            let s = bytes_to_utf8(&bytes, &col.name)?;
            let trimmed = s.trim();
            if let Ok(i) = trimmed.parse::<i64>() {
                Ok(Value::Int(i))
            } else if let Ok(u) = trimmed.parse::<u64>() {
                // Saturate values above `i64::MAX` for unsigned BIGINT rather than failing mid-import.
                Ok(Value::Int(u.min(i64::MAX as u64) as i64))
            } else {
                Err(ServerError::Conversion(format!(
                    "invalid INT value '{trimmed}' in column '{}'",
                    col.name
                )))
            }
        }
        DataType::Float => {
            let s = bytes_to_utf8(&bytes, &col.name)?;
            let f = s.trim().parse::<f64>().map_err(|_| {
                ServerError::Conversion(format!(
                    "invalid FLOAT value '{}' in column '{}'",
                    s.trim(),
                    col.name
                ))
            })?;
            Ok(Value::Float(f))
        }
        DataType::Decimal(_, scale) => {
            let s = bytes_to_utf8(&bytes, &col.name)?;
            let (m, vs) = parse_decimal_str(s.trim()).ok_or_else(|| {
                ServerError::Conversion(format!(
                    "invalid DECIMAL value '{}' in column '{}'",
                    s.trim(),
                    col.name
                ))
            })?;
            let rm = rescale_decimal(m, vs, scale).ok_or_else(|| {
                ServerError::Conversion(format!(
                    "DECIMAL overflow converting '{}' to scale {scale} in column '{}'",
                    s.trim(),
                    col.name
                ))
            })?;
            Ok(Value::Decimal(rm, scale))
        }
        DataType::Timestamp => {
            let s = bytes_to_utf8(&bytes, &col.name)?;
            let ts = parse_wire_timestamp_secs(s.trim()).ok_or_else(|| {
                ServerError::Conversion(format!(
                    "invalid TIMESTAMP/DATE value '{}' in column '{}'",
                    s.trim(),
                    col.name
                ))
            })?;
            Ok(Value::Timestamp(ts))
        }
        DataType::Jsonb => {
            let s = bytes_to_utf8(&bytes, &col.name)?;
            Ok(Value::Text(s))
        }
        DataType::Text | DataType::Uuid | DataType::Ip => {
            let s = bytes_to_utf8(&bytes, &col.name)?;
            Ok(Value::Text(s))
        }
    }
}

fn bytes_to_utf8(bytes: &[u8], col_name: &str) -> Result<String, ServerError> {
    String::from_utf8(bytes.to_vec())
        .map_err(|e| ServerError::Conversion(format!("invalid UTF-8 in column '{col_name}': {e}")))
}

/// Parses a `DATE`, `DATETIME`, `TIMESTAMP`, or integer epoch string into UTC Unix seconds.
/// Zero dates (`0000-00-00` / `0000-00-00 00:00:00`) map deterministically to `0`.
fn parse_wire_timestamp_secs(s: &str) -> Option<i64> {
    if let Ok(raw) = s.parse::<i64>() {
        return Some(raw);
    }
    let (date_part, time_part) = match s.split_once(' ').or_else(|| s.split_once('T')) {
        Some((d, t)) => (d, Some(t)),
        None => (s, None),
    };
    let mut d_it = date_part.split('-');
    let year: i64 = d_it.next()?.parse().ok()?;
    let month: u32 = d_it.next()?.parse().ok()?;
    let day: u32 = d_it.next()?.parse().ok()?;
    if year == 0 && month == 0 && day == 0 {
        return Some(0);
    }
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let (hour, min, sec) = if let Some(tp) = time_part {
        let core = tp.trim_end_matches('Z').split('.').next().unwrap_or(tp);
        let mut t_it = core.split(':');
        let h: i64 = t_it.next()?.parse().ok()?;
        let m: i64 = t_it.next()?.parse().ok()?;
        let sc: i64 = t_it.next().unwrap_or("0").parse().ok()?;
        if !(0..=23).contains(&h) || !(0..=59).contains(&m) || !(0..=60).contains(&sc) {
            return None;
        }
        (h, m, sc)
    } else {
        (0, 0, 0)
    };

    let days = days_from_civil(year, month, day);
    days.checked_mul(86_400)?
        .checked_add(hour * 3_600 + min * 60 + sec)
}

/// Converts a proleptic Gregorian calendar date `(y, m, d)` to days since `1970-01-01`.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn quote_backtick_ident(ident: &str) -> String {
    format!("`{}`", ident.replace('`', "``"))
}

fn quote_dinky_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

fn format_remote_default_sql(
    raw_default: Option<&str>,
    extra: &str,
    dinky_type: DataType,
) -> Option<String> {
    let raw = raw_default?;
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("NULL") {
        return None;
    }
    let upper = trimmed.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CURRENT_TIMESTAMP" | "CURRENT_TIMESTAMP()" | "NOW()" | "UTC_TIMESTAMP" | "UTC_TIMESTAMP()"
    ) {
        return Some("CURRENT_TIMESTAMP".to_string());
    }
    if extra.to_ascii_uppercase().contains("DEFAULT_GENERATED") && upper.starts_with('(') {
        return None;
    }
    match dinky_type {
        DataType::Int => trimmed.parse::<i64>().ok().map(|i| i.to_string()),
        DataType::Float => trimmed
            .parse::<f64>()
            .ok()
            .filter(|f| f.is_finite())
            .map(|f| f.to_string()),
        DataType::Bool => match trimmed.to_ascii_lowercase().as_str() {
            "1" | "true" | "b'1'" => Some("TRUE".to_string()),
            "0" | "false" | "b'0'" => Some("FALSE".to_string()),
            _ => None,
        },
        DataType::Timestamp => parse_wire_timestamp_secs(trimmed).map(|ts| ts.to_string()),
        DataType::Decimal(_, _)
        | DataType::Text
        | DataType::Jsonb
        | DataType::Uuid
        | DataType::Ip => {
            let unquoted =
                if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
                    &trimmed[1..trimmed.len() - 1]
                } else {
                    trimmed
                };
            Some(format!("'{}'", unquoted.replace('\'', "''")))
        }
        DataType::Blob | DataType::Vector(_) => None,
    }
}

fn dinky_total_bytes(dinky_path: &Path) -> u64 {
    let main_bytes = fs::metadata(dinky_path).map(|m| m.len()).unwrap_or(0);
    let mut wal_os = dinky_path.as_os_str().to_os_string();
    wal_os.push(".wal");
    let wal_bytes = fs::metadata(Path::new(&wal_os))
        .map(|m| m.len())
        .unwrap_or(0);
    main_bytes.saturating_add(wal_bytes)
}

// ======================================================================
// Minimal Clean-Room v10 Read-Only Wire Client (Unix + TCP)
// ======================================================================

enum StreamTransport {
    Unix {
        reader: BufReader<UnixStream>,
        writer: BufWriter<UnixStream>,
    },
    Tcp {
        reader: BufReader<TcpStream>,
        writer: BufWriter<TcpStream>,
    },
}

impl StreamTransport {
    fn read_exact_bytes(&mut self, buf: &mut [u8]) -> io::Result<()> {
        match self {
            Self::Unix { reader, .. } => reader.read_exact(buf),
            Self::Tcp { reader, .. } => reader.read_exact(buf),
        }
    }

    fn write_all_bytes(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            Self::Unix { writer, .. } => writer.write_all(buf),
            Self::Tcp { writer, .. } => writer.write_all(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Unix { writer, .. } => writer.flush(),
            Self::Tcp { writer, .. } => writer.flush(),
        }
    }
}

struct LegacyWireReadClient {
    io: StreamTransport,
}

impl LegacyWireReadClient {
    fn connect(cfg: &LegacyWireImportConfig) -> Result<Self, ServerError> {
        let transport = if let Some(sock_path) = &cfg.socket {
            let stream = UnixStream::connect(sock_path)?;
            let writer_stream = stream.try_clone()?;
            StreamTransport::Unix {
                reader: BufReader::new(stream),
                writer: BufWriter::new(writer_stream),
            }
        } else if let Some(addr) = cfg.tcp_addr {
            let stream = TcpStream::connect(addr)?;
            let _ = stream.set_nodelay(true);
            let writer_stream = stream.try_clone()?;
            StreamTransport::Tcp {
                reader: BufReader::new(stream),
                writer: BufWriter::new(writer_stream),
            }
        } else {
            return Err(ServerError::Conversion(
                "wire import connection requires either socket or tcp_addr".to_string(),
            ));
        };

        let mut client = Self { io: transport };
        client.handshake(cfg)?;
        Ok(client)
    }

    fn handshake(&mut self, cfg: &LegacyWireImportConfig) -> Result<(), ServerError> {
        // 1. Read server HandshakeV10 packet.
        let (seq, hs) = self.read_packet()?;
        if hs.first() == Some(&0xFF) {
            return Err(parse_err_packet(&hs));
        }
        let parsed = parse_handshake_v10(&hs)?;

        // 2. Build HandshakeResponse41 with `mysql_native_password` scramble or empty auth.
        let password = cfg.password.as_deref().unwrap_or("");
        let auth_bytes: Vec<u8> = if password.is_empty() {
            Vec::new()
        } else {
            compute_native_password_token(password, &parsed.scramble).to_vec()
        };

        let mut caps = CLIENT_LONG_PASSWORD
            | CLIENT_FOUND_ROWS
            | CLIENT_LONG_FLAG
            | CLIENT_PROTOCOL_41
            | CLIENT_TRANSACTIONS
            | CLIENT_SECURE_CONNECTION
            | CLIENT_CONNECT_WITH_DB
            | CLIENT_PLUGIN_AUTH
            | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA;
        caps &=
            parsed.capabilities | CLIENT_CONNECT_WITH_DB | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA;
        caps |= CLIENT_PROTOCOL_41 | CLIENT_CONNECT_WITH_DB | CLIENT_SECURE_CONNECTION;

        let mut resp = Vec::with_capacity(128);
        resp.extend_from_slice(&caps.to_le_bytes());
        resp.extend_from_slice(&(MAX_PACKET_PAYLOAD as u32).to_le_bytes());
        resp.push(CHARSET_UTF8MB4);
        resp.extend_from_slice(&[0u8; 23]);
        resp.extend_from_slice(cfg.user.as_bytes());
        resp.push(0x00);
        if caps & CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA != 0 {
            write_lenenc_int(&mut resp, auth_bytes.len() as u64);
            resp.extend_from_slice(&auth_bytes);
        } else {
            resp.push(auth_bytes.len() as u8);
            resp.extend_from_slice(&auth_bytes);
        }
        resp.extend_from_slice(cfg.database.as_bytes());
        resp.push(0x00);
        if caps & CLIENT_PLUGIN_AUTH != 0 {
            let plugin = if parsed.auth_plugin.is_empty() {
                "mysql_native_password"
            } else {
                &parsed.auth_plugin
            };
            resp.extend_from_slice(plugin.as_bytes());
            resp.push(0x00);
        }

        self.write_packet(seq.wrapping_add(1), &resp)?;

        // 3. Process server auth reply (OK, ERR, or AuthSwitchRequest `0xFE`).
        let (rseq, reply) = self.read_packet()?;
        match reply.first().copied() {
            Some(0x00) => Ok(()),
            Some(0xFF) => Err(parse_err_packet(&reply)),
            Some(0xFE) => self.handle_auth_switch(&reply[1..], rseq, password),
            Some(0x01) => Err(ServerError::Conversion(
                "unsupported auth_more_data plugin (expected mysql_native_password or unix_socket)"
                    .to_string(),
            )),
            other => Err(ServerError::Conversion(format!(
                "unexpected wire auth response byte: {other:?}"
            ))),
        }
    }

    fn handle_auth_switch(
        &mut self,
        body: &[u8],
        seq: u8,
        password: &str,
    ) -> Result<(), ServerError> {
        let nul_pos = body
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| ServerError::Conversion("malformed AuthSwitchRequest".to_string()))?;
        let plugin = std::str::from_utf8(&body[..nul_pos]).unwrap_or("");
        let switch_data = &body[nul_pos + 1..];

        let auth_payload: Vec<u8> = match plugin {
            "mysql_native_password" => {
                if password.is_empty() {
                    Vec::new()
                } else {
                    if switch_data.len() < 20 {
                        return Err(ServerError::Conversion(
                            "AuthSwitchRequest scramble shorter than 20 bytes".to_string(),
                        ));
                    }
                    let mut scramble = [0u8; 20];
                    scramble.copy_from_slice(&switch_data[..20]);
                    compute_native_password_token(password, &scramble).to_vec()
                }
            }
            "unix_socket" | "" => Vec::new(),
            other => {
                return Err(ServerError::Conversion(format!(
                    "unsupported wire auth plugin '{other}'"
                )));
            }
        };

        self.write_packet(seq.wrapping_add(1), &auth_payload)?;
        let (_, final_reply) = self.read_packet()?;
        match final_reply.first().copied() {
            Some(0x00) => Ok(()),
            Some(0xFF) => Err(parse_err_packet(&final_reply)),
            other => Err(ServerError::Conversion(format!(
                "unexpected post-switch wire auth reply: {other:?}"
            ))),
        }
    }

    fn exec_ok(&mut self, sql: &str) -> Result<(), ServerError> {
        let mut cmd = Vec::with_capacity(1 + sql.len());
        cmd.push(COM_QUERY);
        cmd.extend_from_slice(sql.as_bytes());
        self.write_packet(0, &cmd)?;
        let (_, pkt) = self.read_packet()?;
        match pkt.first().copied() {
            Some(0x00) => Ok(()),
            Some(0xFF) => Err(parse_err_packet(&pkt)),
            _ => {
                let col_count = read_lenenc_int(&pkt).map(|(c, _)| c as usize).unwrap_or(0);
                self.drain_resultset(col_count)
            }
        }
    }

    fn drain_resultset(&mut self, col_count: usize) -> Result<(), ServerError> {
        for _ in 0..col_count {
            let (_, _) = self.read_packet()?;
        }
        let (_, eof) = self.read_packet()?;
        if eof.first() == Some(&0xFF) {
            return Err(parse_err_packet(&eof));
        }
        loop {
            let (_, row_pkt) = self.read_packet()?;
            if is_eof_packet(&row_pkt) {
                return Ok(());
            }
            if row_pkt.first() == Some(&0xFF) {
                return Err(parse_err_packet(&row_pkt));
            }
        }
    }

    fn query_collect(&mut self, sql: &str) -> Result<(Vec<String>, Vec<WireRow>), ServerError> {
        let mut cols = Vec::new();
        let mut rows = Vec::new();
        self.query_stream_with_cols(
            sql,
            |names| cols = names,
            |row| {
                rows.push(row);
                Ok(())
            },
        )?;
        Ok((cols, rows))
    }

    fn query_stream<F>(&mut self, sql: &str, on_row: F) -> Result<(), ServerError>
    where
        F: FnMut(Vec<Option<Vec<u8>>>) -> Result<(), ServerError>,
    {
        self.query_stream_with_cols(sql, |_| {}, on_row)
    }

    fn query_stream_with_cols<C, F>(
        &mut self,
        sql: &str,
        mut on_cols: C,
        mut on_row: F,
    ) -> Result<(), ServerError>
    where
        C: FnMut(Vec<String>),
        F: FnMut(Vec<Option<Vec<u8>>>) -> Result<(), ServerError>,
    {
        // 1. Send COM_QUERY.
        let mut cmd = Vec::with_capacity(1 + sql.len());
        cmd.push(COM_QUERY);
        cmd.extend_from_slice(sql.as_bytes());
        self.write_packet(0, &cmd)?;

        // 2. Read column count header (or OK / ERR).
        let (_, first) = self.read_packet()?;
        match first.first().copied() {
            Some(0x00) => return Ok(()),
            Some(0xFF) => return Err(parse_err_packet(&first)),
            None => {
                return Err(ServerError::Conversion(
                    "empty response packet from wire server".to_string(),
                ));
            }
            _ => {}
        }
        let (col_count_u64, _) = read_lenenc_int(&first)
            .ok_or_else(|| ServerError::Conversion("invalid wire column count".to_string()))?;
        let col_count = usize::try_from(col_count_u64).map_err(|_| {
            ServerError::Conversion("wire column count exceeds platform limit".to_string())
        })?;

        // 3. Read column definition packets + terminating EOF.
        let mut col_names = Vec::with_capacity(col_count);
        for _ in 0..col_count {
            let (_, def) = self.read_packet()?;
            col_names.push(parse_column_def_name(&def)?);
        }
        let (_, eof_cols) = self.read_packet()?;
        if eof_cols.first() == Some(&0xFF) {
            return Err(parse_err_packet(&eof_cols));
        }
        if !is_eof_packet(&eof_cols) {
            return Err(ServerError::Conversion(
                "expected EOF packet after wire column definitions".to_string(),
            ));
        }
        on_cols(col_names);

        // 4. Stream row packets until EOF; drain cleanly even if callback fails mid-stream.
        let mut callback_err: Option<ServerError> = None;
        loop {
            let (_, row_pkt) = self.read_packet()?;
            if is_eof_packet(&row_pkt) {
                break;
            }
            if row_pkt.first() == Some(&0xFF) {
                return Err(parse_err_packet(&row_pkt));
            }
            if callback_err.is_some() {
                continue;
            }
            match decode_text_row(&row_pkt, col_count) {
                Ok(row) => {
                    if let Err(e) = on_row(row) {
                        callback_err = Some(e);
                    }
                }
                Err(e) => {
                    callback_err = Some(e);
                }
            }
        }

        if let Some(err) = callback_err {
            return Err(err);
        }
        Ok(())
    }

    fn list_base_tables(&mut self) -> Result<Vec<String>, ServerError> {
        let (_, rows) = self.query_collect("SHOW FULL TABLES WHERE Table_type = 'BASE TABLE'")?;
        let mut tables = Vec::with_capacity(rows.len());
        for row in rows {
            if let Some(Some(name_bytes)) = row.first() {
                let name = String::from_utf8(name_bytes.clone()).map_err(|e| {
                    ServerError::Conversion(format!("invalid UTF-8 table name: {e}"))
                })?;
                tables.push(name);
            }
        }
        Ok(tables)
    }

    fn describe_columns(&mut self, table: &str) -> Result<Vec<RemoteColumnMeta>, ServerError> {
        let sql = format!("SHOW COLUMNS FROM {}", quote_backtick_ident(table));
        let (headers, rows) = self.query_collect(&sql)?;
        let idx_field = find_header(&headers, "Field").unwrap_or(0);
        let idx_type = find_header(&headers, "Type").unwrap_or(1);
        let idx_null = find_header(&headers, "Null").unwrap_or(2);
        let idx_key = find_header(&headers, "Key").unwrap_or(3);
        let idx_default = find_header(&headers, "Default").unwrap_or(4);
        let idx_extra = find_header(&headers, "Extra").unwrap_or(5);

        let mut cols = Vec::with_capacity(rows.len());
        for row in rows {
            let name = cell_string(&row, idx_field).unwrap_or_default();
            let remote_type = cell_string(&row, idx_type).unwrap_or_default();
            let nullable = cell_string(&row, idx_null)
                .map(|s| s.eq_ignore_ascii_case("YES"))
                .unwrap_or(true);
            let is_primary = cell_string(&row, idx_key)
                .map(|s| s.eq_ignore_ascii_case("PRI"))
                .unwrap_or(false);
            let extra_str = cell_string(&row, idx_extra).unwrap_or_default();
            let auto_increment = extra_str.to_ascii_lowercase().contains("auto_increment");
            let dinky_type = map_remote_wire_type(&remote_type);
            let raw_default = cell_string(&row, idx_default);
            let default_sql = if auto_increment {
                None
            } else {
                format_remote_default_sql(raw_default.as_deref(), &extra_str, dinky_type)
            };
            cols.push(RemoteColumnMeta {
                name,
                remote_type,
                dinky_type,
                nullable,
                is_primary,
                auto_increment,
                default_sql,
            });
        }
        Ok(cols)
    }

    fn list_indexes(&mut self, table: &str) -> Result<Vec<RemoteIndexMeta>, ServerError> {
        let sql = format!("SHOW INDEX FROM {}", quote_backtick_ident(table));
        let (headers, rows) = self.query_collect(&sql)?;
        let idx_non_unique = find_header(&headers, "Non_unique").unwrap_or(1);
        let idx_key_name = find_header(&headers, "Key_name").unwrap_or(2);
        let idx_seq = find_header(&headers, "Seq_in_index").unwrap_or(3);
        let idx_col_name = find_header(&headers, "Column_name").unwrap_or(4);
        let idx_type = find_header(&headers, "Index_type").unwrap_or(10);

        let mut grouped: BTreeMap<String, (bool, Vec<(u64, String)>)> = BTreeMap::new();
        for row in rows {
            let key_name = cell_string(&row, idx_key_name).unwrap_or_default();
            if key_name.is_empty() || key_name.eq_ignore_ascii_case("PRIMARY") {
                continue;
            }
            let index_type = cell_string(&row, idx_type).unwrap_or_default();
            if !index_type.is_empty() && !index_type.eq_ignore_ascii_case("BTREE") {
                continue;
            }
            let Some(col_name) = cell_string(&row, idx_col_name) else {
                // Skip functional/expression indexes without a plain column name.
                continue;
            };
            let unique = cell_string(&row, idx_non_unique)
                .map(|s| s.trim() == "0")
                .unwrap_or(false);
            let seq = cell_string(&row, idx_seq)
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            let entry = grouped.entry(key_name).or_insert((unique, Vec::new()));
            entry.1.push((seq, col_name));
        }

        let mut indexes = Vec::with_capacity(grouped.len());
        for (name, (unique, mut parts)) in grouped {
            parts.sort_by_key(|(seq, _)| *seq);
            let columns = parts.into_iter().map(|(_, c)| c).collect::<Vec<_>>();
            if !columns.is_empty() {
                indexes.push(RemoteIndexMeta {
                    name,
                    unique,
                    columns,
                });
            }
        }
        Ok(indexes)
    }

    fn count_rows(&mut self, table: &str) -> Result<u64, ServerError> {
        let sql = format!("SELECT COUNT(*) FROM {}", quote_backtick_ident(table));
        let (_, rows) = self.query_collect(&sql)?;
        let count_str = rows
            .first()
            .and_then(|r| r.first())
            .and_then(|v| v.as_deref())
            .and_then(|b| std::str::from_utf8(b).ok())
            .ok_or_else(|| {
                ServerError::Conversion(format!("missing COUNT(*) value for '{table}'"))
            })?;
        count_str.trim().parse::<u64>().map_err(|_| {
            ServerError::Conversion(format!(
                "invalid COUNT(*) value '{count_str}' for '{table}'"
            ))
        })
    }

    fn quit(&mut self) {
        let _ = self.write_packet(0, &[COM_QUIT]);
    }

    fn read_packet(&mut self) -> Result<(u8, Vec<u8>), ServerError> {
        let mut combined = Vec::new();
        let last_seq = loop {
            let mut hdr = [0u8; 4];
            self.io.read_exact_bytes(&mut hdr)?;
            let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
            let seq = hdr[3];
            let prev_len = combined.len();
            let new_len = prev_len
                .checked_add(len)
                .ok_or_else(|| ServerError::Conversion("wire packet size overflow".to_string()))?;
            if new_len > MAX_MULTI_PACKET_BYTES {
                return Err(ServerError::Conversion(
                    "wire packet exceeded 64 MiB safety ceiling".to_string(),
                ));
            }
            combined.resize(new_len, 0);
            if len > 0 {
                self.io.read_exact_bytes(&mut combined[prev_len..new_len])?;
            }
            if len < MAX_PACKET_PAYLOAD {
                break seq;
            }
        };
        Ok((last_seq, combined))
    }

    fn write_packet(&mut self, seq: u8, payload: &[u8]) -> Result<(), ServerError> {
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
            self.io.write_all_bytes(&hdr)?;
            if chunk_len > 0 {
                self.io
                    .write_all_bytes(&payload[offset..offset + chunk_len])?;
            }
            offset += chunk_len;
            if chunk_len < MAX_PACKET_PAYLOAD {
                break;
            }
            cur_seq = cur_seq.wrapping_add(1);
        }
        self.io.flush()?;
        Ok(())
    }
}

struct ParsedHandshake {
    capabilities: u32,
    scramble: [u8; 20],
    auth_plugin: String,
}

fn parse_handshake_v10(pkt: &[u8]) -> Result<ParsedHandshake, ServerError> {
    if pkt.is_empty() || pkt[0] != 10 {
        return Err(ServerError::Conversion(format!(
            "unsupported wire protocol version: {:?}",
            pkt.first()
        )));
    }
    let nul_ver = pkt[1..]
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| ServerError::Conversion("truncated server version".to_string()))?;
    let mut pos = 1 + nul_ver + 1;
    // conn_id (4) + auth_plugin_data_part_1 (8) + filler (1) + cap_low (2) + charset (1)
    // + status (2) + cap_high (2) + auth_data_len (1) + reserved (10) = 31 bytes.
    if pkt.len() < pos + 31 {
        return Err(ServerError::Conversion(
            "truncated HandshakeV10 packet".to_string(),
        ));
    }
    pos += 4;
    let mut scramble = [0u8; 20];
    scramble[..8].copy_from_slice(&pkt[pos..pos + 8]);
    pos += 8 + 1;
    let cap_low = u16::from_le_bytes([pkt[pos], pkt[pos + 1]]) as u32;
    pos += 2 + 1 + 2;
    let cap_high = u16::from_le_bytes([pkt[pos], pkt[pos + 1]]) as u32;
    let capabilities = cap_low | (cap_high << 16);
    pos += 2;
    let auth_len = if capabilities & CLIENT_PLUGIN_AUTH != 0 {
        pkt[pos] as usize
    } else {
        0
    };
    pos += 1 + 10;

    let part2_len = auth_len.saturating_sub(8).max(13);
    if pkt.len() < pos + 12 {
        return Err(ServerError::Conversion(
            "truncated HandshakeV10 scramble part 2".to_string(),
        ));
    }
    scramble[8..20].copy_from_slice(&pkt[pos..pos + 12]);
    let after_part2 = pos.saturating_add(part2_len).min(pkt.len());
    let auth_plugin = if capabilities & CLIENT_PLUGIN_AUTH != 0 && after_part2 < pkt.len() {
        let rest = &pkt[after_part2..];
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        String::from_utf8_lossy(&rest[..end]).to_string()
    } else {
        String::new()
    };

    Ok(ParsedHandshake {
        capabilities,
        scramble,
        auth_plugin,
    })
}

fn parse_column_def_name(pkt: &[u8]) -> Result<String, ServerError> {
    let mut pos = 0usize;
    let mut name_bytes: &[u8] = &[];
    for field_idx in 0..5 {
        let (len_u64, hdr) = read_lenenc_int(&pkt[pos..]).ok_or_else(|| {
            ServerError::Conversion("truncated wire column definition".to_string())
        })?;
        let start = pos
            .checked_add(hdr)
            .ok_or_else(|| ServerError::Conversion("column def offset overflow".to_string()))?;
        let len = usize::try_from(len_u64)
            .map_err(|_| ServerError::Conversion("column def field length overflow".to_string()))?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| ServerError::Conversion("column def end offset overflow".to_string()))?;
        if end > pkt.len() {
            return Err(ServerError::Conversion(
                "wire column definition field exceeds packet length".to_string(),
            ));
        }
        if field_idx == 4 {
            name_bytes = &pkt[start..end];
        }
        pos = end;
    }
    String::from_utf8(name_bytes.to_vec())
        .map_err(|e| ServerError::Conversion(format!("invalid UTF-8 column name: {e}")))
}

fn decode_text_row(pkt: &[u8], col_count: usize) -> Result<Vec<Option<Vec<u8>>>, ServerError> {
    let mut pos = 0usize;
    let mut row = Vec::with_capacity(col_count);
    for _ in 0..col_count {
        if pos >= pkt.len() {
            return Err(ServerError::Conversion(
                "truncated wire text result row".to_string(),
            ));
        }
        if pkt[pos] == 0xFB {
            row.push(None);
            pos += 1;
            continue;
        }
        let (len_u64, hdr) = read_lenenc_int(&pkt[pos..]).ok_or_else(|| {
            ServerError::Conversion("invalid lenenc integer in wire row".to_string())
        })?;
        let start = pos
            .checked_add(hdr)
            .ok_or_else(|| ServerError::Conversion("row field offset overflow".to_string()))?;
        let len = usize::try_from(len_u64)
            .map_err(|_| ServerError::Conversion("row field length overflow".to_string()))?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| ServerError::Conversion("row field end offset overflow".to_string()))?;
        if end > pkt.len() {
            return Err(ServerError::Conversion(
                "wire row field exceeds packet length".to_string(),
            ));
        }
        row.push(Some(pkt[start..end].to_vec()));
        pos = end;
    }
    Ok(row)
}

fn parse_err_packet(pkt: &[u8]) -> ServerError {
    if pkt.len() < 3 {
        return ServerError::Conversion("truncated wire ERR packet".to_string());
    }
    let code = u16::from_le_bytes([pkt[1], pkt[2]]);
    let msg_bytes = if pkt.len() > 9 && pkt[3] == b'#' {
        &pkt[9..]
    } else {
        &pkt[3..]
    };
    let msg = String::from_utf8_lossy(msg_bytes).to_string();
    ServerError::Conversion(format!("wire error {code}: {msg}"))
}

fn is_eof_packet(pkt: &[u8]) -> bool {
    pkt.first() == Some(&0xFE) && pkt.len() < 9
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

fn find_header(headers: &[String], target: &str) -> Option<usize> {
    headers.iter().position(|h| h.eq_ignore_ascii_case(target))
}

fn cell_string(row: &[Option<Vec<u8>>], idx: usize) -> Option<String> {
    row.get(idx)
        .and_then(|opt| opt.as_deref())
        .map(|b| String::from_utf8_lossy(b).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_wire_types_to_dinkydb() {
        assert_eq!(map_remote_wire_type("tinyint(1)"), DataType::Bool);
        assert_eq!(map_remote_wire_type("tinyint(1) unsigned"), DataType::Bool);
        assert_eq!(map_remote_wire_type("tinyint(4)"), DataType::Int);
        assert_eq!(map_remote_wire_type("bigint(20) unsigned"), DataType::Int);
        assert_eq!(map_remote_wire_type("int(11)"), DataType::Int);
        assert_eq!(map_remote_wire_type("double"), DataType::Float);
        assert_eq!(
            map_remote_wire_type("decimal(10,2)"),
            DataType::Decimal(10, 2)
        );
        assert_eq!(
            map_remote_wire_type("numeric(12)"),
            DataType::Decimal(12, 0)
        );
        assert_eq!(map_remote_wire_type("decimal"), DataType::Decimal(18, 4));
        assert_eq!(map_remote_wire_type("varchar(255)"), DataType::Text);
        assert_eq!(map_remote_wire_type("longtext"), DataType::Text);
        assert_eq!(map_remote_wire_type("enum('a','b')"), DataType::Text);
        assert_eq!(map_remote_wire_type("longblob"), DataType::Blob);
        assert_eq!(map_remote_wire_type("varbinary(32)"), DataType::Blob);
        assert_eq!(map_remote_wire_type("multipolygon"), DataType::Blob);
        assert_eq!(map_remote_wire_type("vector(768)"), DataType::Vector(768));
        assert_eq!(map_remote_wire_type("VECTOR(4)"), DataType::Vector(4));
        assert_eq!(map_remote_wire_type("vector"), DataType::Blob);
        assert_eq!(map_remote_wire_type("datetime(6)"), DataType::Timestamp);
        assert_eq!(map_remote_wire_type("date"), DataType::Timestamp);
        assert_eq!(map_remote_wire_type("json"), DataType::Jsonb);
    }

    #[test]
    fn converts_binary_vector_and_bit_values_without_utf8_decoding() {
        let vec_col = RemoteColumnMeta {
            name: "embedding".to_string(),
            remote_type: "vector(2)".to_string(),
            dinky_type: DataType::Vector(2),
            nullable: true,
            is_primary: false,
            auto_increment: false,
            default_sql: None,
        };
        // Non-UTF-8 IEEE-754 little-endian f32 bytes (0xBD lead byte is invalid UTF-8).
        let raw_vec = [0x37u8, 0xFA, 0x98, 0xBD, 0x29, 0x93, 0x5A, 0xBD].to_vec();
        assert_eq!(
            convert_remote_value(&vec_col, Some(raw_vec.clone())).unwrap(),
            Value::Blob(raw_vec)
        );
        assert_eq!(convert_remote_value(&vec_col, None).unwrap(), Value::Null);
        assert!(convert_remote_value(&vec_col, Some(vec![0u8; 4])).is_err());

        let bit_col = RemoteColumnMeta {
            name: "flags".to_string(),
            remote_type: "bit(8)".to_string(),
            dinky_type: DataType::Int,
            nullable: false,
            is_primary: false,
            auto_increment: false,
            default_sql: None,
        };
        assert_eq!(
            convert_remote_value(&bit_col, Some(vec![0x80])).unwrap(),
            Value::Int(128)
        );
        assert_eq!(
            convert_remote_value(&bit_col, Some(vec![0x31])).unwrap(),
            Value::Int(49)
        );
    }

    #[test]
    fn parses_wire_timestamps_and_zero_dates() {
        assert_eq!(parse_wire_timestamp_secs("1970-01-01 00:00:00"), Some(0));
        assert_eq!(
            parse_wire_timestamp_secs("2026-01-01 00:00:00"),
            Some(1_767_225_600)
        );
        assert_eq!(
            parse_wire_timestamp_secs("2026-01-01 12:34:56.789"),
            Some(1_767_270_896)
        );
        assert_eq!(parse_wire_timestamp_secs("0000-00-00 00:00:00"), Some(0));
        assert_eq!(parse_wire_timestamp_secs("0000-00-00"), Some(0));
    }

    #[test]
    fn rejects_overflowing_lenenc_row_field() {
        let mut pkt = vec![0xFE];
        pkt.extend_from_slice(&u64::MAX.to_le_bytes());
        assert!(decode_text_row(&pkt, 1).is_err());
        assert!(parse_column_def_name(&pkt).is_err());
    }
}
