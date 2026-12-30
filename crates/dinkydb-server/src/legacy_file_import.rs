//! Offline lossless legacy embedded-file <-> `.dinky` migration importer (`legacy-file-import` feature).
//!
//! Exports every user table from a legacy single-file DB as `encode_row`-serialized `dinkydb_core::Value`
//! vectors keyed by `encode_u64_key(seq_id)`, and exports `.dinky` tables back into
//! `(_rowid INTEGER PRIMARY KEY, row_data BLOB)` tables for exact roundtrip fidelity.

use std::fs;
use std::path::Path;

use dinkydb::{encode_row, encode_u64_key, Database, DinkyConfig, Value};
use dinkydb_core::decode_u64_key;
use rusqlite::types::ValueRef;
use rusqlite::{params, Connection, OpenFlags};

use crate::ServerError;

impl From<rusqlite::Error> for ServerError {
    fn from(err: rusqlite::Error) -> Self {
        Self::LegacyImport(err.to_string())
    }
}

/// Rows committed per MVCC batch during legacy file -> `.dinky` import.
const IMPORT_BATCH_ROWS: usize = 512;
/// Inclusive scan ceiling covering all 8-byte `u64` keys and arbitrary byte keys up to 256 bytes.
const FULL_SCAN_HI: [u8; 256] = [0xFF; 256];

/// Summary returned by [`convert_from_legacy_file`] and [`convert_to_legacy_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigrationReport {
    pub tables: usize,
    pub total_rows: u64,
    pub source_bytes: u64,
    pub dinky_bytes: u64,
}

/// Converts every user table in `source_path` into a checkpointed `.dinky` database at `dinky_path`.
pub fn convert_from_legacy_file(
    source_path: &Path,
    dinky_path: &Path,
    config: DinkyConfig,
) -> Result<MigrationReport, ServerError> {
    let source_bytes = fs::metadata(source_path)?.len();
    let conn = Connection::open_with_flags(source_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tables = list_legacy_user_tables(&conn)?;

    let db = Database::open(dinky_path, config)?;
    let mut total_rows = 0u64;

    // 1. Copy each table in batched MVCC transactions keyed by row sequence id.
    for table in &tables {
        db.create_table(table)?;
        let rows = import_legacy_table(&conn, &db, table)?;
        total_rows = total_rows.saturating_add(rows);
    }

    // 2. Checkpoint all committed state into the portable `.dinky` file and truncate WAL.
    db.checkpoint()?;
    let dinky_bytes = dinky_total_bytes(dinky_path)?;

    Ok(MigrationReport {
        tables: tables.len(),
        total_rows,
        source_bytes,
        dinky_bytes,
    })
}

/// Exports every table in `dinky_path` into a standalone legacy embedded DB file at `target_path`.
///
/// Each table is created as `(_rowid INTEGER PRIMARY KEY, row_data BLOB)` so every native
/// `dinkydb_core::Value` tag (`Null`, `Bool`, `Int`, `Float`, `Text`, `Blob`, `Timestamp`,
/// `Uuid`, `Ip`) survives the roundtrip bit-for-bit.
pub fn convert_to_legacy_file(
    dinky_path: &Path,
    target_path: &Path,
    config: DinkyConfig,
) -> Result<MigrationReport, ServerError> {
    let db = Database::open(dinky_path, config)?;
    let dinky_bytes = dinky_total_bytes(dinky_path)?;

    let mut tables = db.table_names();
    tables.sort();

    let mut conn = Connection::open(target_path)?;
    let mut total_rows = 0u64;

    // 1. Export each `.dinky` table inside one transaction for fast durable writes.
    let sql_tx = conn.transaction()?;
    for table in &tables {
        let quoted = quote_legacy_ident(table);
        let create_sql = format!(
            "CREATE TABLE IF NOT EXISTS {quoted} (_rowid INTEGER PRIMARY KEY, row_data BLOB NOT NULL)"
        );
        sql_tx.execute(&create_sql, [])?;

        let rows = db.run_tx(8, |tx| tx.scan_range(table, &[], &FULL_SCAN_HI))?;
        let insert_sql = format!("INSERT INTO {quoted} (_rowid, row_data) VALUES (?1, ?2)");
        {
            let mut stmt = sql_tx.prepare(&insert_sql)?;
            for (idx, (key, value)) in rows.into_iter().enumerate() {
                let rowid = decode_u64_key(&key).unwrap_or((idx as u64) + 1) as i64;
                stmt.execute(params![rowid, value])?;
                total_rows = total_rows.saturating_add(1);
            }
        }
    }
    sql_tx.commit()?;

    // 2. Drop handle cleanly before measuring final on-disk target size.
    drop(conn);
    let source_bytes = fs::metadata(target_path)?.len();

    Ok(MigrationReport {
        tables: tables.len(),
        total_rows,
        source_bytes,
        dinky_bytes,
    })
}

fn list_legacy_user_tables(conn: &Connection) -> Result<Vec<String>, ServerError> {
    let mut stmt = conn.prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )?;
    let names = stmt
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(names)
}

fn import_legacy_table(conn: &Connection, db: &Database, table: &str) -> Result<u64, ServerError> {
    let quoted = quote_legacy_ident(table);
    let with_rowid_sql = format!("SELECT rowid, * FROM {quoted} ORDER BY rowid");
    let (sql, has_rowid) = match conn.prepare(&with_rowid_sql) {
        Ok(stmt) => {
            drop(stmt);
            (with_rowid_sql, true)
        }
        Err(_) => (format!("SELECT * FROM {quoted}"), false),
    };

    let mut stmt = conn.prepare(&sql)?;
    let col_count = stmt.column_count();
    let start_col = usize::from(has_rowid);
    let mut rows_iter = stmt.query([])?;

    let mut batch: Vec<([u8; 8], Vec<u8>)> = Vec::with_capacity(IMPORT_BATCH_ROWS);
    let mut exported = 0u64;
    let mut synthetic_seq_id = 0u64;

    while let Some(row) = rows_iter.next()? {
        let key_u64 = if has_rowid {
            row.get::<_, i64>(0)? as u64
        } else {
            synthetic_seq_id = synthetic_seq_id.saturating_add(1);
            synthetic_seq_id
        };

        let mut values = Vec::with_capacity(col_count.saturating_sub(start_col));
        for col_idx in start_col..col_count {
            let val_ref = row.get_ref(col_idx)?;
            values.push(legacy_value_to_dinky(val_ref)?);
        }

        batch.push((encode_u64_key(key_u64), encode_row(&values)));
        exported = exported.saturating_add(1);

        if batch.len() >= IMPORT_BATCH_ROWS {
            flush_batch(db, table, &mut batch)?;
        }
    }

    if !batch.is_empty() {
        flush_batch(db, table, &mut batch)?;
    }

    Ok(exported)
}

fn flush_batch(
    db: &Database,
    table: &str,
    batch: &mut Vec<([u8; 8], Vec<u8>)>,
) -> Result<(), ServerError> {
    db.run_tx(8, |tx| {
        for (key, encoded) in batch.iter() {
            tx.put(table, key, encoded)?;
        }
        Ok(())
    })?;
    batch.clear();
    Ok(())
}

fn legacy_value_to_dinky(val: ValueRef<'_>) -> Result<Value, ServerError> {
    match val {
        ValueRef::Null => Ok(Value::Null),
        ValueRef::Integer(i) => Ok(Value::Int(i)),
        ValueRef::Real(f) => Ok(Value::Float(f)),
        ValueRef::Text(bytes) => {
            let text = std::str::from_utf8(bytes)
                .map_err(|e| ServerError::Conversion(format!("invalid UTF-8 text column: {e}")))?;
            Ok(Value::Text(text.to_string()))
        }
        ValueRef::Blob(bytes) => Ok(Value::Blob(bytes.to_vec())),
    }
}

fn quote_legacy_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

fn dinky_total_bytes(dinky_path: &Path) -> Result<u64, ServerError> {
    let main_bytes = fs::metadata(dinky_path).map(|m| m.len()).unwrap_or(0);
    let mut wal_os = dinky_path.as_os_str().to_os_string();
    wal_os.push(".wal");
    let wal_bytes = fs::metadata(Path::new(&wal_os))
        .map(|m| m.len())
        .unwrap_or(0);
    Ok(main_bytes.saturating_add(wal_bytes))
}
