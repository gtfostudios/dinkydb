//! Wave 1 portable data movement: `dinky dump` (local & remote SQL dump with optional zstd
//! compression) and `dinky restore` (SQL replay + fast streaming CSV/TSV/NDJSON loader).

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use bytes::BytesMut;
use dinky_shell::{format_value, split_statements};
use dinkydb::{
    decode_row, format_decimal, format_unix_utc, Database, DinkyConfig, ExecResult, IsolationMode,
    NamedProfile, Value,
};
use dinkydb_codec::http::{
    HttpCompressionPreset, HttpDecodeLimits, HttpDecoder, HttpEncoder, HttpEncoding,
};
use dinkydb_server::DinkyClient;

use crate::ops::{encode_hex, read_password_file, RemoteConnArgs};

const CATALOG_TABLE: &str = "_dinky_catalog";
const STATS_TABLE: &str = "_dinky_stats";

enum Target {
    Local(PathBuf),
    Remote(RemoteConnArgs),
}

// ============================================================================
// 1. `dinky dump` — Portable SQL DDL + Data Dump (Local or Remote DNKY v2)
// ============================================================================

pub fn run_dump(args: &[String]) -> ExitCode {
    let usage = "usage: dinky dump (<path.dinky> | -h <HOST> [-P <PORT>] -D <DB> | -S <SOCK> -D <DB>) [-p <PW> | --password-file <PATH>] [--schema-only | --data-only] [--table <NAME>]... [--batch-size <N>] [-o <out.sql[.zst]>]";

    let mut local_path: Option<PathBuf> = None;
    let mut remote = RemoteConnArgs::default();
    let mut is_remote = false;
    let mut schema_only = false;
    let mut data_only = false;
    let mut only_tables: Vec<String> = Vec::new();
    let mut batch_size: usize = 250;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--host" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --host requires a value");
                    return ExitCode::FAILURE;
                };
                remote.host = v.clone();
                is_remote = true;
                i += 2;
            }
            "-P" | "--port" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --port requires a value");
                    return ExitCode::FAILURE;
                };
                let Ok(p) = v.parse::<u16>() else {
                    eprintln!("error: invalid port '{v}'");
                    return ExitCode::FAILURE;
                };
                remote.port = p;
                is_remote = true;
                i += 2;
            }
            "-S" | "--socket" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --socket requires a path");
                    return ExitCode::FAILURE;
                };
                remote.socket = Some(PathBuf::from(v));
                is_remote = true;
                i += 2;
            }
            "-D" | "--database" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --database requires a name");
                    return ExitCode::FAILURE;
                };
                remote.database = Some(v.clone());
                is_remote = true;
                i += 2;
            }
            "-p" | "--password" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --password requires a value");
                    return ExitCode::FAILURE;
                };
                remote.password = Some(v.clone());
                i += 2;
            }
            "--password-file" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --password-file requires a path");
                    return ExitCode::FAILURE;
                };
                match read_password_file(Path::new(v)) {
                    Ok(pw) => remote.password = Some(pw),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
                i += 2;
            }
            "--schema-only" => {
                schema_only = true;
                i += 1;
            }
            "--data-only" => {
                data_only = true;
                i += 1;
            }
            "-t" | "--table" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --table requires a table name");
                    return ExitCode::FAILURE;
                };
                only_tables.push(v.clone());
                i += 2;
            }
            "--batch-size" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --batch-size requires an integer");
                    return ExitCode::FAILURE;
                };
                let Ok(n) = v.parse::<usize>() else {
                    eprintln!("error: invalid --batch-size '{v}'");
                    return ExitCode::FAILURE;
                };
                batch_size = n.max(1);
                i += 2;
            }
            "-o" | "--output" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --output requires a file path");
                    return ExitCode::FAILURE;
                };
                out_path = Some(PathBuf::from(v));
                i += 2;
            }
            "--help" => {
                println!("{usage}");
                return ExitCode::SUCCESS;
            }
            other if !other.starts_with('-') && local_path.is_none() => {
                local_path = Some(PathBuf::from(other));
                i += 1;
            }
            other => {
                eprintln!("error: unexpected argument '{other}'\n{usage}");
                return ExitCode::FAILURE;
            }
        }
    }

    if schema_only && data_only {
        eprintln!("error: --schema-only and --data-only are mutually exclusive");
        return ExitCode::FAILURE;
    }

    let target = if let Some(p) = local_path {
        Target::Local(p)
    } else if is_remote {
        if remote.database.is_none() {
            eprintln!("error: remote dump requires -D <database>");
            return ExitCode::FAILURE;
        }
        Target::Remote(remote)
    } else {
        eprintln!("{usage}");
        return ExitCode::FAILURE;
    };

    let t0 = Instant::now();
    let mut sql_buf = Vec::<u8>::with_capacity(64 * 1024);
    let table_filter: HashSet<String> = only_tables.into_iter().collect();

    let res = match target {
        Target::Local(ref p) => dump_local(
            p,
            schema_only,
            data_only,
            &table_filter,
            batch_size,
            &mut sql_buf,
        ),
        Target::Remote(ref r) => dump_remote(
            r,
            schema_only,
            data_only,
            &table_filter,
            batch_size,
            &mut sql_buf,
        ),
    };

    let (tables_dumped, rows_dumped) = match res {
        Ok(counts) => counts,
        Err(e) => {
            eprintln!("dump error: {e}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(ref dest) = out_path {
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        let ext = dest
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        let write_res = match ext.as_deref() {
            Some("zst") => compress_with_sqwsh(HttpEncoding::Zstd, &sql_buf)
                .map_err(io::Error::other)
                .and_then(|compressed| fs::write(dest, compressed)),
            Some("gz") => compress_with_sqwsh(HttpEncoding::Gzip, &sql_buf)
                .map_err(io::Error::other)
                .and_then(|compressed| fs::write(dest, compressed)),
            _ => fs::write(dest, &sql_buf),
        };
        if let Err(e) = write_res {
            eprintln!("dump error writing '{}': {e}", dest.display());
            return ExitCode::FAILURE;
        }
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        eprintln!(
            "dumped {tables_dumped} table(s), {rows_dumped} row(s) -> {} ({ms:.2} ms)",
            dest.display()
        );
    } else {
        let mut stdout = BufWriter::new(io::stdout().lock());
        if let Err(e) = stdout.write_all(&sql_buf).and_then(|_| stdout.flush()) {
            eprintln!("dump write error: {e}");
            return ExitCode::FAILURE;
        }
    }

    ExitCode::SUCCESS
}

struct CatalogDdl {
    tables: Vec<(String, String)>,
    indexes: Vec<String>,
    views: Vec<String>,
    triggers: Vec<String>,
}

fn parse_catalog_entries(entries: Vec<(Vec<u8>, Vec<u8>)>) -> CatalogDdl {
    let mut tables: Vec<(i64, String, String)> = Vec::new();
    let mut indexes: Vec<(i64, String)> = Vec::new();
    let mut views: Vec<(i64, String)> = Vec::new();
    let mut triggers: Vec<(i64, String)> = Vec::new();

    for (k, v) in entries {
        let Ok(key_str) = std::str::from_utf8(&k) else {
            continue;
        };
        let Ok(vals) = decode_row(&v) else {
            continue;
        };
        if vals.len() < 2 {
            continue;
        }
        let (Value::Int(seq), Value::Text(ddl)) = (&vals[0], &vals[1]) else {
            continue;
        };
        if let Some(tbl) = key_str.strip_prefix("table:") {
            tables.push((*seq, tbl.to_string(), ddl.clone()));
        } else if let Some(tbl) = key_str.strip_prefix("vtable:") {
            tables.push((*seq, tbl.to_string(), ddl.clone()));
        } else if key_str.starts_with("index:") {
            indexes.push((*seq, ddl.clone()));
        } else if key_str.starts_with("view:") {
            views.push((*seq, ddl.clone()));
        } else if key_str.starts_with("trigger:") {
            triggers.push((*seq, ddl.clone()));
        }
    }

    tables.sort_by_key(|(s, _, _)| *s);
    indexes.sort_by_key(|(s, _)| *s);
    views.sort_by_key(|(s, _)| *s);
    triggers.sort_by_key(|(s, _)| *s);

    CatalogDdl {
        tables: tables.into_iter().map(|(_, n, d)| (n, d)).collect(),
        indexes: indexes.into_iter().map(|(_, d)| d).collect(),
        views: views.into_iter().map(|(_, d)| d).collect(),
        triggers: triggers.into_iter().map(|(_, d)| d).collect(),
    }
}

fn dump_local(
    path: &Path,
    schema_only: bool,
    data_only: bool,
    filter: &HashSet<String>,
    batch_size: usize,
    out: &mut Vec<u8>,
) -> Result<(usize, u64), String> {
    let db = Database::open_read_only(path, DinkyConfig::for_profile(NamedProfile::EdgeFlash))
        .map_err(|e| format!("failed opening '{}': {e}", path.display()))?;
    let all_tables = db.table_names();
    let catalog_entries = if all_tables.iter().any(|t| t == CATALOG_TABLE) {
        let mut tx = db.begin_with(IsolationMode::Si);
        let hi = vec![0xFFu8; 1024];
        let rows = tx
            .scan_range(CATALOG_TABLE, &[], &hi)
            .map_err(|e| format!("catalog scan failed: {e}"))?;
        tx.rollback();
        rows
    } else {
        Vec::new()
    };
    let catalog = parse_catalog_entries(catalog_entries);
    let qe = db.query_engine();

    write_dump_header(out, &path.display().to_string());
    if !data_only {
        for (tbl, ddl) in &catalog.tables {
            if !filter.is_empty() && !filter.contains(tbl) {
                continue;
            }
            emit_ddl_stmt(out, ddl);
        }
    }

    let mut tables_dumped = 0usize;
    let mut rows_dumped = 0u64;

    if !schema_only {
        let target_tables: Vec<String> = if !catalog.tables.is_empty() {
            catalog.tables.iter().map(|(n, _)| n.clone()).collect()
        } else {
            all_tables
                .into_iter()
                .filter(|t| t != CATALOG_TABLE && t != STATS_TABLE && !t.starts_with("_dinky_"))
                .collect()
        };

        writeln!(out, "\nBEGIN;").unwrap();
        for tbl in target_tables {
            if !filter.is_empty() && !filter.contains(&tbl) {
                continue;
            }
            let sql = format!("SELECT * FROM {};", quote_ident(&tbl));
            match qe.execute_sql(&sql) {
                Ok(ExecResult::Rows { columns, rows }) => {
                    tables_dumped += 1;
                    rows_dumped += rows.len() as u64;
                    emit_insert_batches(out, &tbl, &columns, &rows, batch_size);
                }
                Ok(_) => {
                    tables_dumped += 1;
                }
                Err(e) => return Err(format!("SELECT from '{tbl}' failed: {e}")),
            }
        }
        writeln!(out, "COMMIT;").unwrap();
    } else {
        tables_dumped = catalog
            .tables
            .iter()
            .filter(|(n, _)| filter.is_empty() || filter.contains(n))
            .count();
    }

    if !data_only && filter.is_empty() {
        for ddl in catalog
            .indexes
            .iter()
            .chain(catalog.views.iter())
            .chain(catalog.triggers.iter())
        {
            emit_ddl_stmt(out, ddl);
        }
    }
    Ok((tables_dumped, rows_dumped))
}

fn dump_remote(
    conn: &RemoteConnArgs,
    schema_only: bool,
    data_only: bool,
    filter: &HashSet<String>,
    batch_size: usize,
    out: &mut Vec<u8>,
) -> Result<(usize, u64), String> {
    let mut client = conn.connect()?;
    let all_tables = client
        .list_tables()
        .map_err(|e| format!("list_tables failed: {e}"))?;
    let catalog_entries = if all_tables.iter().any(|t| t == CATALOG_TABLE) {
        let hi = vec![0xFFu8; 1024];
        client
            .scan_range(CATALOG_TABLE, &[], &hi)
            .map_err(|e| format!("remote catalog scan failed: {e}"))?
    } else {
        Vec::new()
    };
    let catalog = parse_catalog_entries(catalog_entries);

    let label = format!(
        "{}:{}/{}",
        conn.host,
        conn.port,
        conn.database.as_deref().unwrap_or("")
    );
    write_dump_header(out, &label);

    if !data_only {
        for (tbl, ddl) in &catalog.tables {
            if !filter.is_empty() && !filter.contains(tbl) {
                continue;
            }
            emit_ddl_stmt(out, ddl);
        }
    }

    let mut tables_dumped = 0usize;
    let mut rows_dumped = 0u64;

    if !schema_only {
        let target_tables: Vec<String> = if !catalog.tables.is_empty() {
            catalog.tables.iter().map(|(n, _)| n.clone()).collect()
        } else {
            all_tables
                .into_iter()
                .filter(|t| t != CATALOG_TABLE && t != STATS_TABLE && !t.starts_with("_dinky_"))
                .collect()
        };

        writeln!(out, "\nBEGIN;").unwrap();
        for tbl in target_tables {
            if !filter.is_empty() && !filter.contains(&tbl) {
                continue;
            }
            let sql = format!("SELECT * FROM {};", quote_ident(&tbl));
            let res = client
                .query_sql(&sql, &[])
                .map_err(|e| format!("remote SELECT on '{tbl}' failed: {e}"))?;
            let cols: Vec<String> = res.columns.to_vec();
            let raw_rows: Vec<Vec<Value>> = res.into_iter().map(|r| r.into_values()).collect();
            tables_dumped += 1;
            rows_dumped += raw_rows.len() as u64;
            emit_insert_batches(out, &tbl, &cols, &raw_rows, batch_size);
        }
        writeln!(out, "COMMIT;").unwrap();
    } else {
        tables_dumped = catalog
            .tables
            .iter()
            .filter(|(n, _)| filter.is_empty() || filter.contains(n))
            .count();
    }

    if !data_only && filter.is_empty() {
        for ddl in catalog
            .indexes
            .iter()
            .chain(catalog.views.iter())
            .chain(catalog.triggers.iter())
        {
            emit_ddl_stmt(out, ddl);
        }
    }
    Ok((tables_dumped, rows_dumped))
}

fn write_dump_header(out: &mut Vec<u8>, source: &str) {
    writeln!(out, "-- DinkyDB {} SQL Dump", env!("CARGO_PKG_VERSION")).unwrap();
    writeln!(out, "-- Source: {source}\n").unwrap();
}

fn emit_ddl_stmt(out: &mut Vec<u8>, ddl: &str) {
    let trimmed = ddl.trim();
    if trimmed.is_empty() {
        return;
    }
    out.extend_from_slice(trimmed.as_bytes());
    if !trimmed.ends_with(';') {
        out.push(b';');
    }
    out.push(b'\n');
}

fn emit_insert_batches(
    out: &mut Vec<u8>,
    table: &str,
    columns: &[String],
    rows: &[Vec<Value>],
    batch_size: usize,
) {
    if rows.is_empty() || columns.is_empty() {
        return;
    }
    let col_list = columns
        .iter()
        .map(|c| quote_ident(c))
        .collect::<Vec<_>>()
        .join(", ");
    let q_tbl = quote_ident(table);
    for chunk in rows.chunks(batch_size) {
        writeln!(out, "INSERT INTO {q_tbl} ({col_list}) VALUES").unwrap();
        for (idx, row) in chunk.iter().enumerate() {
            out.extend_from_slice(b"  (");
            for (ci, val) in row.iter().enumerate() {
                if ci > 0 {
                    out.extend_from_slice(b", ");
                }
                format_sql_literal(out, val);
            }
            if idx + 1 == chunk.len() {
                out.extend_from_slice(b");\n");
            } else {
                out.extend_from_slice(b"),\n");
            }
        }
    }
}

pub fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

pub fn format_sql_literal(out: &mut Vec<u8>, val: &Value) {
    match val {
        Value::Null => out.extend_from_slice(b"NULL"),
        Value::Bool(true) => out.extend_from_slice(b"TRUE"),
        Value::Bool(false) => out.extend_from_slice(b"FALSE"),
        Value::Int(i) => write!(out, "{i}").unwrap(),
        Value::Float(f) => {
            if f.is_finite() {
                write!(out, "{f}").unwrap();
            } else {
                out.extend_from_slice(b"NULL");
            }
        }
        Value::Decimal(unscaled, scale) => {
            out.extend_from_slice(format_decimal(*unscaled, *scale).as_bytes());
        }
        Value::Text(s) => write_sql_string(out, s),
        Value::Timestamp(secs) => write_sql_string(out, &format_unix_utc(*secs, true)),
        Value::Blob(bytes) => {
            out.extend_from_slice(b"X'");
            out.extend_from_slice(encode_hex(bytes).as_bytes());
            out.push(b'\'');
        }
        Value::Uuid(_) | Value::Ip(_) => write_sql_string(out, &format_value(val, false)),
    }
}

fn write_sql_string(out: &mut Vec<u8>, s: &str) {
    out.push(b'\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.extend_from_slice(b"''");
        } else {
            let mut b = [0u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut b).as_bytes());
        }
    }
    out.push(b'\'');
}

// ============================================================================
// 2. `dinky restore` — Replay SQL dumps or bulk-load CSV / TSV / NDJSON
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RestoreFormat {
    Sql,
    Csv,
    Tsv,
    Ndjson,
}

pub fn run_restore(args: &[String]) -> ExitCode {
    let usage = "usage: dinky restore (<path.dinky> | -h <HOST> [-P <PORT>] -D <DB> | -S <SOCK> -D <DB>) [-p <PW> | --password-file <PATH>] [--format sql|csv|tsv|ndjson] [--table <NAME>] [--no-header] [--batch-size <N>] <in_file | ->";

    let mut positionals: Vec<String> = Vec::new();
    let mut remote = RemoteConnArgs::default();
    let mut is_remote = false;
    let mut format: Option<RestoreFormat> = None;
    let mut table_name: Option<String> = None;
    let mut has_header = true;
    let mut batch_size: usize = 250;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--host" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --host requires a value");
                    return ExitCode::FAILURE;
                };
                remote.host = v.clone();
                is_remote = true;
                i += 2;
            }
            "-P" | "--port" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --port requires a value");
                    return ExitCode::FAILURE;
                };
                let Ok(p) = v.parse::<u16>() else {
                    eprintln!("error: invalid port '{v}'");
                    return ExitCode::FAILURE;
                };
                remote.port = p;
                is_remote = true;
                i += 2;
            }
            "-S" | "--socket" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --socket requires a path");
                    return ExitCode::FAILURE;
                };
                remote.socket = Some(PathBuf::from(v));
                is_remote = true;
                i += 2;
            }
            "-D" | "--database" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --database requires a name");
                    return ExitCode::FAILURE;
                };
                remote.database = Some(v.clone());
                is_remote = true;
                i += 2;
            }
            "-p" | "--password" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --password requires a value");
                    return ExitCode::FAILURE;
                };
                remote.password = Some(v.clone());
                i += 2;
            }
            "--password-file" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --password-file requires a path");
                    return ExitCode::FAILURE;
                };
                match read_password_file(Path::new(v)) {
                    Ok(pw) => remote.password = Some(pw),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
                i += 2;
            }
            "--format" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --format requires sql|csv|tsv|ndjson");
                    return ExitCode::FAILURE;
                };
                format = match v.to_ascii_lowercase().as_str() {
                    "sql" => Some(RestoreFormat::Sql),
                    "csv" => Some(RestoreFormat::Csv),
                    "tsv" => Some(RestoreFormat::Tsv),
                    "ndjson" | "jsonl" => Some(RestoreFormat::Ndjson),
                    other => {
                        eprintln!("error: unknown restore format '{other}'");
                        return ExitCode::FAILURE;
                    }
                };
                i += 2;
            }
            "-t" | "--table" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --table requires a table name");
                    return ExitCode::FAILURE;
                };
                table_name = Some(v.clone());
                i += 2;
            }
            "--no-header" => {
                has_header = false;
                i += 1;
            }
            "--batch-size" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --batch-size requires an integer");
                    return ExitCode::FAILURE;
                };
                let Ok(n) = v.parse::<usize>() else {
                    eprintln!("error: invalid --batch-size '{v}'");
                    return ExitCode::FAILURE;
                };
                batch_size = n.max(1);
                i += 2;
            }
            "--help" => {
                println!("{usage}");
                return ExitCode::SUCCESS;
            }
            other => {
                positionals.push(other.to_string());
                i += 1;
            }
        }
    }

    let (target, input_arg) = if is_remote {
        if remote.database.is_none() {
            eprintln!("error: remote restore requires -D <database>");
            return ExitCode::FAILURE;
        }
        let Some(inp) = positionals.first() else {
            eprintln!("{usage}");
            return ExitCode::FAILURE;
        };
        (Target::Remote(remote), inp.clone())
    } else {
        if positionals.len() < 2 {
            eprintln!("{usage}");
            return ExitCode::FAILURE;
        }
        (
            Target::Local(PathBuf::from(&positionals[0])),
            positionals[1].clone(),
        )
    };

    let fmt = format.unwrap_or_else(|| infer_format(&input_arg));
    let raw_text = match read_input_text(&input_arg) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("restore error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let t0 = Instant::now();
    let mut exec_fn = match build_sql_executor(target) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("restore error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let res = match fmt {
        RestoreFormat::Sql => replay_sql_script(&raw_text, &mut *exec_fn),
        RestoreFormat::Csv => {
            let Some(tbl) = table_name.as_deref() else {
                eprintln!("error: CSV restore requires --table <name>");
                return ExitCode::FAILURE;
            };
            import_delimited(&raw_text, tbl, b',', has_header, batch_size, &mut *exec_fn)
        }
        RestoreFormat::Tsv => {
            let Some(tbl) = table_name.as_deref() else {
                eprintln!("error: TSV restore requires --table <name>");
                return ExitCode::FAILURE;
            };
            import_delimited(&raw_text, tbl, b'\t', has_header, batch_size, &mut *exec_fn)
        }
        RestoreFormat::Ndjson => {
            let Some(tbl) = table_name.as_deref() else {
                eprintln!("error: NDJSON restore requires --table <name>");
                return ExitCode::FAILURE;
            };
            import_ndjson(&raw_text, tbl, batch_size, &mut *exec_fn)
        }
    };

    match res {
        Ok((stmts, rows)) => {
            let secs = t0.elapsed().as_secs_f64();
            let rps = if secs > 0.0 && rows > 0 {
                format!(", {:.0} rows/s", rows as f64 / secs)
            } else {
                String::new()
            };
            println!(
                "restore complete: {stmts} statement(s), {rows} row(s) in {:.2} ms{rps}",
                secs * 1000.0
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("restore error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn infer_format(input: &str) -> RestoreFormat {
    let lower = input.to_ascii_lowercase();
    let base = lower
        .strip_suffix(".zst")
        .or_else(|| lower.strip_suffix(".gz"))
        .unwrap_or(&lower);
    if base.ends_with(".csv") {
        RestoreFormat::Csv
    } else if base.ends_with(".tsv") {
        RestoreFormat::Tsv
    } else if base.ends_with(".ndjson") || base.ends_with(".jsonl") {
        RestoreFormat::Ndjson
    } else {
        RestoreFormat::Sql
    }
}

fn read_input_text(input: &str) -> Result<String, String> {
    let bytes = if input == "-" {
        let mut buf = Vec::new();
        io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed reading stdin: {e}"))?;
        buf
    } else {
        let p = Path::new(input);
        let raw = fs::read(p).map_err(|e| format!("failed reading '{}': {e}", p.display()))?;
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        match ext.as_deref() {
            Some("zst") => decompress_with_sqwsh(HttpEncoding::Zstd, &raw)
                .map_err(|e| format!("zstd decompression failed: {e}"))?,
            Some("gz") => decompress_with_sqwsh(HttpEncoding::Gzip, &raw)
                .map_err(|e| format!("gzip decompression failed: {e}"))?,
            _ => raw,
        }
    };
    String::from_utf8(bytes).map_err(|e| format!("input is not valid UTF-8: {e}"))
}

type SqlExecFn = Box<dyn FnMut(&str) -> Result<u64, String>>;

fn build_sql_executor(target: Target) -> Result<SqlExecFn, String> {
    match target {
        Target::Local(path) => {
            let db = Database::open(&path, DinkyConfig::for_profile(NamedProfile::HtapFast))
                .map_err(|e| format!("failed opening '{}': {e}", path.display()))?;
            let qe = db.query_engine();
            Ok(Box::new(move |sql: &str| {
                // Keep `db` alive alongside `qe`.
                let _keep = &db;
                match qe.execute_sql(sql) {
                    Ok(ExecResult::Affected { count, .. }) => Ok(count as u64),
                    Ok(_) => Ok(0),
                    Err(e) => Err(e.to_string()),
                }
            }))
        }
        Target::Remote(conn) => {
            let mut client: DinkyClient = conn.connect()?;
            Ok(Box::new(move |sql: &str| {
                client
                    .exec_sql(sql, &[])
                    .map(|o| o.affected_rows)
                    .map_err(|e| e.to_string())
            }))
        }
    }
}

fn replay_sql_script(
    script: &str,
    exec: &mut dyn FnMut(&str) -> Result<u64, String>,
) -> Result<(usize, u64), String> {
    let split = split_statements(script);
    let mut executed = 0usize;
    let mut total_rows = 0u64;

    for parsed in split.complete {
        let sql = parsed.sql.trim();
        if sql.is_empty() {
            continue;
        }
        let n = exec(sql).map_err(|e| {
            format!(
                "statement #{} failed: {e}\n  SQL: {}",
                executed + 1,
                truncate(sql, 120)
            )
        })?;
        executed += 1;
        total_rows += n;
    }
    let tail_trim = split.remainder.trim();
    if !tail_trim.is_empty() && !tail_trim.starts_with("--") {
        let n = exec(tail_trim).map_err(|e| {
            format!(
                "trailing statement failed: {e}\n  SQL: {}",
                truncate(tail_trim, 120)
            )
        })?;
        executed += 1;
        total_rows += n;
    }
    Ok((executed, total_rows))
}

fn import_delimited(
    raw: &str,
    table: &str,
    delim: u8,
    has_header: bool,
    batch_size: usize,
    exec: &mut dyn FnMut(&str) -> Result<u64, String>,
) -> Result<(usize, u64), String> {
    let mut lines = BufReader::new(raw.as_bytes()).lines();
    let header_cols: Option<Vec<String>> = if has_header {
        let first = lines
            .next()
            .ok_or_else(|| "input file is empty".to_string())?
            .map_err(|e| e.to_string())?;
        let cols = parse_csv_line(&first, delim);
        if cols.is_empty() {
            return Err("header row has zero columns".to_string());
        }
        Some(cols)
    } else {
        None
    };

    let q_tbl = quote_ident(table);
    let col_clause = header_cols
        .as_ref()
        .map(|cols| {
            format!(
                " ({})",
                cols.iter()
                    .map(|c| quote_ident(c.trim()))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })
        .unwrap_or_default();

    let mut batch: Vec<Vec<String>> = Vec::with_capacity(batch_size);
    let mut stmts = 0usize;
    let mut rows = 0u64;

    exec("BEGIN;").ok();
    for line_res in lines {
        let line = line_res.map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        batch.push(parse_csv_line(&line, delim));
        if batch.len() >= batch_size {
            rows += flush_string_batch(&q_tbl, &col_clause, &batch, exec)?;
            stmts += 1;
            batch.clear();
        }
    }
    if !batch.is_empty() {
        rows += flush_string_batch(&q_tbl, &col_clause, &batch, exec)?;
        stmts += 1;
    }
    exec("COMMIT;").map_err(|e| format!("COMMIT failed: {e}"))?;
    Ok((stmts, rows))
}

fn flush_string_batch(
    q_tbl: &str,
    col_clause: &str,
    batch: &[Vec<String>],
    exec: &mut dyn FnMut(&str) -> Result<u64, String>,
) -> Result<u64, String> {
    let mut sql = Vec::with_capacity(batch.len() * 64);
    write!(sql, "INSERT INTO {q_tbl}{col_clause} VALUES ").unwrap();
    for (ri, fields) in batch.iter().enumerate() {
        if ri > 0 {
            sql.extend_from_slice(b", ");
        }
        sql.push(b'(');
        for (ci, f) in fields.iter().enumerate() {
            if ci > 0 {
                sql.extend_from_slice(b", ");
            }
            emit_inferred_csv_literal(&mut sql, f);
        }
        sql.push(b')');
    }
    sql.push(b';');
    let sql_str = String::from_utf8(sql).map_err(|e| e.to_string())?;
    exec(&sql_str)
}

fn emit_inferred_csv_literal(out: &mut Vec<u8>, field: &str) {
    let t = field.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("NULL") || t == "\\N" {
        out.extend_from_slice(b"NULL");
    } else if t.eq_ignore_ascii_case("true") {
        out.extend_from_slice(b"TRUE");
    } else if t.eq_ignore_ascii_case("false") {
        out.extend_from_slice(b"FALSE");
    } else if t.parse::<i64>().is_ok()
        || (t.parse::<f64>().is_ok()
            && !t.eq_ignore_ascii_case("nan")
            && !t.eq_ignore_ascii_case("inf"))
    {
        out.extend_from_slice(t.as_bytes());
    } else {
        write_sql_string(out, field);
    }
}

fn import_ndjson(
    raw: &str,
    table: &str,
    batch_size: usize,
    exec: &mut dyn FnMut(&str) -> Result<u64, String>,
) -> Result<(usize, u64), String> {
    let q_tbl = quote_ident(table);
    let mut stmts = 0usize;
    let mut rows = 0u64;
    let mut cols_cache: Option<Vec<String>> = None;
    let mut batch: Vec<Vec<serde_json::Value>> = Vec::with_capacity(batch_size);

    exec("BEGIN;").ok();
    for (line_no, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: serde_json::Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("NDJSON parse error on line {}: {e}", line_no + 1))?;
        let obj = val
            .as_object()
            .ok_or_else(|| format!("NDJSON line {} is not a JSON object", line_no + 1))?;
        let cols = cols_cache.get_or_insert_with(|| obj.keys().cloned().collect());
        let row_vals: Vec<serde_json::Value> = cols
            .iter()
            .map(|c| obj.get(c).cloned().unwrap_or(serde_json::Value::Null))
            .collect();
        batch.push(row_vals);
        if batch.len() >= batch_size {
            rows += flush_json_batch(&q_tbl, cols, &batch, exec)?;
            stmts += 1;
            batch.clear();
        }
    }
    if !batch.is_empty() {
        if let Some(ref cols) = cols_cache {
            rows += flush_json_batch(&q_tbl, cols, &batch, exec)?;
            stmts += 1;
        }
    }
    exec("COMMIT;").map_err(|e| format!("COMMIT failed: {e}"))?;
    Ok((stmts, rows))
}

fn flush_json_batch(
    q_tbl: &str,
    cols: &[String],
    batch: &[Vec<serde_json::Value>],
    exec: &mut dyn FnMut(&str) -> Result<u64, String>,
) -> Result<u64, String> {
    let col_list = cols
        .iter()
        .map(|c| quote_ident(c))
        .collect::<Vec<_>>()
        .join(", ");
    let mut sql = Vec::with_capacity(batch.len() * 64);
    write!(sql, "INSERT INTO {q_tbl} ({col_list}) VALUES ").unwrap();
    for (ri, row) in batch.iter().enumerate() {
        if ri > 0 {
            sql.extend_from_slice(b", ");
        }
        sql.push(b'(');
        for (ci, v) in row.iter().enumerate() {
            if ci > 0 {
                sql.extend_from_slice(b", ");
            }
            match v {
                serde_json::Value::Null => sql.extend_from_slice(b"NULL"),
                serde_json::Value::Bool(b) => {
                    sql.extend_from_slice(if *b { b"TRUE" } else { b"FALSE" });
                }
                serde_json::Value::Number(n) => sql.extend_from_slice(n.to_string().as_bytes()),
                serde_json::Value::String(s) => write_sql_string(&mut sql, s),
                other => write_sql_string(&mut sql, &other.to_string()),
            }
        }
        sql.push(b')');
    }
    sql.push(b';');
    let sql_str = String::from_utf8(sql).map_err(|e| e.to_string())?;
    exec(&sql_str)
}

/// RFC-4180 CSV/TSV line parser handling quoted fields and escaped `""`.
pub fn parse_csv_line(line: &str, delim: u8) -> Vec<String> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut field = String::new();
    let mut in_quotes = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_quotes {
            if b == b'"' {
                if bytes.get(i + 1) == Some(&b'"') {
                    field.push('"');
                    i += 2;
                } else {
                    in_quotes = false;
                    i += 1;
                }
            } else {
                let ch = line[i..].chars().next().unwrap();
                field.push(ch);
                i += ch.len_utf8();
            }
        } else if b == b'"' && field.is_empty() {
            in_quotes = true;
            i += 1;
        } else if b == delim {
            out.push(std::mem::take(&mut field));
            i += 1;
        } else if b == b'\r' {
            i += 1;
        } else {
            let ch = line[i..].chars().next().unwrap();
            field.push(ch);
            i += ch.len_utf8();
        }
    }
    out.push(field);
    out
}

fn compress_with_sqwsh(enc: HttpEncoding, raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut encoder =
        HttpEncoder::new(enc, HttpCompressionPreset::Balanced).map_err(|e| e.to_string())?;
    let mut out = BytesMut::with_capacity(raw.len() / 2 + 64);
    encoder
        .push_chunk(raw, &mut out)
        .map_err(|e| e.to_string())?;
    encoder.finish(&mut out).map_err(|e| e.to_string())?;
    Ok(out.to_vec())
}

fn decompress_with_sqwsh(enc: HttpEncoding, raw: &[u8]) -> Result<Vec<u8>, String> {
    let limits = HttpDecodeLimits {
        max_output_bytes: 2 * 1024 * 1024 * 1024,
        max_ratio: 1000.0,
        ..HttpDecodeLimits::default()
    };
    let mut decoder = HttpDecoder::new(enc, limits).map_err(|e| e.to_string())?;
    let mut out = BytesMut::with_capacity(raw.len().saturating_mul(3).max(4096));
    decoder
        .push_chunk(raw, &mut out)
        .map_err(|e| e.to_string())?;
    decoder.finish(&mut out).map_err(|e| e.to_string())?;
    Ok(out.to_vec())
}

fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        s
    } else {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        &s[..end]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dump_and_restore_sql_and_csv_roundtrip() {
        let dir = std::env::temp_dir().join(format!("dinky-dump-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("src.dinky");
        let dst = dir.join("dst.dinky");

        {
            let db =
                Database::open(&src, DinkyConfig::for_profile(NamedProfile::HtapFast)).unwrap();
            let qe = db.query_engine();
            qe.execute_sql("CREATE TABLE users (id INT PRIMARY KEY, name TEXT, score DOUBLE);")
                .unwrap();
            qe.execute_sql(
                "INSERT INTO users VALUES (1, 'Alice O''Brien', 99.5), (2, 'Bob', 87.0);",
            )
            .unwrap();
            db.checkpoint().unwrap();
        }

        let mut sql_bytes = Vec::new();
        let (t_cnt, r_cnt) =
            dump_local(&src, false, false, &HashSet::new(), 100, &mut sql_bytes).unwrap();
        assert_eq!(t_cnt, 1);
        assert_eq!(r_cnt, 2);
        let script = String::from_utf8(sql_bytes).unwrap();
        assert!(script.contains("CREATE TABLE users"));
        assert!(script.contains("'Alice O''Brien'"));

        // Replay dump into fresh destination DB.
        {
            let mut exec = build_sql_executor(Target::Local(dst.clone())).unwrap();
            let (stmts, _) = replay_sql_script(&script, &mut *exec).unwrap();
            assert!(stmts >= 3);
            // Also test CSV append load.
            let csv = "id,name,score\n3,\"Charlie, Jr.\",91.25\n";
            let (_, loaded) = import_delimited(csv, "users", b',', true, 10, &mut *exec).unwrap();
            assert_eq!(loaded, 1);
        }

        let restored =
            Database::open_read_only(&dst, DinkyConfig::for_profile(NamedProfile::EdgeFlash))
                .unwrap();
        let qe = restored.query_engine();
        match qe.execute_sql("SELECT COUNT(*) FROM users;").unwrap() {
            ExecResult::Rows { rows, .. } => assert_eq!(rows[0][0], Value::Int(3)),
            other => panic!("unexpected result: {other:?}"),
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
