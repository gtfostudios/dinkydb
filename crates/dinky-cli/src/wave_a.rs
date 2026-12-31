//! Wave A classic & operational CLI commands (all with Human, `--json`, and `--ai` support):
//! - `dinky export` / `dinkyexport` — streaming CSV / TSV / NDJSON / SQL exporter (local & remote)
//! - `dinky config` (`validate` | `autotune` | `show`) — TOML v1.1 validation, auto-tuning & merged view
//! - `dinky explain` (`--analyze`) — query planner inspection & live execution telemetry
//! - `dinky ready` — `pg_isready`-style readiness probe / wait loop over `DNKY` v2

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use dinky_shell::format_value;
use dinkydb::{
    compute_autotune_plan, format_decimal, format_unix_utc, scan_workload_snapshot, AutoTuneMode,
    AutoTuneOverrides, Database, DinkyConfig, ExecResult, HostResources, IoEngineMode,
    NamedProfile, StorageClass, Value, WorkloadSnapshot,
};

use crate::ai;
use crate::dump::{emit_insert_batches, quote_ident, DumpSink, StreamCompression, Target};
use crate::mcp::collect_config_warnings;
use crate::ops::{encode_hex, read_password_file, RemoteConnArgs};

const MIB: u64 = 1024 * 1024;

// ============================================================================
// 1. `dinky export` / `dinkyexport` — Streaming CSV / TSV / NDJSON / SQL Export
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExportFormat {
    Csv,
    Tsv,
    Ndjson,
    Sql,
}

impl ExportFormat {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "csv" => Some(Self::Csv),
            "tsv" => Some(Self::Tsv),
            "ndjson" | "jsonl" => Some(Self::Ndjson),
            "sql" => Some(Self::Sql),
            _ => None,
        }
    }

    fn infer(path: &Path) -> Self {
        let lower = path.display().to_string().to_ascii_lowercase();
        let base = lower
            .strip_suffix(".zst")
            .or_else(|| lower.strip_suffix(".gz"))
            .unwrap_or(&lower);
        if base.ends_with(".tsv") {
            Self::Tsv
        } else if base.ends_with(".ndjson") || base.ends_with(".jsonl") {
            Self::Ndjson
        } else if base.ends_with(".sql") {
            Self::Sql
        } else {
            Self::Csv
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Tsv => "tsv",
            Self::Ndjson => "ndjson",
            Self::Sql => "sql",
        }
    }
}

pub fn run_export(args: &[String]) -> ExitCode {
    let usage = "usage: dinky export (<path.dinky> | -h <HOST> [-P <PORT>] -D <DB> | -S <SOCK> -D <DB>) [-p <PW> | --password-file <PATH>] (<TABLE> | --query \"<SQL>\") [--format csv|tsv|ndjson|sql] [--table <SQL_TABLE>] [--no-header] [--batch-size <N>] [--compress none|zst|gz] [-o <out[.zst|.gz]>] [--json | --ai]";
    let wants_ai = args.iter().any(|a| a == "--ai");

    let fail = |msg: &str, hint: Option<&str>| -> ExitCode {
        if wants_ai {
            ai::print_err(msg, hint);
        } else if let Some(h) = hint {
            eprintln!("error: {msg}\n{h}");
        } else {
            eprintln!("error: {msg}");
        }
        ExitCode::FAILURE
    };

    let mut positionals: Vec<String> = Vec::new();
    let mut remote = RemoteConnArgs::default();
    let mut is_remote = false;
    let mut query_override: Option<String> = None;
    let mut format_override: Option<ExportFormat> = None;
    let mut sql_table_name: Option<String> = None;
    let mut include_header = true;
    let mut batch_size: usize = 250;
    let mut compress_override: Option<StreamCompression> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut json_out = false;
    let mut ai_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--host" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--host requires a value", None);
                };
                remote.host = v.clone();
                is_remote = true;
                i += 2;
            }
            "-P" | "--port" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--port requires a value", None);
                };
                let Ok(p) = v.parse::<u16>() else {
                    return fail(&format!("invalid port '{v}'"), None);
                };
                remote.port = p;
                is_remote = true;
                i += 2;
            }
            "-S" | "--socket" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--socket requires a path", None);
                };
                remote.socket = Some(PathBuf::from(v));
                is_remote = true;
                i += 2;
            }
            "-D" | "--database" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--database requires a name", None);
                };
                remote.database = Some(v.clone());
                is_remote = true;
                i += 2;
            }
            "-p" | "--password" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--password requires a value", None);
                };
                remote.password = Some(v.clone());
                i += 2;
            }
            "--password-file" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--password-file requires a path", None);
                };
                match read_password_file(Path::new(v)) {
                    Ok(pw) => remote.password = Some(pw),
                    Err(e) => return fail(&e, None),
                }
                i += 2;
            }
            "-q" | "--query" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--query requires a SQL SELECT statement", None);
                };
                query_override = Some(v.clone());
                i += 2;
            }
            "--format" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--format requires csv|tsv|ndjson|sql", None);
                };
                let Some(fmt) = ExportFormat::parse(v) else {
                    return fail(
                        &format!("unknown export format '{v}' (expected csv|tsv|ndjson|sql)"),
                        None,
                    );
                };
                format_override = Some(fmt);
                i += 2;
            }
            "-t" | "--table" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--table requires a table name", None);
                };
                sql_table_name = Some(v.clone());
                i += 2;
            }
            "--no-header" => {
                include_header = false;
                i += 1;
            }
            "--batch-size" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--batch-size requires an integer", None);
                };
                let Ok(n) = v.parse::<usize>() else {
                    return fail(&format!("invalid --batch-size '{v}'"), None);
                };
                batch_size = n.max(1);
                i += 2;
            }
            "--compress" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--compress requires none|zst|gz", None);
                };
                let Some(c) = StreamCompression::parse_flag(v) else {
                    return fail(
                        &format!("invalid --compress '{v}' (expected none|zst|gz)"),
                        None,
                    );
                };
                compress_override = Some(c);
                i += 2;
            }
            "-o" | "--output" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--output requires a file path", None);
                };
                out_path = Some(PathBuf::from(v));
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            "--ai" => {
                ai_out = true;
                i += 1;
            }
            "--top" => {
                if let Err(msg) = ai::parse_top_arg(args.get(i + 1)) {
                    return fail(&msg, None);
                }
                i += 2;
            }
            "--help" => {
                println!("{usage}");
                return ExitCode::SUCCESS;
            }
            other if !other.starts_with('-') => {
                positionals.push(other.to_string());
                i += 1;
            }
            other => {
                return fail(&format!("unexpected argument '{other}'"), Some(usage));
            }
        }
    }

    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }
    if (ai_out || json_out) && out_path.is_none() {
        return fail(
            "--ai and --json require -o <path> (cannot mix raw export stdout with structured metadata)",
            Some("pass -o out.csv --ai"),
        );
    }

    let (target, pos_table) = if is_remote {
        if remote.database.is_none() {
            return fail("remote export requires -D <database>", Some(usage));
        }
        (Target::Remote(remote), positionals.first().cloned())
    } else {
        let Some(path) = positionals.first() else {
            return fail(
                "missing <path.dinky> or remote connection flags",
                Some(usage),
            );
        };
        (
            Target::Local(PathBuf::from(path)),
            positionals.get(1).cloned(),
        )
    };

    let effective_table = sql_table_name.or(pos_table);
    let sql = if let Some(q) = query_override {
        q
    } else if let Some(ref tbl) = effective_table {
        format!("SELECT * FROM {};", quote_ident(tbl))
    } else {
        return fail("missing <TABLE> or --query \"<SQL>\"", Some(usage));
    };

    let fmt = format_override
        .or_else(|| out_path.as_deref().map(ExportFormat::infer))
        .unwrap_or(ExportFormat::Csv);

    if fmt == ExportFormat::Sql && effective_table.is_none() {
        return fail(
            "--format sql requires <TABLE> or --table <name> for INSERT target",
            None,
        );
    }

    let compression = match (compress_override, out_path.as_deref()) {
        (Some(c), _) => c,
        (None, Some(p)) => StreamCompression::from_path(p),
        (None, None) => StreamCompression::None,
    };

    let t0 = Instant::now();
    let (columns, rows) = match fetch_query_rows(&target, &sql) {
        Ok(res) => res,
        Err(e) => return fail(&format!("export query failed: {e}"), None),
    };

    let mut sink = match out_path.as_deref() {
        Some(dest) => match DumpSink::file(dest, compression) {
            Ok(s) => s,
            Err(e) => return fail(&e, None),
        },
        None => DumpSink::stdout(),
    };

    let write_res = match fmt {
        ExportFormat::Csv => write_delimited(&mut sink, &columns, &rows, ',', include_header),
        ExportFormat::Tsv => write_delimited(&mut sink, &columns, &rows, '\t', include_header),
        ExportFormat::Ndjson => write_ndjson(&mut sink, &columns, &rows),
        ExportFormat::Sql => emit_insert_batches(
            &mut sink,
            effective_table.as_deref().unwrap_or("exported"),
            &columns,
            &rows,
            batch_size,
        ),
    };
    if let Err(e) = write_res {
        return fail(&format!("export write failed: {e}"), None);
    }

    let stats = match sink.finish() {
        Ok(s) => s,
        Err(e) => return fail(&format!("export finalize failed: {e}"), None),
    };
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    let out_label = out_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "stdout".to_string());

    if ai_out {
        println!(
            "@dinky cmd=export ok=true format={} compress={} output={} rows={} cols={} raw_kib={} out_kib={} blake3={} ms={}",
            fmt.as_str(),
            compression.as_str(),
            ai::sanitize_ai_path_scalar(&out_label, ai::DEFAULT_AI_PATH_CAP),
            rows.len(),
            columns.len(),
            ai::format_kib_1(stats.raw_bytes),
            ai::format_kib_1(stats.out_bytes),
            &stats.blake3_hex[..16],
            ai::format_f64_2(ms),
        );
    } else if json_out {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "format": fmt.as_str(),
                "compression": compression.as_str(),
                "output": out_label,
                "rows": rows.len(),
                "columns": columns.len(),
                "raw_bytes": stats.raw_bytes,
                "out_bytes": stats.out_bytes,
                "blake3": stats.blake3_hex,
                "elapsed_ms": ms,
            })
        );
    } else if out_path.is_some() {
        eprintln!(
            "exported {} row(s) ({} cols) as {} -> {out_label} ({} B, blake3={}, {ms:.2} ms)",
            rows.len(),
            columns.len(),
            fmt.as_str(),
            stats.out_bytes,
            &stats.blake3_hex[..16]
        );
    }

    ExitCode::SUCCESS
}

fn fetch_query_rows(target: &Target, sql: &str) -> Result<(Vec<String>, Vec<Vec<Value>>), String> {
    match target {
        Target::Local(path) => {
            let db =
                Database::open_read_only(path, DinkyConfig::for_profile(NamedProfile::EdgeFlash))
                    .map_err(|e| format!("failed opening '{}': {e}", path.display()))?;
            let qe = db.query_engine();
            match qe.execute_sql(sql) {
                Ok(ExecResult::Rows { columns, rows }) => Ok((columns, rows)),
                Ok(_) => Ok((Vec::new(), Vec::new())),
                Err(e) => Err(e.to_string()),
            }
        }
        Target::Remote(conn) => {
            let mut client = conn.connect()?;
            let res = client.query_sql(sql, &[]).map_err(|e| e.to_string())?;
            let cols = res.columns.to_vec();
            let rows = res.into_iter().map(|r| r.into_values()).collect();
            Ok((cols, rows))
        }
    }
}

fn write_delimited(
    sink: &mut DumpSink,
    columns: &[String],
    rows: &[Vec<Value>],
    delim: char,
    include_header: bool,
) -> Result<(), String> {
    let mut line = String::with_capacity(256);
    if include_header && !columns.is_empty() {
        for (idx, col) in columns.iter().enumerate() {
            if idx > 0 {
                line.push(delim);
            }
            push_delimited_cell(&mut line, col, delim);
        }
        line.push('\n');
        sink.write_str(&line)?;
    }

    for row in rows {
        line.clear();
        for idx in 0..columns.len() {
            if idx > 0 {
                line.push(delim);
            }
            let val = row.get(idx).unwrap_or(&Value::Null);
            let cell = value_to_plain_cell(val);
            push_delimited_cell(&mut line, &cell, delim);
        }
        line.push('\n');
        sink.write_str(&line)?;
    }
    Ok(())
}

fn push_delimited_cell(out: &mut String, cell: &str, delim: char) {
    let needs_quotes =
        cell.contains(delim) || cell.contains('"') || cell.contains('\n') || cell.contains('\r');
    if !needs_quotes {
        out.push_str(cell);
        return;
    }
    out.push('"');
    for ch in cell.chars() {
        if ch == '"' {
            out.push_str("\"\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
}

fn value_to_plain_cell(val: &Value) -> String {
    match val {
        Value::Null => String::new(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => f.to_string(),
        Value::Decimal(u, s) => format_decimal(*u, *s),
        Value::Text(s) => s.clone(),
        Value::Timestamp(secs) => format_unix_utc(*secs, true),
        Value::Blob(bytes) => format!("0x{}", encode_hex(bytes)),
        Value::Uuid(_) | Value::Ip(_) => format_value(val, false),
    }
}

fn write_ndjson(
    sink: &mut DumpSink,
    columns: &[String],
    rows: &[Vec<Value>],
) -> Result<(), String> {
    for row in rows {
        let mut obj = serde_json::Map::with_capacity(columns.len());
        for (idx, col) in columns.iter().enumerate() {
            let val = row.get(idx).unwrap_or(&Value::Null);
            obj.insert(col.clone(), value_to_json(val));
        }
        let mut encoded = serde_json::to_string(&serde_json::Value::Object(obj))
            .map_err(|e| format!("JSON encode error: {e}"))?;
        encoded.push('\n');
        sink.write_str(&encoded)?;
    }
    Ok(())
}

fn value_to_json(val: &Value) -> serde_json::Value {
    match val {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::Int(i) => serde_json::Value::Number((*i).into()),
        Value::Float(f) => serde_json::Number::from_f64(*f)
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::Null),
        Value::Decimal(u, s) => serde_json::Value::String(format_decimal(*u, *s)),
        Value::Text(s) => serde_json::Value::String(s.clone()),
        Value::Timestamp(secs) => serde_json::Value::String(format_unix_utc(*secs, true)),
        Value::Blob(bytes) => serde_json::Value::String(format!("0x{}", encode_hex(bytes))),
        Value::Uuid(_) | Value::Ip(_) => serde_json::Value::String(format_value(val, false)),
    }
}

// ============================================================================
// 2. `dinky config` — `validate` | `autotune` | `show`
// ============================================================================

pub fn run_config(args: &[String]) -> ExitCode {
    let usage = "usage: dinky config <validate <dinkydb.toml> | autotune [--mode embedded|edge|server|dedicated] [--config <toml>] [--data-dir <DIR>] [--ram-mib <N>] [--cpus <N>] [--dbs <N>] [--storage nvme|ssd|hdd|unknown] [--write <out.toml>] | show <path.dinky> [--config <toml>]> [--json | --ai] [--top <N>]";
    let wants_ai = args.iter().any(|a| a == "--ai");
    let Some(sub) = args.first().map(String::as_str) else {
        if wants_ai {
            ai::print_err("missing config subcommand", Some(usage));
        } else {
            eprintln!("{usage}");
        }
        return ExitCode::FAILURE;
    };

    match sub {
        "validate" => run_config_validate(&args[1..]),
        "autotune" => run_config_autotune(&args[1..]),
        "show" => run_config_show(&args[1..]),
        "-h" | "--help" => {
            println!("{usage}");
            ExitCode::SUCCESS
        }
        other => {
            if wants_ai {
                ai::print_err(&format!("unknown config subcommand '{other}'"), Some(usage));
            } else {
                eprintln!("error: unknown config subcommand '{other}'\n{usage}");
            }
            ExitCode::FAILURE
        }
    }
}

fn run_config_validate(args: &[String]) -> ExitCode {
    let usage = "usage: dinky config validate <dinkydb.toml> [--json | --ai] [--top <N>]";
    let wants_ai = args.iter().any(|a| a == "--ai");
    let mut path_arg: Option<PathBuf> = None;
    let mut json_out = false;
    let mut ai_out = false;
    let mut top = ai::DEFAULT_TOP;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {
                json_out = true;
                i += 1;
            }
            "--ai" => {
                ai_out = true;
                i += 1;
            }
            "--top" => {
                match ai::parse_top_arg(args.get(i + 1)) {
                    Ok(n) => top = n,
                    Err(msg) => {
                        if wants_ai {
                            ai::print_err(&msg, None);
                        } else {
                            eprintln!("error: {msg}");
                        }
                        return ExitCode::FAILURE;
                    }
                }
                i += 2;
            }
            "-h" | "--help" => {
                println!("{usage}");
                return ExitCode::SUCCESS;
            }
            s if !s.starts_with('-') && path_arg.is_none() => {
                path_arg = Some(PathBuf::from(s));
                i += 1;
            }
            other => {
                if wants_ai {
                    ai::print_err(&format!("unexpected argument '{other}'"), Some(usage));
                } else {
                    eprintln!("error: unexpected argument '{other}'\n{usage}");
                }
                return ExitCode::FAILURE;
            }
        }
    }

    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }

    let Some(path) = path_arg else {
        if ai_out {
            ai::print_err("missing <dinkydb.toml>", Some(usage));
        } else {
            eprintln!("{usage}");
        }
        return ExitCode::FAILURE;
    };

    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            if ai_out {
                ai::print_err(&format!("failed reading '{}': {e}", path.display()), None);
            } else {
                eprintln!("error: failed reading '{}': {e}", path.display());
            }
            return ExitCode::FAILURE;
        }
    };

    let cfg = match DinkyConfig::from_toml_str(&raw) {
        Ok(c) => c,
        Err(e) => {
            if ai_out {
                ai::print_err(&format!("invalid TOML: {e}"), None);
            } else if json_out {
                println!(
                    "{}",
                    serde_json::json!({
                        "valid": false,
                        "file": path,
                        "error": e.to_string(),
                    })
                );
            } else {
                eprintln!("invalid config '{}': {e}", path.display());
            }
            return ExitCode::FAILURE;
        }
    };

    let warnings = collect_config_warnings(&raw, &cfg);
    if ai_out {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "@dinky cmd=config sub=validate valid=true file={} warnings={} pool_mib={} page_b={} isolation={:?} durability={:?} autotune={}",
            ai::sanitize_ai_path_scalar(&path.display().to_string(), ai::DEFAULT_AI_PATH_CAP),
            warnings.len(),
            cfg.buffer_pool_mib,
            cfg.page_size_bytes,
            cfg.isolation,
            cfg.durability,
            cfg.auto_tune.mode.as_str(),
        );
        if !warnings.is_empty() {
            let total = warnings.len();
            let shown = ai::effective_limit(top, total);
            let _ = writeln!(out, "#warnings[{shown}/{total}]\tmessage");
            for w in warnings.iter().take(shown) {
                let _ = writeln!(out, "{}", ai::sanitize_ai_cell(w, ai::DEFAULT_AI_CELL_CAP));
            }
            ai::emit_omitted(&mut out, shown, total, &format!("--top {total}"));
        }
        print!("{out}");
    } else if json_out {
        println!(
            "{}",
            serde_json::json!({
                "valid": true,
                "file": path,
                "warnings": warnings,
                "config": cfg,
            })
        );
    } else {
        println!(
            "valid config: {} (pool={} MiB, page={} B, isolation={:?}, durability={:?}, autotune={}, warnings={})",
            path.display(),
            cfg.buffer_pool_mib,
            cfg.page_size_bytes,
            cfg.isolation,
            cfg.durability,
            cfg.auto_tune.mode.as_str(),
            warnings.len()
        );
        for w in &warnings {
            println!("  warning: {w}");
        }
    }

    ExitCode::SUCCESS
}

fn run_config_autotune(args: &[String]) -> ExitCode {
    let usage = "usage: dinky config autotune [--mode embedded|edge|server|dedicated] [--config <toml>] [--data-dir <DIR>] [--ram-mib <N>] [--cpus <N>] [--dbs <N>] [--storage nvme|ssd|hdd|unknown] [--write <out.toml>] [--json | --ai]";
    let wants_ai = args.iter().any(|a| a == "--ai");
    let fail = |msg: &str, hint: Option<&str>| -> ExitCode {
        if wants_ai {
            ai::print_err(msg, hint);
        } else if let Some(h) = hint {
            eprintln!("error: {msg}\n{h}");
        } else {
            eprintln!("error: {msg}");
        }
        ExitCode::FAILURE
    };

    let mut mode_override: Option<AutoTuneMode> = None;
    let mut cfg_path: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut ram_mib_override: Option<u64> = None;
    let mut cpus_override: Option<usize> = None;
    let mut dbs_override: Option<usize> = None;
    let mut storage_override: Option<StorageClass> = None;
    let mut write_path: Option<PathBuf> = None;
    let mut json_out = false;
    let mut ai_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--mode requires embedded|edge|server|dedicated", None);
                };
                let Some(m) = AutoTuneMode::parse_str(v) else {
                    return fail(&format!("invalid --mode '{v}'"), None);
                };
                mode_override = Some(m);
                i += 2;
            }
            "--config" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--config requires a file path", None);
                };
                cfg_path = Some(PathBuf::from(v));
                i += 2;
            }
            "--data-dir" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--data-dir requires a path", None);
                };
                data_dir = Some(PathBuf::from(v));
                i += 2;
            }
            "--ram-mib" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--ram-mib requires an integer", None);
                };
                let Ok(n) = v.parse::<u64>() else {
                    return fail(&format!("invalid --ram-mib '{v}'"), None);
                };
                ram_mib_override = Some(n.max(1));
                i += 2;
            }
            "--cpus" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--cpus requires a positive integer", None);
                };
                let Ok(n) = v.parse::<usize>() else {
                    return fail(&format!("invalid --cpus '{v}'"), None);
                };
                cpus_override = Some(n.max(1));
                i += 2;
            }
            "--dbs" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--dbs requires an integer", None);
                };
                let Ok(n) = v.parse::<usize>() else {
                    return fail(&format!("invalid --dbs '{v}'"), None);
                };
                dbs_override = Some(n);
                i += 2;
            }
            "--storage" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--storage requires nvme|ssd|hdd|unknown", None);
                };
                storage_override = match v.trim().to_ascii_lowercase().as_str() {
                    "nvme" => Some(StorageClass::Nvme),
                    "ssd" => Some(StorageClass::Ssd),
                    "hdd" => Some(StorageClass::Hdd),
                    "unknown" => Some(StorageClass::Unknown),
                    other => {
                        return fail(
                            &format!("invalid --storage '{other}' (expected nvme|ssd|hdd|unknown)"),
                            None,
                        );
                    }
                };
                i += 2;
            }
            "--write" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--write requires a destination .toml path", None);
                };
                write_path = Some(PathBuf::from(v));
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            "--ai" => {
                ai_out = true;
                i += 1;
            }
            "--top" => {
                if let Err(msg) = ai::parse_top_arg(args.get(i + 1)) {
                    return fail(&msg, None);
                }
                i += 2;
            }
            "-h" | "--help" => {
                println!("{usage}");
                return ExitCode::SUCCESS;
            }
            other => {
                return fail(&format!("unexpected argument '{other}'"), Some(usage));
            }
        }
    }

    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }

    let mut cfg = match cfg_path {
        Some(ref p) => match DinkyConfig::from_toml_file(p) {
            Ok(c) => c,
            Err(e) => {
                return fail(
                    &format!("failed loading config '{}': {e}", p.display()),
                    None,
                )
            }
        },
        None => DinkyConfig::for_profile(NamedProfile::HtapFast),
    };
    if let Some(m) = mode_override {
        cfg.auto_tune.mode = m;
    } else if cfg.auto_tune.mode == AutoTuneMode::Off {
        cfg.auto_tune.mode = AutoTuneMode::Server;
    }

    let mut resources = HostResources::probe(data_dir.as_deref());
    if let Some(ram_mib) = ram_mib_override {
        let bytes = ram_mib.saturating_mul(MIB);
        resources.host_ram_bytes = bytes;
        resources.available_ram_bytes = bytes;
        resources.effective_ram_bytes = bytes;
        resources.cgroup_ram_limit_bytes = None;
        resources.cgroup_capped = false;
    }
    if let Some(cpus) = cpus_override {
        resources.logical_cpus = cpus;
        resources.effective_cpus = cpus;
    }
    if let Some(sc) = storage_override {
        resources.storage_class = sc;
    }

    let mut workload = match data_dir.as_deref() {
        Some(dir) => scan_workload_snapshot(dir),
        None => WorkloadSnapshot {
            db_count: 1,
            total_db_bytes: 0,
            largest_db_bytes: 0,
        },
    };
    if let Some(n) = dbs_override {
        workload.db_count = n;
    }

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

    if let Some(ref dest) = write_path {
        let rendered_toml = format!(
            "# Generated by `dinky config autotune` (dinkydb {})\n\
             # {}\n\n\
             [auto_tune]\n\
             mode = \"{}\"\n\n\
             [memory]\n\
             buffer_pool_mib = {}\n\
             work_mem_mib = {}\n\n\
             [storage]\n\
             io_engine = \"{}\"\n\n\
             [concurrency]\n\
             group_commit_window_us = {}\n",
            env!("CARGO_PKG_VERSION"),
            plan.summary_line(),
            plan.mode.as_str(),
            plan.buffer_pool_mib,
            (plan.work_mem_bytes / (MIB as usize)).max(1),
            if plan.prefer_uring { "auto" } else { "posix" },
            plan.group_commit_window_us,
        );
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                if let Err(e) = fs::create_dir_all(parent) {
                    return fail(
                        &format!("failed creating '{}': {e}", parent.display()),
                        None,
                    );
                }
            }
        }
        if let Err(e) = fs::write(dest, rendered_toml) {
            return fail(&format!("failed writing '{}': {e}", dest.display()), None);
        }
    }

    if ai_out {
        println!(
            "@dinky cmd=config sub=autotune mode={} ram_mib={} cpus={} disk={} dbs={} budget_mib={} pool_mib={} work_mem_mib={} max_conn={} active_q={} open_dbs={} wal_mib={} uring={} wrote={}",
            plan.mode.as_str(),
            plan.resources.effective_ram_bytes / MIB,
            plan.resources.effective_cpus,
            plan.resources.storage_class.as_str(),
            plan.workload.db_count,
            plan.total_budget_mib,
            plan.buffer_pool_mib,
            (plan.work_mem_bytes / (MIB as usize)).max(1),
            plan.max_connections,
            plan.max_active_queries,
            plan.max_open_dbs,
            plan.checkpoint_wal_bytes / MIB,
            plan.prefer_uring,
            write_path
                .as_ref()
                .map(|p| ai::sanitize_ai_path_scalar(&p.display().to_string(), ai::DEFAULT_AI_PATH_CAP))
                .unwrap_or_else(|| "-".to_string()),
        );
    } else if json_out {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "summary": plan.summary_line(),
                "wrote": write_path,
                "plan": plan,
            })
        );
    } else {
        println!("{}", plan.summary_line());
        if let Some(ref dest) = write_path {
            println!("wrote autotuned config -> {}", dest.display());
        }
    }

    ExitCode::SUCCESS
}

fn run_config_show(args: &[String]) -> ExitCode {
    let usage = "usage: dinky config show <path.dinky> [--config <dinkydb.toml>] [--json | --ai]";
    let wants_ai = args.iter().any(|a| a == "--ai");
    let fail = |msg: &str, hint: Option<&str>| -> ExitCode {
        if wants_ai {
            ai::print_err(msg, hint);
        } else if let Some(h) = hint {
            eprintln!("error: {msg}\n{h}");
        } else {
            eprintln!("error: {msg}");
        }
        ExitCode::FAILURE
    };

    let mut db_path: Option<PathBuf> = None;
    let mut cfg_path: Option<PathBuf> = None;
    let mut json_out = false;
    let mut ai_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--config requires a file path", None);
                };
                cfg_path = Some(PathBuf::from(v));
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            "--ai" => {
                ai_out = true;
                i += 1;
            }
            "--top" => {
                if let Err(msg) = ai::parse_top_arg(args.get(i + 1)) {
                    return fail(&msg, None);
                }
                i += 2;
            }
            "-h" | "--help" => {
                println!("{usage}");
                return ExitCode::SUCCESS;
            }
            s if !s.starts_with('-') && db_path.is_none() => {
                db_path = Some(PathBuf::from(s));
                i += 1;
            }
            other => return fail(&format!("unexpected argument '{other}'"), Some(usage)),
        }
    }

    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }

    let Some(path) = db_path else {
        return fail("missing <path.dinky>", Some(usage));
    };

    let cfg = match cfg_path {
        Some(ref p) => match DinkyConfig::from_toml_file(p) {
            Ok(c) => c,
            Err(e) => {
                return fail(
                    &format!("failed loading config '{}': {e}", p.display()),
                    None,
                )
            }
        },
        None => DinkyConfig::for_profile(NamedProfile::HtapFast),
    };

    let db = match Database::open_read_only(&path, cfg.clone()) {
        Ok(d) => d,
        Err(e) => return fail(&format!("failed opening '{}': {e}", path.display()), None),
    };
    let sb = db.superblock();

    if ai_out {
        println!(
            "@dinky cmd=config sub=show file={} format_v={} page_b={} isolation={:?} epoch={} pool_mib={} durability={:?} io={:?} checksums={} autotune={} encrypted={}",
            ai::sanitize_ai_path_scalar(&path.display().to_string(), ai::DEFAULT_AI_PATH_CAP),
            sb.format_version,
            sb.page_size,
            sb.isolation,
            sb.epoch,
            cfg.buffer_pool_mib,
            cfg.durability,
            cfg.io_engine,
            cfg.verify_checksums_on_read,
            cfg.auto_tune.mode.as_str(),
            cfg.encryption.enabled,
        );
    } else if json_out {
        println!(
            "{}",
            serde_json::json!({
                "file": path,
                "superblock": {
                    "format_version": sb.format_version,
                    "page_size": sb.page_size,
                    "isolation": format!("{:?}", sb.isolation),
                    "epoch": sb.epoch,
                    "merkle_root": encode_hex(&sb.merkle_root),
                },
                "host_config": cfg,
            })
        );
    } else {
        println!("file:           {}", path.display());
        println!("format_version: {}", sb.format_version);
        println!("page_size:      {} B (superblock)", sb.page_size);
        println!("isolation:      {:?} (superblock)", sb.isolation);
        println!("epoch:          {}", sb.epoch);
        println!("buffer_pool:    {} MiB", cfg.buffer_pool_mib);
        println!("durability:     {:?}", cfg.durability);
        println!("io_engine:      {:?}", cfg.io_engine);
        println!("checksums_read: {}", cfg.verify_checksums_on_read);
        println!("auto_tune:      {}", cfg.auto_tune.mode.as_str());
        println!("encryption:     {}", cfg.encryption.enabled);
    }

    ExitCode::SUCCESS
}

// ============================================================================
// 3. `dinky explain` — Physical Plan Inspection & `--analyze` Live Execution
// ============================================================================

pub fn run_explain(args: &[String]) -> ExitCode {
    let usage = "usage: dinky explain (<path.dinky> | -h <HOST> [-P <PORT>] -D <DB> | -S <SOCK> -D <DB>) [-p <PW> | --password-file <PATH>] \"<SQL>\" [--analyze] [--json | --ai] [--top <N>]";
    let wants_ai = args.iter().any(|a| a == "--ai");
    let fail = |msg: &str, hint: Option<&str>| -> ExitCode {
        if wants_ai {
            ai::print_err(msg, hint);
        } else if let Some(h) = hint {
            eprintln!("error: {msg}\n{h}");
        } else {
            eprintln!("error: {msg}");
        }
        ExitCode::FAILURE
    };

    let mut positionals: Vec<String> = Vec::new();
    let mut remote = RemoteConnArgs::default();
    let mut is_remote = false;
    let mut analyze = false;
    let mut json_out = false;
    let mut ai_out = false;
    let mut top = ai::DEFAULT_TOP;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--host" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--host requires a value", None);
                };
                remote.host = v.clone();
                is_remote = true;
                i += 2;
            }
            "-P" | "--port" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--port requires a value", None);
                };
                let Ok(p) = v.parse::<u16>() else {
                    return fail(&format!("invalid port '{v}'"), None);
                };
                remote.port = p;
                is_remote = true;
                i += 2;
            }
            "-S" | "--socket" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--socket requires a path", None);
                };
                remote.socket = Some(PathBuf::from(v));
                is_remote = true;
                i += 2;
            }
            "-D" | "--database" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--database requires a name", None);
                };
                remote.database = Some(v.clone());
                is_remote = true;
                i += 2;
            }
            "-p" | "--password" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--password requires a value", None);
                };
                remote.password = Some(v.clone());
                i += 2;
            }
            "--password-file" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--password-file requires a path", None);
                };
                match read_password_file(Path::new(v)) {
                    Ok(pw) => remote.password = Some(pw),
                    Err(e) => return fail(&e, None),
                }
                i += 2;
            }
            "--analyze" => {
                analyze = true;
                i += 1;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            "--ai" => {
                ai_out = true;
                i += 1;
            }
            "--top" => {
                match ai::parse_top_arg(args.get(i + 1)) {
                    Ok(n) => top = n,
                    Err(msg) => return fail(&msg, None),
                }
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

    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }

    let (target, raw_sql) = if is_remote {
        if remote.database.is_none() {
            return fail("remote explain requires -D <database>", Some(usage));
        }
        let Some(sql) = positionals.first() else {
            return fail("missing \"<SQL>\"", Some(usage));
        };
        (Target::Remote(remote), sql.clone())
    } else {
        if positionals.len() < 2 {
            return fail("missing <path.dinky> or \"<SQL>\"", Some(usage));
        }
        (
            Target::Local(PathBuf::from(&positionals[0])),
            positionals[1].clone(),
        )
    };

    let trimmed = raw_sql.trim();
    let explain_sql = if trimmed.to_ascii_uppercase().starts_with("EXPLAIN ") {
        trimmed.to_string()
    } else {
        format!("EXPLAIN {trimmed}")
    };
    let exec_sql = trimmed
        .strip_prefix("EXPLAIN ")
        .or_else(|| trimmed.strip_prefix("explain "))
        .unwrap_or(trimmed);

    let t_plan = Instant::now();
    let plan_text: String;
    let mut exec_rows: Option<usize> = None;
    let mut exec_cols: Option<usize> = None;
    let mut exec_ms: Option<f64> = None;
    let mut spill_sort: Option<u64> = None;
    let mut spill_hash: Option<u64> = None;

    match target {
        Target::Local(ref path) => {
            let db = match Database::open_read_only(
                path,
                DinkyConfig::for_profile(NamedProfile::HtapFast),
            ) {
                Ok(d) => d,
                Err(e) => return fail(&format!("failed opening '{}': {e}", path.display()), None),
            };
            let qe = db.query_engine();
            match qe.execute_sql(&explain_sql) {
                Ok(ExecResult::Explain(p)) => plan_text = p,
                Ok(other) => return fail(&format!("unexpected EXPLAIN result: {other:?}"), None),
                Err(e) => return fail(&format!("explain error: {e}"), None),
            }
            if analyze {
                let (s0, h0) = qe.spill_stats();
                let t_exec = Instant::now();
                match qe.execute_sql(exec_sql) {
                    Ok(ExecResult::Rows { columns, rows }) => {
                        exec_ms = Some(t_exec.elapsed().as_secs_f64() * 1000.0);
                        exec_rows = Some(rows.len());
                        exec_cols = Some(columns.len());
                    }
                    Ok(ExecResult::Affected { count, .. }) => {
                        exec_ms = Some(t_exec.elapsed().as_secs_f64() * 1000.0);
                        exec_rows = Some(count);
                        exec_cols = Some(0);
                    }
                    Ok(_) => {
                        exec_ms = Some(t_exec.elapsed().as_secs_f64() * 1000.0);
                        exec_rows = Some(0);
                        exec_cols = Some(0);
                    }
                    Err(e) => return fail(&format!("analyze execution error: {e}"), None),
                }
                let (s1, h1) = qe.spill_stats();
                spill_sort = Some(s1.saturating_sub(s0));
                spill_hash = Some(h1.saturating_sub(h0));
            }
        }
        Target::Remote(ref conn) => {
            let mut client = match conn.connect() {
                Ok(c) => c,
                Err(e) => return fail(&e, None),
            };
            match client.query_sql(&explain_sql, &[]) {
                Ok(res) => {
                    let lines: Vec<String> = res
                        .into_iter()
                        .filter_map(|r| {
                            r.into_values()
                                .into_iter()
                                .next()
                                .map(|v| format_value(&v, false))
                        })
                        .collect();
                    plan_text = lines.join("\n");
                }
                Err(e) => return fail(&format!("remote explain error: {e}"), None),
            }
            if analyze {
                let t_exec = Instant::now();
                match client.query_sql(exec_sql, &[]) {
                    Ok(res) => {
                        exec_ms = Some(t_exec.elapsed().as_secs_f64() * 1000.0);
                        exec_cols = Some(res.columns.len());
                        exec_rows = Some(res.len());
                    }
                    Err(e) => return fail(&format!("remote analyze error: {e}"), None),
                }
            }
        }
    }

    let plan_ms = t_plan.elapsed().as_secs_f64() * 1000.0;
    let plan_lines: Vec<&str> = plan_text.lines().filter(|l| !l.trim().is_empty()).collect();

    if ai_out {
        let mut out = String::new();
        let _ = write!(
            out,
            "@dinky cmd=explain analyze={} lines={} plan_ms={}",
            analyze,
            plan_lines.len(),
            ai::format_f64_2(plan_ms)
        );
        if let Some(ems) = exec_ms {
            let _ = write!(
                out,
                " exec_ms={} rows={} cols={}",
                ai::format_f64_2(ems),
                exec_rows.unwrap_or(0),
                exec_cols.unwrap_or(0),
            );
        }
        if let (Some(ss), Some(sh)) = (spill_sort, spill_hash) {
            let _ = write!(out, " spill_sort={ss} spill_hash={sh}");
        }
        out.push('\n');
        let total = plan_lines.len();
        if total > 0 {
            let shown = ai::effective_limit(top, total);
            let _ = writeln!(out, "#plan[{shown}/{total}]\tline");
            for l in plan_lines.iter().take(shown) {
                let _ = writeln!(out, "{}", ai::sanitize_ai_cell(l, ai::DEFAULT_AI_CELL_CAP));
            }
            ai::emit_omitted(&mut out, shown, total, &format!("--top {total}"));
        }
        print!("{out}");
    } else if json_out {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "analyze": analyze,
                "plan_ms": plan_ms,
                "exec_ms": exec_ms,
                "rows": exec_rows,
                "cols": exec_cols,
                "spill_sort_runs": spill_sort,
                "spill_hash_parts": spill_hash,
                "plan": plan_lines,
            })
        );
    } else {
        for l in &plan_lines {
            println!("{l}");
        }
        if let Some(ems) = exec_ms {
            let spill_suffix = match (spill_sort, spill_hash) {
                (Some(ss), Some(sh)) => format!(", spill_sort={ss}, spill_hash={sh}"),
                _ => String::new(),
            };
            println!(
                "-- analyze: rows={}, cols={}, exec={ems:.2} ms{spill_suffix}",
                exec_rows.unwrap_or(0),
                exec_cols.unwrap_or(0)
            );
        }
    }

    ExitCode::SUCCESS
}

// ============================================================================
// 4. `dinky ready` — `pg_isready`-Style Readiness Probe & Wait Loop
// ============================================================================

pub fn run_ready(args: &[String]) -> ExitCode {
    let usage = "usage: dinky ready [-h <HOST>] [-P <PORT>] [-S <SOCK>] [-D <DB>] [-p <PW> | --password-file <PATH>] [--timeout <SECS>] [--interval-ms <MS>] [--quiet] [--json | --ai]";
    let wants_ai = args.iter().any(|a| a == "--ai");
    let fail = |msg: &str, hint: Option<&str>| -> ExitCode {
        if wants_ai {
            ai::print_err(msg, hint);
        } else if let Some(h) = hint {
            eprintln!("error: {msg}\n{h}");
        } else {
            eprintln!("error: {msg}");
        }
        ExitCode::FAILURE
    };

    let mut conn = RemoteConnArgs {
        timeout_secs: 2,
        ..RemoteConnArgs::default()
    };
    let mut wait_timeout_secs: u64 = 0;
    let mut interval_ms: u64 = 250;
    let mut quiet = false;
    let mut json_out = false;
    let mut ai_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--host" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--host requires a value", None);
                };
                conn.host = v.clone();
                i += 2;
            }
            "-P" | "--port" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--port requires a value", None);
                };
                let Ok(p) = v.parse::<u16>() else {
                    return fail(&format!("invalid port '{v}'"), None);
                };
                conn.port = p;
                i += 2;
            }
            "-S" | "--socket" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--socket requires a path", None);
                };
                conn.socket = Some(PathBuf::from(v));
                i += 2;
            }
            "-D" | "--database" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--database requires a name", None);
                };
                conn.database = Some(v.clone());
                i += 2;
            }
            "-p" | "--password" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--password requires a value", None);
                };
                conn.password = Some(v.clone());
                i += 2;
            }
            "--password-file" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--password-file requires a path", None);
                };
                match read_password_file(Path::new(v)) {
                    Ok(pw) => conn.password = Some(pw),
                    Err(e) => return fail(&e, None),
                }
                i += 2;
            }
            "--timeout" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--timeout requires seconds (0 = single probe)", None);
                };
                let Ok(s) = v.parse::<u64>() else {
                    return fail(&format!("invalid --timeout '{v}'"), None);
                };
                wait_timeout_secs = s;
                i += 2;
            }
            "--interval-ms" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--interval-ms requires milliseconds", None);
                };
                let Ok(ms) = v.parse::<u64>() else {
                    return fail(&format!("invalid --interval-ms '{v}'"), None);
                };
                interval_ms = ms.clamp(25, 10_000);
                i += 2;
            }
            "-q" | "--quiet" => {
                quiet = true;
                i += 1;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            "--ai" => {
                ai_out = true;
                i += 1;
            }
            "--top" => {
                if let Err(msg) = ai::parse_top_arg(args.get(i + 1)) {
                    return fail(&msg, None);
                }
                i += 2;
            }
            "--help" => {
                println!("{usage}");
                return ExitCode::SUCCESS;
            }
            other => return fail(&format!("unexpected argument '{other}'"), Some(usage)),
        }
    }

    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }

    let endpoint = conn
        .socket
        .as_ref()
        .map(|s| format!("unix://{}", s.display()))
        .unwrap_or_else(|| format!("{}:{}", conn.host, conn.port));

    let t0 = Instant::now();
    let deadline = Duration::from_secs(wait_timeout_secs);
    let mut attempts: u32 = 0;
    let last_err: String;

    loop {
        attempts += 1;
        let probe_start = Instant::now();
        match conn.connect().and_then(|mut c| {
            c.ping().map_err(|e| format!("ping failed: {e}"))?;
            Ok(())
        }) {
            Ok(()) => {
                let latency_ms = probe_start.elapsed().as_secs_f64() * 1000.0;
                let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
                if !quiet {
                    if ai_out {
                        println!(
                            "@dinky cmd=ready ok=true endpoint={} db={} attempts={} latency_ms={} elapsed_ms={}",
                            ai::sanitize_ai_scalar(&endpoint, 96),
                            ai::sanitize_ai_scalar(conn.database.as_deref().unwrap_or(""), 64),
                            attempts,
                            ai::format_f64_2(latency_ms),
                            ai::format_f64_2(elapsed_ms),
                        );
                    } else if json_out {
                        println!(
                            "{}",
                            serde_json::json!({
                                "ready": true,
                                "endpoint": endpoint,
                                "database": conn.database,
                                "attempts": attempts,
                                "latency_ms": latency_ms,
                                "elapsed_ms": elapsed_ms,
                            })
                        );
                    } else {
                        println!(
                            "{endpoint} - accepting connections (attempts={attempts}, latency={latency_ms:.2} ms)"
                        );
                    }
                }
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                if t0.elapsed() >= deadline {
                    last_err = e;
                    break;
                }
                let remaining = deadline.saturating_sub(t0.elapsed());
                let sleep_for = Duration::from_millis(interval_ms).min(remaining);
                if !sleep_for.is_zero() {
                    thread::sleep(sleep_for);
                }
            }
        }
    }

    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    if !quiet {
        if ai_out {
            ai::print_err(
                &format!("not ready ({endpoint}, attempts={attempts}): {last_err}"),
                Some("check dinky serve status or increase --timeout"),
            );
        } else if json_out {
            println!(
                "{}",
                serde_json::json!({
                    "ready": false,
                    "endpoint": endpoint,
                    "database": conn.database,
                    "attempts": attempts,
                    "elapsed_ms": elapsed_ms,
                    "error": last_err,
                })
            );
        } else {
            eprintln!("{endpoint} - not ready after {attempts} attempt(s): {last_err}");
        }
    }
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_csv_ndjson_sql_and_explain_analyze_roundtrip() {
        let dir = std::env::temp_dir().join(format!("dinky-wave-a-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("app.dinky");
        let csv_out = dir.join("items.csv");
        let ndjson_zst = dir.join("items.ndjson.zst");
        let sql_out = dir.join("items.sql");

        {
            let db =
                Database::open(&db_path, DinkyConfig::for_profile(NamedProfile::HtapFast)).unwrap();
            let qe = db.query_engine();
            qe.execute_sql("CREATE TABLE items (id INT PRIMARY KEY, label TEXT, price DOUBLE);")
                .unwrap();
            qe.execute_sql(
                "INSERT INTO items VALUES (1, 'Alpha, Inc.', 12.5), (2, 'Beta \"Pro\"', 25.0);",
            )
            .unwrap();
            db.checkpoint().unwrap();
        }

        // Export CSV with --ai
        assert_eq!(
            run_export(&[
                db_path.display().to_string(),
                "items".to_string(),
                "-o".to_string(),
                csv_out.display().to_string(),
                "--ai".to_string(),
            ]),
            ExitCode::SUCCESS
        );
        let csv = fs::read_to_string(&csv_out).unwrap();
        assert!(csv.contains("id,label,price"));
        assert!(csv.contains("\"Alpha, Inc.\""));
        assert!(csv.contains("\"Beta \"\"Pro\"\"\""));

        // Export filtered NDJSON.zst with --query
        assert_eq!(
            run_export(&[
                db_path.display().to_string(),
                "--query".to_string(),
                "SELECT id, label FROM items WHERE id = 2;".to_string(),
                "-o".to_string(),
                ndjson_zst.display().to_string(),
                "--json".to_string(),
            ]),
            ExitCode::SUCCESS
        );
        assert!(ndjson_zst.is_file());

        // Export SQL INSERTs
        assert_eq!(
            run_export(&[
                db_path.display().to_string(),
                "items".to_string(),
                "--format".to_string(),
                "sql".to_string(),
                "-o".to_string(),
                sql_out.display().to_string(),
                "--ai".to_string(),
            ]),
            ExitCode::SUCCESS
        );
        let sql = fs::read_to_string(&sql_out).unwrap();
        assert!(sql.contains("INSERT INTO \"items\""));

        // Reject --ai without -o
        assert_eq!(
            run_export(&[
                db_path.display().to_string(),
                "items".to_string(),
                "--ai".to_string(),
            ]),
            ExitCode::FAILURE
        );

        // Explain + --analyze with --ai and --json
        assert_eq!(
            run_explain(&[
                db_path.display().to_string(),
                "SELECT id, label FROM items WHERE id = 1;".to_string(),
                "--analyze".to_string(),
                "--ai".to_string(),
            ]),
            ExitCode::SUCCESS
        );
        assert_eq!(
            run_explain(&[
                db_path.display().to_string(),
                "SELECT COUNT(*) FROM items;".to_string(),
                "--json".to_string(),
            ]),
            ExitCode::SUCCESS
        );

        // Config autotune --write + validate + show
        let toml_out = dir.join("tuned.toml");
        assert_eq!(
            run_config(&[
                "autotune".to_string(),
                "--mode".to_string(),
                "server".to_string(),
                "--ram-mib".to_string(),
                "4096".to_string(),
                "--cpus".to_string(),
                "4".to_string(),
                "--dbs".to_string(),
                "3".to_string(),
                "--storage".to_string(),
                "nvme".to_string(),
                "--write".to_string(),
                toml_out.display().to_string(),
                "--ai".to_string(),
            ]),
            ExitCode::SUCCESS
        );
        assert!(toml_out.is_file());
        assert_eq!(
            run_config(&[
                "validate".to_string(),
                toml_out.display().to_string(),
                "--ai".to_string(),
            ]),
            ExitCode::SUCCESS
        );
        assert_eq!(
            run_config(&[
                "show".to_string(),
                db_path.display().to_string(),
                "--config".to_string(),
                toml_out.display().to_string(),
                "--ai".to_string(),
            ]),
            ExitCode::SUCCESS
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
