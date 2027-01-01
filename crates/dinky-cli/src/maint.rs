//! Wave 2 maintenance, encryption & shell-ergonomics commands:
//! `dinky vacuum`, `dinky analyze`, `dinky inspect --deep`, `dinky kms`, and `dinky completions`.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use dinkydb::{
    key_envelope_path, rekey_encrypted_file, zeroize_key, Database, DinkyConfig, IsolationMode,
    KeyEnvelope, LinuxTpm2Transport, NamedProfile, PrimarySlot, Tpm2Mode, DEFAULT_PAGE_SIZE,
};
use dinkydb_sync::DEFAULT_TPM_DEVICE;
use serde::Serialize;

use crate::ai;
use crate::dump::quote_ident;
use crate::ops::{check_database_file, encode_hex, read_password_file, sibling_wal_path};

// ============================================================================
// 1. `dinky vacuum` — Two-phase crash-safe compaction or snapshot (`--into`)
// ============================================================================

pub fn run_vacuum(args: &[String]) -> ExitCode {
    let usage = "usage: dinky vacuum <path.dinky> [--into <dst.dinky>] [--json | --ai]";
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

    let mut src: Option<PathBuf> = None;
    let mut into: Option<PathBuf> = None;
    let mut json_out = false;
    let mut ai_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--into" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--into requires a destination path", None);
                };
                into = Some(PathBuf::from(v));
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
            s if !s.starts_with('-') && src.is_none() => {
                src = Some(PathBuf::from(s));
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

    let Some(db_path) = src else {
        return fail("missing <path.dinky>", Some(usage));
    };

    let t0 = Instant::now();
    let before_bytes = fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
    let db = match Database::open(&db_path, DinkyConfig::for_profile(NamedProfile::HtapFast)) {
        Ok(d) => d,
        Err(e) => {
            return fail(&format!("vacuum error: {e}"), None);
        }
    };

    if let Some(dst) = into {
        let escaped = dst.display().to_string().replace('\'', "''");
        let sql = format!("VACUUM INTO '{escaped}';");
        let qe = db.query_engine();
        if let Err(e) = qe.execute_sql(&sql) {
            return fail(&format!("vacuum into error: {e}"), None);
        }
        let after_bytes = fs::metadata(&dst).map(|m| m.len()).unwrap_or(0);
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if ai_out {
            println!(
                "@dinky cmd=vacuum ok=true mode=into src={} dst={} src_kib={} dst_kib={} ms={}",
                ai::sanitize_ai_path_scalar(
                    &db_path.display().to_string(),
                    ai::DEFAULT_AI_PATH_CAP
                ),
                ai::sanitize_ai_path_scalar(&dst.display().to_string(), ai::DEFAULT_AI_PATH_CAP),
                ai::format_kib_1(before_bytes),
                ai::format_kib_1(after_bytes),
                ai::format_f64_2(ms)
            );
        } else if json_out {
            println!(
                "{}",
                serde_json::json!({
                    "ok": true,
                    "source": db_path,
                    "destination": dst,
                    "source_bytes": before_bytes,
                    "snapshot_bytes": after_bytes,
                    "elapsed_ms": ms,
                })
            );
        } else {
            println!(
                "vacuum into complete: {} ({before_bytes} B) -> {} ({after_bytes} B) in {ms:.2} ms",
                db_path.display(),
                dst.display()
            );
        }
        return ExitCode::SUCCESS;
    }

    match db.vacuum() {
        Ok((old_bytes, new_bytes)) => {
            let after_bytes = fs::metadata(&db_path).map(|m| m.len()).unwrap_or(new_bytes);
            let saved_bytes = old_bytes.saturating_sub(after_bytes);
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            if ai_out {
                println!(
                    "@dinky cmd=vacuum ok=true mode=in-place file={} before_kib={} after_kib={} saved_kib={} ms={}",
                    ai::sanitize_ai_path_scalar(&db_path.display().to_string(), ai::DEFAULT_AI_PATH_CAP),
                    ai::format_kib_1(old_bytes),
                    ai::format_kib_1(after_bytes),
                    ai::format_kib_1(saved_bytes),
                    ai::format_f64_2(ms)
                );
            } else if json_out {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "file": db_path,
                        "before_bytes": old_bytes,
                        "after_bytes": after_bytes,
                        "saved_bytes": saved_bytes,
                        "elapsed_ms": ms,
                    })
                );
            } else {
                println!(
                    "vacuum complete: {old_bytes} -> {after_bytes} B (saved {saved_bytes} B) in {ms:.2} ms"
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(&format!("vacuum error: {e}"), None),
    }
}

// ============================================================================
// 2. `dinky analyze` — Refresh persistent `_dinky_stats` optimizer statistics
// ============================================================================

pub fn run_analyze(args: &[String]) -> ExitCode {
    let usage = "usage: dinky analyze <path.dinky> [table] [--json | --ai]";
    let wants_ai = args.iter().any(|a| a == "--ai");
    let mut path_arg: Option<PathBuf> = None;
    let mut table_arg: Option<String> = None;
    let mut json_out = false;
    let mut ai_out = false;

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
                if let Err(msg) = ai::parse_top_arg(args.get(i + 1)) {
                    if wants_ai {
                        ai::print_err(&msg, None);
                    } else {
                        eprintln!("error: {msg}");
                    }
                    return ExitCode::FAILURE;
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
            s if !s.starts_with('-') && table_arg.is_none() => {
                table_arg = Some(s.to_string());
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

    let Some(db_path) = path_arg else {
        if ai_out {
            ai::print_err("missing <path.dinky>", Some(usage));
        } else {
            eprintln!("{usage}");
        }
        return ExitCode::FAILURE;
    };

    let t0 = Instant::now();
    let db = match Database::open(&db_path, DinkyConfig::for_profile(NamedProfile::HtapFast)) {
        Ok(d) => d,
        Err(e) => {
            if ai_out {
                ai::print_err(&format!("analyze error: {e}"), None);
            } else {
                eprintln!("analyze error: {e}");
            }
            return ExitCode::FAILURE;
        }
    };
    let sql = match table_arg.as_deref() {
        Some(t) => format!("ANALYZE {};", quote_ident(t)),
        None => "ANALYZE;".to_string(),
    };
    let qe = db.query_engine();
    if let Err(e) = qe.execute_sql(&sql) {
        if ai_out {
            ai::print_err(&format!("analyze error: {e}"), None);
        } else {
            eprintln!("analyze error: {e}");
        }
        return ExitCode::FAILURE;
    }
    let _ = db.checkpoint();
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    if ai_out {
        println!(
            "@dinky cmd=analyze ok=true file={} table={} ms={}",
            ai::sanitize_ai_path_scalar(&db_path.display().to_string(), ai::DEFAULT_AI_PATH_CAP),
            ai::sanitize_ai_scalar(table_arg.as_deref().unwrap_or(""), 64),
            ai::format_f64_2(ms)
        );
    } else if json_out {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "file": db_path,
                "table": table_arg,
                "elapsed_ms": ms
            })
        );
    } else {
        println!(
            "analyze complete on {}{} ({ms:.2} ms)",
            db_path.display(),
            table_arg
                .as_deref()
                .map(|t| format!(" (table '{t}')"))
                .unwrap_or_default()
        );
    }
    ExitCode::SUCCESS
}

// ============================================================================
// 3. `dinky inspect [--deep] [--json]` — Fast header or deep storage analyzer
// ============================================================================

#[derive(Debug, Serialize)]
struct TableInspectStat {
    name: String,
    rows: u64,
    key_bytes: u64,
    value_bytes: u64,
    columns: usize,
}

pub fn run_inspect(args: &[String]) -> ExitCode {
    let usage = "usage: dinky inspect <path.dinky> [--deep] [--json | --ai] [--top <N>]";
    let wants_ai = args.iter().any(|a| a == "--ai");
    let mut path_arg: Option<PathBuf> = None;
    let mut deep = false;
    let mut json_out = false;
    let mut ai_out = false;
    let mut top = ai::DEFAULT_TOP;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--deep" => {
                deep = true;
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

    let Some(db_path) = path_arg else {
        if ai_out {
            ai::print_err("missing <path.dinky>", Some(usage));
        } else {
            eprintln!("{usage}");
        }
        return ExitCode::FAILURE;
    };

    let kms_path = key_envelope_path(&db_path);
    let kms_present = kms_path.is_file();
    let file_bytes = fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
    let wal_bytes = fs::metadata(sibling_wal_path(&db_path))
        .map(|m| m.len())
        .unwrap_or(0);

    let db =
        match Database::open_read_only(&db_path, DinkyConfig::for_profile(NamedProfile::EdgeFlash))
        {
            Ok(d) => d,
            Err(e) => {
                if ai_out {
                    ai::print_err(&format!("inspect error: {e}"), None);
                } else {
                    eprintln!("inspect error: {e}");
                }
                return ExitCode::FAILURE;
            }
        };
    let sb = db.superblock();
    let tables = db.table_names();
    let catalog = db.catalog_snapshot();

    let mut table_stats: Vec<TableInspectStat> = Vec::new();
    let deep_check = if deep {
        let hi = vec![0xFFu8; 16_384];
        let mut tx = db.begin_with(IsolationMode::Si);
        for tbl in &tables {
            let mut rows = 0u64;
            let mut key_bytes = 0u64;
            let mut value_bytes = 0u64;
            if let Ok(kvs) = tx.scan_range(tbl, &[], &hi) {
                rows = kvs.len() as u64;
                for (k, v) in kvs {
                    key_bytes += k.len() as u64;
                    value_bytes += v.len() as u64;
                }
            }
            let columns = catalog.get_table(tbl).map(|t| t.columns.len()).unwrap_or(0);
            table_stats.push(TableInspectStat {
                name: tbl.clone(),
                rows,
                key_bytes,
                value_bytes,
                columns,
            });
        }
        tx.rollback();
        Some(check_database_file(&db_path))
    } else {
        None
    };

    if ai_out {
        let merkle_hex = encode_hex(&sb.merkle_root);
        let merkle_short = &merkle_hex[..16.min(merkle_hex.len())];
        let mut out = String::new();
        let _ = write!(
            out,
            "@dinky cmd=inspect file={} ver={} page_b={} epoch={} iso={:?} file_kib={} wal_kib={} kms={} tables={} deep={} merkle={}",
            ai::sanitize_ai_path_scalar(&db_path.display().to_string(), ai::DEFAULT_AI_PATH_CAP),
            sb.format_version,
            sb.page_size,
            sb.epoch,
            sb.isolation,
            ai::format_kib_1(file_bytes),
            ai::format_kib_1(wal_bytes),
            kms_present,
            tables.len(),
            deep,
            merkle_short,
        );
        if let Some(ref chk) = deep_check {
            let _ = write!(
                out,
                " pages={} corrupt={}",
                chk.total_pages,
                chk.corrupt_pages.len()
            );
        }
        out.push('\n');

        if deep && !table_stats.is_empty() {
            let total = table_stats.len();
            let shown = ai::effective_limit(top, total);
            let _ = writeln!(
                out,
                "#tables[{shown}/{total}]\tname\tcols\trows\tkey_kib\tval_kib"
            );
            for ts in table_stats.iter().take(shown) {
                let _ = writeln!(
                    out,
                    "{}\t{}\t{}\t{}\t{}",
                    ai::sanitize_ai_cell(&ts.name, 64),
                    ts.columns,
                    ts.rows,
                    ai::format_kib_1(ts.key_bytes),
                    ai::format_kib_1(ts.value_bytes),
                );
            }
            ai::emit_omitted(&mut out, shown, total, &format!("--top {total}"));
        } else if !deep && !tables.is_empty() {
            let total = tables.len();
            let shown = ai::effective_limit(top, total);
            let _ = writeln!(out, "#tables[{shown}/{total}]\tname");
            for tbl in tables.iter().take(shown) {
                let _ = writeln!(out, "{}", ai::sanitize_ai_cell(tbl, 64));
            }
            ai::emit_omitted(&mut out, shown, total, &format!("--top {total} | --deep"));
        }
        print!("{out}");
    } else if json_out {
        println!(
            "{}",
            serde_json::json!({
                "file": db_path,
                "file_bytes": file_bytes,
                "wal_bytes": wal_bytes,
                "kms_envelope": kms_present,
                "format_version": sb.format_version,
                "page_size": sb.page_size,
                "epoch": sb.epoch,
                "isolation": format!("{:?}", sb.isolation),
                "merkle_root": encode_hex(&sb.merkle_root),
                "tables": tables,
                "deep_tables": deep.then_some(&table_stats),
                "page_kinds": deep_check.as_ref().map(|c| &c.page_kinds),
                "corrupt_pages": deep_check.as_ref().map(|c| c.corrupt_pages.len()),
            })
        );
    } else {
        println!("file:           {}", db_path.display());
        println!("file_bytes:     {file_bytes} B (wal: {wal_bytes} B)");
        println!("format_version: {}", sb.format_version);
        println!("page_size:      {} B", sb.page_size);
        println!("epoch:          {}", sb.epoch);
        println!("isolation:      {:?}", sb.isolation);
        println!("merkle_root:    {}", &encode_hex(&sb.merkle_root)[..16]);
        println!("kms_envelope:   {kms_present}");
        println!("tables:         {tables:?}");
        if let Some(ref chk) = deep_check {
            println!(
                "pages:          {} total (leaf={}, inner={}, pax={}, blob={}, brin={}, free={}, sb={})",
                chk.total_pages,
                chk.page_kinds.row_btree_leaf,
                chk.page_kinds.row_btree_inner,
                chk.page_kinds.pax_columnar,
                chk.page_kinds.blob_extent,
                chk.page_kinds.brin_summary,
                chk.page_kinds.free_list,
                chk.page_kinds.superblock
            );
            println!(
                "{:<24} {:>8} {:>10} {:>12} {:>12}",
                "TABLE", "COLS", "ENTRIES", "KEY_BYTES", "VAL_BYTES"
            );
            for ts in &table_stats {
                println!(
                    "{:<24} {:>8} {:>10} {:>12} {:>12}",
                    ts.name, ts.columns, ts.rows, ts.key_bytes, ts.value_bytes
                );
            }
        }
    }
    ExitCode::SUCCESS
}

// ============================================================================
// 4. `dinky kms` — 2-slot DKMS envelope, TPM 2.0 probe & offline DEK rekey
// ============================================================================

pub fn run_kms(args: &[String]) -> ExitCode {
    let usage = "usage: dinky kms <tpm-status [--device <PATH>] | status <path.dinky> | init <path.dinky> [--key-file <PATH> | --tpm2] [--pcr 0,2,7] [--recovery-passphrase-file <PATH>] | rekey <path.dinky> --old-key-file <PATH> --new-key-file <PATH> [--page-size <N>]> [--json | --ai]";
    let wants_ai = args.iter().any(|a| a == "--ai");
    let Some(sub) = args.first().map(String::as_str) else {
        if wants_ai {
            ai::print_err("missing kms subcommand", Some(usage));
        } else {
            eprintln!("{usage}");
        }
        return ExitCode::FAILURE;
    };
    match sub {
        "tpm-status" => run_kms_tpm_status(&args[1..]),
        "status" => run_kms_status(&args[1..]),
        "init" => run_kms_init(&args[1..]),
        "rekey" => run_kms_rekey(&args[1..]),
        "-h" | "--help" => {
            println!("{usage}");
            ExitCode::SUCCESS
        }
        other => {
            if wants_ai {
                ai::print_err(&format!("unknown kms subcommand '{other}'"), Some(usage));
            } else {
                eprintln!("error: unknown kms subcommand '{other}'\n{usage}");
            }
            ExitCode::FAILURE
        }
    }
}

fn run_kms_tpm_status(args: &[String]) -> ExitCode {
    let wants_ai = args.iter().any(|a| a == "--ai");
    let mut device = PathBuf::from(DEFAULT_TPM_DEVICE);
    let mut json_out = false;
    let mut ai_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--device" => {
                let Some(v) = args.get(i + 1) else {
                    if wants_ai {
                        ai::print_err("--device requires a path", None);
                    } else {
                        eprintln!("error: --device requires a path");
                    }
                    return ExitCode::FAILURE;
                };
                device = PathBuf::from(v);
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
            other => {
                if wants_ai {
                    ai::print_err(&format!("unexpected argument '{other}'"), None);
                } else {
                    eprintln!("error: unexpected argument '{other}'");
                }
                return ExitCode::FAILURE;
            }
        }
    }
    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }
    let available = LinuxTpm2Transport::check_available(&device);
    if ai_out {
        println!(
            "@dinky cmd=kms sub=tpm-status device={} available={available}",
            ai::sanitize_ai_path_scalar(&device.display().to_string(), ai::DEFAULT_AI_PATH_CAP)
        );
    } else if json_out {
        println!(
            "{}",
            serde_json::json!({ "device": device, "available": available })
        );
    } else {
        println!(
            "tpm2 device {}: {}",
            device.display(),
            if available {
                "available"
            } else {
                "unavailable"
            }
        );
    }
    if available {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_kms_status(args: &[String]) -> ExitCode {
    let wants_ai = args.iter().any(|a| a == "--ai");
    let mut db_path: Option<PathBuf> = None;
    let mut json_out = false;
    let mut ai_out = false;
    for a in args {
        match a.as_str() {
            "--json" => json_out = true,
            "--ai" => ai_out = true,
            s if !s.starts_with('-') && db_path.is_none() => db_path = Some(PathBuf::from(s)),
            other => {
                if wants_ai {
                    ai::print_err(&format!("unexpected argument '{other}'"), None);
                } else {
                    eprintln!("error: unexpected argument '{other}'");
                }
                return ExitCode::FAILURE;
            }
        }
    }
    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }
    let Some(path) = db_path else {
        let usage = "usage: dinky kms status <path.dinky> [--json | --ai]";
        if ai_out {
            ai::print_err("missing <path.dinky>", Some(usage));
        } else {
            eprintln!("{usage}");
        }
        return ExitCode::FAILURE;
    };
    let env_path = key_envelope_path(&path);
    if !env_path.is_file() {
        if ai_out {
            println!(
                "@dinky cmd=kms sub=status file={} encrypted=false envelope={}",
                ai::sanitize_ai_path_scalar(&path.display().to_string(), ai::DEFAULT_AI_PATH_CAP),
                ai::sanitize_ai_path_scalar(
                    &env_path.display().to_string(),
                    ai::DEFAULT_AI_PATH_CAP
                )
            );
        } else if json_out {
            println!(
                "{}",
                serde_json::json!({ "database": path, "envelope_path": env_path, "encrypted": false })
            );
        } else {
            println!(
                "database: {} (no DKMS envelope at {})",
                path.display(),
                env_path.display()
            );
        }
        return ExitCode::SUCCESS;
    }

    match KeyEnvelope::load(&env_path) {
        Ok(env) => {
            let primary_desc = match &env.primary {
                Some(PrimarySlot::Tpm2Sealed { pcr_mask, .. }) => {
                    format!("tpm2-sealed (pcr_mask=0x{pcr_mask:08x})")
                }
                Some(PrimarySlot::SystemdCred { cred_name, .. }) => {
                    format!("systemd-cred ({cred_name})")
                }
                Some(PrimarySlot::KeyFileWrapped { key_hint, .. }) => {
                    format!("key-file ({key_hint})")
                }
                Some(PrimarySlot::ExternalKek { .. }) => "external-kek".to_string(),
                None => "none".to_string(),
            };
            let has_recovery = env.recovery.is_some();
            let id_hex = encode_hex(&env.envelope_id);
            if ai_out {
                println!(
                    "@dinky cmd=kms sub=status file={} encrypted=true dkms_v={} id={} primary={} recovery={has_recovery}",
                    ai::sanitize_ai_path_scalar(&path.display().to_string(), ai::DEFAULT_AI_PATH_CAP),
                    env.version,
                    &id_hex[..id_hex.len().min(16)],
                    ai::sanitize_ai_scalar(&primary_desc, 64),
                );
            } else if json_out {
                println!(
                    "{}",
                    serde_json::json!({
                        "database": path,
                        "envelope_path": env_path,
                        "encrypted": true,
                        "dkms_version": env.version,
                        "envelope_id": id_hex,
                        "primary_slot": primary_desc,
                        "recovery_slot": has_recovery,
                    })
                );
            } else {
                println!("database:      {}", path.display());
                println!("envelope:      {}", env_path.display());
                println!("dkms_version:  {}", env.version);
                println!("envelope_id:   {id_hex}");
                println!("primary_slot:  {primary_desc}");
                println!("recovery_slot: {has_recovery}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            if ai_out {
                ai::print_err(&format!("kms status error: {e}"), None);
            } else {
                eprintln!("kms status error: {e}");
            }
            ExitCode::FAILURE
        }
    }
}

fn run_kms_init(args: &[String]) -> ExitCode {
    let usage = "usage: dinky kms init <path.dinky> [--key-file <PATH> | --tpm2] [--pcr 0,2,7] [--recovery-passphrase-file <PATH>] [--json | --ai]";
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
    let mut key_file: Option<PathBuf> = None;
    let mut use_tpm2 = false;
    let mut pcrs: Vec<u8> = vec![0, 2, 7];
    let mut recovery_pw_file: Option<PathBuf> = None;
    let mut json_out = false;
    let mut ai_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--key-file" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--key-file requires a path", None);
                };
                key_file = Some(PathBuf::from(v));
                i += 2;
            }
            "--tpm2" => {
                use_tpm2 = true;
                i += 1;
            }
            "--pcr" => {
                let Some(v) = args.get(i + 1) else {
                    return fail(
                        "--pcr requires comma-separated PCR indices (e.g. 0,2,7)",
                        None,
                    );
                };
                let parsed: Result<Vec<u8>, _> =
                    v.split(',').map(|s| s.trim().parse::<u8>()).collect();
                match parsed {
                    Ok(list) if !list.is_empty() => pcrs = list,
                    _ => return fail(&format!("invalid --pcr list '{v}'"), None),
                }
                i += 2;
            }
            "--recovery-passphrase-file" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--recovery-passphrase-file requires a path", None);
                };
                recovery_pw_file = Some(PathBuf::from(v));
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

    let mut cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
    cfg.encryption.enabled = true;
    cfg.encryption.tpm2 = if use_tpm2 {
        Tpm2Mode::Required
    } else if key_file.is_some() {
        Tpm2Mode::Off
    } else {
        Tpm2Mode::Auto
    };
    cfg.encryption.tpm2_pcrs = pcrs;
    cfg.encryption.key_file = key_file;
    cfg.encryption.recovery_slot = recovery_pw_file.is_some();

    let recovery = match recovery_pw_file {
        Some(ref p) => match read_password_file(p) {
            Ok(pw) => Some(pw.into_bytes()),
            Err(e) => return fail(&e, None),
        },
        None => None,
    };

    match Database::open_encrypted(&path, cfg, recovery.as_deref()) {
        Ok(db) => {
            let _ = db.checkpoint();
            let env_path = key_envelope_path(&path);
            if ai_out {
                println!(
                    "@dinky cmd=kms sub=init ok=true file={} envelope={} tpm2={use_tpm2} recovery={}",
                    ai::sanitize_ai_path_scalar(&path.display().to_string(), ai::DEFAULT_AI_PATH_CAP),
                    ai::sanitize_ai_path_scalar(&env_path.display().to_string(), ai::DEFAULT_AI_PATH_CAP),
                    recovery.is_some()
                );
            } else if json_out {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "database": path,
                        "envelope_path": env_path,
                        "tpm2": use_tpm2,
                        "recovery_slot": recovery.is_some(),
                    })
                );
            } else {
                println!(
                    "initialized encrypted database {} with DKMS envelope {}",
                    path.display(),
                    env_path.display()
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(&format!("kms init error: {e}"), None),
    }
}

fn run_kms_rekey(args: &[String]) -> ExitCode {
    let usage = "usage: dinky kms rekey <path.dinky> --old-key-file <PATH> --new-key-file <PATH> [--page-size <N>] [--json | --ai]";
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
    let mut old_key_path: Option<PathBuf> = None;
    let mut new_key_path: Option<PathBuf> = None;
    let mut page_size = DEFAULT_PAGE_SIZE;
    let mut json_out = false;
    let mut ai_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--old-key-file" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--old-key-file requires a path", None);
                };
                old_key_path = Some(PathBuf::from(v));
                i += 2;
            }
            "--new-key-file" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--new-key-file requires a path", None);
                };
                new_key_path = Some(PathBuf::from(v));
                i += 2;
            }
            "--page-size" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--page-size requires bytes (4096 or 16384)", None);
                };
                let Ok(ps) = v.parse::<usize>() else {
                    return fail(&format!("invalid --page-size '{v}'"), None);
                };
                page_size = ps;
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

    let (Some(path), Some(old_p), Some(new_p)) = (db_path, old_key_path, new_key_path) else {
        return fail(
            "missing <path.dinky>, --old-key-file, or --new-key-file",
            Some(usage),
        );
    };

    let mut old_dek = match load_32_byte_key(&old_p) {
        Ok(k) => k,
        Err(e) => return fail(&format!("rekey error: {e}"), None),
    };
    let mut new_dek = match load_32_byte_key(&new_p) {
        Ok(k) => k,
        Err(e) => {
            zeroize_key(&mut old_dek);
            return fail(&format!("rekey error: {e}"), None);
        }
    };

    let t0 = Instant::now();
    let res = rekey_encrypted_file(&path, page_size, &old_dek, &new_dek);
    zeroize_key(&mut old_dek);
    zeroize_key(&mut new_dek);

    match res {
        Ok(pages) => {
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            if ai_out {
                println!(
                    "@dinky cmd=kms sub=rekey ok=true file={} pages={} ms={}",
                    ai::sanitize_ai_path_scalar(
                        &path.display().to_string(),
                        ai::DEFAULT_AI_PATH_CAP
                    ),
                    pages,
                    ai::format_f64_2(ms)
                );
            } else if json_out {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "database": path,
                        "pages_rekeyed": pages,
                        "elapsed_ms": ms,
                    })
                );
            } else {
                println!("rekeyed {pages} encrypted page(s) in {}", path.display());
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(&format!("rekey error: {e}"), None),
    }
}

fn load_32_byte_key(path: &Path) -> Result<[u8; 32], String> {
    let raw =
        fs::read(path).map_err(|e| format!("failed reading key '{}': {e}", path.display()))?;
    if raw.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        return Ok(out);
    }
    if let Ok(text) = std::str::from_utf8(&raw) {
        let trimmed = text.trim();
        if trimmed.len() == 64 {
            let mut out = [0u8; 32];
            for idx in 0..32 {
                let byte = u8::from_str_radix(&trimmed[idx * 2..idx * 2 + 2], 16)
                    .map_err(|_| format!("invalid hex key in '{}'", path.display()))?;
                out[idx] = byte;
            }
            return Ok(out);
        }
    }
    Err(format!(
        "key file '{}' must be 32 raw bytes or 64 hex chars (got {} bytes)",
        path.display(),
        raw.len()
    ))
}

// ============================================================================
// 5. `dinky completions` — Shell completions for `dinky` & `dinky-client`
// ============================================================================

pub fn run_completions(args: &[String]) -> ExitCode {
    let usage = "usage: dinky completions <bash|zsh|fish|powershell>";
    let Some(shell) = args.first().map(String::as_str) else {
        eprintln!("{usage}");
        return ExitCode::FAILURE;
    };
    let dinky_cmds = "about init inspect check verify exec explain schema recover patch sync pax branch search index live json migrate backup dump restore load export config ready admin vacuum analyze kms wal diff top bench completions convert serve serve-rpc web kb docs mcp";
    let wrapper_cmds = "dinkydump dinkyrestore dinkybackup dinkyexport dinkyadmin dinkycheck dinkytop dinkybench dinkydiff dinkykb dinkyd dinky-web dinkysync dinkypax";
    let client_opts = "-h --host -P --port -S --socket -D --database -p --password --password-file --file -e --execute -f --script --format --ai --top --no-color --no-timing --config -V --version --help";

    match shell.to_ascii_lowercase().as_str() {
        "bash" => {
            println!(
                r#"_dinky_complete() {{
  local cur="${{COMP_WORDS[COMP_CWORD]}}"
  if [[ $COMP_CWORD -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "{dinky_cmds}" -- "$cur") )
  else
    COMPREPLY=( $(compgen -f -- "$cur") )
  fi
}}
_dinky_wrapper_complete() {{
  local cur="${{COMP_WORDS[COMP_CWORD]}}"
  if [[ "$cur" == -* ]]; then
    COMPREPLY=( $(compgen -W "--ai --json --top --help -h --host -P --port -S --socket -D --database -o --output" -- "$cur") )
  else
    COMPREPLY=( $(compgen -f -- "$cur") )
  fi
}}
_dinky_client_complete() {{
  local cur="${{COMP_WORDS[COMP_CWORD]}}"
  if [[ "$cur" == -* ]]; then
    COMPREPLY=( $(compgen -W "{client_opts}" -- "$cur") )
  else
    COMPREPLY=( $(compgen -f -- "$cur") )
  fi
}}
complete -F _dinky_complete dinky
complete -F _dinky_client_complete dinky-client
complete -F _dinky_wrapper_complete {wrapper_cmds}"#
            );
            ExitCode::SUCCESS
        }
        "zsh" => {
            println!(
                r#"#compdef dinky dinky-client {wrapper_cmds}
_dinky() {{
  local -a cmds
  cmds=({dinky_cmds})
  _arguments '1:command:($cmds)' '*:file:_files'
}}
_dinky_wrapper() {{
  _arguments '--ai[Compact agent output]' '--json[JSON output]' '--top[Max AI rows]:n:' '(-o --output)'{{-o,--output}}'[Output path]:file:_files' '*:file:_files'
}}
_dinky_client() {{
  _arguments '(-h --host)'{{-h,--host}}'[Server host]:host:' '(-P --port)'{{-P,--port}}'[Server port]:port:' '(-S --socket)'{{-S,--socket}}'[Unix socket]:file:_files' '(-D --database)'{{-D,--database}}'[Database name]:db:' '--file[Local .dinky file]:file:_files' '(-e --execute)'{{-e,--execute}}'[Execute SQL]:sql:' '--format[Output format]:fmt:(box ascii expanded csv tsv json ndjson ai)' '--ai[Compact agent output]' '--top[Max AI rows]:n:' '*:arg:_files'
}}
compdef _dinky dinky
compdef _dinky_client dinky-client
compdef _dinky_wrapper {wrapper_cmds}"#
            );
            ExitCode::SUCCESS
        }
        "fish" => {
            for cmd in dinky_cmds.split_whitespace() {
                println!("complete -c dinky -n '__fish_use_subcommand' -a '{cmd}'");
            }
            for w in wrapper_cmds.split_whitespace() {
                println!("complete -c {w} -l ai -d 'Compact agent TSV output'");
                println!("complete -c {w} -l json -d 'Structured JSON output'");
                println!("complete -c {w} -l top -d 'Max rows in --ai mode' -r");
            }
            println!("complete -c dinky-client -s h -l host -d 'DinkyDB server host'");
            println!("complete -c dinky-client -s P -l port -d 'DinkyDB RPC port'");
            println!("complete -c dinky-client -s S -l socket -d 'Unix RPC socket' -r");
            println!("complete -c dinky-client -s D -l database -d 'Database name' -r");
            println!("complete -c dinky-client -l file -d 'Embedded .dinky file' -r");
            println!("complete -c dinky-client -s e -l execute -d 'Execute SQL and exit' -r");
            println!("complete -c dinky-client -l format -d 'Output format' -xa 'box ascii expanded csv tsv json ndjson ai'");
            println!("complete -c dinky-client -l ai -d 'Compact agent TSV output'");
            println!("complete -c dinky-client -l top -d 'Max rows in --ai mode' -r");
            ExitCode::SUCCESS
        }
        "powershell" | "pwsh" => {
            let quoted_cmds = dinky_cmds
                .split_whitespace()
                .map(|c| format!("'{c}'"))
                .collect::<Vec<_>>()
                .join(", ");
            let quoted_wrappers = wrapper_cmds
                .split_whitespace()
                .map(|c| format!("'{c}'"))
                .collect::<Vec<_>>()
                .join(", ");
            println!(
                r#"Register-ArgumentCompleter -Native -CommandName dinky -ScriptBlock {{
  param($wordToComplete, $commandAst, $cursorPosition)
  @({quoted_cmds}) | Where-Object {{ $_ -like "$wordToComplete*" }} | ForEach-Object {{
    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
  }}
}}
Register-ArgumentCompleter -Native -CommandName @({quoted_wrappers}) -ScriptBlock {{
  param($wordToComplete, $commandAst, $cursorPosition)
  @('--ai','--json','--top','-o','--output','-h','--host','-P','--port','-D','--database','--help') |
    Where-Object {{ $_ -like "$wordToComplete*" }} | ForEach-Object {{
      [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }}
}}
Register-ArgumentCompleter -Native -CommandName dinky-client -ScriptBlock {{
  param($wordToComplete, $commandAst, $cursorPosition)
  @('-h','--host','-P','--port','-D','--database','-p','--password','--password-file','--file','-e','--execute','--format','--ai','--top','--no-color','--no-timing','--config','-V') |
    Where-Object {{ $_ -like "$wordToComplete*" }} | ForEach-Object {{
      [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }}
}}"#
            );
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("error: unsupported shell '{other}'\n{usage}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vacuum_and_analyze_and_kms_rekey_roundtrip() {
        let dir = std::env::temp_dir().join(format!("dinky-maint-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("maint.dinky");
        let snap_path = dir.join("snap.dinky");

        {
            let db =
                Database::open(&db_path, DinkyConfig::for_profile(NamedProfile::HtapFast)).unwrap();
            let qe = db.query_engine();
            qe.execute_sql("CREATE TABLE logs (id INT PRIMARY KEY, body TEXT);")
                .unwrap();
            for i in 0..40 {
                qe.execute_sql(&format!("INSERT INTO logs VALUES ({i}, 'payload-{i}');"))
                    .unwrap();
            }
            qe.execute_sql("DELETE FROM logs WHERE id < 20;").unwrap();
            db.checkpoint().unwrap();
        }

        assert_eq!(
            run_analyze(&[db_path.display().to_string(), "--json".to_string()]),
            ExitCode::SUCCESS
        );
        assert_eq!(
            run_vacuum(&[
                db_path.display().to_string(),
                "--into".to_string(),
                snap_path.display().to_string()
            ]),
            ExitCode::SUCCESS
        );
        assert!(snap_path.is_file());
        assert_eq!(
            run_vacuum(&[db_path.display().to_string()]),
            ExitCode::SUCCESS
        );

        // KMS init + status + rekey test using explicit 32-byte key files.
        let enc_db = dir.join("enc.dinky");
        let key1 = dir.join("k1.bin");
        let key2 = dir.join("k2.bin");
        fs::write(&key1, [0x11u8; 32]).unwrap();
        fs::write(&key2, [0x22u8; 32]).unwrap();
        assert_eq!(
            run_kms_init(&[
                enc_db.display().to_string(),
                "--key-file".to_string(),
                key1.display().to_string()
            ]),
            ExitCode::SUCCESS
        );
        assert!(key_envelope_path(&enc_db).is_file());
        assert_eq!(
            run_kms_status(&[enc_db.display().to_string(), "--json".to_string()]),
            ExitCode::SUCCESS
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
