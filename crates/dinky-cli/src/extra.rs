//! Wave 3 diagnostics, sync/diff, telemetry & smoke-benchmark commands:
//! `dinky wal`, `dinky diff` (BLAKE3 ProllyTree O(diff)), `dinky top`, and `dinky bench`.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use dinkydb::{
    ChunkStore, Database, DinkyConfig, ExecResult, IsolationMode, NamedProfile, ProllyTree,
};
use dinkydb_core::wal::{recover_wal_bytes, WalOp};
use dinkydb_hw::cpu_caps;
use dinkydb_math::stats::Log2Histogram;
use dinkydb_sync::DiffOp;
use serde::Serialize;

use crate::ai;
use crate::ops::{encode_hex, read_password_file, sibling_wal_path, RemoteConnArgs};

// ============================================================================
// 1. `dinky wal` — Inspect or checkpoint sibling `.dinky.wal` files
// ============================================================================

pub fn run_wal(args: &[String]) -> ExitCode {
    let usage = "usage: dinky wal <inspect|checkpoint|dump> <path.dinky|.wal> [--table <T>] [--from-lsn <N>] [--to-lsn <N>] [--json | --ai] [--top <N>]";
    let wants_ai = args.iter().any(|a| a == "--ai");
    let mut sub: Option<String> = None;
    let mut db_path: Option<PathBuf> = None;
    let mut table_filter: Option<String> = None;
    let mut from_lsn: Option<u64> = None;
    let mut to_lsn: Option<u64> = None;
    let mut json_out = false;
    let mut ai_out = false;
    let mut top = ai::DEFAULT_TOP;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--table" | "-t" => {
                let Some(v) = args.get(i + 1) else {
                    if wants_ai {
                        ai::print_err("--table requires a table name", None);
                    } else {
                        eprintln!("error: --table requires a table name");
                    }
                    return ExitCode::FAILURE;
                };
                table_filter = Some(v.clone());
                i += 2;
            }
            "--from-lsn" => {
                let Some(v) = args.get(i + 1) else {
                    if wants_ai {
                        ai::print_err("--from-lsn requires an integer", None);
                    } else {
                        eprintln!("error: --from-lsn requires an integer");
                    }
                    return ExitCode::FAILURE;
                };
                let Ok(n) = v.parse::<u64>() else {
                    if wants_ai {
                        ai::print_err(&format!("invalid --from-lsn '{v}'"), None);
                    } else {
                        eprintln!("error: invalid --from-lsn '{v}'");
                    }
                    return ExitCode::FAILURE;
                };
                from_lsn = Some(n);
                i += 2;
            }
            "--to-lsn" => {
                let Some(v) = args.get(i + 1) else {
                    if wants_ai {
                        ai::print_err("--to-lsn requires an integer", None);
                    } else {
                        eprintln!("error: --to-lsn requires an integer");
                    }
                    return ExitCode::FAILURE;
                };
                let Ok(n) = v.parse::<u64>() else {
                    if wants_ai {
                        ai::print_err(&format!("invalid --to-lsn '{v}'"), None);
                    } else {
                        eprintln!("error: invalid --to-lsn '{v}'");
                    }
                    return ExitCode::FAILURE;
                };
                to_lsn = Some(n);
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
            s if !s.starts_with('-') && sub.is_none() => {
                sub = Some(s.to_string());
                i += 1;
            }
            s if !s.starts_with('-') && db_path.is_none() => {
                db_path = Some(PathBuf::from(s));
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

    let (Some(sub_str), Some(path)) = (sub.as_deref(), db_path) else {
        if ai_out {
            ai::print_err("missing wal subcommand or <path.dinky>", Some(usage));
        } else {
            eprintln!("{usage}");
        }
        return ExitCode::FAILURE;
    };

    match sub_str {
        "inspect" => {
            let wal_path = if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("wal"))
            {
                path
            } else {
                sibling_wal_path(&path)
            };
            if !wal_path.is_file() {
                if ai_out {
                    println!(
                        "@dinky cmd=wal sub=inspect path={} exists=false size_kib=0.0 batches=0 ops=0 max_lsn=0 torn_b=0",
                        ai::sanitize_ai_path_scalar(&wal_path.display().to_string(), ai::DEFAULT_AI_PATH_CAP)
                    );
                } else if json_out {
                    println!(
                        "{}",
                        serde_json::json!({ "wal_path": wal_path, "exists": false, "bytes": 0 })
                    );
                } else {
                    println!("wal: {} (not present)", wal_path.display());
                }
                return ExitCode::SUCCESS;
            }
            let raw = match fs::read(&wal_path) {
                Ok(b) => b,
                Err(e) => {
                    if ai_out {
                        ai::print_err(&format!("wal inspect error: {e}"), None);
                    } else {
                        eprintln!("wal inspect error: {e}");
                    }
                    return ExitCode::FAILURE;
                }
            };
            let rec = recover_wal_bytes(&raw);
            let total_ops: usize = rec.batches.iter().map(|b| b.ops.len()).sum();
            if ai_out {
                println!(
                    "@dinky cmd=wal sub=inspect path={} exists=true size_kib={} batches={} ops={} max_lsn={} max_ts={} valid_b={} torn_b={}",
                    ai::sanitize_ai_path_scalar(&wal_path.display().to_string(), ai::DEFAULT_AI_PATH_CAP),
                    ai::format_kib_1(raw.len() as u64),
                    rec.batches.len(),
                    total_ops,
                    rec.max_lsn,
                    rec.max_commit_ts,
                    rec.valid_end_offset,
                    rec.truncated_tail_bytes,
                );
            } else if json_out {
                println!(
                    "{}",
                    serde_json::json!({
                        "wal_path": wal_path,
                        "exists": true,
                        "bytes": raw.len(),
                        "batches": rec.batches.len(),
                        "total_ops": total_ops,
                        "max_lsn": rec.max_lsn,
                        "max_commit_ts": rec.max_commit_ts,
                        "valid_end_offset": rec.valid_end_offset,
                        "truncated_tail_bytes": rec.truncated_tail_bytes,
                    })
                );
            } else {
                println!("wal_path:             {}", wal_path.display());
                println!("bytes:                {}", raw.len());
                println!(
                    "batches:              {} ({total_ops} ops)",
                    rec.batches.len()
                );
                println!("max_lsn:              {}", rec.max_lsn);
                println!("max_commit_ts:        {}", rec.max_commit_ts);
                println!("valid_end_offset:     {}", rec.valid_end_offset);
                println!("truncated_tail_bytes: {}", rec.truncated_tail_bytes);
            }
            if rec.truncated_tail_bytes == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        "checkpoint" => {
            let t0 = Instant::now();
            let db = match Database::open(&path, DinkyConfig::for_profile(NamedProfile::HtapFast)) {
                Ok(d) => d,
                Err(e) => {
                    if ai_out {
                        ai::print_err(&format!("wal checkpoint error: {e}"), None);
                    } else {
                        eprintln!("wal checkpoint error: {e}");
                    }
                    return ExitCode::FAILURE;
                }
            };
            match db.checkpoint() {
                Ok(flushed) => {
                    let wal_after = fs::metadata(sibling_wal_path(&path))
                        .map(|m| m.len())
                        .unwrap_or(0);
                    let ms = t0.elapsed().as_secs_f64() * 1000.0;
                    if ai_out {
                        println!(
                            "@dinky cmd=wal sub=checkpoint ok=true file={} flushed_pages={} wal_kib={} ms={}",
                            ai::sanitize_ai_path_scalar(&path.display().to_string(), ai::DEFAULT_AI_PATH_CAP),
                            flushed,
                            ai::format_kib_1(wal_after),
                            ai::format_f64_2(ms)
                        );
                    } else if json_out {
                        println!(
                            "{}",
                            serde_json::json!({
                                "ok": true,
                                "file": path,
                                "pages_flushed": flushed,
                                "wal_bytes_after": wal_after,
                                "elapsed_ms": ms
                            })
                        );
                    } else {
                        println!(
                            "checkpoint complete: {flushed} pages flushed, wal={wal_after} B ({ms:.2} ms)"
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    if ai_out {
                        ai::print_err(&format!("wal checkpoint error: {e}"), None);
                    } else {
                        eprintln!("wal checkpoint error: {e}");
                    }
                    ExitCode::FAILURE
                }
            }
        }
        "dump" => {
            let wal_path = if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("wal"))
            {
                path
            } else {
                sibling_wal_path(&path)
            };
            if !wal_path.is_file() {
                if ai_out {
                    println!(
                        "@dinky cmd=wal sub=dump path={} exists=false batches=0 ops=0 torn_b=0",
                        ai::sanitize_ai_path_scalar(
                            &wal_path.display().to_string(),
                            ai::DEFAULT_AI_PATH_CAP
                        )
                    );
                } else if json_out {
                    println!(
                        "{}",
                        serde_json::json!({
                            "wal_path": wal_path,
                            "exists": false,
                            "batches": 0,
                            "ops": [],
                        })
                    );
                } else {
                    println!("wal: {} (not present)", wal_path.display());
                }
                return ExitCode::SUCCESS;
            }

            let raw = match fs::read(&wal_path) {
                Ok(b) => b,
                Err(e) => {
                    if ai_out {
                        ai::print_err(&format!("wal dump error: {e}"), None);
                    } else {
                        eprintln!("wal dump error: {e}");
                    }
                    return ExitCode::FAILURE;
                }
            };
            let rec = recover_wal_bytes(&raw);
            #[derive(Serialize)]
            struct WalOpRow {
                lsn: u64,
                commit_ts: u64,
                op: &'static str,
                table: String,
                key_hex: String,
                val_bytes: usize,
            }

            let mut rows = Vec::new();
            for batch in &rec.batches {
                if let Some(lo) = from_lsn {
                    if batch.lsn < lo {
                        continue;
                    }
                }
                if let Some(hi) = to_lsn {
                    if batch.lsn > hi {
                        continue;
                    }
                }
                for op in &batch.ops {
                    let (kind, tbl, key_hex, val_bytes) = match op {
                        WalOp::CreateTable { table } => {
                            ("create_table", table.as_str(), String::new(), 0usize)
                        }
                        WalOp::DropTable { table } => {
                            ("drop_table", table.as_str(), String::new(), 0usize)
                        }
                        WalOp::Put { table, key, value } => (
                            "put",
                            table.as_str(),
                            encode_hex(&key[..key.len().min(32)]),
                            value.len(),
                        ),
                        WalOp::Delete { table, key } => (
                            "delete",
                            table.as_str(),
                            encode_hex(&key[..key.len().min(32)]),
                            0usize,
                        ),
                    };
                    if let Some(ref want) = table_filter {
                        if tbl != want {
                            continue;
                        }
                    }
                    rows.push(WalOpRow {
                        lsn: batch.lsn,
                        commit_ts: batch.commit_ts,
                        op: kind,
                        table: tbl.to_string(),
                        key_hex,
                        val_bytes,
                    });
                }
            }

            if ai_out {
                let total = rows.len();
                let mut out = String::new();
                let _ = writeln!(
                    out,
                    "@dinky cmd=wal sub=dump path={} exists=true batches={} ops={} max_lsn={} torn_b={}",
                    ai::sanitize_ai_path_scalar(
                        &wal_path.display().to_string(),
                        ai::DEFAULT_AI_PATH_CAP
                    ),
                    rec.batches.len(),
                    total,
                    rec.max_lsn,
                    rec.truncated_tail_bytes,
                );
                if total > 0 {
                    let shown = ai::effective_limit(top, total);
                    let _ = writeln!(
                        out,
                        "#ops[{shown}/{total}]\tlsn\tcommit_ts\top\ttable\tkey_hex\tval_b"
                    );
                    for r in rows.iter().take(shown) {
                        let _ = writeln!(
                            out,
                            "{}\t{}\t{}\t{}\t{}\t{}",
                            r.lsn,
                            r.commit_ts,
                            r.op,
                            ai::sanitize_ai_cell(&r.table, 48),
                            ai::sanitize_ai_cell(&r.key_hex, 64),
                            r.val_bytes,
                        );
                    }
                    ai::emit_omitted(&mut out, shown, total, &format!("--top {total}"));
                }
                print!("{out}");
            } else if json_out {
                println!(
                    "{}",
                    serde_json::json!({
                        "wal_path": wal_path,
                        "exists": true,
                        "batches": rec.batches.len(),
                        "max_lsn": rec.max_lsn,
                        "truncated_tail_bytes": rec.truncated_tail_bytes,
                        "ops": rows,
                    })
                );
            } else {
                println!(
                    "wal: {} (batches={}, ops={}, max_lsn={}, torn={} B)",
                    wal_path.display(),
                    rec.batches.len(),
                    rows.len(),
                    rec.max_lsn,
                    rec.truncated_tail_bytes
                );
                println!(
                    "{:<8} {:<10} {:<13} {:<20} {:<24} {:>8}",
                    "LSN", "COMMIT_TS", "OP", "TABLE", "KEY_HEX", "VAL_B"
                );
                for r in &rows {
                    println!(
                        "{:<8} {:<10} {:<13} {:<20} {:<24} {:>8}",
                        r.lsn,
                        r.commit_ts,
                        r.op,
                        r.table,
                        if r.key_hex.is_empty() {
                            "-"
                        } else {
                            &r.key_hex
                        },
                        r.val_bytes
                    );
                }
            }
            ExitCode::SUCCESS
        }
        other => {
            if ai_out {
                ai::print_err(&format!("unknown wal subcommand '{other}'"), Some(usage));
            } else {
                eprintln!("error: unknown wal subcommand '{other}'\n{usage}");
            }
            ExitCode::FAILURE
        }
    }
}

// ============================================================================
// 2. `dinky diff` — BLAKE3 ProllyTree O(diff) comparison of two `.dinky` files
// ============================================================================

#[derive(Debug, Serialize)]
pub struct TableDiffSummary {
    pub table: String,
    pub status: String,
    pub left_root: String,
    pub right_root: String,
    pub inserts: usize,
    pub updates: usize,
    pub deletes: usize,
    pub subtrees_skipped: usize,
    pub entries_skipped: u64,
}

pub fn run_diff(args: &[String]) -> ExitCode {
    let usage =
        "usage: dinky diff <left.dinky> <right.dinky> [--table <NAME>] [--json | --ai] [--top <N>]";
    let wants_ai = args.iter().any(|a| a == "--ai");
    let mut left_arg: Option<PathBuf> = None;
    let mut right_arg: Option<PathBuf> = None;
    let mut table_filter: Option<String> = None;
    let mut json_out = false;
    let mut ai_out = false;
    let mut top = ai::DEFAULT_TOP;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-t" | "--table" => {
                let Some(v) = args.get(i + 1) else {
                    if wants_ai {
                        ai::print_err("--table requires a name", None);
                    } else {
                        eprintln!("error: --table requires a name");
                    }
                    return ExitCode::FAILURE;
                };
                table_filter = Some(v.clone());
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
            s if !s.starts_with('-') && left_arg.is_none() => {
                left_arg = Some(PathBuf::from(s));
                i += 1;
            }
            s if !s.starts_with('-') && right_arg.is_none() => {
                right_arg = Some(PathBuf::from(s));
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

    let (Some(left_p), Some(right_p)) = (left_arg, right_arg) else {
        if ai_out {
            ai::print_err("missing <left.dinky> or <right.dinky>", Some(usage));
        } else {
            eprintln!("{usage}");
        }
        return ExitCode::FAILURE;
    };

    let t0 = Instant::now();
    let summaries = match diff_databases(&left_p, &right_p, table_filter.as_deref()) {
        Ok(s) => s,
        Err(e) => {
            if ai_out {
                ai::print_err(&format!("diff error: {e}"), None);
            } else {
                eprintln!("diff error: {e}");
            }
            return ExitCode::FAILURE;
        }
    };

    let any_diff = summaries.iter().any(|s| s.status != "equal");
    let ms = t0.elapsed().as_secs_f64() * 1000.0;

    if ai_out {
        let total = summaries.len();
        let changed = summaries.iter().filter(|s| s.status != "equal").count();
        let tot_ins: usize = summaries.iter().map(|s| s.inserts).sum();
        let tot_upd: usize = summaries.iter().map(|s| s.updates).sum();
        let tot_del: usize = summaries.iter().map(|s| s.deletes).sum();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "@dinky cmd=diff identical={} tables={} changed={} ins={} upd={} del={} ms={}",
            !any_diff,
            total,
            changed,
            tot_ins,
            tot_upd,
            tot_del,
            ai::format_f64_2(ms)
        );
        if total > 0 {
            let shown = ai::effective_limit(top, total);
            let _ = writeln!(
                out,
                "#tables[{shown}/{total}]\ttable\tstatus\tins\tupd\tdel\tskipped\tleft_root\tright_root"
            );
            for s in summaries.iter().take(shown) {
                let l_short = &s.left_root[..8.min(s.left_root.len())];
                let r_short = &s.right_root[..8.min(s.right_root.len())];
                let _ = writeln!(
                    out,
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    ai::sanitize_ai_cell(&s.table, 64),
                    s.status,
                    s.inserts,
                    s.updates,
                    s.deletes,
                    s.entries_skipped,
                    l_short,
                    r_short,
                );
            }
            ai::emit_omitted(&mut out, shown, total, &format!("--top {total}"));
        }
        print!("{out}");
    } else if json_out {
        println!(
            "{}",
            serde_json::json!({
                "left": left_p,
                "right": right_p,
                "identical": !any_diff,
                "elapsed_ms": ms,
                "tables": summaries,
            })
        );
    } else {
        println!(
            "{:<24} {:<10} {:>8} {:>8} {:>8} {:>10}  MERKLE(L->R)",
            "TABLE", "STATUS", "+INS", "~UPD", "-DEL", "SKIPPED"
        );
        for s in &summaries {
            println!(
                "{:<24} {:<10} {:>8} {:>8} {:>8} {:>10}  {}..{}",
                s.table,
                s.status,
                s.inserts,
                s.updates,
                s.deletes,
                s.entries_skipped,
                &s.left_root[..8],
                &s.right_root[..8]
            );
        }
        println!(
            "diff {}: {} table(s) compared in {ms:.2} ms",
            if any_diff {
                "FOUND DIFFERENCES"
            } else {
                "IDENTICAL"
            },
            summaries.len()
        );
    }

    if any_diff {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

pub fn diff_databases(
    left_path: &Path,
    right_path: &Path,
    table_filter: Option<&str>,
) -> Result<Vec<TableDiffSummary>, String> {
    let left_db =
        Database::open_read_only(left_path, DinkyConfig::for_profile(NamedProfile::EdgeFlash))
            .map_err(|e| format!("failed opening '{}': {e}", left_path.display()))?;
    let right_db = Database::open_read_only(
        right_path,
        DinkyConfig::for_profile(NamedProfile::EdgeFlash),
    )
    .map_err(|e| format!("failed opening '{}': {e}", right_path.display()))?;

    let left_set: BTreeSet<String> = left_db.table_names().into_iter().collect();
    let right_set: BTreeSet<String> = right_db.table_names().into_iter().collect();
    let all_tables: BTreeSet<String> = left_set.union(&right_set).cloned().collect();

    let mut store = ChunkStore::new();
    let hi = vec![0xFFu8; 16_384];
    let mut left_tx = left_db.begin_with(IsolationMode::Si);
    let mut right_tx = right_db.begin_with(IsolationMode::Si);
    let mut out = Vec::new();

    for tbl in all_tables {
        if let Some(f) = table_filter {
            if tbl != f {
                continue;
            }
        }
        let left_rows = if left_set.contains(&tbl) {
            left_tx
                .scan_range(&tbl, &[], &hi)
                .map_err(|e| format!("left scan '{tbl}' failed: {e}"))?
        } else {
            Vec::new()
        };
        let right_rows = if right_set.contains(&tbl) {
            right_tx
                .scan_range(&tbl, &[], &hi)
                .map_err(|e| format!("right scan '{tbl}' failed: {e}"))?
        } else {
            Vec::new()
        };

        let left_root = ProllyTree::from_sorted_entries(&mut store, &left_rows);
        let right_root = ProllyTree::from_sorted_entries(&mut store, &right_rows);
        let diff = ProllyTree::diff(&store, &left_root, &right_root)
            .map_err(|e| format!("Prolly diff '{tbl}' failed: {e}"))?;

        let mut inserts = 0usize;
        let mut updates = 0usize;
        let mut deletes = 0usize;
        for op in &diff.ops {
            match op {
                DiffOp::Insert { .. } => inserts += 1,
                DiffOp::Update { .. } => updates += 1,
                DiffOp::Delete { .. } => deletes += 1,
            }
        }

        let status = if !left_set.contains(&tbl) {
            "added"
        } else if !right_set.contains(&tbl) {
            "removed"
        } else if diff.ops.is_empty() {
            "equal"
        } else {
            "modified"
        };

        out.push(TableDiffSummary {
            table: tbl,
            status: status.to_string(),
            left_root: encode_hex(&left_root),
            right_root: encode_hex(&right_root),
            inserts,
            updates,
            deletes,
            subtrees_skipped: diff.subtrees_skipped,
            entries_skipped: diff.entries_skipped,
        });
    }

    left_tx.rollback();
    right_tx.rollback();
    Ok(out)
}

// ============================================================================
// 3. `dinky top` — Live or `--once` server telemetry dashboard over DNKY v2
// ============================================================================

pub fn run_top(args: &[String]) -> ExitCode {
    let usage = "usage: dinky top [-h <HOST>] [-P <PORT>] [-S <SOCK>] [-p <PW> | --password-file <PATH>] [--interval-ms <N>] [--once] [--json | --ai] [--top <N>]";
    let wants_ai = args.iter().any(|a| a == "--ai");
    let mut conn = RemoteConnArgs::default();
    let mut interval_ms: u64 = 1_000;
    let mut once = false;
    let mut json_out = false;
    let mut ai_out = false;
    let mut top = ai::DEFAULT_TOP;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--host" => {
                let Some(v) = args.get(i + 1) else {
                    if wants_ai {
                        ai::print_err("--host requires a value", None);
                    } else {
                        eprintln!("error: --host requires a value");
                    }
                    return ExitCode::FAILURE;
                };
                conn.host = v.clone();
                i += 2;
            }
            "-P" | "--port" => {
                let Some(v) = args.get(i + 1) else {
                    if wants_ai {
                        ai::print_err("--port requires a port", None);
                    } else {
                        eprintln!("error: --port requires a port");
                    }
                    return ExitCode::FAILURE;
                };
                let Ok(p) = v.parse::<u16>() else {
                    if wants_ai {
                        ai::print_err(&format!("invalid port '{v}'"), None);
                    } else {
                        eprintln!("error: invalid port '{v}'");
                    }
                    return ExitCode::FAILURE;
                };
                conn.port = p;
                i += 2;
            }
            "-S" | "--socket" => {
                let Some(v) = args.get(i + 1) else {
                    if wants_ai {
                        ai::print_err("--socket requires a path", None);
                    } else {
                        eprintln!("error: --socket requires a path");
                    }
                    return ExitCode::FAILURE;
                };
                conn.socket = Some(PathBuf::from(v));
                i += 2;
            }
            "-p" | "--password" => {
                let Some(v) = args.get(i + 1) else {
                    if wants_ai {
                        ai::print_err("--password requires a value", None);
                    } else {
                        eprintln!("error: --password requires a value");
                    }
                    return ExitCode::FAILURE;
                };
                conn.password = Some(v.clone());
                i += 2;
            }
            "--password-file" => {
                let Some(v) = args.get(i + 1) else {
                    if wants_ai {
                        ai::print_err("--password-file requires a path", None);
                    } else {
                        eprintln!("error: --password-file requires a path");
                    }
                    return ExitCode::FAILURE;
                };
                match read_password_file(Path::new(v)) {
                    Ok(pw) => conn.password = Some(pw),
                    Err(e) => {
                        if wants_ai {
                            ai::print_err(&e, None);
                        } else {
                            eprintln!("error: {e}");
                        }
                        return ExitCode::FAILURE;
                    }
                }
                i += 2;
            }
            "--interval-ms" => {
                let Some(v) = args.get(i + 1) else {
                    if wants_ai {
                        ai::print_err("--interval-ms requires milliseconds", None);
                    } else {
                        eprintln!("error: --interval-ms requires milliseconds");
                    }
                    return ExitCode::FAILURE;
                };
                let Ok(ms) = v.parse::<u64>() else {
                    if wants_ai {
                        ai::print_err(&format!("invalid --interval-ms '{v}'"), None);
                    } else {
                        eprintln!("error: invalid --interval-ms '{v}'");
                    }
                    return ExitCode::FAILURE;
                };
                interval_ms = ms.max(200);
                i += 2;
            }
            "--once" => {
                once = true;
                i += 1;
            }
            "--json" => {
                json_out = true;
                once = true;
                i += 1;
            }
            "--ai" => {
                // Auto-imply --once so agents never hang on the live TUI loop.
                ai_out = true;
                once = true;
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
            "--help" => {
                println!("{usage}");
                return ExitCode::SUCCESS;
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

    let mut client = match conn.connect() {
        Ok(c) => c,
        Err(e) => {
            if ai_out {
                ai::print_err(&format!("top error: {e}"), None);
            } else {
                eprintln!("top error: {e}");
            }
            return ExitCode::FAILURE;
        }
    };

    let mut prev_queries: Option<(u64, Instant)> = None;
    loop {
        let now = Instant::now();
        let status = match client.server_status() {
            Ok(s) => s,
            Err(e) => {
                if ai_out {
                    ai::print_err(&format!("top status error: {e}"), None);
                } else {
                    eprintln!("top status error: {e}");
                }
                return ExitCode::FAILURE;
            }
        };
        let dbs = match client.list_databases() {
            Ok(d) => d,
            Err(e) => {
                if ai_out {
                    ai::print_err(&format!("top databases error: {e}"), None);
                } else {
                    eprintln!("top databases error: {e}");
                }
                return ExitCode::FAILURE;
            }
        };

        let qps = prev_queries
            .map(|(q, t)| {
                let dt = now.duration_since(t).as_secs_f64();
                if dt > 0.0 {
                    status.total_queries.saturating_sub(q) as f64 / dt
                } else {
                    0.0
                }
            })
            .unwrap_or(0.0);
        prev_queries = Some((status.total_queries, now));

        if ai_out {
            let total = dbs.len();
            let mut out = String::new();
            let _ = writeln!(
                out,
                "@dinky cmd=top ver={} up_s={} conns={}/{} queries={} pool_mib={} pages={}/{} swizzled={}/{} checkpoints={} open_dbs={} dbs={} sample=none",
                ai::sanitize_ai_scalar(&status.version, 32),
                status.uptime_secs,
                status.active_connections,
                status.max_connections,
                status.total_queries,
                status.buffer_pool_mib,
                status.cached_pages,
                status.capacity_pages,
                status.swizzled_nodes,
                status.max_swizzled_nodes,
                status.checkpoints_run,
                status.open_databases,
                total,
            );
            if total > 0 {
                let shown = ai::effective_limit(top, total);
                let _ = writeln!(
                    out,
                    "#databases[{shown}/{total}]\tname\topen\ttables\tfile_kib\twal_kib\tepoch"
                );
                for d in dbs.iter().take(shown) {
                    let _ = writeln!(
                        out,
                        "{}\t{}\t{}\t{}\t{}\t{}",
                        ai::sanitize_ai_cell(&d.name, 64),
                        d.is_open,
                        d.table_count,
                        ai::format_kib_1(d.file_bytes),
                        ai::format_kib_1(d.wal_bytes),
                        d.epoch,
                    );
                }
                ai::emit_omitted(&mut out, shown, total, &format!("--top {total}"));
            }
            print!("{out}");
            return ExitCode::SUCCESS;
        }

        if json_out {
            let db_json: Vec<_> = dbs
                .iter()
                .map(|d| {
                    serde_json::json!({
                        "name": d.name,
                        "open": d.is_open,
                        "tables": d.table_count,
                        "file_bytes": d.file_bytes,
                        "wal_bytes": d.wal_bytes,
                        "epoch": d.epoch,
                    })
                })
                .collect();
            println!(
                "{}",
                serde_json::json!({
                    "version": status.version,
                    "uptime_secs": status.uptime_secs,
                    "active_connections": status.active_connections,
                    "max_connections": status.max_connections,
                    "total_queries": status.total_queries,
                    "qps": qps,
                    "buffer_pool_mib": status.buffer_pool_mib,
                    "cached_pages": status.cached_pages,
                    "capacity_pages": status.capacity_pages,
                    "swizzled_nodes": status.swizzled_nodes,
                    "max_swizzled_nodes": status.max_swizzled_nodes,
                    "open_databases": status.open_databases,
                    "databases": db_json,
                })
            );
            return ExitCode::SUCCESS;
        }

        if !once {
            print!("\x1b[2J\x1b[H");
        }
        println!(
            "dinky top · v{} · uptime {}s · conns {}/{} · queries {} ({qps:.1} q/s)",
            status.version,
            status.uptime_secs,
            status.active_connections,
            status.max_connections,
            status.total_queries
        );
        println!(
            "pool: {} MiB ({}/{} pages) · swizzled: {}/{} · checkpoints: {} · open dbs: {}\n",
            status.buffer_pool_mib,
            status.cached_pages,
            status.capacity_pages,
            status.swizzled_nodes,
            status.max_swizzled_nodes,
            status.checkpoints_run,
            status.open_databases
        );
        println!(
            "{:<24} {:<6} {:>7} {:>12} {:>10} {:>8}",
            "DATABASE", "OPEN", "TABLES", "FILE_BYTES", "WAL_BYTES", "EPOCH"
        );
        for d in &dbs {
            println!(
                "{:<24} {:<6} {:>7} {:>12} {:>10} {:>8}",
                d.name, d.is_open, d.table_count, d.file_bytes, d.wal_bytes, d.epoch
            );
        }
        let _ = io::stdout().flush();

        if once {
            return ExitCode::SUCCESS;
        }
        std::thread::sleep(Duration::from_millis(interval_ms));
    }
}

// ============================================================================
// 4. `dinky bench` — Quick hardware-aware OLTP + scan smoke benchmark
// ============================================================================

pub fn run_bench(args: &[String]) -> ExitCode {
    let usage =
        "usage: dinky bench [--rows <N>] [--reads <N>] [--path <file.dinky>] [--json | --ai]";
    let wants_ai = args.iter().any(|a| a == "--ai");
    let mut rows: usize = 2_000;
    let mut reads: usize = 500;
    let mut custom_path: Option<PathBuf> = None;
    let mut json_out = false;
    let mut ai_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--rows" => {
                let Some(v) = args.get(i + 1) else {
                    if wants_ai {
                        ai::print_err("--rows requires an integer", None);
                    } else {
                        eprintln!("error: --rows requires an integer");
                    }
                    return ExitCode::FAILURE;
                };
                let Ok(n) = v.parse::<usize>() else {
                    if wants_ai {
                        ai::print_err(&format!("invalid --rows '{v}'"), None);
                    } else {
                        eprintln!("error: invalid --rows '{v}'");
                    }
                    return ExitCode::FAILURE;
                };
                rows = n.max(10);
                i += 2;
            }
            "--reads" => {
                let Some(v) = args.get(i + 1) else {
                    if wants_ai {
                        ai::print_err("--reads requires an integer", None);
                    } else {
                        eprintln!("error: --reads requires an integer");
                    }
                    return ExitCode::FAILURE;
                };
                let Ok(n) = v.parse::<usize>() else {
                    if wants_ai {
                        ai::print_err(&format!("invalid --reads '{v}'"), None);
                    } else {
                        eprintln!("error: invalid --reads '{v}'");
                    }
                    return ExitCode::FAILURE;
                };
                reads = n.max(10);
                i += 2;
            }
            "--path" => {
                let Some(v) = args.get(i + 1) else {
                    if wants_ai {
                        ai::print_err("--path requires a file path", None);
                    } else {
                        eprintln!("error: --path requires a file path");
                    }
                    return ExitCode::FAILURE;
                };
                custom_path = Some(PathBuf::from(v));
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

    let temp_dir = custom_path
        .is_none()
        .then(|| std::env::temp_dir().join(format!("dinky-bench-{}", std::process::id())));
    let db_path = if let Some(ref p) = custom_path {
        p.clone()
    } else {
        let d = temp_dir.as_ref().unwrap();
        let _ = fs::remove_dir_all(d);
        if let Err(e) = fs::create_dir_all(d) {
            if ai_out {
                ai::print_err(&format!("bench error creating temp dir: {e}"), None);
            } else {
                eprintln!("bench error creating temp dir: {e}");
            }
            return ExitCode::FAILURE;
        }
        d.join("bench.dinky")
    };

    let caps = cpu_caps();
    let db = match Database::open(&db_path, DinkyConfig::for_profile(NamedProfile::HtapFast)) {
        Ok(d) => d,
        Err(e) => {
            if ai_out {
                ai::print_err(&format!("bench open error: {e}"), None);
            } else {
                eprintln!("bench open error: {e}");
            }
            return ExitCode::FAILURE;
        }
    };
    let qe = db.query_engine();
    if let Err(e) = qe.execute_sql(
        "CREATE TABLE bench_kv (id INT PRIMARY KEY, grp INT, score DOUBLE, body TEXT);",
    ) {
        if ai_out {
            ai::print_err(&format!("bench DDL error: {e}"), None);
        } else {
            eprintln!("bench DDL error: {e}");
        }
        return ExitCode::FAILURE;
    }

    // 1. Batched insert throughput (100 rows per INSERT inside a single transaction).
    let t_ins = Instant::now();
    let _ = qe.execute_sql("BEGIN;");
    let mut id = 0usize;
    while id < rows {
        let end = (id + 100).min(rows);
        let mut sql = String::with_capacity((end - id) * 48);
        sql.push_str("INSERT INTO bench_kv VALUES ");
        for idx in id..end {
            if idx > id {
                sql.push_str(", ");
            }
            let grp = idx % 32;
            let score = (idx as f64) * 0.25;
            sql.push_str(&format!("({idx}, {grp}, {score:.2}, 'row-payload-{idx}')"));
        }
        sql.push(';');
        if let Err(e) = qe.execute_sql(&sql) {
            if ai_out {
                ai::print_err(&format!("bench insert error: {e}"), None);
            } else {
                eprintln!("bench insert error: {e}");
            }
            return ExitCode::FAILURE;
        }
        id = end;
    }
    let _ = qe.execute_sql("COMMIT;");
    let insert_secs = t_ins.elapsed().as_secs_f64();
    let insert_rps = rows as f64 / insert_secs.max(1e-9);

    // 2. Point-lookup latency distribution (`Log2Histogram` in microseconds).
    let mut read_hist = Log2Histogram::new();
    let t_reads = Instant::now();
    for i in 0..reads {
        let key = (i * 2654435761usize) % rows;
        let q0 = Instant::now();
        let sql = format!("SELECT id, score, body FROM bench_kv WHERE id = {key};");
        if let Err(e) = qe.execute_sql(&sql) {
            if ai_out {
                ai::print_err(&format!("bench read error: {e}"), None);
            } else {
                eprintln!("bench read error: {e}");
            }
            return ExitCode::FAILURE;
        }
        read_hist.record(q0.elapsed().as_micros().max(1) as u64);
    }
    let read_secs = t_reads.elapsed().as_secs_f64();
    let read_qps = reads as f64 / read_secs.max(1e-9);

    // 3. Analytical GROUP BY aggregate scan.
    let t_agg = Instant::now();
    let agg_rows = match qe
        .execute_sql("SELECT grp, COUNT(*), SUM(score) FROM bench_kv GROUP BY grp ORDER BY grp;")
    {
        Ok(ExecResult::Rows { rows: r, .. }) => r.len(),
        Ok(_) => 0,
        Err(e) => {
            if ai_out {
                ai::print_err(&format!("bench aggregate error: {e}"), None);
            } else {
                eprintln!("bench aggregate error: {e}");
            }
            return ExitCode::FAILURE;
        }
    };
    let agg_ms = t_agg.elapsed().as_secs_f64() * 1000.0;

    let p50_us = read_hist.percentile_upper(0.50);
    let p95_us = read_hist.percentile_upper(0.95);
    let p99_us = read_hist.percentile_upper(0.99);

    drop(qe);
    drop(db);
    if let Some(d) = temp_dir {
        let _ = fs::remove_dir_all(d);
    }

    if ai_out {
        println!(
            "@dinky cmd=bench ver={} simd={} rows={} reads={} agg_groups={}",
            env!("CARGO_PKG_VERSION"),
            ai::sanitize_ai_scalar(&caps.to_string(), 32),
            rows,
            reads,
            agg_rows,
        );
        println!("#bench[3/3]\top\tcount\tms\trate_per_s\tp50_us\tp95_us\tp99_us");
        println!(
            "insert\t{}\t{}\t{:.0}\t-\t-\t-",
            rows,
            ai::format_f64_2(insert_secs * 1000.0),
            insert_rps
        );
        println!(
            "point_read\t{}\t{}\t{:.0}\t{}\t{}\t{}",
            reads,
            ai::format_f64_2(read_secs * 1000.0),
            read_qps,
            p50_us,
            p95_us,
            p99_us
        );
        println!(
            "group_agg\t{}\t{}\t-\t-\t-\t-",
            agg_rows,
            ai::format_f64_2(agg_ms)
        );
    } else if json_out {
        println!(
            "{}",
            serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "simd": format!("{caps}"),
                "rows_inserted": rows,
                "insert_ms": insert_secs * 1000.0,
                "insert_rows_per_sec": insert_rps,
                "point_reads": reads,
                "read_qps": read_qps,
                "read_p50_us": p50_us,
                "read_p95_us": p95_us,
                "read_p99_us": p99_us,
                "agg_groups": agg_rows,
                "agg_ms": agg_ms,
            })
        );
    } else {
        println!("dinky bench v{} · SIMD: {caps}", env!("CARGO_PKG_VERSION"));
        println!(
            "  insert:     {rows} rows in {:.2} ms ({insert_rps:.0} rows/s)",
            insert_secs * 1000.0
        );
        println!(
            "  point read: {reads} lookups in {:.2} ms ({read_qps:.0} q/s · p50={p50_us} us, p95={p95_us} us, p99={p99_us} us)",
            read_secs * 1000.0
        );
        println!("  group agg:  {agg_rows} groups in {agg_ms:.2} ms");
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prolly_diff_and_wal_and_bench_work() {
        let dir = std::env::temp_dir().join(format!("dinky-extra-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let left = dir.join("left.dinky");
        let right = dir.join("right.dinky");

        {
            let db =
                Database::open(&left, DinkyConfig::for_profile(NamedProfile::HtapFast)).unwrap();
            let qe = db.query_engine();
            qe.execute_sql("CREATE TABLE items (id INT PRIMARY KEY, name TEXT);")
                .unwrap();
            qe.execute_sql("INSERT INTO items VALUES (1, 'a'), (2, 'b');")
                .unwrap();
            db.checkpoint().unwrap();
        }
        {
            let db =
                Database::open(&right, DinkyConfig::for_profile(NamedProfile::HtapFast)).unwrap();
            let qe = db.query_engine();
            qe.execute_sql("CREATE TABLE items (id INT PRIMARY KEY, name TEXT);")
                .unwrap();
            qe.execute_sql("INSERT INTO items VALUES (1, 'a'), (2, 'b-mod'), (3, 'c');")
                .unwrap();
            db.checkpoint().unwrap();
        }

        let diffs = diff_databases(&left, &right, Some("items")).unwrap();
        assert_eq!(diffs.len(), 1);
        assert_eq!(diffs[0].status, "modified");
        assert_eq!(diffs[0].inserts, 1);
        assert_eq!(diffs[0].updates, 1);
        assert_eq!(diffs[0].deletes, 0);

        assert_eq!(
            run_wal(&["inspect".to_string(), left.display().to_string()]),
            ExitCode::SUCCESS
        );
        assert_eq!(
            run_bench(&[
                "--rows".to_string(),
                "100".to_string(),
                "--reads".to_string(),
                "50".to_string(),
                "--json".to_string()
            ]),
            ExitCode::SUCCESS
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
