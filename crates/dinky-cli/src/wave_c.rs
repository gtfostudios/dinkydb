#![forbid(unsafe_code)]
//! Wave C core DinkyDB-native CLI commands:
//! - `dinky patch <create|inspect|apply>` — authenticated `DKPATCH1` Prolly delta patches
//! - `dinky sync` (`dinkysync`) — O(diff) BLAKE3 Prolly table/database delta synchronization
//! - `dinky pax <compact|inspect>` (`dinkypax`) — cold PAX columnar compaction & codec/index inspection
//! - `dinky branch <list|commit|create|log|diff|checkout|merge>` — persistent Prolly Git-like branching

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use dinkydb::{
    decode_row, Database, DinkyConfig, IsolationMode, NamedProfile, PaxColumnSchema, PaxColumnType,
    PaxTableSegment, Value,
};
use dinkydb_pax::{compact_table_to_pax, BytesColumn, ColumnBlock};
use dinkydb_sql::DataType;
use dinkydb_sync::{
    decode_patch, encode_patch, restore_engine_table, snapshot_engine_table, BranchStore,
    ChunkStore, DiffOp, KvEntry, ProllyTree, SyncError, EMPTY_ROOT,
};

use crate::ai;

/// Internal `StorageEngine` table persisting serialized cold PAX segments (`seg:<table_lower>`).
pub(crate) const PAX_META_TABLE: &str = "_dinky_pax";
const CATALOG_TABLE: &str = "_dinky_catalog";

fn hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn short_hex(bytes: &[u8; 32]) -> String {
    hex_32(bytes)[..12].to_string()
}

fn format_key_preview(key: &[u8]) -> String {
    if key.is_empty() {
        return "<empty>".to_string();
    }
    if let Ok(s) = std::str::from_utf8(key) {
        if s.chars()
            .all(|c| !c.is_control() || matches!(c, '\t' | ' '))
        {
            return s.to_string();
        }
    }
    if key.len() == 8 {
        if let Some(i) = dinkydb::decode_i64_key(key) {
            return format!("i64:{i}");
        }
    }
    let mut out = String::with_capacity(2 + key.len().min(16) * 2 + 3);
    out.push_str("0x");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in key.iter().take(16) {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    if key.len() > 16 {
        out.push_str("...");
    }
    out
}

fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory '{}': {e}", parent.display()))?;
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_extension(format!("tmp.{}.{nanos}", std::process::id()));
    fs::write(&tmp, bytes).map_err(|e| format!("failed to write '{}': {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!(
            "failed to move '{}' to '{}': {e}",
            tmp.display(),
            path.display()
        )
    })
}

fn open_ro(path: &Path) -> Result<Database, String> {
    if !path.exists() {
        return Err(format!("database file '{}' not found", path.display()));
    }
    Database::open_read_only(path, DinkyConfig::for_profile(NamedProfile::EdgeFlash))
        .map_err(|e| format!("failed to open '{}' read-only: {e}", path.display()))
}

fn open_rw(path: &Path) -> Result<Database, String> {
    Database::open(path, DinkyConfig::for_profile(NamedProfile::EdgeFlash))
        .map_err(|e| format!("failed to open '{}': {e}", path.display()))
}

fn user_tables(db: &Database) -> Vec<String> {
    let mut tables: Vec<String> = db
        .table_names()
        .into_iter()
        .filter(|t| !t.starts_with("_dinky_"))
        .collect();
    tables.sort();
    tables
}

fn count_diff_ops(ops: &[DiffOp]) -> (usize, usize, usize) {
    let mut ins = 0usize;
    let mut upd = 0usize;
    let mut del = 0usize;
    for op in ops {
        match op {
            DiffOp::Insert { .. } => ins += 1,
            DiffOp::Update { .. } => upd += 1,
            DiffOp::Delete { .. } => del += 1,
        }
    }
    (ins, upd, del)
}

// ============================================================================
// 1. `dinky patch <create|inspect|apply>`
// ============================================================================

pub fn run_patch(args: &[String]) -> ExitCode {
    match args.first().map(String::as_str) {
        Some("create") => run_patch_create(&args[1..]),
        Some("inspect") => run_patch_inspect(&args[1..]),
        Some("apply") => run_patch_apply(&args[1..]),
        _ => {
            ai::print_err(
                "usage: dinky patch <create|inspect|apply> ...",
                Some("try: dinky patch create <base.dinky> <target.dinky> --table <T> -o <out.dkpatch>"),
            );
            ExitCode::FAILURE
        }
    }
}

fn run_patch_create(args: &[String]) -> ExitCode {
    let started = Instant::now();
    let mut pos: Vec<String> = Vec::new();
    let mut table: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut json_out = false;
    let mut ai_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--table" | "-t" => {
                i += 1;
                table = args.get(i).cloned();
            }
            "-o" | "--out" => {
                i += 1;
                out_path = args.get(i).map(PathBuf::from);
            }
            "--json" => json_out = true,
            "--ai" => ai_out = true,
            other if !other.starts_with('-') => pos.push(other.to_string()),
            other => {
                ai::print_err(&format!("unknown flag '{other}'"), None);
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }
    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }
    if pos.len() < 2 {
        ai::print_err(
            "usage: dinky patch create <base.dinky> <target.dinky> --table <T> -o <out.dkpatch> [--json | --ai]",
            None,
        );
        return ExitCode::FAILURE;
    }
    let Some(table) = table else {
        ai::print_err("missing required --table <T>", None);
        return ExitCode::FAILURE;
    };
    let Some(out_path) = out_path else {
        ai::print_err("missing required -o <out.dkpatch>", None);
        return ExitCode::FAILURE;
    };

    // 1. Open base and target read-only and snapshot the requested table.
    let base_db = match open_ro(Path::new(&pos[0])) {
        Ok(d) => d,
        Err(e) => {
            ai::print_err(&e, None);
            return ExitCode::FAILURE;
        }
    };
    let target_db = match open_ro(Path::new(&pos[1])) {
        Ok(d) => d,
        Err(e) => {
            ai::print_err(&e, None);
            return ExitCode::FAILURE;
        }
    };

    let base_rows = if base_db.table_names().iter().any(|t| t == &table) {
        match snapshot_engine_table(base_db.engine(), &table) {
            Ok(r) => r,
            Err(e) => {
                ai::print_err(
                    &format!("failed to snapshot base table '{table}': {e}"),
                    None,
                );
                return ExitCode::FAILURE;
            }
        }
    } else {
        Vec::new()
    };
    let target_rows = if target_db.table_names().iter().any(|t| t == &table) {
        match snapshot_engine_table(target_db.engine(), &table) {
            Ok(r) => r,
            Err(e) => {
                ai::print_err(
                    &format!("failed to snapshot target table '{table}': {e}"),
                    None,
                );
                return ExitCode::FAILURE;
            }
        }
    } else {
        Vec::new()
    };

    // 2. Build canonical Prolly trees in a shared ChunkStore and compute O(diff) delta.
    let mut chunks = ChunkStore::new();
    let base_root = ProllyTree::from_sorted_entries(&mut chunks, &base_rows);
    let target_root = ProllyTree::from_sorted_entries(&mut chunks, &target_rows);
    let diff = match ProllyTree::diff(&chunks, &base_root, &target_root) {
        Ok(d) => d,
        Err(e) => {
            ai::print_err(&format!("prolly diff failed: {e}"), None);
            return ExitCode::FAILURE;
        }
    };

    let patch_bytes = encode_patch(&base_root, &target_root, &diff.ops);
    if let Err(e) = write_atomic_bytes(&out_path, &patch_bytes) {
        ai::print_err(&e, None);
        return ExitCode::FAILURE;
    }

    let (inserts, updates, deletes) = count_diff_ops(&diff.ops);
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let base_hex = hex_32(&base_root);
    let target_hex = hex_32(&target_root);

    if json_out {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "table": table,
                "output": out_path.display().to_string(),
                "patch_bytes": patch_bytes.len(),
                "base_root": base_hex,
                "target_root": target_hex,
                "ops": diff.ops.len(),
                "inserts": inserts,
                "updates": updates,
                "deletes": deletes,
                "subtrees_skipped": diff.subtrees_skipped,
                "entries_skipped": diff.entries_skipped,
                "skip_ratio": diff.skip_ratio(),
                "elapsed_ms": elapsed_ms,
            })
        );
    } else if ai_out {
        println!(
            "@dinky cmd=patch action=create table={} out={} bytes={} ops={} ins={} upd={} del={} skipped_subtrees={} skip_ratio={} base={} target={} ms={}",
            ai::sanitize_ai_scalar(&table, 64),
            ai::sanitize_ai_path_scalar(&out_path.display().to_string(), ai::DEFAULT_AI_PATH_CAP),
            patch_bytes.len(),
            diff.ops.len(),
            inserts,
            updates,
            deletes,
            diff.subtrees_skipped,
            ai::format_f64_2(diff.skip_ratio()),
            short_hex(&base_root),
            short_hex(&target_root),
            ai::format_f64_2(elapsed_ms),
        );
    } else {
        println!(
            "Created DKPATCH1 '{}' for table '{}' ({} bytes, {} ops: +{} ~{} -{}, skipped {} subtrees [{:.1}%], {:.2} ms)",
            out_path.display(),
            table,
            patch_bytes.len(),
            diff.ops.len(),
            inserts,
            updates,
            deletes,
            diff.subtrees_skipped,
            diff.skip_ratio() * 100.0,
            elapsed_ms,
        );
        println!("  base_root:   {base_hex}");
        println!("  target_root: {target_hex}");
    }
    ExitCode::SUCCESS
}

fn run_patch_inspect(args: &[String]) -> ExitCode {
    let started = Instant::now();
    let mut path: Option<PathBuf> = None;
    let mut json_out = false;
    let mut ai_out = false;
    let mut top = ai::DEFAULT_TOP;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_out = true,
            "--ai" => ai_out = true,
            "--top" => {
                i += 1;
                match ai::parse_top_arg(args.get(i)) {
                    Ok(n) => top = n,
                    Err(e) => {
                        ai::print_err(&e, None);
                        return ExitCode::FAILURE;
                    }
                }
            }
            other if !other.starts_with('-') && path.is_none() => path = Some(PathBuf::from(other)),
            other => {
                ai::print_err(&format!("unknown argument '{other}'"), None);
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }
    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }
    let Some(path) = path else {
        ai::print_err(
            "usage: dinky patch inspect <file.dkpatch> [--json | --ai] [--top <N>]",
            None,
        );
        return ExitCode::FAILURE;
    };

    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            ai::print_err(&format!("failed to read '{}': {e}", path.display()), None);
            return ExitCode::FAILURE;
        }
    };
    let patch = match decode_patch(&bytes) {
        Ok(p) => p,
        Err(e) => {
            ai::print_err(&format!("invalid DKPATCH1 '{}': {e}", path.display()), None);
            return ExitCode::FAILURE;
        }
    };

    let (inserts, updates, deletes) = count_diff_ops(&patch.ops);
    let total = patch.ops.len();
    let shown = ai::effective_limit(top, total);
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;

    if json_out {
        let sample: Vec<serde_json::Value> = patch
            .ops
            .iter()
            .take(shown)
            .map(|op| match op {
                DiffOp::Insert { key, value } => serde_json::json!({
                    "op": "insert",
                    "key": format_key_preview(key),
                    "key_bytes": key.len(),
                    "value_bytes": value.len(),
                }),
                DiffOp::Update { key, value } => serde_json::json!({
                    "op": "update",
                    "key": format_key_preview(key),
                    "key_bytes": key.len(),
                    "value_bytes": value.len(),
                }),
                DiffOp::Delete { key } => serde_json::json!({
                    "op": "delete",
                    "key": format_key_preview(key),
                    "key_bytes": key.len(),
                    "value_bytes": 0,
                }),
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "file": path.display().to_string(),
                "blake3_verified": true,
                "patch_bytes": bytes.len(),
                "base_root": hex_32(&patch.base_root),
                "target_root": hex_32(&patch.target_root),
                "ops": total,
                "inserts": inserts,
                "updates": updates,
                "deletes": deletes,
                "sample_ops": sample,
                "elapsed_ms": elapsed_ms,
            })
        );
    } else if ai_out {
        println!(
            "@dinky cmd=patch action=inspect verified=true bytes={} ops={} ins={} upd={} del={} base={} target={} ms={}",
            bytes.len(),
            total,
            inserts,
            updates,
            deletes,
            short_hex(&patch.base_root),
            short_hex(&patch.target_root),
            ai::format_f64_2(elapsed_ms),
        );
        if total > 0 {
            println!("#ops[{shown}/{total}]\top\tkey\tkey_bytes\tval_bytes");
            for op in patch.ops.iter().take(shown) {
                let (kind, k, vlen) = match op {
                    DiffOp::Insert { key, value } => ("insert", key.as_slice(), value.len()),
                    DiffOp::Update { key, value } => ("update", key.as_slice(), value.len()),
                    DiffOp::Delete { key } => ("delete", key.as_slice(), 0),
                };
                println!(
                    "{kind}\t{}\t{}\t{vlen}",
                    ai::sanitize_ai_cell(&format_key_preview(k), 64),
                    k.len()
                );
            }
            let mut tail = String::new();
            ai::emit_omitted(&mut tail, shown, total, &format!("--top {total}"));
            print!("{tail}");
        }
    } else {
        println!("DKPATCH1 '{}' (BLAKE3 verified)", path.display());
        println!("  size:        {} bytes", bytes.len());
        println!("  base_root:   {}", hex_32(&patch.base_root));
        println!("  target_root: {}", hex_32(&patch.target_root));
        println!(
            "  ops:         {total} (+{inserts} inserts, ~{updates} updates, -{deletes} deletes)"
        );
        if shown > 0 {
            println!("  sample ({shown}/{total}):");
            for op in patch.ops.iter().take(shown) {
                match op {
                    DiffOp::Insert { key, value } => {
                        println!("    + {} ({} B)", format_key_preview(key), value.len())
                    }
                    DiffOp::Update { key, value } => {
                        println!("    ~ {} ({} B)", format_key_preview(key), value.len())
                    }
                    DiffOp::Delete { key } => {
                        println!("    - {}", format_key_preview(key))
                    }
                }
            }
        }
    }
    ExitCode::SUCCESS
}

fn run_patch_apply(args: &[String]) -> ExitCode {
    let started = Instant::now();
    let mut pos: Vec<String> = Vec::new();
    let mut table: Option<String> = None;
    let mut force = false;
    let mut dry_run = false;
    let mut json_out = false;
    let mut ai_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--table" | "-t" => {
                i += 1;
                table = args.get(i).cloned();
            }
            "--force" => force = true,
            "--dry-run" => dry_run = true,
            "--json" => json_out = true,
            "--ai" => ai_out = true,
            other if !other.starts_with('-') => pos.push(other.to_string()),
            other => {
                ai::print_err(&format!("unknown flag '{other}'"), None);
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }
    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }
    if pos.len() < 2 {
        ai::print_err(
            "usage: dinky patch apply <dst.dinky> --table <T> <file.dkpatch> [--force] [--dry-run] [--json | --ai]",
            None,
        );
        return ExitCode::FAILURE;
    }
    let Some(table) = table else {
        ai::print_err("missing required --table <T>", None);
        return ExitCode::FAILURE;
    };

    let patch_bytes = match fs::read(&pos[1]) {
        Ok(b) => b,
        Err(e) => {
            ai::print_err(&format!("failed to read patch '{}': {e}", pos[1]), None);
            return ExitCode::FAILURE;
        }
    };
    let patch = match decode_patch(&patch_bytes) {
        Ok(p) => p,
        Err(e) => {
            ai::print_err(&format!("invalid DKPATCH1 '{}': {e}", pos[1]), None);
            return ExitCode::FAILURE;
        }
    };

    let db = match if dry_run {
        open_ro(Path::new(&pos[0]))
    } else {
        open_rw(Path::new(&pos[0]))
    } {
        Ok(d) => d,
        Err(e) => {
            ai::print_err(&e, None);
            return ExitCode::FAILURE;
        }
    };

    let current_rows = if db.table_names().iter().any(|t| t == &table) {
        match snapshot_engine_table(db.engine(), &table) {
            Ok(r) => r,
            Err(e) => {
                ai::print_err(&format!("failed to snapshot table '{table}': {e}"), None);
                return ExitCode::FAILURE;
            }
        }
    } else {
        Vec::new()
    };

    let mut chunks = ChunkStore::new();
    let current_root = ProllyTree::from_sorted_entries(&mut chunks, &current_rows);

    let new_root = if force {
        match ProllyTree::apply_diff(&mut chunks, &current_root, &patch.ops) {
            Ok(r) => r,
            Err(e) => {
                ai::print_err(&format!("failed to apply patch ops: {e}"), None);
                return ExitCode::FAILURE;
            }
        }
    } else {
        match ProllyTree::apply_patch(&mut chunks, &current_root, &patch_bytes) {
            Ok(r) => r,
            Err(SyncError::PatchBaseMismatch) => {
                ai::print_err(
                    &format!(
                        "base root mismatch (db={} vs patch={})",
                        short_hex(&current_root),
                        short_hex(&patch.base_root)
                    ),
                    Some("ensure target matches patch base or pass --force"),
                );
                return ExitCode::FAILURE;
            }
            Err(e) => {
                ai::print_err(&format!("patch verification failed: {e}"), None);
                return ExitCode::FAILURE;
            }
        }
    };

    let new_rows = match ProllyTree::scan_all(&chunks, &new_root) {
        Ok(r) => r,
        Err(e) => {
            ai::print_err(&format!("failed to materialize patched tree: {e}"), None);
            return ExitCode::FAILURE;
        }
    };

    let written_ops = if dry_run {
        patch.ops.len()
    } else {
        match restore_engine_table(db.engine(), &table, &new_rows) {
            Ok(n) => {
                if let Err(e) = db.checkpoint() {
                    ai::print_err(&format!("checkpoint after patch failed: {e}"), None);
                    return ExitCode::FAILURE;
                }
                n
            }
            Err(e) => {
                ai::print_err(&format!("failed to write patched rows: {e}"), None);
                return ExitCode::FAILURE;
            }
        }
    };

    let (inserts, updates, deletes) = count_diff_ops(&patch.ops);
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    if json_out {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "table": table,
                "dry_run": dry_run,
                "forced": force,
                "previous_root": hex_32(&current_root),
                "new_root": hex_32(&new_root),
                "ops": patch.ops.len(),
                "inserts": inserts,
                "updates": updates,
                "deletes": deletes,
                "rows_written": written_ops,
                "resulting_rows": new_rows.len(),
                "elapsed_ms": elapsed_ms,
            })
        );
    } else if ai_out {
        println!(
            "@dinky cmd=patch action=apply table={} dry_run={} ops={} ins={} upd={} del={} rows={} prev={} root={} ms={}",
            ai::sanitize_ai_scalar(&table, 64),
            dry_run,
            patch.ops.len(),
            inserts,
            updates,
            deletes,
            new_rows.len(),
            short_hex(&current_root),
            short_hex(&new_root),
            ai::format_f64_2(elapsed_ms),
        );
    } else {
        println!(
            "{} DKPATCH1 to '{}' table '{}' ({} ops: +{} ~{} -{}, {} rows total, root={}, {:.2} ms)",
            if dry_run { "Dry-run verified" } else { "Applied" },
            pos[0],
            table,
            patch.ops.len(),
            inserts,
            updates,
            deletes,
            new_rows.len(),
            short_hex(&new_root),
            elapsed_ms,
        );
    }
    ExitCode::SUCCESS
}

// ============================================================================
// 2. `dinky sync` (`dinkysync`) — O(diff) BLAKE3 Prolly delta sync
// ============================================================================

struct SyncTableReport {
    table: String,
    src_root: [u8; 32],
    dst_root: [u8; 32],
    inserts: usize,
    updates: usize,
    deletes: usize,
    subtrees_skipped: usize,
    skip_ratio: f64,
    patch_bytes: usize,
    status: &'static str,
}

pub fn run_sync(args: &[String]) -> ExitCode {
    let started = Instant::now();
    let mut pos: Vec<String> = Vec::new();
    let mut only_table: Option<String> = None;
    let mut include_catalog = true;
    let mut dry_run = false;
    let mut json_out = false;
    let mut ai_out = false;
    let mut top = ai::DEFAULT_TOP;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--table" | "-t" => {
                i += 1;
                only_table = args.get(i).cloned();
                include_catalog = false;
            }
            "--include-catalog" => include_catalog = true,
            "--no-catalog" => include_catalog = false,
            "--dry-run" => dry_run = true,
            "--json" => json_out = true,
            "--ai" => ai_out = true,
            "--top" => {
                i += 1;
                match ai::parse_top_arg(args.get(i)) {
                    Ok(n) => top = n,
                    Err(e) => {
                        ai::print_err(&e, None);
                        return ExitCode::FAILURE;
                    }
                }
            }
            other if !other.starts_with('-') => pos.push(other.to_string()),
            other => {
                ai::print_err(&format!("unknown flag '{other}'"), None);
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }
    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }
    if pos.len() < 2 {
        ai::print_err(
            "usage: dinky sync <src.dinky> <dst.dinky> [--table <T>] [--no-catalog] [--dry-run] [--json | --ai] [--top <N>]",
            None,
        );
        return ExitCode::FAILURE;
    }

    let src_db = match open_ro(Path::new(&pos[0])) {
        Ok(d) => d,
        Err(e) => {
            ai::print_err(&e, None);
            return ExitCode::FAILURE;
        }
    };
    let dst_path = Path::new(&pos[1]);
    let dst_db = match if dry_run {
        if dst_path.exists() {
            open_ro(dst_path).map(Some)
        } else {
            Ok(None)
        }
    } else {
        open_rw(dst_path).map(Some)
    } {
        Ok(d) => d,
        Err(e) => {
            ai::print_err(&e, None);
            return ExitCode::FAILURE;
        }
    };

    let mut target_tables: Vec<String> = if let Some(ref t) = only_table {
        vec![t.clone()]
    } else {
        user_tables(&src_db)
    };
    if include_catalog && src_db.table_names().iter().any(|t| t == CATALOG_TABLE) {
        target_tables.insert(0, CATALOG_TABLE.to_string());
    }

    let mut reports: Vec<SyncTableReport> = Vec::with_capacity(target_tables.len());
    let mut total_ops = 0usize;
    let mut total_patch_bytes = 0usize;
    let mut any_changed = false;

    for table in &target_tables {
        let src_rows = if src_db.table_names().iter().any(|t| t == table) {
            match snapshot_engine_table(src_db.engine(), table) {
                Ok(r) => r,
                Err(e) => {
                    ai::print_err(&format!("failed to read source table '{table}': {e}"), None);
                    return ExitCode::FAILURE;
                }
            }
        } else {
            Vec::new()
        };
        let dst_rows = match &dst_db {
            Some(d) if d.table_names().iter().any(|t| t == table) => {
                match snapshot_engine_table(d.engine(), table) {
                    Ok(r) => r,
                    Err(e) => {
                        ai::print_err(
                            &format!("failed to read destination table '{table}': {e}"),
                            None,
                        );
                        return ExitCode::FAILURE;
                    }
                }
            }
            _ => Vec::new(),
        };

        let mut chunks = ChunkStore::new();
        let dst_root = ProllyTree::from_sorted_entries(&mut chunks, &dst_rows);
        let src_root = ProllyTree::from_sorted_entries(&mut chunks, &src_rows);
        let diff = match ProllyTree::diff(&chunks, &dst_root, &src_root) {
            Ok(d) => d,
            Err(e) => {
                ai::print_err(&format!("prolly diff failed on '{table}': {e}"), None);
                return ExitCode::FAILURE;
            }
        };

        let (inserts, updates, deletes) = count_diff_ops(&diff.ops);
        let patch_bytes = if diff.ops.is_empty() {
            0
        } else {
            encode_patch(&dst_root, &src_root, &diff.ops).len()
        };
        let status = if diff.ops.is_empty() {
            "unchanged"
        } else if dry_run {
            "dry_run"
        } else {
            let Some(ref d) = dst_db else {
                unreachable!("non-dry-run always opens dst_db");
            };
            if let Err(e) = restore_engine_table(d.engine(), table, &src_rows) {
                ai::print_err(&format!("failed to sync table '{table}': {e}"), None);
                return ExitCode::FAILURE;
            }
            any_changed = true;
            "synced"
        };

        total_ops += diff.ops.len();
        total_patch_bytes += patch_bytes;
        reports.push(SyncTableReport {
            table: table.clone(),
            src_root,
            dst_root,
            inserts,
            updates,
            deletes,
            subtrees_skipped: diff.subtrees_skipped,
            skip_ratio: diff.skip_ratio(),
            patch_bytes,
            status,
        });
    }

    if any_changed {
        if let Some(ref d) = dst_db {
            if let Err(e) = d.checkpoint() {
                ai::print_err(&format!("checkpoint after sync failed: {e}"), None);
                return ExitCode::FAILURE;
            }
        }
    }

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let total = reports.len();
    let shown = ai::effective_limit(top, total);

    if json_out {
        let tbls: Vec<serde_json::Value> = reports
            .iter()
            .take(shown)
            .map(|r| {
                serde_json::json!({
                    "table": r.table,
                    "status": r.status,
                    "dst_root_before": hex_32(&r.dst_root),
                    "src_root": hex_32(&r.src_root),
                    "inserts": r.inserts,
                    "updates": r.updates,
                    "deletes": r.deletes,
                    "subtrees_skipped": r.subtrees_skipped,
                    "skip_ratio": r.skip_ratio,
                    "patch_bytes": r.patch_bytes,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "src": pos[0],
                "dst": pos[1],
                "dry_run": dry_run,
                "tables_total": total,
                "total_ops": total_ops,
                "total_patch_bytes": total_patch_bytes,
                "tables": tbls,
                "elapsed_ms": elapsed_ms,
            })
        );
    } else if ai_out {
        println!(
            "@dinky cmd=sync dry_run={} tables={} ops={} patch_bytes={} ms={}",
            dry_run,
            total,
            total_ops,
            total_patch_bytes,
            ai::format_f64_2(elapsed_ms),
        );
        if total > 0 {
            println!("#tables[{shown}/{total}]\ttable\tstatus\tins\tupd\tdel\tskipped\tskip_ratio\tpatch_bytes\troot");
            for r in reports.iter().take(shown) {
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    ai::sanitize_ai_cell(&r.table, 64),
                    r.status,
                    r.inserts,
                    r.updates,
                    r.deletes,
                    r.subtrees_skipped,
                    ai::format_f64_2(r.skip_ratio),
                    r.patch_bytes,
                    short_hex(&r.src_root),
                );
            }
            let mut tail = String::new();
            ai::emit_omitted(&mut tail, shown, total, &format!("--top {total}"));
            print!("{tail}");
        }
    } else {
        println!(
            "{} '{}' -> '{}' ({} tables, {} ops, {} delta bytes, {:.2} ms)",
            if dry_run { "Sync dry-run" } else { "Synced" },
            pos[0],
            pos[1],
            total,
            total_ops,
            total_patch_bytes,
            elapsed_ms,
        );
        for r in reports.iter().take(shown) {
            println!(
                "  {:<24} {:<9} +{} ~{} -{}  skipped={} ({:.0}%)  delta={} B  root={}",
                r.table,
                r.status,
                r.inserts,
                r.updates,
                r.deletes,
                r.subtrees_skipped,
                r.skip_ratio * 100.0,
                r.patch_bytes,
                short_hex(&r.src_root),
            );
        }
    }
    ExitCode::SUCCESS
}

// ============================================================================
// 3. `dinky pax <compact|inspect>` (`dinkypax`)
// ============================================================================

fn build_pax_for_sql_table(db: &Database, table: &str) -> Result<PaxTableSegment, String> {
    let catalog = db.catalog_snapshot();
    let schema = catalog
        .get_table(table)
        .ok_or_else(|| {
            format!(
                "table '{table}' has no SQL schema in _dinky_catalog (PAX requires typed columns)"
            )
        })?
        .clone();
    let key = schema.name.to_ascii_lowercase();

    // Scan rows to detect Text vs Blob JSONB representation (mirrors QueryEngine::compact_table).
    let mut tx = db.engine().begin(IsolationMode::Si);
    let kvs = tx
        .scan_all(&key)
        .map_err(|e| format!("failed to scan table '{table}': {e}"))?;
    tx.rollback();

    let mut rows = Vec::with_capacity(kvs.len());
    for (_, raw) in &kvs {
        let decoded =
            decode_row(raw).map_err(|e| format!("failed to decode row in '{table}': {e}"))?;
        rows.push(decoded);
    }

    let pax_schema: Vec<PaxColumnSchema> = schema
        .columns
        .iter()
        .enumerate()
        .map(|(ci, col)| {
            let ct = match col.data_type {
                DataType::Int => PaxColumnType::Int,
                DataType::Float => PaxColumnType::Float,
                DataType::Decimal(_, _) => PaxColumnType::Decimal,
                DataType::Bool => PaxColumnType::Bool,
                DataType::Text => PaxColumnType::Text,
                DataType::Blob | DataType::Vector(_) => PaxColumnType::Blob,
                DataType::Timestamp => PaxColumnType::Timestamp,
                DataType::Uuid => PaxColumnType::Uuid,
                DataType::Ip => PaxColumnType::Ip,
                DataType::Jsonb => {
                    let has_text = rows
                        .iter()
                        .any(|r| matches!(r.get(ci), Some(Value::Text(_))));
                    if has_text {
                        PaxColumnType::Text
                    } else {
                        PaxColumnType::Blob
                    }
                }
            };
            PaxColumnSchema::new(col.name.clone(), ct)
        })
        .collect();

    compact_table_to_pax(db.engine(), &key, pax_schema)
        .map_err(|e| format!("PAX compaction failed for '{table}': {e}"))
}

fn pax_col_type_name(ct: PaxColumnType) -> &'static str {
    match ct {
        PaxColumnType::Int => "INT",
        PaxColumnType::Float => "FLOAT",
        PaxColumnType::Bool => "BOOL",
        PaxColumnType::Text => "TEXT",
        PaxColumnType::Blob => "BLOB",
        PaxColumnType::Timestamp => "TIMESTAMP",
        PaxColumnType::Uuid => "UUID",
        PaxColumnType::Ip => "IP",
        PaxColumnType::Decimal => "DECIMAL",
    }
}

fn pax_column_codec_summary(blocks: &[ColumnBlock]) -> &'static str {
    let Some(first) = blocks.first() else {
        return "empty";
    };
    match first {
        ColumnBlock::Int(_) => "AdaptiveInt",
        ColumnBlock::Float(_) => "ALP",
        ColumnBlock::Text(_) => "DICT-FSST",
        ColumnBlock::Bytes(BytesColumn::DictFsst(_)) => "Bytes:DictFsst",
        ColumnBlock::Bytes(BytesColumn::Raw { .. }) => "Bytes:Raw",
    }
}

pub fn run_pax(args: &[String]) -> ExitCode {
    match args.first().map(String::as_str) {
        Some("compact") => run_pax_compact(&args[1..]),
        Some("inspect") => run_pax_inspect(&args[1..]),
        _ => {
            ai::print_err(
                "usage: dinky pax <compact|inspect> ...",
                Some("try: dinky pax compact <path.dinky> [TABLE] or dinky pax inspect <path.dinky> [TABLE]"),
            );
            ExitCode::FAILURE
        }
    }
}

fn run_pax_compact(args: &[String]) -> ExitCode {
    let started = Instant::now();
    let mut pos: Vec<String> = Vec::new();
    let mut out_file: Option<PathBuf> = None;
    let mut json_out = false;
    let mut ai_out = false;
    let mut top = ai::DEFAULT_TOP;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--out" => {
                i += 1;
                out_file = args.get(i).map(PathBuf::from);
            }
            "--json" => json_out = true,
            "--ai" => ai_out = true,
            "--top" => {
                i += 1;
                match ai::parse_top_arg(args.get(i)) {
                    Ok(n) => top = n,
                    Err(e) => {
                        ai::print_err(&e, None);
                        return ExitCode::FAILURE;
                    }
                }
            }
            other if !other.starts_with('-') => pos.push(other.to_string()),
            other => {
                ai::print_err(&format!("unknown flag '{other}'"), None);
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }
    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }
    let Some(db_path_str) = pos.first() else {
        ai::print_err(
            "usage: dinky pax compact <path.dinky> [TABLE] [--out <seg.pax>] [--json | --ai] [--top <N>]",
            None,
        );
        return ExitCode::FAILURE;
    };
    let db = match open_rw(Path::new(db_path_str)) {
        Ok(d) => d,
        Err(e) => {
            ai::print_err(&e, None);
            return ExitCode::FAILURE;
        }
    };

    let tables: Vec<String> = if let Some(t) = pos.get(1) {
        vec![t.clone()]
    } else {
        let mut names: Vec<String> = db
            .catalog_snapshot()
            .table_names()
            .into_iter()
            .filter(|t| !t.starts_with("_dinky_"))
            .map(str::to_string)
            .collect();
        names.sort();
        names
    };

    if out_file.is_some() && tables.len() != 1 {
        ai::print_err(
            "--out requires a single table target",
            Some("pass a table name: dinky pax compact <db.dinky> <table> --out <seg.pax>"),
        );
        return ExitCode::FAILURE;
    }

    if let Err(e) = db.create_table(PAX_META_TABLE) {
        ai::print_err(&format!("failed to create {PAX_META_TABLE}: {e}"), None);
        return ExitCode::FAILURE;
    }

    struct CompactRow {
        table: String,
        rows: usize,
        blocks: usize,
        raw_bytes: usize,
        encoded_bytes: usize,
        wire_bytes: usize,
        ratio: f64,
        brin_cols: usize,
        grafite_cols: usize,
        learned_cols: usize,
    }

    let mut summary: Vec<CompactRow> = Vec::with_capacity(tables.len());
    let mut encoded_segments: Vec<(String, Vec<u8>)> = Vec::with_capacity(tables.len());

    for t in &tables {
        let seg = match build_pax_for_sql_table(&db, t) {
            Ok(s) => s,
            Err(e) => {
                ai::print_err(&e, None);
                return ExitCode::FAILURE;
            }
        };
        let wire = seg.to_bytes();
        let brin_cols = seg.columns().iter().filter(|c| c.brin.is_some()).count();
        let grafite_cols = seg
            .columns()
            .iter()
            .filter(|c| {
                c.cold_index
                    .as_ref()
                    .and_then(|ci| ci.grafite.as_ref())
                    .is_some()
            })
            .count();
        let learned_cols = seg
            .columns()
            .iter()
            .filter(|c| {
                c.cold_index
                    .as_ref()
                    .is_some_and(|ci| ci.pgm.is_some() || ci.radix_spline.is_some())
            })
            .count();

        if let Some(ref out) = out_file {
            if let Err(e) = write_atomic_bytes(out, &wire) {
                ai::print_err(&e, None);
                return ExitCode::FAILURE;
            }
        }
        encoded_segments.push((t.to_ascii_lowercase(), wire.clone()));
        summary.push(CompactRow {
            table: t.clone(),
            rows: seg.row_count(),
            blocks: seg.block_count(),
            raw_bytes: seg.raw_size_bytes(),
            encoded_bytes: seg.encoded_size_bytes(),
            wire_bytes: wire.len(),
            ratio: seg.compression_ratio(),
            brin_cols,
            grafite_cols,
            learned_cols,
        });
    }

    // Persist segments atomically inside `_dinky_pax` and checkpoint.
    if !encoded_segments.is_empty() {
        let res = db.run_tx(4, |tx| {
            for (tkey, wire) in &encoded_segments {
                let mut key = Vec::with_capacity(4 + tkey.len());
                key.extend_from_slice(b"seg:");
                key.extend_from_slice(tkey.as_bytes());
                tx.put(PAX_META_TABLE, &key, wire)?;
            }
            Ok(())
        });
        if let Err(e) = res {
            ai::print_err(&format!("failed to persist PAX segments: {e}"), None);
            return ExitCode::FAILURE;
        }
        if let Err(e) = db.checkpoint() {
            ai::print_err(&format!("checkpoint after PAX compact failed: {e}"), None);
            return ExitCode::FAILURE;
        }
    }

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let total = summary.len();
    let shown = ai::effective_limit(top, total);
    let total_rows: usize = summary.iter().map(|r| r.rows).sum();
    let total_raw: usize = summary.iter().map(|r| r.raw_bytes).sum();
    let total_wire: usize = summary.iter().map(|r| r.wire_bytes).sum();

    if json_out {
        let rows_json: Vec<serde_json::Value> = summary
            .iter()
            .take(shown)
            .map(|r| {
                serde_json::json!({
                    "table": r.table,
                    "rows": r.rows,
                    "blocks": r.blocks,
                    "raw_bytes": r.raw_bytes,
                    "encoded_bytes": r.encoded_bytes,
                    "wire_bytes": r.wire_bytes,
                    "compression_ratio": r.ratio,
                    "brin_cols": r.brin_cols,
                    "grafite_cols": r.grafite_cols,
                    "learned_cols": r.learned_cols,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "db": db_path_str,
                "tables": rows_json,
                "tables_total": total,
                "rows_total": total_rows,
                "raw_bytes_total": total_raw,
                "wire_bytes_total": total_wire,
                "out": out_file.as_ref().map(|p| p.display().to_string()),
                "elapsed_ms": elapsed_ms,
            })
        );
    } else if ai_out {
        println!(
            "@dinky cmd=pax action=compact tables={} rows={} raw_bytes={} wire_bytes={} ms={}",
            total,
            total_rows,
            total_raw,
            total_wire,
            ai::format_f64_2(elapsed_ms),
        );
        if total > 0 {
            println!("#tables[{shown}/{total}]\ttable\trows\tblocks\traw_bytes\tencoded_bytes\twire_bytes\tratio\tbrin\tgrafite\tlearned");
            for r in summary.iter().take(shown) {
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    ai::sanitize_ai_cell(&r.table, 64),
                    r.rows,
                    r.blocks,
                    r.raw_bytes,
                    r.encoded_bytes,
                    r.wire_bytes,
                    ai::format_f64_2(r.ratio),
                    r.brin_cols,
                    r.grafite_cols,
                    r.learned_cols,
                );
            }
            let mut tail = String::new();
            ai::emit_omitted(&mut tail, shown, total, &format!("--top {total}"));
            print!("{tail}");
        }
    } else {
        println!(
            "Compacted {} table(s) into cold PAX ({} rows, {} B raw -> {} B wire, {:.2} ms)",
            total, total_rows, total_raw, total_wire, elapsed_ms
        );
        for r in summary.iter().take(shown) {
            println!(
                "  {:<20} rows={:<8} blocks={:<4} raw={:<9} wire={:<9} ratio={:.2}x  brin={} grafite={} learned={}",
                r.table,
                r.rows,
                r.blocks,
                r.raw_bytes,
                r.wire_bytes,
                r.ratio,
                r.brin_cols,
                r.grafite_cols,
                r.learned_cols,
            );
        }
    }
    ExitCode::SUCCESS
}

fn run_pax_inspect(args: &[String]) -> ExitCode {
    let started = Instant::now();
    let mut pos: Vec<String> = Vec::new();
    let mut live = false;
    let mut json_out = false;
    let mut ai_out = false;
    let mut top = ai::DEFAULT_TOP;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--live" => live = true,
            "--json" => json_out = true,
            "--ai" => ai_out = true,
            "--top" => {
                i += 1;
                match ai::parse_top_arg(args.get(i)) {
                    Ok(n) => top = n,
                    Err(e) => {
                        ai::print_err(&e, None);
                        return ExitCode::FAILURE;
                    }
                }
            }
            other if !other.starts_with('-') => pos.push(other.to_string()),
            other => {
                ai::print_err(&format!("unknown flag '{other}'"), None);
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }
    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }
    let Some(target_str) = pos.first() else {
        ai::print_err(
            "usage: dinky pax inspect (<path.dinky> [TABLE] | <seg.pax>) [--live] [--json | --ai] [--top <N>]",
            None,
        );
        return ExitCode::FAILURE;
    };

    // Load either a standalone `.pax` file or persisted/live segments from a `.dinky` DB.
    let target_path = Path::new(target_str);
    let mut segments: Vec<(String, PaxTableSegment, usize)> = Vec::new();

    let is_pax_file = target_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("pax"));
    if is_pax_file {
        let raw = match fs::read(target_path) {
            Ok(b) => b,
            Err(e) => {
                ai::print_err(
                    &format!("failed to read '{}': {e}", target_path.display()),
                    None,
                );
                return ExitCode::FAILURE;
            }
        };
        let seg = match PaxTableSegment::from_bytes(&raw) {
            Ok(s) => s,
            Err(e) => {
                ai::print_err(
                    &format!("invalid PAX segment '{}': {e}", target_path.display()),
                    None,
                );
                return ExitCode::FAILURE;
            }
        };
        segments.push((target_str.clone(), seg, raw.len()));
    } else {
        let db = match open_ro(target_path) {
            Ok(d) => d,
            Err(e) => {
                ai::print_err(&e, None);
                return ExitCode::FAILURE;
            }
        };
        let filter_table = pos.get(1).map(|t| t.to_ascii_lowercase());
        if live {
            let tables: Vec<String> = if let Some(ref ft) = filter_table {
                vec![ft.clone()]
            } else {
                let mut names: Vec<String> = db
                    .catalog_snapshot()
                    .table_names()
                    .into_iter()
                    .filter(|t| !t.starts_with("_dinky_"))
                    .map(str::to_string)
                    .collect();
                names.sort();
                names
            };
            for t in tables {
                match build_pax_for_sql_table(&db, &t) {
                    Ok(seg) => {
                        let wire_len = seg.to_bytes().len();
                        segments.push((t, seg, wire_len));
                    }
                    Err(e) => {
                        ai::print_err(&e, None);
                        return ExitCode::FAILURE;
                    }
                }
            }
        } else if db.table_names().iter().any(|t| t == PAX_META_TABLE) {
            let mut tx = db.engine().begin(IsolationMode::Si);
            let kvs = match tx.scan_all(PAX_META_TABLE) {
                Ok(r) => r,
                Err(e) => {
                    tx.rollback();
                    ai::print_err(&format!("failed to read {PAX_META_TABLE}: {e}"), None);
                    return ExitCode::FAILURE;
                }
            };
            tx.rollback();
            for (k, v) in kvs {
                let Ok(ks) = std::str::from_utf8(&k) else {
                    continue;
                };
                let Some(tname) = ks.strip_prefix("seg:") else {
                    continue;
                };
                if let Some(ref ft) = filter_table {
                    if tname != ft {
                        continue;
                    }
                }
                match PaxTableSegment::from_bytes(&v) {
                    Ok(seg) => segments.push((tname.to_string(), seg, v.len())),
                    Err(e) => {
                        ai::print_err(&format!("corrupt PAX segment for '{tname}': {e}"), None);
                        return ExitCode::FAILURE;
                    }
                }
            }
        }
    }

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;

    // Flatten per-column rows across all selected segments for uniform tabular output.
    struct ColRow {
        table: String,
        column: String,
        col_type: &'static str,
        codec: &'static str,
        blocks: usize,
        nulls: u64,
        data_bytes: usize,
        total_bytes: usize,
        brin_min: Option<i64>,
        brin_max: Option<i64>,
        grafite: bool,
        pgm: bool,
        radix_spline: bool,
        sorted: bool,
    }

    let mut col_rows: Vec<ColRow> = Vec::new();
    let mut total_rows = 0usize;
    let mut total_raw = 0usize;
    let mut total_wire = 0usize;
    for (tname, seg, wire_len) in &segments {
        total_rows += seg.row_count();
        total_raw += seg.raw_size_bytes();
        total_wire += *wire_len;
        for (ci, (cs, col)) in seg.schema().iter().zip(seg.columns().iter()).enumerate() {
            let (brin_min, brin_max) = col
                .brin
                .as_ref()
                .map_or((None, None), |b| (b.global_min, b.global_max));
            col_rows.push(ColRow {
                table: tname.clone(),
                column: cs.name.clone(),
                col_type: pax_col_type_name(cs.col_type),
                codec: pax_column_codec_summary(&col.blocks),
                blocks: col.blocks.len(),
                nulls: col.null_mask.cardinality(),
                data_bytes: col.data_size_bytes(),
                total_bytes: col.encoded_size_bytes(),
                brin_min,
                brin_max,
                grafite: seg.grafite_filter(ci).is_some(),
                pgm: seg.pgm_index(ci).is_some(),
                radix_spline: seg.radix_spline(ci).is_some(),
                sorted: seg.is_sorted_column(ci),
            });
        }
    }

    let total_cols = col_rows.len();
    let shown = ai::effective_limit(top, total_cols);
    let ratio = if total_wire == 0 {
        1.0
    } else {
        total_raw as f64 / total_wire as f64
    };

    if json_out {
        let segs_json: Vec<serde_json::Value> = segments
            .iter()
            .map(|(tname, seg, wire_len)| {
                serde_json::json!({
                    "table": tname,
                    "rows": seg.row_count(),
                    "blocks": seg.block_count(),
                    "raw_bytes": seg.raw_size_bytes(),
                    "encoded_bytes": seg.encoded_size_bytes(),
                    "wire_bytes": wire_len,
                    "compression_ratio": seg.compression_ratio(),
                })
            })
            .collect();
        let cols_json: Vec<serde_json::Value> = col_rows
            .iter()
            .take(shown)
            .map(|c| {
                serde_json::json!({
                    "table": c.table,
                    "column": c.column,
                    "type": c.col_type,
                    "codec": c.codec,
                    "blocks": c.blocks,
                    "nulls": c.nulls,
                    "data_bytes": c.data_bytes,
                    "total_bytes": c.total_bytes,
                    "brin_min": c.brin_min,
                    "brin_max": c.brin_max,
                    "grafite": c.grafite,
                    "pgm": c.pgm,
                    "radix_spline": c.radix_spline,
                    "sorted": c.sorted,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "source": target_str,
                "live": live,
                "segments_count": segments.len(),
                "rows_total": total_rows,
                "raw_bytes_total": total_raw,
                "wire_bytes_total": total_wire,
                "compression_ratio": ratio,
                "segments": segs_json,
                "columns": cols_json,
                "elapsed_ms": elapsed_ms,
            })
        );
    } else if ai_out {
        println!(
            "@dinky cmd=pax action=inspect segments={} cols={} rows={} raw_bytes={} wire_bytes={} ratio={} live={} ms={}",
            segments.len(),
            total_cols,
            total_rows,
            total_raw,
            total_wire,
            ai::format_f64_2(ratio),
            live,
            ai::format_f64_2(elapsed_ms),
        );
        if total_cols > 0 {
            println!("#columns[{shown}/{total_cols}]\ttable\tcolumn\ttype\tcodec\tblocks\tnulls\tdata_bytes\ttotal_bytes\tbrin\tgrafite\tpgm\tradix\tsorted");
            for c in col_rows.iter().take(shown) {
                let brin = match (c.brin_min, c.brin_max) {
                    (Some(lo), Some(hi)) => format!("{lo}..{hi}"),
                    _ => "-".to_string(),
                };
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    ai::sanitize_ai_cell(&c.table, 48),
                    ai::sanitize_ai_cell(&c.column, 48),
                    c.col_type,
                    c.codec,
                    c.blocks,
                    c.nulls,
                    c.data_bytes,
                    c.total_bytes,
                    brin,
                    c.grafite,
                    c.pgm,
                    c.radix_spline,
                    c.sorted,
                );
            }
            let mut tail = String::new();
            ai::emit_omitted(&mut tail, shown, total_cols, &format!("--top {total_cols}"));
            print!("{tail}");
        }
    } else if segments.is_empty() {
        println!(
            "No persisted PAX segments found in '{}' (run `dinky pax compact {}` or pass `--live`)",
            target_str, target_str
        );
    } else {
        println!(
            "PAX inspection for '{}' ({} segment(s), {} rows, {} B raw -> {} B wire, {:.2}x, {:.2} ms)",
            target_str,
            segments.len(),
            total_rows,
            total_raw,
            total_wire,
            ratio,
            elapsed_ms
        );
        for c in col_rows.iter().take(shown) {
            let brin = match (c.brin_min, c.brin_max) {
                (Some(lo), Some(hi)) => format!("[{lo}..{hi}]"),
                _ => "-".to_string(),
            };
            println!(
                "  {}.{:<18} {:<9} {:<13} blks={:<3} nulls={:<5} bytes={:<8} brin={:<16} grafite={} pgm={} rs={} sorted={}",
                c.table,
                c.column,
                c.col_type,
                c.codec,
                c.blocks,
                c.nulls,
                c.total_bytes,
                brin,
                c.grafite,
                c.pgm,
                c.radix_spline,
                c.sorted,
            );
        }
    }
    ExitCode::SUCCESS
}

// ============================================================================
// 4. `dinky branch <list|commit|create|log|diff|checkout|merge>`
// ============================================================================

pub fn run_branch(args: &[String]) -> ExitCode {
    match args.first().map(String::as_str) {
        Some("list") | Some("ls") => run_branch_list(&args[1..]),
        Some("commit") => run_branch_commit(&args[1..]),
        Some("create") => run_branch_create(&args[1..]),
        Some("log") => run_branch_log(&args[1..]),
        Some("diff") => run_branch_diff(&args[1..]),
        Some("checkout") => run_branch_checkout(&args[1..]),
        Some("merge") => run_branch_merge(&args[1..]),
        _ => {
            ai::print_err(
                "usage: dinky branch <list|commit|create|log|diff|checkout|merge> ...",
                Some("try: dinky branch commit <db.dinky> main -m \"initial snapshot\""),
            );
            ExitCode::FAILURE
        }
    }
}

fn run_branch_list(args: &[String]) -> ExitCode {
    let started = Instant::now();
    let mut db_path: Option<PathBuf> = None;
    let mut json_out = false;
    let mut ai_out = false;
    let mut top = ai::DEFAULT_TOP;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_out = true,
            "--ai" => ai_out = true,
            "--top" => {
                i += 1;
                match ai::parse_top_arg(args.get(i)) {
                    Ok(n) => top = n,
                    Err(e) => {
                        ai::print_err(&e, None);
                        return ExitCode::FAILURE;
                    }
                }
            }
            other if !other.starts_with('-') && db_path.is_none() => {
                db_path = Some(PathBuf::from(other))
            }
            other => {
                ai::print_err(&format!("unknown argument '{other}'"), None);
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }
    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }
    let Some(db_path) = db_path else {
        ai::print_err(
            "usage: dinky branch list <path.dinky> [--json | --ai] [--top <N>]",
            None,
        );
        return ExitCode::FAILURE;
    };

    let db = match open_ro(&db_path) {
        Ok(d) => d,
        Err(e) => {
            ai::print_err(&e, None);
            return ExitCode::FAILURE;
        }
    };
    let store = match BranchStore::load_from_engine(db.engine()) {
        Ok(s) => s,
        Err(e) => {
            ai::print_err(&format!("failed to load branch store: {e}"), None);
            return ExitCode::FAILURE;
        }
    };

    let branches: Vec<(&String, &[u8; 32])> = store.branches().iter().collect();
    let total = branches.len();
    let shown = ai::effective_limit(top, total);
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;

    if json_out {
        let items: Vec<serde_json::Value> = branches
            .iter()
            .take(shown)
            .map(|(name, head)| {
                let commit = store.commit(head);
                serde_json::json!({
                    "branch": name,
                    "head": hex_32(head),
                    "tables": commit.map_or(0, |c| c.table_roots.len()),
                    "timestamp": commit.map_or(0, |c| c.timestamp),
                    "message": commit.map_or("", |c| c.message.as_str()),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "branches_total": total,
                "commits_total": store.commits().len(),
                "chunks_total": store.chunks().len(),
                "branches": items,
                "elapsed_ms": elapsed_ms,
            })
        );
    } else if ai_out {
        println!(
            "@dinky cmd=branch action=list branches={} commits={} chunks={} ms={}",
            total,
            store.commits().len(),
            store.chunks().len(),
            ai::format_f64_2(elapsed_ms),
        );
        if total > 0 {
            println!("#branches[{shown}/{total}]\tbranch\thead\ttables\ttimestamp\tmessage");
            for (name, head) in branches.iter().take(shown) {
                let commit = store.commit(head);
                println!(
                    "{}\t{}\t{}\t{}\t{}",
                    ai::sanitize_ai_cell(name, 48),
                    short_hex(head),
                    commit.map_or(0, |c| c.table_roots.len()),
                    commit.map_or(0, |c| c.timestamp),
                    ai::sanitize_ai_cell(commit.map_or("", |c| c.message.as_str()), 80),
                );
            }
            let mut tail = String::new();
            ai::emit_omitted(&mut tail, shown, total, &format!("--top {total}"));
            print!("{tail}");
        }
    } else if total == 0 {
        println!(
            "No branches in '{}' (create one with `dinky branch commit {} main -m \"init\"`)",
            db_path.display(),
            db_path.display()
        );
    } else {
        println!(
            "Branches in '{}' ({total} branch(es), {} commits, {} shared Prolly chunks):",
            db_path.display(),
            store.commits().len(),
            store.chunks().len(),
        );
        for (name, head) in branches.iter().take(shown) {
            let commit = store.commit(head);
            println!(
                "  {:<20} {}  tables={:<3}  {}",
                name,
                short_hex(head),
                commit.map_or(0, |c| c.table_roots.len()),
                commit.map_or("", |c| c.message.as_str()),
            );
        }
    }
    ExitCode::SUCCESS
}

fn run_branch_commit(args: &[String]) -> ExitCode {
    let started = Instant::now();
    let mut pos: Vec<String> = Vec::new();
    let mut only_table: Option<String> = None;
    let mut message = String::from("snapshot");
    let mut json_out = false;
    let mut ai_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--table" | "-t" => {
                i += 1;
                only_table = args.get(i).cloned();
            }
            "-m" | "--message" => {
                i += 1;
                if let Some(m) = args.get(i) {
                    message = m.clone();
                }
            }
            "--json" => json_out = true,
            "--ai" => ai_out = true,
            other if !other.starts_with('-') => pos.push(other.to_string()),
            other => {
                ai::print_err(&format!("unknown flag '{other}'"), None);
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }
    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }
    if pos.len() < 2 {
        ai::print_err(
            "usage: dinky branch commit <path.dinky> <branch> [--table <T>] [-m <message>] [--json | --ai]",
            None,
        );
        return ExitCode::FAILURE;
    }

    let db = match open_rw(Path::new(&pos[0])) {
        Ok(d) => d,
        Err(e) => {
            ai::print_err(&e, None);
            return ExitCode::FAILURE;
        }
    };
    let branch = &pos[1];
    let mut store = match BranchStore::load_from_engine(db.engine()) {
        Ok(s) => s,
        Err(e) => {
            ai::print_err(&format!("failed to load branch store: {e}"), None);
            return ExitCode::FAILURE;
        }
    };

    let tables_to_snap: Vec<String> = if let Some(ref t) = only_table {
        vec![t.clone()]
    } else {
        user_tables(&db)
    };

    let mut snaps: BTreeMap<String, Vec<KvEntry>> = BTreeMap::new();
    let mut total_rows = 0usize;
    for t in &tables_to_snap {
        let rows = if db.table_names().iter().any(|x| x == t) {
            match snapshot_engine_table(db.engine(), t) {
                Ok(r) => r,
                Err(e) => {
                    ai::print_err(&format!("failed to snapshot table '{t}': {e}"), None);
                    return ExitCode::FAILURE;
                }
            }
        } else {
            Vec::new()
        };
        total_rows += rows.len();
        snaps.insert(t.clone(), rows);
    }

    let commit_id = match store.commit_multi_table_snapshot(branch, &snaps, &message) {
        Ok(id) => id,
        Err(e) => {
            ai::print_err(&format!("branch commit failed: {e}"), None);
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = store.save_to_engine(db.engine()) {
        ai::print_err(&format!("failed to persist branch store: {e}"), None);
        return ExitCode::FAILURE;
    }
    if let Err(e) = db.checkpoint() {
        ai::print_err(&format!("checkpoint failed: {e}"), None);
        return ExitCode::FAILURE;
    }

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    if json_out {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "branch": branch,
                "commit": hex_32(&commit_id),
                "tables": snaps.len(),
                "rows": total_rows,
                "chunks_total": store.chunks().len(),
                "message": message,
                "elapsed_ms": elapsed_ms,
            })
        );
    } else if ai_out {
        println!(
            "@dinky cmd=branch action=commit branch={} commit={} tables={} rows={} chunks={} ms={}",
            ai::sanitize_ai_scalar(branch, 48),
            short_hex(&commit_id),
            snaps.len(),
            total_rows,
            store.chunks().len(),
            ai::format_f64_2(elapsed_ms),
        );
    } else {
        println!(
            "Committed {} table(s) ({total_rows} rows) to branch '{branch}' at {} (\"{}\", {:.2} ms)",
            snaps.len(),
            short_hex(&commit_id),
            message,
            elapsed_ms,
        );
    }
    ExitCode::SUCCESS
}

fn run_branch_create(args: &[String]) -> ExitCode {
    let started = Instant::now();
    let mut pos: Vec<String> = Vec::new();
    let mut from_branch = String::from("main");
    let mut json_out = false;
    let mut ai_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--from" => {
                i += 1;
                if let Some(b) = args.get(i) {
                    from_branch = b.clone();
                }
            }
            "--json" => json_out = true,
            "--ai" => ai_out = true,
            other if !other.starts_with('-') => pos.push(other.to_string()),
            other => {
                ai::print_err(&format!("unknown flag '{other}'"), None);
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }
    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }
    if pos.len() < 2 {
        ai::print_err(
            "usage: dinky branch create <path.dinky> <new_branch> [--from <src_branch>] [--json | --ai]",
            None,
        );
        return ExitCode::FAILURE;
    }

    let db = match open_rw(Path::new(&pos[0])) {
        Ok(d) => d,
        Err(e) => {
            ai::print_err(&e, None);
            return ExitCode::FAILURE;
        }
    };
    let new_branch = &pos[1];
    let mut store = match BranchStore::load_from_engine(db.engine()) {
        Ok(s) => s,
        Err(e) => {
            ai::print_err(&format!("failed to load branch store: {e}"), None);
            return ExitCode::FAILURE;
        }
    };

    let head = match store.create_branch(new_branch, &from_branch) {
        Ok(h) => h,
        Err(e) => {
            ai::print_err(
                &format!("failed to create branch '{new_branch}': {e}"),
                Some("commit a base branch first with `dinky branch commit <db> main`"),
            );
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = store.save_to_engine(db.engine()) {
        ai::print_err(&format!("failed to persist branch store: {e}"), None);
        return ExitCode::FAILURE;
    }
    if let Err(e) = db.checkpoint() {
        ai::print_err(&format!("checkpoint failed: {e}"), None);
        return ExitCode::FAILURE;
    }

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    if json_out {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "branch": new_branch,
                "from": from_branch,
                "head": hex_32(&head),
                "elapsed_ms": elapsed_ms,
            })
        );
    } else if ai_out {
        println!(
            "@dinky cmd=branch action=create branch={} from={} head={} ms={}",
            ai::sanitize_ai_scalar(new_branch, 48),
            ai::sanitize_ai_scalar(&from_branch, 48),
            short_hex(&head),
            ai::format_f64_2(elapsed_ms),
        );
    } else {
        println!(
            "Created zero-copy branch '{new_branch}' from '{from_branch}' at {} ({:.2} ms)",
            short_hex(&head),
            elapsed_ms,
        );
    }
    ExitCode::SUCCESS
}

fn run_branch_log(args: &[String]) -> ExitCode {
    let started = Instant::now();
    let mut pos: Vec<String> = Vec::new();
    let mut json_out = false;
    let mut ai_out = false;
    let mut top = ai::DEFAULT_TOP;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_out = true,
            "--ai" => ai_out = true,
            "--top" => {
                i += 1;
                match ai::parse_top_arg(args.get(i)) {
                    Ok(n) => top = n,
                    Err(e) => {
                        ai::print_err(&e, None);
                        return ExitCode::FAILURE;
                    }
                }
            }
            other if !other.starts_with('-') => pos.push(other.to_string()),
            other => {
                ai::print_err(&format!("unknown flag '{other}'"), None);
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }
    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }
    let Some(db_path) = pos.first() else {
        ai::print_err(
            "usage: dinky branch log <path.dinky> [branch_or_commit] [--json | --ai] [--top <N>]",
            None,
        );
        return ExitCode::FAILURE;
    };
    let target_ref = pos.get(1).map(String::as_str).unwrap_or("main");

    let db = match open_ro(Path::new(db_path)) {
        Ok(d) => d,
        Err(e) => {
            ai::print_err(&e, None);
            return ExitCode::FAILURE;
        }
    };
    let store = match BranchStore::load_from_engine(db.engine()) {
        Ok(s) => s,
        Err(e) => {
            ai::print_err(&format!("failed to load branch store: {e}"), None);
            return ExitCode::FAILURE;
        }
    };
    let history = match store.history(target_ref) {
        Ok(h) => h,
        Err(e) => {
            ai::print_err(&format!("failed to resolve '{target_ref}': {e}"), None);
            return ExitCode::FAILURE;
        }
    };

    let total = history.len();
    let shown = ai::effective_limit(top, total);
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;

    if json_out {
        let items: Vec<serde_json::Value> = history
            .iter()
            .take(shown)
            .map(|c| {
                serde_json::json!({
                    "commit": hex_32(&c.id),
                    "parent": c.parent.as_ref().map(hex_32),
                    "second_parent": c.second_parent.as_ref().map(hex_32),
                    "timestamp": c.timestamp,
                    "tables": c.table_roots.len(),
                    "message": c.message,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "ref": target_ref,
                "commits_total": total,
                "commits": items,
                "elapsed_ms": elapsed_ms,
            })
        );
    } else if ai_out {
        println!(
            "@dinky cmd=branch action=log ref={} commits={} ms={}",
            ai::sanitize_ai_scalar(target_ref, 64),
            total,
            ai::format_f64_2(elapsed_ms),
        );
        if total > 0 {
            println!("#commits[{shown}/{total}]\tcommit\tparent\tmerge_parent\ttables\ttimestamp\tmessage");
            for c in history.iter().take(shown) {
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}",
                    short_hex(&c.id),
                    c.parent.as_ref().map_or_else(|| "-".to_string(), short_hex),
                    c.second_parent
                        .as_ref()
                        .map_or_else(|| "-".to_string(), short_hex),
                    c.table_roots.len(),
                    c.timestamp,
                    ai::sanitize_ai_cell(&c.message, 80),
                );
            }
            let mut tail = String::new();
            ai::emit_omitted(&mut tail, shown, total, &format!("--top {total}"));
            print!("{tail}");
        }
    } else {
        println!("Commit history for '{target_ref}' ({total} commit(s)):");
        for c in history.iter().take(shown) {
            let merge_tag = if c.second_parent.is_some() {
                " [merge]"
            } else {
                ""
            };
            println!(
                "  {}  ts={}  tables={}  {}{merge_tag}",
                short_hex(&c.id),
                c.timestamp,
                c.table_roots.len(),
                c.message,
            );
        }
    }
    ExitCode::SUCCESS
}

fn run_branch_diff(args: &[String]) -> ExitCode {
    let started = Instant::now();
    let mut pos: Vec<String> = Vec::new();
    let mut table: Option<String> = None;
    let mut json_out = false;
    let mut ai_out = false;
    let mut top = ai::DEFAULT_TOP;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--table" | "-t" => {
                i += 1;
                table = args.get(i).cloned();
            }
            "--json" => json_out = true,
            "--ai" => ai_out = true,
            "--top" => {
                i += 1;
                match ai::parse_top_arg(args.get(i)) {
                    Ok(n) => top = n,
                    Err(e) => {
                        ai::print_err(&e, None);
                        return ExitCode::FAILURE;
                    }
                }
            }
            other if !other.starts_with('-') => pos.push(other.to_string()),
            other => {
                ai::print_err(&format!("unknown flag '{other}'"), None);
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }
    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }
    if pos.len() < 3 {
        ai::print_err(
            "usage: dinky branch diff <path.dinky> <ref_a> <ref_b> --table <T> [--json | --ai] [--top <N>]",
            None,
        );
        return ExitCode::FAILURE;
    }
    let Some(table) = table else {
        ai::print_err("missing required --table <T>", None);
        return ExitCode::FAILURE;
    };

    let db = match open_ro(Path::new(&pos[0])) {
        Ok(d) => d,
        Err(e) => {
            ai::print_err(&e, None);
            return ExitCode::FAILURE;
        }
    };
    let store = match BranchStore::load_from_engine(db.engine()) {
        Ok(s) => s,
        Err(e) => {
            ai::print_err(&format!("failed to load branch store: {e}"), None);
            return ExitCode::FAILURE;
        }
    };
    let diff = match store.diff_branches(&pos[1], &pos[2], &table) {
        Ok(d) => d,
        Err(e) => {
            ai::print_err(&format!("branch diff failed: {e}"), None);
            return ExitCode::FAILURE;
        }
    };

    let (inserts, updates, deletes) = count_diff_ops(&diff.ops);
    let total = diff.ops.len();
    let shown = ai::effective_limit(top, total);
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;

    if json_out {
        let ops_json: Vec<serde_json::Value> = diff
            .ops
            .iter()
            .take(shown)
            .map(|op| match op {
                DiffOp::Insert { key, value } => serde_json::json!({
                    "op": "insert",
                    "key": format_key_preview(key),
                    "value_bytes": value.len(),
                }),
                DiffOp::Update { key, value } => serde_json::json!({
                    "op": "update",
                    "key": format_key_preview(key),
                    "value_bytes": value.len(),
                }),
                DiffOp::Delete { key } => serde_json::json!({
                    "op": "delete",
                    "key": format_key_preview(key),
                    "value_bytes": 0,
                }),
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "ref_a": pos[1],
                "ref_b": pos[2],
                "table": table,
                "ops_total": total,
                "inserts": inserts,
                "updates": updates,
                "deletes": deletes,
                "subtrees_skipped": diff.subtrees_skipped,
                "entries_skipped": diff.entries_skipped,
                "skip_ratio": diff.skip_ratio(),
                "ops": ops_json,
                "elapsed_ms": elapsed_ms,
            })
        );
    } else if ai_out {
        println!(
            "@dinky cmd=branch action=diff a={} b={} table={} ops={} ins={} upd={} del={} skipped={} skip_ratio={} ms={}",
            ai::sanitize_ai_scalar(&pos[1], 48),
            ai::sanitize_ai_scalar(&pos[2], 48),
            ai::sanitize_ai_scalar(&table, 48),
            total,
            inserts,
            updates,
            deletes,
            diff.subtrees_skipped,
            ai::format_f64_2(diff.skip_ratio()),
            ai::format_f64_2(elapsed_ms),
        );
        if total > 0 {
            println!("#ops[{shown}/{total}]\top\tkey\tval_bytes");
            for op in diff.ops.iter().take(shown) {
                let (kind, k, vlen) = match op {
                    DiffOp::Insert { key, value } => ("insert", key.as_slice(), value.len()),
                    DiffOp::Update { key, value } => ("update", key.as_slice(), value.len()),
                    DiffOp::Delete { key } => ("delete", key.as_slice(), 0),
                };
                println!(
                    "{kind}\t{}\t{vlen}",
                    ai::sanitize_ai_cell(&format_key_preview(k), 64)
                );
            }
            let mut tail = String::new();
            ai::emit_omitted(&mut tail, shown, total, &format!("--top {total}"));
            print!("{tail}");
        }
    } else {
        println!(
            "Diff '{}' .. '{}' on table '{}' ({total} ops: +{inserts} ~{updates} -{deletes}, skipped {} subtrees [{:.1}%], {:.2} ms)",
            pos[1],
            pos[2],
            table,
            diff.subtrees_skipped,
            diff.skip_ratio() * 100.0,
            elapsed_ms,
        );
        for op in diff.ops.iter().take(shown) {
            match op {
                DiffOp::Insert { key, value } => {
                    println!("  + {} ({} B)", format_key_preview(key), value.len())
                }
                DiffOp::Update { key, value } => {
                    println!("  ~ {} ({} B)", format_key_preview(key), value.len())
                }
                DiffOp::Delete { key } => println!("  - {}", format_key_preview(key)),
            }
        }
    }
    ExitCode::SUCCESS
}

fn run_branch_checkout(args: &[String]) -> ExitCode {
    let started = Instant::now();
    let mut pos: Vec<String> = Vec::new();
    let mut only_table: Option<String> = None;
    let mut json_out = false;
    let mut ai_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--table" | "-t" => {
                i += 1;
                only_table = args.get(i).cloned();
            }
            "--json" => json_out = true,
            "--ai" => ai_out = true,
            other if !other.starts_with('-') => pos.push(other.to_string()),
            other => {
                ai::print_err(&format!("unknown flag '{other}'"), None);
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }
    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }
    if pos.len() < 2 {
        ai::print_err(
            "usage: dinky branch checkout <path.dinky> <branch_or_commit> [--table <T>] [--json | --ai]",
            None,
        );
        return ExitCode::FAILURE;
    }

    let db = match open_rw(Path::new(&pos[0])) {
        Ok(d) => d,
        Err(e) => {
            ai::print_err(&e, None);
            return ExitCode::FAILURE;
        }
    };
    let store = match BranchStore::load_from_engine(db.engine()) {
        Ok(s) => s,
        Err(e) => {
            ai::print_err(&format!("failed to load branch store: {e}"), None);
            return ExitCode::FAILURE;
        }
    };
    let target_ref = &pos[1];
    let commit_id = match store.resolve_ref(target_ref) {
        Ok(id) => id,
        Err(e) => {
            ai::print_err(&format!("failed to resolve '{target_ref}': {e}"), None);
            return ExitCode::FAILURE;
        }
    };
    let Some(commit) = store.commit(&commit_id) else {
        ai::print_err("commit missing from store", None);
        return ExitCode::FAILURE;
    };

    let tables: Vec<String> = if let Some(ref t) = only_table {
        vec![t.clone()]
    } else {
        commit.table_roots.keys().cloned().collect()
    };

    let mut total_changes = 0usize;
    let mut total_rows = 0usize;
    for t in &tables {
        let entries = match store.checkout_table(target_ref, t) {
            Ok(e) => e,
            Err(e) => {
                ai::print_err(&format!("checkout failed on table '{t}': {e}"), None);
                return ExitCode::FAILURE;
            }
        };
        total_rows += entries.len();
        match restore_engine_table(db.engine(), t, &entries) {
            Ok(n) => total_changes += n,
            Err(e) => {
                ai::print_err(&format!("failed to restore table '{t}': {e}"), None);
                return ExitCode::FAILURE;
            }
        }
    }
    if let Err(e) = db.checkpoint() {
        ai::print_err(&format!("checkpoint after checkout failed: {e}"), None);
        return ExitCode::FAILURE;
    }

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    if json_out {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "ref": target_ref,
                "commit": hex_32(&commit_id),
                "tables": tables.len(),
                "rows": total_rows,
                "mutations": total_changes,
                "elapsed_ms": elapsed_ms,
            })
        );
    } else if ai_out {
        println!(
            "@dinky cmd=branch action=checkout ref={} commit={} tables={} rows={} mutations={} ms={}",
            ai::sanitize_ai_scalar(target_ref, 48),
            short_hex(&commit_id),
            tables.len(),
            total_rows,
            total_changes,
            ai::format_f64_2(elapsed_ms),
        );
    } else {
        println!(
            "Checked out '{target_ref}' ({}) across {} table(s) ({total_rows} rows, {total_changes} mutations, {:.2} ms)",
            short_hex(&commit_id),
            tables.len(),
            elapsed_ms,
        );
    }
    ExitCode::SUCCESS
}

fn run_branch_merge(args: &[String]) -> ExitCode {
    let started = Instant::now();
    let mut pos: Vec<String> = Vec::new();
    let mut target_branch = String::from("main");
    let mut table: Option<String> = None;
    let mut checkout_live = false;
    let mut json_out = false;
    let mut ai_out = false;
    let mut top = ai::DEFAULT_TOP;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--into" => {
                i += 1;
                if let Some(b) = args.get(i) {
                    target_branch = b.clone();
                }
            }
            "--table" | "-t" => {
                i += 1;
                table = args.get(i).cloned();
            }
            "--checkout" => checkout_live = true,
            "--json" => json_out = true,
            "--ai" => ai_out = true,
            "--top" => {
                i += 1;
                match ai::parse_top_arg(args.get(i)) {
                    Ok(n) => top = n,
                    Err(e) => {
                        ai::print_err(&e, None);
                        return ExitCode::FAILURE;
                    }
                }
            }
            other if !other.starts_with('-') => pos.push(other.to_string()),
            other => {
                ai::print_err(&format!("unknown flag '{other}'"), None);
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }
    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }
    if pos.len() < 2 {
        ai::print_err(
            "usage: dinky branch merge <path.dinky> <source_branch> [--into <target_branch>] --table <T> [--checkout] [--json | --ai] [--top <N>]",
            None,
        );
        return ExitCode::FAILURE;
    }
    let Some(table) = table else {
        ai::print_err("missing required --table <T>", None);
        return ExitCode::FAILURE;
    };

    let db = match open_rw(Path::new(&pos[0])) {
        Ok(d) => d,
        Err(e) => {
            ai::print_err(&e, None);
            return ExitCode::FAILURE;
        }
    };
    let source_branch = &pos[1];
    let mut store = match BranchStore::load_from_engine(db.engine()) {
        Ok(s) => s,
        Err(e) => {
            ai::print_err(&format!("failed to load branch store: {e}"), None);
            return ExitCode::FAILURE;
        }
    };

    match store.merge_3way(&target_branch, source_branch, &table) {
        Ok(report) => {
            if let Err(e) = store.save_to_engine(db.engine()) {
                ai::print_err(&format!("failed to persist merge commit: {e}"), None);
                return ExitCode::FAILURE;
            }
            if checkout_live {
                let rows = match store.checkout_table(&target_branch, &table) {
                    Ok(r) => r,
                    Err(e) => {
                        ai::print_err(&format!("failed to materialize merged table: {e}"), None);
                        return ExitCode::FAILURE;
                    }
                };
                if let Err(e) = restore_engine_table(db.engine(), &table, &rows) {
                    ai::print_err(&format!("failed to checkout merged table: {e}"), None);
                    return ExitCode::FAILURE;
                }
            }
            if let Err(e) = db.checkpoint() {
                ai::print_err(&format!("checkpoint after merge failed: {e}"), None);
                return ExitCode::FAILURE;
            }
            let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
            if json_out {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "source": report.source_branch,
                        "target": report.target_branch,
                        "table": report.table,
                        "commit": hex_32(&report.commit_id),
                        "base_commit": report.base_commit.as_ref().map(hex_32),
                        "merged_root": hex_32(&report.merged_root),
                        "fast_forward": report.fast_forward,
                        "applied_ops": report.applied_ops,
                        "subtrees_skipped": report.subtrees_skipped,
                        "checked_out": checkout_live,
                        "elapsed_ms": elapsed_ms,
                    })
                );
            } else if ai_out {
                println!(
                    "@dinky cmd=branch action=merge ok=true source={} target={} table={} commit={} ff={} ops={} skipped={} root={} ms={}",
                    ai::sanitize_ai_scalar(&report.source_branch, 48),
                    ai::sanitize_ai_scalar(&report.target_branch, 48),
                    ai::sanitize_ai_scalar(&report.table, 48),
                    short_hex(&report.commit_id),
                    report.fast_forward,
                    report.applied_ops,
                    report.subtrees_skipped,
                    short_hex(&report.merged_root),
                    ai::format_f64_2(elapsed_ms),
                );
            } else {
                println!(
                    "Merged '{}' into '{}' on table '{}' -> {} (fast_forward={}, ops={}, skipped_subtrees={}, {:.2} ms)",
                    report.source_branch,
                    report.target_branch,
                    report.table,
                    short_hex(&report.commit_id),
                    report.fast_forward,
                    report.applied_ops,
                    report.subtrees_skipped,
                    elapsed_ms,
                );
            }
            ExitCode::SUCCESS
        }
        Err(SyncError::MergeConflict { conflicts }) => {
            let total = conflicts.len();
            let shown = ai::effective_limit(top, total);
            let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
            if json_out {
                let items: Vec<serde_json::Value> = conflicts
                    .iter()
                    .take(shown)
                    .map(|c| {
                        serde_json::json!({
                            "table": c.table,
                            "key": format_key_preview(&c.key),
                            "base_bytes": c.base.as_ref().map(Vec::len),
                            "ours_bytes": c.ours.as_ref().map(Vec::len),
                            "theirs_bytes": c.theirs.as_ref().map(Vec::len),
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": false,
                        "conflict": true,
                        "source": source_branch,
                        "target": target_branch,
                        "table": table,
                        "conflicts_total": total,
                        "conflicts": items,
                        "elapsed_ms": elapsed_ms,
                    })
                );
            } else if ai_out {
                println!(
                    "@dinky cmd=branch action=merge ok=false conflict=true source={} target={} table={} conflicts={} ms={}",
                    ai::sanitize_ai_scalar(source_branch, 48),
                    ai::sanitize_ai_scalar(&target_branch, 48),
                    ai::sanitize_ai_scalar(&table, 48),
                    total,
                    ai::format_f64_2(elapsed_ms),
                );
                println!(
                    "#conflicts[{shown}/{total}]\ttable\tkey\tbase_bytes\tours_bytes\ttheirs_bytes"
                );
                for c in conflicts.iter().take(shown) {
                    println!(
                        "{}\t{}\t{}\t{}\t{}",
                        ai::sanitize_ai_cell(&c.table, 48),
                        ai::sanitize_ai_cell(&format_key_preview(&c.key), 64),
                        c.base
                            .as_ref()
                            .map_or_else(|| "-".to_string(), |v| v.len().to_string()),
                        c.ours
                            .as_ref()
                            .map_or_else(|| "-".to_string(), |v| v.len().to_string()),
                        c.theirs
                            .as_ref()
                            .map_or_else(|| "-".to_string(), |v| v.len().to_string()),
                    );
                }
                let mut tail = String::new();
                ai::emit_omitted(&mut tail, shown, total, &format!("--top {total}"));
                print!("{tail}");
            } else {
                eprintln!(
                    "Merge conflict merging '{source_branch}' into '{target_branch}' on table '{table}' ({total} key(s)):"
                );
                for c in conflicts.iter().take(shown) {
                    eprintln!(
                        "  CONFLICT key={} (base={:?} B, ours={:?} B, theirs={:?} B)",
                        format_key_preview(&c.key),
                        c.base.as_ref().map(Vec::len),
                        c.ours.as_ref().map(Vec::len),
                        c.theirs.as_ref().map(Vec::len),
                    );
                }
            }
            ExitCode::FAILURE
        }
        Err(e) => {
            ai::print_err(&format!("merge failed: {e}"), None);
            ExitCode::FAILURE
        }
    }
}

#[allow(dead_code)]
fn _empty_root_ref() -> [u8; 32] {
    EMPTY_ROOT
}
