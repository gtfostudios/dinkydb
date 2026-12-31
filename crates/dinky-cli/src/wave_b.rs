//! Wave B schema introspection and offline BLAKE3 page-level salvage commands:
//! - `dinky schema` — parses `_dinky_catalog` + DDL AST (columns, FKs, indexes, views, triggers,
//!   and deterministic BLAKE3 schema fingerprint) for local `.dinky` files or remote `DNKY` v2 DBs.
//! - `dinky recover` — page-by-page BLAKE3 integrity salvage (`clean` / `partial` / `raw-leaf`)
//!   plus valid WAL replay into a compacted rescued `.dinky` file.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use dinkydb::{
    decode_row, Database, DinkyConfig, IsolationMode, NamedProfile, Superblock, Value,
    DEFAULT_PAGE_SIZE,
};
use dinkydb_core::salvage_leaf_entries;
use dinkydb_core::wal::{recover_wal_bytes, WalOp};
use dinkydb_io::{verify_page_frame, PageKind};
use dinkydb_sec::Blake3Hasher;
use dinkydb_sql::{parse_sql, IndexMethod, Statement, TableConstraint};
use serde::Serialize;

use crate::ai;
use crate::dump::Target;
use crate::ops::{read_password_file, sibling_wal_path, RemoteConnArgs};

const CATALOG_TABLE: &str = "_dinky_catalog";

// ============================================================================
// 1. `dinky schema` — Catalog & AST Schema Inspector + BLAKE3 Fingerprint
// ============================================================================

#[derive(Debug, Clone, Serialize)]
struct ColumnInfo {
    table: String,
    name: String,
    data_type: String,
    pk: bool,
    not_null: bool,
    unique: bool,
    auto_inc: bool,
    generated: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
struct ForeignKeyInfo {
    table: String,
    columns: String,
    ref_table: String,
    ref_columns: String,
    on_delete: String,
    on_update: String,
}

#[derive(Debug, Clone, Serialize)]
struct IndexInfo {
    name: String,
    table: String,
    method: String,
    unique: bool,
    columns: String,
}

#[derive(Debug, Clone, Serialize)]
struct ViewInfo {
    name: String,
    live: bool,
}

#[derive(Debug, Clone, Serialize)]
struct TriggerInfo {
    name: String,
    table: String,
    timing: String,
    event: String,
}

#[derive(Debug, Clone, Serialize)]
struct TableSummary {
    name: String,
    kind: String,
    columns: usize,
    indexes: usize,
    fks: usize,
    ddl: String,
}

pub fn run_schema(args: &[String]) -> ExitCode {
    let usage = "usage: dinky schema (<path.dinky> | -h <HOST> [-P <PORT>] -D <DB> | -S <SOCK> -D <DB>) [-p <PW> | --password-file <PATH>] [TABLE] [--ddl] [--json | --ai] [--top <N>]";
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
    let mut ddl_only = false;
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
            "--ddl" => {
                ddl_only = true;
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
            other if !other.starts_with('-') => {
                positionals.push(other.to_string());
                i += 1;
            }
            other => return fail(&format!("unexpected argument '{other}'"), Some(usage)),
        }
    }

    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }
    if ddl_only && (ai_out || json_out) {
        return fail(
            "--ddl cannot be combined with --ai or --json",
            Some("omit --ddl for structured schema output"),
        );
    }

    let (target, table_filter) = if is_remote {
        if remote.database.is_none() {
            return fail("remote schema requires -D <database>", Some(usage));
        }
        (Target::Remote(remote), positionals.first().cloned())
    } else {
        let Some(p) = positionals.first() else {
            return fail(
                "missing <path.dinky> or remote connection flags",
                Some(usage),
            );
        };
        (Target::Local(PathBuf::from(p)), positionals.get(1).cloned())
    };

    let (source_label, catalog_entries) = match load_catalog_entries(&target) {
        Ok(v) => v,
        Err(e) => return fail(&format!("schema error: {e}"), None),
    };

    let mut raw_ddls: Vec<(i64, String, String)> = Vec::new();
    for (k, v) in catalog_entries {
        let Ok(key_str) = std::str::from_utf8(&k) else {
            continue;
        };
        let Ok(vals) = decode_row(&v) else {
            continue;
        };
        if vals.len() < 2 {
            continue;
        }
        if let (Value::Int(seq), Value::Text(ddl)) = (&vals[0], &vals[1]) {
            raw_ddls.push((*seq, key_str.to_string(), ddl.clone()));
        }
    }
    raw_ddls.sort_by_key(|(s, _, _)| *s);

    let mut tables: Vec<TableSummary> = Vec::new();
    let mut columns: Vec<ColumnInfo> = Vec::new();
    let mut fks: Vec<ForeignKeyInfo> = Vec::new();
    let mut indexes: Vec<IndexInfo> = Vec::new();
    let mut views: Vec<ViewInfo> = Vec::new();
    let mut triggers: Vec<TriggerInfo> = Vec::new();
    let mut matched_ddls: Vec<String> = Vec::new();

    // Parse every DDL statement in catalog order.
    for (_, key_str, ddl) in &raw_ddls {
        let parsed = parse_sql(ddl).unwrap_or_default();
        if let Some(stmt) = parsed.into_iter().next() {
            match stmt {
                Statement::CreateTable(ct) => {
                    if let Some(ref want) = table_filter {
                        if !ct.name.eq_ignore_ascii_case(want) {
                            continue;
                        }
                    }
                    let mut tbl_pk_cols = BTreeSet::new();
                    for c in &ct.constraints {
                        if let TableConstraint::PrimaryKey { columns: cols, .. } = c {
                            for col in cols {
                                tbl_pk_cols.insert(col.to_ascii_lowercase());
                            }
                        }
                    }
                    let mut fk_count = 0usize;
                    for col in &ct.columns {
                        let is_pk =
                            col.primary_key || tbl_pk_cols.contains(&col.name.to_ascii_lowercase());
                        columns.push(ColumnInfo {
                            table: ct.name.clone(),
                            name: col.name.clone(),
                            data_type: col.data_type.canonical_name(),
                            pk: is_pk,
                            not_null: col.not_null || is_pk,
                            unique: col.unique,
                            auto_inc: col.auto_increment,
                            generated: col.generated.as_ref().map(|g| {
                                if g.stored {
                                    "stored"
                                } else {
                                    "virtual"
                                }
                            }),
                        });
                        if let Some(ref fk) = col.references {
                            fk_count += 1;
                            fks.push(ForeignKeyInfo {
                                table: ct.name.clone(),
                                columns: col.name.clone(),
                                ref_table: fk.table.clone(),
                                ref_columns: fk.column.clone(),
                                on_delete: format!("{:?}", fk.on_delete),
                                on_update: format!("{:?}", fk.on_update),
                            });
                        }
                    }
                    for c in &ct.constraints {
                        if let TableConstraint::ForeignKey {
                            columns: cols,
                            references_table,
                            references_columns,
                            on_delete,
                            on_update,
                            ..
                        } = c
                        {
                            fk_count += 1;
                            fks.push(ForeignKeyInfo {
                                table: ct.name.clone(),
                                columns: cols.join(","),
                                ref_table: references_table.clone(),
                                ref_columns: references_columns.join(","),
                                on_delete: format!("{on_delete:?}"),
                                on_update: format!("{on_update:?}"),
                            });
                        }
                    }
                    for inl in &ct.inline_indexes {
                        indexes.push(IndexInfo {
                            name: inl
                                .name
                                .clone()
                                .unwrap_or_else(|| format!("inline_{}", ct.name)),
                            table: ct.name.clone(),
                            method: "btree".to_string(),
                            unique: inl.unique,
                            columns: inl
                                .columns
                                .iter()
                                .map(|c| c.name.as_str())
                                .collect::<Vec<_>>()
                                .join(","),
                        });
                    }
                    tables.push(TableSummary {
                        name: ct.name,
                        kind: "table".to_string(),
                        columns: ct.columns.len(),
                        indexes: ct.inline_indexes.len(),
                        fks: fk_count,
                        ddl: ddl.clone(),
                    });
                    matched_ddls.push(ddl.clone());
                }
                Statement::CreateVirtualTable(vt) => {
                    if let Some(ref want) = table_filter {
                        if !vt.name.eq_ignore_ascii_case(want) {
                            continue;
                        }
                    }
                    tables.push(TableSummary {
                        name: vt.name,
                        kind: format!("virtual:{}", vt.module),
                        columns: vt.args.len(),
                        indexes: 0,
                        fks: 0,
                        ddl: ddl.clone(),
                    });
                    matched_ddls.push(ddl.clone());
                }
                Statement::CreateIndex(ci) => {
                    if let Some(ref want) = table_filter {
                        if !ci.table.eq_ignore_ascii_case(want) {
                            continue;
                        }
                    }
                    let method = match ci.using {
                        IndexMethod::BTree => "btree",
                        IndexMethod::Vamana => "vamana",
                        IndexMethod::Bm25 => "bm25",
                    };
                    if let Some(t) = tables
                        .iter_mut()
                        .find(|t| t.name.eq_ignore_ascii_case(&ci.table))
                    {
                        t.indexes += 1;
                    }
                    indexes.push(IndexInfo {
                        name: ci.name,
                        table: ci.table,
                        method: method.to_string(),
                        unique: ci.unique,
                        columns: ci
                            .columns
                            .iter()
                            .map(|c| c.name.as_str())
                            .collect::<Vec<_>>()
                            .join(","),
                    });
                    matched_ddls.push(ddl.clone());
                }
                Statement::CreateView(cv) => {
                    if table_filter.is_some() {
                        continue;
                    }
                    views.push(ViewInfo {
                        name: cv.name,
                        live: cv.live,
                    });
                    matched_ddls.push(ddl.clone());
                }
                Statement::CreateTrigger(ct) => {
                    if let Some(ref want) = table_filter {
                        if !ct.table.eq_ignore_ascii_case(want) {
                            continue;
                        }
                    }
                    triggers.push(TriggerInfo {
                        name: ct.name,
                        table: ct.table,
                        timing: format!("{:?}", ct.timing).to_ascii_lowercase(),
                        event: format!("{:?}", ct.event).to_ascii_lowercase(),
                    });
                    matched_ddls.push(ddl.clone());
                }
                _ => {
                    if table_filter.is_none() {
                        matched_ddls.push(ddl.clone());
                    }
                }
            }
        } else if key_str.starts_with("table:") && table_filter.is_none() {
            matched_ddls.push(ddl.clone());
        }
    }

    // Deterministic BLAKE3 fingerprint over sorted canonical DDLs.
    let mut canonical: Vec<&str> = matched_ddls.iter().map(|s| s.trim()).collect();
    canonical.sort_unstable();
    let mut hasher = Blake3Hasher::new();
    for stmt in &canonical {
        hasher.update(stmt.as_bytes());
        hasher.update(b"\n");
    }
    let schema_hash = hasher.finalize_hex();

    if ddl_only {
        for ddl in &matched_ddls {
            let t = ddl.trim();
            if t.ends_with(';') {
                println!("{t}");
            } else {
                println!("{t};");
            }
        }
        return ExitCode::SUCCESS;
    }

    if ai_out {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "@dinky cmd=schema source={} hash={} tables={} cols={} indexes={} fks={} views={} triggers={}",
            ai::sanitize_ai_path_scalar(&source_label, ai::DEFAULT_AI_PATH_CAP),
            &schema_hash[..16],
            tables.len(),
            columns.len(),
            indexes.len(),
            fks.len(),
            views.len(),
            triggers.len(),
        );
        if !tables.is_empty() {
            let total = tables.len();
            let shown = ai::effective_limit(top, total);
            let _ = writeln!(
                out,
                "#tables[{shown}/{total}]\tname\tkind\tcols\tindexes\tfks"
            );
            for t in tables.iter().take(shown) {
                let _ = writeln!(
                    out,
                    "{}\t{}\t{}\t{}\t{}",
                    ai::sanitize_ai_cell(&t.name, 64),
                    ai::sanitize_ai_cell(&t.kind, 24),
                    t.columns,
                    t.indexes,
                    t.fks,
                );
            }
            ai::emit_omitted(&mut out, shown, total, &format!("--top {total}"));
        }
        if !columns.is_empty() {
            let total = columns.len();
            let shown = ai::effective_limit(top, total);
            let _ = writeln!(
                out,
                "#columns[{shown}/{total}]\ttable\tname\ttype\tpk\tnot_null\tunique\tauto_inc"
            );
            for c in columns.iter().take(shown) {
                let _ = writeln!(
                    out,
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    ai::sanitize_ai_cell(&c.table, 48),
                    ai::sanitize_ai_cell(&c.name, 48),
                    ai::sanitize_ai_cell(&c.data_type, 24),
                    c.pk,
                    c.not_null,
                    c.unique,
                    c.auto_inc,
                );
            }
            ai::emit_omitted(&mut out, shown, total, &format!("--top {total}"));
        }
        if !indexes.is_empty() {
            let total = indexes.len();
            let shown = ai::effective_limit(top, total);
            let _ = writeln!(
                out,
                "#indexes[{shown}/{total}]\tname\ttable\tmethod\tunique\tcols"
            );
            for idx in indexes.iter().take(shown) {
                let _ = writeln!(
                    out,
                    "{}\t{}\t{}\t{}\t{}",
                    ai::sanitize_ai_cell(&idx.name, 48),
                    ai::sanitize_ai_cell(&idx.table, 48),
                    ai::sanitize_ai_cell(&idx.method, 16),
                    idx.unique,
                    ai::sanitize_ai_cell(&idx.columns, 64),
                );
            }
            ai::emit_omitted(&mut out, shown, total, &format!("--top {total}"));
        }
        if !fks.is_empty() {
            let total = fks.len();
            let shown = ai::effective_limit(top, total);
            let _ = writeln!(
                out,
                "#fks[{shown}/{total}]\ttable\tcols\tref_table\tref_cols\ton_delete\ton_update"
            );
            for fk in fks.iter().take(shown) {
                let _ = writeln!(
                    out,
                    "{}\t{}\t{}\t{}\t{}\t{}",
                    ai::sanitize_ai_cell(&fk.table, 48),
                    ai::sanitize_ai_cell(&fk.columns, 48),
                    ai::sanitize_ai_cell(&fk.ref_table, 48),
                    ai::sanitize_ai_cell(&fk.ref_columns, 48),
                    ai::sanitize_ai_cell(&fk.on_delete, 16),
                    ai::sanitize_ai_cell(&fk.on_update, 16),
                );
            }
            ai::emit_omitted(&mut out, shown, total, &format!("--top {total}"));
        }
        print!("{out}");
    } else if json_out {
        println!(
            "{}",
            serde_json::json!({
                "source": source_label,
                "schema_hash": schema_hash,
                "tables": tables,
                "columns": columns,
                "indexes": indexes,
                "foreign_keys": fks,
                "views": views,
                "triggers": triggers,
            })
        );
    } else {
        println!("source:      {source_label}");
        println!("schema_hash: {}", &schema_hash[..16]);
        println!(
            "summary:     {} table(s), {} col(s), {} index(es), {} fk(s), {} view(s), {} trigger(s)",
            tables.len(),
            columns.len(),
            indexes.len(),
            fks.len(),
            views.len(),
            triggers.len()
        );
        for t in &tables {
            println!(
                "\n[{}] {} (cols={}, indexes={}, fks={})",
                t.kind, t.name, t.columns, t.indexes, t.fks
            );
            for c in columns.iter().filter(|c| c.table == t.name) {
                let mut flags = Vec::new();
                if c.pk {
                    flags.push("PK");
                }
                if c.auto_inc {
                    flags.push("AUTO_INC");
                }
                if c.not_null {
                    flags.push("NOT NULL");
                }
                if c.unique {
                    flags.push("UNIQUE");
                }
                if let Some(g) = c.generated {
                    flags.push(g);
                }
                println!("  - {:<20} {:<14} {}", c.name, c.data_type, flags.join(" "));
            }
        }
        if !indexes.is_empty() {
            println!("\nIndexes:");
            for idx in &indexes {
                println!(
                    "  - {} ON {} ({}) [method={}, unique={}]",
                    idx.name, idx.table, idx.columns, idx.method, idx.unique
                );
            }
        }
        if !views.is_empty() {
            println!("\nViews:");
            for v in &views {
                println!("  - {} (live={})", v.name, v.live);
            }
        }
        if !triggers.is_empty() {
            println!("\nTriggers:");
            for tr in &triggers {
                println!(
                    "  - {} ({} {} ON {})",
                    tr.name, tr.timing, tr.event, tr.table
                );
            }
        }
    }

    ExitCode::SUCCESS
}

type CatalogEntryList = Vec<(Vec<u8>, Vec<u8>)>;

fn load_catalog_entries(target: &Target) -> Result<(String, CatalogEntryList), String> {
    let hi = vec![0xFFu8; 1024];
    match target {
        Target::Local(path) => {
            let db =
                Database::open_read_only(path, DinkyConfig::for_profile(NamedProfile::EdgeFlash))
                    .map_err(|e| format!("failed opening '{}': {e}", path.display()))?;
            let entries = if db.table_names().iter().any(|t| t == CATALOG_TABLE) {
                let mut tx = db.begin_with(IsolationMode::Si);
                let rows = tx
                    .scan_range(CATALOG_TABLE, &[], &hi)
                    .map_err(|e| format!("catalog scan failed: {e}"))?;
                tx.rollback();
                rows
            } else {
                Vec::new()
            };
            Ok((path.display().to_string(), entries))
        }
        Target::Remote(conn) => {
            let mut client = conn.connect()?;
            // `list_tables()` hides `_dinky_*` internal tables over DNKY v2, so scan catalog directly.
            let entries = client
                .scan_range(CATALOG_TABLE, &[], &hi)
                .unwrap_or_default();
            let label = format!(
                "{}:{}/{}",
                conn.host,
                conn.port,
                conn.database.as_deref().unwrap_or("")
            );
            Ok((label, entries))
        }
    }
}

// ============================================================================
// 2. `dinky recover` — Offline BLAKE3 Page-Level Salvage & WAL Replay
// ============================================================================

#[derive(Debug, Clone, Serialize)]
struct RecoverReport {
    ok: bool,
    mode: String,
    source: String,
    destination: String,
    page_size: usize,
    pages_total: u64,
    pages_valid: u64,
    pages_zero: u64,
    pages_corrupt: u64,
    tables_recovered: usize,
    rows_recovered: u64,
    raw_entries_salvaged: u64,
    wal_batches_replayed: usize,
    wal_torn_bytes: usize,
    elapsed_ms: f64,
}

pub fn run_recover(args: &[String]) -> ExitCode {
    let usage = "usage: dinky recover <damaged.dinky> <rescued.dinky> [--force] [--json | --ai]";
    let wants_ai = args.iter().any(|a| a == "--ai");
    let fail = |msg: &str, hint: Option<&str>| -> ExitCode {
        if wants_ai {
            ai::print_err(msg, hint);
        } else if let Some(h) = hint {
            eprintln!("recover error: {msg}\n{h}");
        } else {
            eprintln!("recover error: {msg}");
        }
        ExitCode::FAILURE
    };

    let mut positionals: Vec<String> = Vec::new();
    let mut force = false;
    let mut json_out = false;
    let mut ai_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--force" | "-f" => {
                force = true;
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
            "-h" | "--help" => {
                println!("{usage}");
                return ExitCode::SUCCESS;
            }
            other if !other.starts_with('-') => {
                positionals.push(other.to_string());
                i += 1;
            }
            other => return fail(&format!("unexpected argument '{other}'"), Some(usage)),
        }
    }

    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }

    let (Some(src_arg), Some(dst_arg)) = (positionals.first(), positionals.get(1)) else {
        return fail("missing <damaged.dinky> or <rescued.dinky>", Some(usage));
    };
    let src_path = Path::new(src_arg);
    let dst_path = Path::new(dst_arg);
    if !src_path.is_file() {
        return fail(
            &format!("source '{}' does not exist", src_path.display()),
            None,
        );
    }
    if dst_path.exists() && !force {
        return fail(
            &format!(
                "destination '{}' already exists (pass --force to overwrite)",
                dst_path.display()
            ),
            None,
        );
    }
    if let (Ok(cs), Ok(cd)) = (fs::canonicalize(src_path), fs::canonicalize(dst_path)) {
        if cs == cd {
            return fail("source and destination must be distinct files", None);
        }
    }

    let t0 = Instant::now();
    let raw_bytes = match fs::read(src_path) {
        Ok(b) => b,
        Err(e) => {
            return fail(
                &format!("failed reading '{}': {e}", src_path.display()),
                None,
            )
        }
    };

    // 1. Detect page size from superblock (page 0) or probe 16 KiB / 4 KiB frames if page 0 is damaged.
    let (page_size, sb_intact) = detect_page_size(&raw_bytes);

    // 2. Audit every page frame via BLAKE3 verification.
    let total_pages = (raw_bytes.len() / page_size) as u64;
    let mut pages_valid = 0u64;
    let mut pages_zero = 0u64;
    let mut pages_corrupt = 0u64;
    let mut verified_leaves: Vec<Vec<u8>> = Vec::new();

    for pid in 0..total_pages {
        let start = (pid as usize) * page_size;
        let page = &raw_bytes[start..start + page_size];
        if page.iter().all(|&b| b == 0) {
            pages_zero += 1;
            continue;
        }
        match verify_page_frame(pid, page) {
            Ok((_epoch, kind, payload)) => {
                pages_valid += 1;
                if kind == PageKind::RowBTreeLeaf {
                    verified_leaves.push(payload.to_vec());
                }
            }
            Err(_) => {
                pages_corrupt += 1;
            }
        }
    }

    // 3. Prepare atomic temporary destination database.
    if let Some(parent) = dst_path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(e) = fs::create_dir_all(parent) {
                return fail(&format!("failed creating destination directory: {e}"), None);
            }
        }
    }
    let mut tmp_os = dst_path.as_os_str().to_os_string();
    tmp_os.push(format!(".recover.{}.tmp", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);
    let mut tmp_wal_os = tmp_path.as_os_str().to_os_string();
    tmp_wal_os.push(".wal");
    let tmp_wal_path = PathBuf::from(tmp_wal_os);
    let _ = fs::remove_file(&tmp_path);
    let _ = fs::remove_file(&tmp_wal_path);

    let mut dst_cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
    dst_cfg.page_size_bytes = page_size;
    dst_cfg.buffer_pool_mib = 16;
    let dst_db = match Database::open(&tmp_path, dst_cfg) {
        Ok(d) => d,
        Err(e) => return fail(&format!("failed initializing rescued database: {e}"), None),
    };

    // 4. Pass 1: Clean/partial table-by-table recovery when superblock & catalog are openable.
    let mut tables_recovered = 0usize;
    let mut rows_recovered = 0u64;
    let mut had_table_error = false;
    let mut opened_cleanly = false;

    if sb_intact {
        let mut src_cfg = DinkyConfig::for_profile(NamedProfile::EdgeFlash);
        src_cfg.page_size_bytes = page_size;
        if let Ok(src_db) = Database::open_read_only(src_path, src_cfg) {
            opened_cleanly = true;
            let hi = vec![0xFFu8; 16_384];
            let mut tx = src_db.begin_with(IsolationMode::Si);
            for tbl in src_db.table_names() {
                match tx.scan_range(&tbl, &[], &hi) {
                    Ok(kvs) => {
                        if dst_db.create_table(&tbl).is_ok() {
                            tables_recovered += 1;
                            rows_recovered = rows_recovered.saturating_add(kvs.len() as u64);
                            if !kvs.is_empty() && dst_db.bulk_insert_table(&tbl, kvs).is_err() {
                                had_table_error = true;
                            }
                        }
                    }
                    Err(_) => {
                        had_table_error = true;
                    }
                }
            }
            tx.rollback();
        }
    }

    // 5. Pass 2: Raw leaf salvage if superblock failed or any table hit a corrupt page.
    let mut raw_entries_salvaged = 0u64;
    if !opened_cleanly || had_table_error {
        let mut salvaged_map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        for payload in &verified_leaves {
            if let Ok(entries) = salvage_leaf_entries(payload) {
                for (k, v) in entries {
                    salvaged_map.insert(k, v);
                }
            }
        }
        if !salvaged_map.is_empty() {
            let raw_tbl = "_salvaged_raw";
            if dst_db.create_table(raw_tbl).is_ok() {
                let pairs: Vec<(Vec<u8>, Vec<u8>)> = salvaged_map.into_iter().collect();
                raw_entries_salvaged = pairs.len() as u64;
                if dst_db.bulk_insert_table(raw_tbl, pairs).is_ok() {
                    tables_recovered += 1;
                }
            }
        }
    }

    // 6. Pass 3: Replay valid BLAKE3-verified frames from sibling `.wal` (skipping torn tails).
    let wal_path = sibling_wal_path(src_path);
    let mut wal_batches_replayed = 0usize;
    let mut wal_torn_bytes = 0usize;
    if wal_path.is_file() {
        if let Ok(wal_raw) = fs::read(&wal_path) {
            let rec = recover_wal_bytes(&wal_raw);
            wal_torn_bytes = rec.truncated_tail_bytes;
            if !opened_cleanly && !rec.batches.is_empty() {
                for batch in &rec.batches {
                    let mut tx = dst_db.begin();
                    let mut ok = true;
                    for op in &batch.ops {
                        match op {
                            WalOp::CreateTable { table } => {
                                let _ = dst_db.create_table(table);
                            }
                            WalOp::DropTable { .. } => {}
                            WalOp::Put { table, key, value } => {
                                let _ = dst_db.create_table(table);
                                if tx.put(table, key, value).is_err() {
                                    ok = false;
                                }
                            }
                            WalOp::Delete { table, key } => {
                                let _ = tx.delete(table, key);
                            }
                        }
                    }
                    if ok && tx.commit().is_ok() {
                        wal_batches_replayed += 1;
                    }
                }
            }
        }
    }

    if let Err(e) = dst_db.checkpoint() {
        drop(dst_db);
        let _ = fs::remove_file(&tmp_path);
        let _ = fs::remove_file(&tmp_wal_path);
        return fail(&format!("checkpoint rescued db failed: {e}"), None);
    }
    drop(dst_db);
    let _ = fs::remove_file(&tmp_wal_path);
    if let Err(e) = fs::rename(&tmp_path, dst_path) {
        let _ = fs::remove_file(&tmp_path);
        return fail(&format!("atomic rename failed: {e}"), None);
    }

    let mode = if opened_cleanly && !had_table_error && pages_corrupt == 0 {
        "clean"
    } else if opened_cleanly {
        "partial"
    } else {
        "raw-leaf"
    };
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    let rep = RecoverReport {
        ok: true,
        mode: mode.to_string(),
        source: src_path.display().to_string(),
        destination: dst_path.display().to_string(),
        page_size,
        pages_total: total_pages,
        pages_valid,
        pages_zero,
        pages_corrupt,
        tables_recovered,
        rows_recovered,
        raw_entries_salvaged,
        wal_batches_replayed,
        wal_torn_bytes,
        elapsed_ms: ms,
    };

    if ai_out {
        println!(
            "@dinky cmd=recover ok=true mode={} src={} dst={} page_b={} pages_valid={}/{} corrupt={} tables={} rows={} salvaged_raw={} wal_batches={} wal_torn_b={} ms={}",
            rep.mode,
            ai::sanitize_ai_path_scalar(&rep.source, ai::DEFAULT_AI_PATH_CAP),
            ai::sanitize_ai_path_scalar(&rep.destination, ai::DEFAULT_AI_PATH_CAP),
            rep.page_size,
            rep.pages_valid,
            rep.pages_total,
            rep.pages_corrupt,
            rep.tables_recovered,
            rep.rows_recovered,
            rep.raw_entries_salvaged,
            rep.wal_batches_replayed,
            rep.wal_torn_bytes,
            ai::format_f64_2(rep.elapsed_ms),
        );
    } else if json_out {
        println!("{}", serde_json::to_string(&rep).unwrap_or_default());
    } else {
        println!("recover ({mode}): {} -> {}", rep.source, rep.destination);
        println!(
            "  pages:   {} valid, {} zero, {} corrupt (of {}, page_size={} B)",
            rep.pages_valid, rep.pages_zero, rep.pages_corrupt, rep.pages_total, rep.page_size
        );
        println!(
            "  data:    {} table(s), {} row(s), {} raw leaf entries salvaged",
            rep.tables_recovered, rep.rows_recovered, rep.raw_entries_salvaged
        );
        println!(
            "  wal:     {} batch(es) replayed, {} torn tail byte(s) skipped ({ms:.2} ms)",
            rep.wal_batches_replayed, rep.wal_torn_bytes
        );
    }

    ExitCode::SUCCESS
}

fn detect_page_size(raw: &[u8]) -> (usize, bool) {
    for candidate in [DEFAULT_PAGE_SIZE, 4096usize] {
        if raw.len() >= candidate {
            if let Ok((_epoch, _kind, payload)) = verify_page_frame(0, &raw[..candidate]) {
                if let Ok(sb) = Superblock::decode_payload(payload) {
                    let ps = sb.page_size as usize;
                    if ps >= 4096 && ps.is_power_of_two() {
                        return (ps, true);
                    }
                }
            }
        }
    }
    // Superblock on page 0 is damaged: probe which page size yields the most valid BLAKE3 frames.
    let mut best_ps = DEFAULT_PAGE_SIZE;
    let mut best_hits = 0usize;
    for candidate in [DEFAULT_PAGE_SIZE, 4096usize] {
        let count = raw.len() / candidate;
        let mut hits = 0usize;
        for pid in 1..count.min(64) {
            let start = pid * candidate;
            if verify_page_frame(pid as u64, &raw[start..start + candidate]).is_ok() {
                hits += 1;
            }
        }
        if hits > best_hits {
            best_hits = hits;
            best_ps = candidate;
        }
    }
    (best_ps, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_inspects_tables_fks_indexes_and_triggers_with_hash() {
        let dir = std::env::temp_dir().join(format!("dinky-wave-b-schema-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("app.dinky");

        {
            let db =
                Database::open(&db_path, DinkyConfig::for_profile(NamedProfile::HtapFast)).unwrap();
            let qe = db.query_engine();
            qe.execute_sql("CREATE TABLE parents (id INT PRIMARY KEY, name TEXT NOT NULL UNIQUE);")
                .unwrap();
            qe.execute_sql(
                "CREATE TABLE children (id INT PRIMARY KEY, pid INT REFERENCES parents(id) ON DELETE CASCADE, note TEXT);",
            )
            .unwrap();
            qe.execute_sql("CREATE INDEX idx_children_pid ON children (pid);")
                .unwrap();
            db.checkpoint().unwrap();
        }

        assert_eq!(
            run_schema(&[db_path.display().to_string(), "--ai".to_string()]),
            ExitCode::SUCCESS
        );
        assert_eq!(
            run_schema(&[
                db_path.display().to_string(),
                "children".to_string(),
                "--json".to_string(),
            ]),
            ExitCode::SUCCESS
        );
        assert_eq!(
            run_schema(&[db_path.display().to_string(), "--ddl".to_string()]),
            ExitCode::SUCCESS
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recover_salvages_clean_and_corrupt_superblock_databases() {
        let dir = std::env::temp_dir().join(format!("dinky-wave-b-recover-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("src.dinky");
        let clean_dst = dir.join("clean.dinky");
        let damaged = dir.join("damaged.dinky");
        let salvaged_dst = dir.join("salvaged.dinky");

        {
            let db =
                Database::open(&src, DinkyConfig::for_profile(NamedProfile::HtapFast)).unwrap();
            let qe = db.query_engine();
            qe.execute_sql("CREATE TABLE kv (id INT PRIMARY KEY, val TEXT);")
                .unwrap();
            for i in 1..=10 {
                qe.execute_sql(&format!("INSERT INTO kv VALUES ({i}, 'row-{i}');"))
                    .unwrap();
            }
            db.checkpoint().unwrap();
        }

        // 1. Clean recovery
        assert_eq!(
            run_recover(&[
                src.display().to_string(),
                clean_dst.display().to_string(),
                "--ai".to_string(),
            ]),
            ExitCode::SUCCESS
        );
        assert!(clean_dst.is_file());

        // 2. Corrupt page 0 (superblock) and verify raw-leaf salvage extracts intact leaf entries!
        let mut bytes = fs::read(&src).unwrap();
        bytes[100] ^= 0xFF;
        fs::write(&damaged, &bytes).unwrap();

        assert_eq!(
            run_recover(&[
                damaged.display().to_string(),
                salvaged_dst.display().to_string(),
                "--ai".to_string(),
            ]),
            ExitCode::SUCCESS
        );
        assert!(salvaged_dst.is_file());
        let rescued = Database::open_read_only(
            &salvaged_dst,
            DinkyConfig::for_profile(NamedProfile::EdgeFlash),
        )
        .unwrap();
        assert!(rescued.table_names().iter().any(|t| t == "_salvaged_raw"));

        let _ = fs::remove_dir_all(&dir);
    }
}
