#![forbid(unsafe_code)]
//! Wave C advanced DinkyDB-native CLI commands:
//! - `dinky search` — native Block-Max WAND BM25, Vamana vector, and RRF hybrid search
//! - `dinky index <list|stats|rebuild>` — B-Tree, Vamana, BM25, and R-Tree index inspection & rebuild
//! - `dinky live <list|inspect|query>` — incremental Z-set `CREATE LIVE VIEW` inspection & querying
//! - `dinky json <schema|stats>` — auto-shredded subcolumnar JSONB schema & compression diagnostics
//! - `dinky migrate <status|up|verify>` — BLAKE3-checksummed SQL migration runner (`_dinky_migrations`)

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use dinkydb::{
    decode_row, parse_sql, Database, DinkyConfig, ExecResult, IsolationMode, NamedProfile,
    ShredConfig, ShredType, ShreddedJsonColumn, Value,
};
use dinkydb_search::{
    decode_vector_value, Bm25Index, HybridIndex, VamanaIndex, DEFAULT_B, DEFAULT_K1,
    DEFAULT_RERANK_FACTOR, DEFAULT_RRF_K, DEFAULT_VAMANA_ALPHA, DEFAULT_VAMANA_L, DEFAULT_VAMANA_R,
};
use dinkydb_sec::blake3_bytes;
use dinkydb_server::{DinkyClient, DEFAULT_DINKY_RPC_PORT};
use dinkydb_sql::{DataType, IndexMethod, Statement};

use crate::ai;

const CATALOG_TABLE: &str = "_dinky_catalog";
const MIGRATIONS_TABLE: &str = "_dinky_migrations";

fn hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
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

/// Parses a JSON array or comma-separated list of floats (e.g. `"[0.1, 0.2, 0.3]"` or `"0.1,0.2"`).
fn parse_vector_str(raw: &str) -> Result<Vec<f32>, String> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed)
        .trim();
    if inner.is_empty() {
        return Err("vector cannot be empty".to_string());
    }
    let mut out = Vec::new();
    for part in inner.split(',') {
        let f: f32 = part
            .trim()
            .parse()
            .map_err(|_| format!("invalid float '{}' in vector", part.trim()))?;
        if !f.is_finite() {
            return Err("vector elements must be finite f32 values".to_string());
        }
        out.push(f);
    }
    Ok(out)
}

fn extract_vector_value(val: &Value) -> Result<Option<Vec<f32>>, String> {
    match val {
        Value::Null => Ok(None),
        Value::Blob(_) => decode_vector_value(val)
            .map(Some)
            .map_err(|e| format!("invalid vector blob: {e}")),
        Value::Text(s) => parse_vector_str(s).map(Some),
        other => Err(format!("unsupported vector column value: {other:?}")),
    }
}

fn scan_catalog_entries(db: &Database) -> Vec<(String, String)> {
    if !db.table_names().iter().any(|t| t == CATALOG_TABLE) {
        return Vec::new();
    }
    let mut tx = db.engine().begin(IsolationMode::Si);
    let rows = tx.scan_all(CATALOG_TABLE).unwrap_or_default();
    tx.rollback();

    let mut out = Vec::new();
    for (k, v) in rows {
        let Ok(ks) = std::str::from_utf8(&k) else {
            continue;
        };
        let Ok(vals) = decode_row(&v) else {
            continue;
        };
        if let Some(Value::Text(ddl)) = vals.get(1) {
            out.push((ks.to_string(), ddl.clone()));
        }
    }
    out
}

fn preview_row_text(row: &[Value], text_col: Option<usize>) -> String {
    if let Some(ci) = text_col {
        if let Some(Value::Text(s)) = row.get(ci) {
            return s.chars().take(80).collect();
        }
    }
    let mut parts = Vec::new();
    for v in row.iter().take(4) {
        match v {
            Value::Blob(b) => parts.push(format!("<blob {}B>", b.len())),
            other => parts.push(ai::format_ai_value(other, 32)),
        }
    }
    parts.join(" | ")
}

// ============================================================================
// 1. `dinky search` — Native BM25, Vamana vector, and Hybrid RRF search
// ============================================================================

pub fn run_search(args: &[String]) -> ExitCode {
    let started = Instant::now();
    let mut pos: Vec<String> = Vec::new();
    let mut bm25_query: Option<String> = None;
    let mut vector_raw: Option<String> = None;
    let mut text_col_name: Option<String> = None;
    let mut vec_col_name: Option<String> = None;
    let mut top_k: usize = 10;
    let mut rrf_k: f32 = DEFAULT_RRF_K;
    let mut json_out = false;
    let mut ai_out = false;
    let mut top = ai::DEFAULT_TOP;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bm25" | "--text" | "-q" => {
                i += 1;
                bm25_query = args.get(i).cloned();
            }
            "--vector" | "--vec" => {
                i += 1;
                vector_raw = args.get(i).cloned();
            }
            "--column" | "--text-column" => {
                i += 1;
                text_col_name = args.get(i).cloned();
            }
            "--vec-column" | "--vector-column" => {
                i += 1;
                vec_col_name = args.get(i).cloned();
            }
            "--top-k" | "-k" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    ai::print_err("--top-k requires a positive integer", None);
                    return ExitCode::FAILURE;
                };
                match v.parse::<usize>() {
                    Ok(n) if n > 0 => top_k = n,
                    _ => {
                        ai::print_err(&format!("invalid --top-k '{v}'"), None);
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--rrf-k" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    ai::print_err("--rrf-k requires a positive float", None);
                    return ExitCode::FAILURE;
                };
                match v.parse::<f32>() {
                    Ok(f) if f.is_finite() && f >= 1.0 => rrf_k = f,
                    _ => {
                        ai::print_err(&format!("invalid --rrf-k '{v}' (expected >= 1.0)"), None);
                        return ExitCode::FAILURE;
                    }
                }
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
    if pos.len() < 2 || (bm25_query.is_none() && vector_raw.is_none()) {
        ai::print_err(
            "usage: dinky search <path.dinky> <table> [--bm25 <query>] [--vector \"[f32,...]\"] [--column <col>] [--vec-column <col>] [--top-k <K>] [--rrf-k <F>] [--json | --ai] [--top <N>]",
            Some("pass --bm25 for lexical, --vector for semantic, or both for RRF hybrid search"),
        );
        return ExitCode::FAILURE;
    }

    let query_vec = match vector_raw.as_deref() {
        Some(raw) => match parse_vector_str(raw) {
            Ok(v) => Some(v),
            Err(e) => {
                ai::print_err(&e, None);
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    let db = match open_ro(Path::new(&pos[0])) {
        Ok(d) => d,
        Err(e) => {
            ai::print_err(&e, None);
            return ExitCode::FAILURE;
        }
    };
    let table_arg = &pos[1];
    let catalog = db.catalog_snapshot();
    let Some(schema) = catalog.get_table(table_arg) else {
        ai::print_err(
            &format!("SQL table '{table_arg}' not found in _dinky_catalog"),
            None,
        );
        return ExitCode::FAILURE;
    };
    let table_key = schema.name.to_ascii_lowercase();

    // Auto-detect text and vector columns from catalog indexes or column types when omitted.
    let catalog_entries = scan_catalog_entries(&db);
    let mut default_bm25_col: Option<String> = None;
    let mut default_vec_col: Option<String> = None;
    for (k, ddl) in &catalog_entries {
        if !k.starts_with("index:") {
            continue;
        }
        if let Ok(stmts) = parse_sql(ddl) {
            if let Some(Statement::CreateIndex(ci)) = stmts.into_iter().next() {
                if ci.table.eq_ignore_ascii_case(&schema.name) {
                    if let Some(first_col) = ci.columns.first() {
                        match ci.using {
                            IndexMethod::Bm25 if default_bm25_col.is_none() => {
                                default_bm25_col = Some(first_col.name.clone())
                            }
                            IndexMethod::Vamana if default_vec_col.is_none() => {
                                default_vec_col = Some(first_col.name.clone())
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    let resolve_col = |explicit: Option<&str>,
                       preferred: Option<&str>,
                       fallback_pred: fn(&DataType) -> bool,
                       kind: &str|
     -> Result<usize, String> {
        if let Some(name) = explicit.or(preferred) {
            schema
                .columns
                .iter()
                .position(|c| c.name.eq_ignore_ascii_case(name))
                .ok_or_else(|| {
                    format!(
                        "{kind} column '{name}' not found in table '{}'",
                        schema.name
                    )
                })
        } else {
            schema
                .columns
                .iter()
                .position(|c| fallback_pred(&c.data_type))
                .ok_or_else(|| {
                    format!(
                        "could not auto-detect {kind} column in '{}' (pass explicit column flag)",
                        schema.name
                    )
                })
        }
    };

    let text_ci = if bm25_query.is_some() {
        match resolve_col(
            text_col_name.as_deref(),
            default_bm25_col.as_deref(),
            |dt| matches!(dt, DataType::Text),
            "text",
        ) {
            Ok(ci) => Some(ci),
            Err(e) => {
                ai::print_err(&e, None);
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    let vec_ci = if query_vec.is_some() {
        match resolve_col(
            vec_col_name.as_deref(),
            default_vec_col.as_deref(),
            |dt| matches!(dt, DataType::Vector(_) | DataType::Blob),
            "vector",
        ) {
            Ok(ci) => Some(ci),
            Err(e) => {
                ai::print_err(&e, None);
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    // Scan table rows once.
    let mut tx = db.engine().begin(IsolationMode::Si);
    let kvs = match tx.scan_all(&table_key) {
        Ok(r) => r,
        Err(e) => {
            tx.rollback();
            ai::print_err(
                &format!("failed to scan table '{}': {e}", schema.name),
                None,
            );
            return ExitCode::FAILURE;
        }
    };
    tx.rollback();

    let mut rows_by_doc: HashMap<u64, Vec<Value>> = HashMap::with_capacity(kvs.len());
    for (idx, (_k, v)) in kvs.iter().enumerate() {
        let Ok(row) = decode_row(v) else {
            continue;
        };
        let doc_id = match row.first() {
            Some(Value::Int(id)) if *id >= 0 => *id as u64,
            _ => (idx + 1) as u64,
        };
        rows_by_doc.insert(doc_id, row);
    }

    let (mode, scored, block_skip_ratio) =
        match (bm25_query.as_deref(), query_vec.as_deref(), text_ci, vec_ci) {
            (Some(q), None, Some(ci), _) => {
                let mut bm25 = Bm25Index::with_options(DEFAULT_K1, DEFAULT_B, true);
                for (&doc_id, row) in &rows_by_doc {
                    if let Some(Value::Text(s)) = row.get(ci) {
                        bm25.index_doc(doc_id, s);
                    }
                }
                let (hits, stats) = bm25.search_bm25_with_stats(q, top_k);
                ("bm25", hits, Some(stats.block_skip_ratio()))
            }
            (None, Some(qv), _, Some(ci)) => {
                let mut vamana = VamanaIndex::new(
                    qv.len(),
                    DEFAULT_VAMANA_R,
                    DEFAULT_VAMANA_L,
                    DEFAULT_VAMANA_ALPHA,
                );
                for (&doc_id, row) in &rows_by_doc {
                    let Some(val) = row.get(ci) else {
                        continue;
                    };
                    match extract_vector_value(val) {
                        Ok(Some(v)) if v.len() == qv.len() => {
                            if let Err(e) = vamana.insert(doc_id, &v) {
                                ai::print_err(&format!("vamana insert error: {e}"), None);
                                return ExitCode::FAILURE;
                            }
                        }
                        _ => {}
                    }
                }
                let hits = match vamana.search(qv, top_k, DEFAULT_RERANK_FACTOR) {
                    Ok(h) => h,
                    Err(e) => {
                        ai::print_err(&format!("vamana search failed: {e}"), None);
                        return ExitCode::FAILURE;
                    }
                };
                ("vector", hits, None)
            }
            (Some(q), Some(qv), Some(tci), Some(vci)) => {
                let mut hybrid = HybridIndex::with_config(
                    qv.len(),
                    DEFAULT_VAMANA_R,
                    DEFAULT_VAMANA_L,
                    DEFAULT_VAMANA_ALPHA,
                    rrf_k,
                );
                for (&doc_id, row) in &rows_by_doc {
                    let text = match row.get(tci) {
                        Some(Value::Text(s)) => s.as_str(),
                        _ => "",
                    };
                    let Some(val) = row.get(vci) else {
                        continue;
                    };
                    if let Ok(Some(v)) = extract_vector_value(val) {
                        if v.len() == qv.len() {
                            if let Err(e) = hybrid.insert_doc(doc_id, text, &v) {
                                ai::print_err(&format!("hybrid index insert error: {e}"), None);
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                }
                let hits = match hybrid.search_hybrid_rrf_with_k(q, qv, top_k, rrf_k, 4) {
                    Ok(h) => h,
                    Err(e) => {
                        ai::print_err(&format!("hybrid search failed: {e}"), None);
                        return ExitCode::FAILURE;
                    }
                };
                ("hybrid_rrf", hits, None)
            }
            _ => unreachable!("columns resolved for each active query leg"),
        };

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let total = scored.len();
    let shown = ai::effective_limit(top, total);

    if json_out {
        let hits_json: Vec<serde_json::Value> = scored
            .iter()
            .enumerate()
            .take(shown)
            .map(|(rank, h)| {
                let preview = rows_by_doc
                    .get(&h.doc_id)
                    .map(|r| preview_row_text(r, text_ci))
                    .unwrap_or_default();
                serde_json::json!({
                    "rank": rank + 1,
                    "doc_id": h.doc_id,
                    "score": h.score,
                    "preview": preview,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "table": schema.name,
                "mode": mode,
                "docs_scanned": rows_by_doc.len(),
                "hits_total": total,
                "block_skip_ratio": block_skip_ratio,
                "hits": hits_json,
                "elapsed_ms": elapsed_ms,
            })
        );
    } else if ai_out {
        println!(
            "@dinky cmd=search table={} mode={} docs={} hits={} ms={}",
            ai::sanitize_ai_scalar(&schema.name, 48),
            mode,
            rows_by_doc.len(),
            total,
            ai::format_f64_2(elapsed_ms),
        );
        if total > 0 {
            println!("#hits[{shown}/{total}]\trank\tdoc_id\tscore\tpreview");
            for (rank, h) in scored.iter().enumerate().take(shown) {
                let preview = rows_by_doc
                    .get(&h.doc_id)
                    .map(|r| preview_row_text(r, text_ci))
                    .unwrap_or_default();
                println!(
                    "{}\t{}\t{:.4}\t{}",
                    rank + 1,
                    h.doc_id,
                    h.score,
                    ai::sanitize_ai_cell(&preview, 80),
                );
            }
            let mut tail = String::new();
            ai::emit_omitted(&mut tail, shown, total, &format!("--top {total}"));
            print!("{tail}");
        }
    } else {
        println!(
            "Search '{}' [mode={mode}, scanned {} docs, {total} hit(s), {:.2} ms]:",
            schema.name,
            rows_by_doc.len(),
            elapsed_ms
        );
        for (rank, h) in scored.iter().enumerate().take(shown) {
            let preview = rows_by_doc
                .get(&h.doc_id)
                .map(|r| preview_row_text(r, text_ci))
                .unwrap_or_default();
            println!(
                "  #{:<3} doc={:<8} score={:<10.4} {}",
                rank + 1,
                h.doc_id,
                h.score,
                preview
            );
        }
    }
    ExitCode::SUCCESS
}

// ============================================================================
// 2. `dinky index <list|stats|rebuild>`
// ============================================================================

struct IndexCatalogItem {
    name: String,
    table: String,
    kind: &'static str,
    unique: bool,
    columns: String,
    partial: bool,
    ddl: String,
    entries: usize,
    detail: String,
}

fn collect_indexes(db: &Database, compute_stats: bool) -> Vec<IndexCatalogItem> {
    let entries = scan_catalog_entries(db);
    let tables_present: Vec<String> = db.table_names();
    let catalog = db.catalog_snapshot();
    let mut out = Vec::new();

    for (k, ddl) in entries {
        if k.starts_with("index:") {
            let Ok(stmts) = parse_sql(&ddl) else {
                continue;
            };
            let Some(Statement::CreateIndex(ci)) = stmts.into_iter().next() else {
                continue;
            };
            let kind = match ci.using {
                IndexMethod::BTree => "BTREE",
                IndexMethod::Vamana => "VAMANA",
                IndexMethod::Bm25 => "BM25",
            };
            let cols = ci
                .columns
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>()
                .join(",");

            let (count, detail) = if !compute_stats {
                (0, String::new())
            } else {
                match ci.using {
                    IndexMethod::BTree => {
                        let backing = format!("_dinky_idx_{}", ci.name.to_ascii_lowercase());
                        if tables_present.iter().any(|t| t == &backing) {
                            let mut tx = db.engine().begin(IsolationMode::Si);
                            let rows = tx.scan_all(&backing).unwrap_or_default();
                            tx.rollback();
                            let key_bytes: usize =
                                rows.iter().map(|(kk, vv)| kk.len() + vv.len()).sum();
                            (rows.len(), format!("backing={backing} bytes={key_bytes}"))
                        } else {
                            (0, "backing=missing".to_string())
                        }
                    }
                    IndexMethod::Bm25 => {
                        let tkey = ci.table.to_ascii_lowercase();
                        let col_idx = catalog.get_table(&ci.table).and_then(|s| {
                            ci.columns.first().and_then(|fc| {
                                s.columns
                                    .iter()
                                    .position(|c| c.name.eq_ignore_ascii_case(&fc.name))
                            })
                        });
                        if let Some(cidx) = col_idx {
                            let mut bm25 = Bm25Index::with_options(DEFAULT_K1, DEFAULT_B, true);
                            let mut tx = db.engine().begin(IsolationMode::Si);
                            let rows = tx.scan_all(&tkey).unwrap_or_default();
                            tx.rollback();
                            for (idx, (_, raw)) in rows.iter().enumerate() {
                                if let Ok(vals) = decode_row(raw) {
                                    if let Some(Value::Text(s)) = vals.get(cidx) {
                                        bm25.index_doc((idx + 1) as u64, s);
                                    }
                                }
                            }
                            (
                                bm25.len(),
                                format!("terms={} avgdl={:.1}", bm25.term_count(), bm25.avgdl()),
                            )
                        } else {
                            (0, "column_missing".to_string())
                        }
                    }
                    IndexMethod::Vamana => {
                        let tkey = ci.table.to_ascii_lowercase();
                        let col_idx = catalog.get_table(&ci.table).and_then(|s| {
                            ci.columns.first().and_then(|fc| {
                                s.columns
                                    .iter()
                                    .position(|c| c.name.eq_ignore_ascii_case(&fc.name))
                            })
                        });
                        if let Some(cidx) = col_idx {
                            let mut tx = db.engine().begin(IsolationMode::Si);
                            let rows = tx.scan_all(&tkey).unwrap_or_default();
                            tx.rollback();
                            let mut vec_count = 0usize;
                            let mut dim = 0usize;
                            for (_, raw) in &rows {
                                if let Ok(vals) = decode_row(raw) {
                                    if let Some(val) = vals.get(cidx) {
                                        if let Ok(Some(v)) = extract_vector_value(val) {
                                            dim = v.len();
                                            vec_count += 1;
                                        }
                                    }
                                }
                            }
                            (
                                vec_count,
                                format!("dim={dim} R={DEFAULT_VAMANA_R} L={DEFAULT_VAMANA_L}"),
                            )
                        } else {
                            (0, "column_missing".to_string())
                        }
                    }
                }
            };

            out.push(IndexCatalogItem {
                name: ci.name,
                table: ci.table,
                kind,
                unique: ci.unique,
                columns: cols,
                partial: ci.where_clause.is_some(),
                ddl,
                entries: count,
                detail,
            });
        } else if k.starts_with("vtable:") {
            let Ok(stmts) = parse_sql(&ddl) else {
                continue;
            };
            let Some(Statement::CreateVirtualTable(cvt)) = stmts.into_iter().next() else {
                continue;
            };
            let entries_cnt = if compute_stats {
                let tkey = cvt.name.to_ascii_lowercase();
                if tables_present.iter().any(|t| t == &tkey) {
                    let mut tx = db.engine().begin(IsolationMode::Si);
                    let r = tx.scan_all(&tkey).map(|v| v.len()).unwrap_or(0);
                    tx.rollback();
                    r
                } else {
                    0
                }
            } else {
                0
            };
            out.push(IndexCatalogItem {
                name: cvt.name.clone(),
                table: cvt.name,
                kind: "RTREE",
                unique: false,
                columns: cvt.args.join(","),
                partial: false,
                ddl,
                entries: entries_cnt,
                detail: format!("module={}", cvt.module),
            });
        }
    }
    out.sort_by(|a, b| a.table.cmp(&b.table).then_with(|| a.name.cmp(&b.name)));
    out
}

pub fn run_index(args: &[String]) -> ExitCode {
    match args.first().map(String::as_str) {
        Some("list") | Some("ls") => run_index_inspect(&args[1..], false),
        Some("stats") => run_index_inspect(&args[1..], true),
        Some("rebuild") => run_index_rebuild(&args[1..]),
        _ => {
            ai::print_err(
                "usage: dinky index <list|stats|rebuild> <path.dinky> [name_or_table] [--json | --ai] [--top <N>]",
                None,
            );
            ExitCode::FAILURE
        }
    }
}

fn run_index_inspect(args: &[String], with_stats: bool) -> ExitCode {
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
    let Some(db_path_str) = pos.first() else {
        ai::print_err(
            "usage: dinky index <list|stats> <path.dinky> [name_or_table] [--json | --ai] [--top <N>]",
            None,
        );
        return ExitCode::FAILURE;
    };
    let db = match open_ro(Path::new(db_path_str)) {
        Ok(d) => d,
        Err(e) => {
            ai::print_err(&e, None);
            return ExitCode::FAILURE;
        }
    };
    let filter = pos.get(1).map(|s| s.to_ascii_lowercase());
    let mut items = collect_indexes(&db, with_stats);
    if let Some(ref f) = filter {
        items
            .retain(|it| it.name.to_ascii_lowercase() == *f || it.table.to_ascii_lowercase() == *f);
    }

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let total = items.len();
    let shown = ai::effective_limit(top, total);
    let action = if with_stats { "stats" } else { "list" };

    if json_out {
        let rows_json: Vec<serde_json::Value> = items
            .iter()
            .take(shown)
            .map(|it| {
                serde_json::json!({
                    "name": it.name,
                    "table": it.table,
                    "kind": it.kind,
                    "unique": it.unique,
                    "columns": it.columns,
                    "partial": it.partial,
                    "entries": if with_stats { Some(it.entries) } else { None },
                    "detail": if with_stats { Some(&it.detail) } else { None },
                    "ddl": it.ddl,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "action": action,
                "indexes_total": total,
                "indexes": rows_json,
                "elapsed_ms": elapsed_ms,
            })
        );
    } else if ai_out {
        println!(
            "@dinky cmd=index action={action} indexes={total} ms={}",
            ai::format_f64_2(elapsed_ms),
        );
        if total > 0 {
            if with_stats {
                println!("#indexes[{shown}/{total}]\tname\ttable\tkind\tunique\tcolumns\tentries\tdetail");
                for it in items.iter().take(shown) {
                    println!(
                        "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                        ai::sanitize_ai_cell(&it.name, 48),
                        ai::sanitize_ai_cell(&it.table, 48),
                        it.kind,
                        it.unique,
                        ai::sanitize_ai_cell(&it.columns, 48),
                        it.entries,
                        ai::sanitize_ai_cell(&it.detail, 64),
                    );
                }
            } else {
                println!("#indexes[{shown}/{total}]\tname\ttable\tkind\tunique\tpartial\tcolumns");
                for it in items.iter().take(shown) {
                    println!(
                        "{}\t{}\t{}\t{}\t{}\t{}",
                        ai::sanitize_ai_cell(&it.name, 48),
                        ai::sanitize_ai_cell(&it.table, 48),
                        it.kind,
                        it.unique,
                        it.partial,
                        ai::sanitize_ai_cell(&it.columns, 64),
                    );
                }
            }
            let mut tail = String::new();
            ai::emit_omitted(&mut tail, shown, total, &format!("--top {total}"));
            print!("{tail}");
        }
    } else if total == 0 {
        println!("No secondary/search indexes found in '{db_path_str}'.");
    } else {
        println!(
            "Indexes in '{db_path_str}' ({total} total, {:.2} ms):",
            elapsed_ms
        );
        for it in items.iter().take(shown) {
            if with_stats {
                println!(
                    "  {:<24} {:<7} on {}({}) entries={} {}",
                    it.name, it.kind, it.table, it.columns, it.entries, it.detail
                );
            } else {
                println!(
                    "  {:<24} {:<7} {}on {}({})",
                    it.name,
                    it.kind,
                    if it.unique { "UNIQUE " } else { "" },
                    it.table,
                    it.columns,
                );
            }
        }
    }
    ExitCode::SUCCESS
}

fn run_index_rebuild(args: &[String]) -> ExitCode {
    let started = Instant::now();
    let mut pos: Vec<String> = Vec::new();
    let mut json_out = false;
    let mut ai_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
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
    let Some(db_path_str) = pos.first() else {
        ai::print_err(
            "usage: dinky index rebuild <path.dinky> [name_or_table] [--json | --ai]",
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
    let filter = pos.get(1).map(|s| s.to_ascii_lowercase());
    let items: Vec<IndexCatalogItem> = collect_indexes(&db, false)
        .into_iter()
        .filter(|it| it.kind != "RTREE")
        .filter(|it| {
            filter.as_ref().is_none_or(|f| {
                it.name.to_ascii_lowercase() == *f || it.table.to_ascii_lowercase() == *f
            })
        })
        .collect();

    let qe = db.query_engine();
    let mut rebuilt = Vec::new();
    for it in &items {
        let drop_sql = format!("DROP INDEX IF EXISTS {}", it.name);
        if let Err(e) = qe.execute_sql(&drop_sql) {
            ai::print_err(&format!("failed to drop index '{}': {e}", it.name), None);
            return ExitCode::FAILURE;
        }
        if let Err(e) = qe.execute_sql(&it.ddl) {
            ai::print_err(
                &format!("failed to recreate index '{}': {e}", it.name),
                None,
            );
            return ExitCode::FAILURE;
        }
        rebuilt.push(it.name.clone());
    }
    if let Err(e) = db.checkpoint() {
        ai::print_err(&format!("checkpoint after index rebuild failed: {e}"), None);
        return ExitCode::FAILURE;
    }

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    if json_out {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "rebuilt_count": rebuilt.len(),
                "rebuilt": rebuilt,
                "elapsed_ms": elapsed_ms,
            })
        );
    } else if ai_out {
        println!(
            "@dinky cmd=index action=rebuild rebuilt={} ms={}",
            rebuilt.len(),
            ai::format_f64_2(elapsed_ms),
        );
    } else {
        println!(
            "Rebuilt {} index(es) in '{}' ({:.2} ms)",
            rebuilt.len(),
            db_path_str,
            elapsed_ms
        );
    }
    ExitCode::SUCCESS
}

// ============================================================================
// 3. `dinky live <list|inspect|query>` — Incremental Z-set LIVE VIEWs
// ============================================================================

struct LiveViewInfo {
    name: String,
    ddl: String,
    columns: Vec<String>,
    row_count: usize,
}

fn collect_live_views(db: &Database) -> Vec<LiveViewInfo> {
    let entries = scan_catalog_entries(db);
    let qe = db.query_engine();
    let mut out = Vec::new();
    for (k, ddl) in entries {
        if !k.starts_with("view:") {
            continue;
        }
        let Ok(stmts) = parse_sql(&ddl) else {
            continue;
        };
        let Some(Statement::CreateView(cv)) = stmts.into_iter().next() else {
            continue;
        };
        if !cv.live {
            continue;
        }
        let (columns, row_count) = match qe.execute_sql(&format!("SELECT * FROM {}", cv.name)) {
            Ok(ExecResult::Rows { columns, rows }) => (columns, rows.len()),
            _ => (Vec::new(), 0),
        };
        out.push(LiveViewInfo {
            name: cv.name,
            ddl,
            columns,
            row_count,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

pub fn run_live(args: &[String]) -> ExitCode {
    match args.first().map(String::as_str) {
        Some("list") | Some("ls") => run_live_list(&args[1..]),
        Some("inspect") => run_live_inspect(&args[1..], false),
        Some("query") => run_live_inspect(&args[1..], true),
        _ => {
            ai::print_err(
                "usage: dinky live <list|inspect|query> <path.dinky> [view_name] [--json | --ai] [--top <N>]",
                None,
            );
            ExitCode::FAILURE
        }
    }
}

fn run_live_list(args: &[String]) -> ExitCode {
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
            "usage: dinky live list <path.dinky> [--json | --ai] [--top <N>]",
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
    let views = collect_live_views(&db);
    let total = views.len();
    let shown = ai::effective_limit(top, total);
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;

    if json_out {
        let items: Vec<serde_json::Value> = views
            .iter()
            .take(shown)
            .map(|v| {
                serde_json::json!({
                    "name": v.name,
                    "columns": v.columns,
                    "rows": v.row_count,
                    "ddl": v.ddl,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "live_views_total": total,
                "live_views": items,
                "elapsed_ms": elapsed_ms,
            })
        );
    } else if ai_out {
        println!(
            "@dinky cmd=live action=list views={total} ms={}",
            ai::format_f64_2(elapsed_ms),
        );
        if total > 0 {
            println!("#views[{shown}/{total}]\tname\trows\tcols\tcolumns");
            for v in views.iter().take(shown) {
                println!(
                    "{}\t{}\t{}\t{}",
                    ai::sanitize_ai_cell(&v.name, 48),
                    v.row_count,
                    v.columns.len(),
                    ai::sanitize_ai_cell(&v.columns.join(","), 64),
                );
            }
            let mut tail = String::new();
            ai::emit_omitted(&mut tail, shown, total, &format!("--top {total}"));
            print!("{tail}");
        }
    } else if total == 0 {
        println!(
            "No CREATE LIVE VIEW definitions in '{}'.",
            db_path.display()
        );
    } else {
        println!("Live views in '{}' ({total} total):", db_path.display());
        for v in views.iter().take(shown) {
            println!(
                "  {:<24} rows={:<8} cols=({})",
                v.name,
                v.row_count,
                v.columns.join(", ")
            );
        }
    }
    ExitCode::SUCCESS
}

fn run_live_inspect(args: &[String], query_only: bool) -> ExitCode {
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
    if pos.len() < 2 {
        ai::print_err(
            "usage: dinky live <inspect|query> <path.dinky> <view_name> [--json | --ai] [--top <N>]",
            None,
        );
        return ExitCode::FAILURE;
    }

    let db = match open_ro(Path::new(&pos[0])) {
        Ok(d) => d,
        Err(e) => {
            ai::print_err(&e, None);
            return ExitCode::FAILURE;
        }
    };
    let view_name = &pos[1];
    let views = collect_live_views(&db);
    let Some(info) = views
        .into_iter()
        .find(|v| v.name.eq_ignore_ascii_case(view_name))
    else {
        ai::print_err(&format!("live view '{view_name}' not found"), None);
        return ExitCode::FAILURE;
    };

    let qe = db.query_engine();
    let (columns, rows) = match qe.execute_sql(&format!("SELECT * FROM {}", info.name)) {
        Ok(ExecResult::Rows { columns, rows }) => (columns, rows),
        Ok(_) => (Vec::new(), Vec::new()),
        Err(e) => {
            ai::print_err(
                &format!("failed to query live view '{}': {e}", info.name),
                None,
            );
            return ExitCode::FAILURE;
        }
    };

    let total = rows.len();
    let shown = ai::effective_limit(top, total);
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let action = if query_only { "query" } else { "inspect" };

    if json_out {
        let rows_json: Vec<serde_json::Value> = rows
            .iter()
            .take(shown)
            .map(|r| {
                let mut obj = serde_json::Map::new();
                for (c, v) in columns.iter().zip(r.iter()) {
                    obj.insert(c.clone(), value_to_json(v));
                }
                serde_json::Value::Object(obj)
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "action": action,
                "name": info.name,
                "ddl": info.ddl,
                "columns": columns,
                "rows_total": total,
                "rows": rows_json,
                "elapsed_ms": elapsed_ms,
            })
        );
    } else if ai_out {
        println!(
            "@dinky cmd=live action={action} name={} rows={total} cols={} ms={}",
            ai::sanitize_ai_scalar(&info.name, 48),
            columns.len(),
            ai::format_f64_2(elapsed_ms),
        );
        if total > 0 && !columns.is_empty() {
            print!("#rows[{shown}/{total}]");
            for c in &columns {
                print!("\t{}", ai::sanitize_ai_cell(c, 48));
            }
            println!();
            for row in rows.iter().take(shown) {
                for (ci, v) in row.iter().enumerate() {
                    if ci > 0 {
                        print!("\t");
                    }
                    print!("{}", ai::format_ai_value(v, ai::DEFAULT_AI_CELL_CAP));
                }
                println!();
            }
            let mut tail = String::new();
            ai::emit_omitted(&mut tail, shown, total, &format!("--top {total}"));
            print!("{tail}");
        }
    } else {
        if !query_only {
            println!(
                "Live view '{}' ({total} row(s), {:.2} ms)",
                info.name, elapsed_ms
            );
            println!("  DDL: {}", info.ddl);
        }
        println!("  {}", columns.join("\t"));
        for row in rows.iter().take(shown) {
            let line: Vec<String> = row.iter().map(|v| ai::format_ai_value(v, 64)).collect();
            println!("  {}", line.join("\t"));
        }
    }
    ExitCode::SUCCESS
}

fn value_to_json(v: &Value) -> serde_json::Value {
    match v {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::json!(b),
        Value::Int(i) => serde_json::json!(i),
        Value::Float(f) => serde_json::json!(f),
        Value::Text(s) => serde_json::json!(s),
        other => serde_json::json!(ai::format_ai_value(other, 128)),
    }
}

// ============================================================================
// 4. `dinky json <schema|stats>` — Auto-shredded subcolumnar JSONB diagnostics
// ============================================================================

fn shred_type_name(t: ShredType) -> &'static str {
    match t {
        ShredType::Int => "INT",
        ShredType::Float => "FLOAT",
        ShredType::Bool => "BOOL",
        ShredType::Text => "TEXT",
    }
}

pub fn run_json(args: &[String]) -> ExitCode {
    let action = match args.first().map(String::as_str) {
        Some("schema") => "schema",
        Some("stats") => "stats",
        _ => {
            ai::print_err(
                "usage: dinky json <schema|stats> <path.dinky> <table> <column> [--min-presence <0..1>] [--max-paths <N>] [--json | --ai] [--top <N>]",
                None,
            );
            return ExitCode::FAILURE;
        }
    };

    let started = Instant::now();
    let mut pos: Vec<String> = Vec::new();
    let mut cfg = ShredConfig::default();
    let mut json_out = false;
    let mut ai_out = false;
    let mut top = ai::DEFAULT_TOP;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--min-presence" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    ai::print_err("--min-presence requires a float in [0.0, 1.0]", None);
                    return ExitCode::FAILURE;
                };
                match v.parse::<f64>() {
                    Ok(f) if (0.0..=1.0).contains(&f) => cfg.min_presence_ratio = f,
                    _ => {
                        ai::print_err(&format!("invalid --min-presence '{v}'"), None);
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--max-paths" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    ai::print_err("--max-paths requires a positive integer", None);
                    return ExitCode::FAILURE;
                };
                match v.parse::<usize>() {
                    Ok(n) if n > 0 => cfg.max_shredded_paths = n,
                    _ => {
                        ai::print_err(&format!("invalid --max-paths '{v}'"), None);
                        return ExitCode::FAILURE;
                    }
                }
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
            "usage: dinky json <schema|stats> <path.dinky> <table> <column> [--min-presence <0..1>] [--max-paths <N>] [--json | --ai] [--top <N>]",
            None,
        );
        return ExitCode::FAILURE;
    }

    let db = match open_ro(Path::new(&pos[0])) {
        Ok(d) => d,
        Err(e) => {
            ai::print_err(&e, None);
            return ExitCode::FAILURE;
        }
    };
    let catalog = db.catalog_snapshot();
    let Some(schema) = catalog.get_table(&pos[1]) else {
        ai::print_err(&format!("SQL table '{}' not found", pos[1]), None);
        return ExitCode::FAILURE;
    };
    let Some(col_idx) = schema
        .columns
        .iter()
        .position(|c| c.name.eq_ignore_ascii_case(&pos[2]))
    else {
        ai::print_err(
            &format!("column '{}' not found in table '{}'", pos[2], schema.name),
            None,
        );
        return ExitCode::FAILURE;
    };

    let tkey = schema.name.to_ascii_lowercase();
    let mut tx = db.engine().begin(IsolationMode::Si);
    let kvs = match tx.scan_all(&tkey) {
        Ok(r) => r,
        Err(e) => {
            tx.rollback();
            ai::print_err(
                &format!("failed to scan table '{}': {e}", schema.name),
                None,
            );
            return ExitCode::FAILURE;
        }
    };
    tx.rollback();

    let mut owned_docs: Vec<String> = Vec::with_capacity(kvs.len());
    let mut null_rows = 0usize;
    let mut non_json_rows = 0usize;
    for (_, raw) in &kvs {
        let Ok(row) = decode_row(raw) else {
            continue;
        };
        match row.get(col_idx) {
            Some(Value::Null) | None => null_rows += 1,
            Some(Value::Text(s)) => owned_docs.push(s.clone()),
            Some(Value::Blob(b)) => match std::str::from_utf8(b) {
                Ok(s) => owned_docs.push(s.to_string()),
                Err(_) => non_json_rows += 1,
            },
            _ => non_json_rows += 1,
        }
    }

    let doc_refs: Vec<&str> = owned_docs.iter().map(String::as_str).collect();
    let shredded = match ShreddedJsonColumn::from_json_docs(&doc_refs, cfg) {
        Ok(s) => s,
        Err(e) => {
            ai::print_err(&format!("JSON shredding failed: {e}"), None);
            return ExitCode::FAILURE;
        }
    };

    let paths: Vec<(&str, ShredType)> = shredded.shredded_paths();
    let total = paths.len();
    let shown = ai::effective_limit(top, total);
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;

    if json_out {
        let paths_json: Vec<serde_json::Value> = paths
            .iter()
            .take(shown)
            .map(|(p, ty)| {
                serde_json::json!({
                    "path": p,
                    "type": shred_type_name(*ty),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "action": action,
                "table": schema.name,
                "column": schema.columns[col_idx].name,
                "rows_scanned": kvs.len(),
                "json_docs": shredded.row_count(),
                "null_rows": null_rows,
                "non_json_rows": non_json_rows,
                "promoted_paths_total": total,
                "raw_bytes": shredded.raw_bytes(),
                "encoded_bytes": shredded.encoded_bytes(),
                "compression_ratio": shredded.compression_ratio(),
                "min_presence_ratio": cfg.min_presence_ratio,
                "paths": paths_json,
                "elapsed_ms": elapsed_ms,
            })
        );
    } else if ai_out {
        println!(
            "@dinky cmd=json action={action} table={} col={} docs={} nulls={} promoted={} raw_bytes={} encoded_bytes={} ratio={} ms={}",
            ai::sanitize_ai_scalar(&schema.name, 48),
            ai::sanitize_ai_scalar(&schema.columns[col_idx].name, 48),
            shredded.row_count(),
            null_rows,
            total,
            shredded.raw_bytes(),
            shredded.encoded_bytes(),
            ai::format_f64_2(shredded.compression_ratio()),
            ai::format_f64_2(elapsed_ms),
        );
        if total > 0 {
            println!("#paths[{shown}/{total}]\tpath\ttype");
            for (p, ty) in paths.iter().take(shown) {
                println!("{}\t{}", ai::sanitize_ai_cell(p, 80), shred_type_name(*ty));
            }
            let mut tail = String::new();
            ai::emit_omitted(&mut tail, shown, total, &format!("--top {total}"));
            print!("{tail}");
        }
    } else {
        println!(
            "JSONB auto-shredding for '{}.{}' ({} docs, {} nulls, {} promoted subcolumns, {} B raw -> {} B encoded [{:.2}x], {:.2} ms):",
            schema.name,
            schema.columns[col_idx].name,
            shredded.row_count(),
            null_rows,
            total,
            shredded.raw_bytes(),
            shredded.encoded_bytes(),
            shredded.compression_ratio(),
            elapsed_ms,
        );
        for (p, ty) in paths.iter().take(shown) {
            println!("  {:<40} {}", p, shred_type_name(*ty));
        }
    }
    ExitCode::SUCCESS
}

// ============================================================================
// 5. `dinky migrate <status|up|verify>` — BLAKE3-checksummed SQL migrations
// ============================================================================

struct MigrationFile {
    version: String,
    name: String,
    checksum: String,
    sql: String,
}

#[derive(Clone)]
struct AppliedMigration {
    name: String,
    checksum: String,
    applied_at: i64,
}

enum MigrateTarget {
    Local(Database),
    Remote(DinkyClient),
}

impl MigrateTarget {
    fn exec_sql(&mut self, sql: &str) -> Result<(), String> {
        match self {
            Self::Local(db) => {
                let qe = db.query_engine();
                qe.execute_sql(sql)
                    .map(|_| ())
                    .map_err(|e| format!("SQL error: {e}"))
            }
            Self::Remote(client) => client
                .exec_sql(sql, &[])
                .map(|_| ())
                .map_err(|e| format!("remote SQL error: {e}")),
        }
    }

    fn query_applied(&mut self) -> Result<BTreeMap<String, AppliedMigration>, String> {
        let mut out = BTreeMap::new();
        let sql = format!(
            "SELECT version, name, checksum, applied_at FROM {MIGRATIONS_TABLE} ORDER BY version"
        );
        match self {
            Self::Local(db) => {
                if !db
                    .catalog_snapshot()
                    .table_names()
                    .iter()
                    .any(|t| t.eq_ignore_ascii_case(MIGRATIONS_TABLE))
                {
                    return Ok(out);
                }
                let qe = db.query_engine();
                if let Ok(ExecResult::Rows { rows, .. }) = qe.execute_sql(&sql) {
                    for row in rows {
                        if let (
                            Some(Value::Text(ver)),
                            Some(Value::Text(name)),
                            Some(Value::Text(ck)),
                            Some(Value::Int(ts)),
                        ) = (row.first(), row.get(1), row.get(2), row.get(3))
                        {
                            out.insert(
                                ver.clone(),
                                AppliedMigration {
                                    name: name.clone(),
                                    checksum: ck.clone(),
                                    applied_at: *ts,
                                },
                            );
                        }
                    }
                }
            }
            Self::Remote(client) => {
                if let Ok(res) = client.query_sql(&sql, &[]) {
                    for row in res.rows {
                        let vals = row.values();
                        if let (
                            Some(Value::Text(ver)),
                            Some(Value::Text(name)),
                            Some(Value::Text(ck)),
                            Some(Value::Int(ts)),
                        ) = (vals.first(), vals.get(1), vals.get(2), vals.get(3))
                        {
                            out.insert(
                                ver.clone(),
                                AppliedMigration {
                                    name: name.clone(),
                                    checksum: ck.clone(),
                                    applied_at: *ts,
                                },
                            );
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    fn ensure_table(&mut self) -> Result<(), String> {
        self.exec_sql(&format!(
            "CREATE TABLE IF NOT EXISTS {MIGRATIONS_TABLE} (version TEXT PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at INT NOT NULL)"
        ))
    }

    fn record_applied(&mut self, mf: &MigrationFile, applied_at: i64) -> Result<(), String> {
        let esc = |s: &str| s.replace('\'', "''");
        let sql = format!(
            "INSERT INTO {MIGRATIONS_TABLE} (version, name, checksum, applied_at) VALUES ('{}', '{}', '{}', {applied_at})",
            esc(&mf.version),
            esc(&mf.name),
            esc(&mf.checksum),
        );
        self.exec_sql(&sql)
    }

    fn checkpoint(&mut self) -> Result<(), String> {
        if let Self::Local(db) = self {
            db.checkpoint()
                .map_err(|e| format!("checkpoint failed: {e}"))?;
        }
        Ok(())
    }
}

fn load_migration_files(dir: &Path) -> Result<Vec<MigrationFile>, String> {
    let rd = fs::read_dir(dir)
        .map_err(|e| format!("failed to read migrations dir '{}': {e}", dir.display()))?;
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in rd {
        let entry = entry.map_err(|e| format!("dir read error: {e}"))?;
        let p = entry.path();
        if p.is_file()
            && p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("sql"))
        {
            paths.push(p);
        }
    }
    paths.sort();

    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        let fname = p
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("non-UTF8 migration filename '{}'", p.display()))?;
        let stem = fname.strip_suffix(".sql").unwrap_or(fname);
        let (version, name) = match stem.split_once('_') {
            Some((v, n)) => (v.to_string(), n.to_string()),
            None => (stem.to_string(), stem.to_string()),
        };
        let sql = fs::read_to_string(&p)
            .map_err(|e| format!("failed to read migration '{}': {e}", p.display()))?;
        let checksum = hex_32(&blake3_bytes(sql.as_bytes()));
        out.push(MigrationFile {
            version,
            name,
            checksum,
            sql,
        });
    }
    Ok(out)
}

pub fn run_migrate(args: &[String]) -> ExitCode {
    let action = match args.first().map(String::as_str) {
        Some("status") => "status",
        Some("up") => "up",
        Some("verify") => "verify",
        _ => {
            ai::print_err(
                "usage: dinky migrate <status|up|verify> (<path.dinky> | -h <HOST> -D <DB>) --dir <migrations/> [--dry-run] [--json | --ai] [--top <N>]",
                None,
            );
            return ExitCode::FAILURE;
        }
    };

    let started = Instant::now();
    let mut pos: Vec<String> = Vec::new();
    let mut host: Option<String> = None;
    let mut port: u16 = DEFAULT_DINKY_RPC_PORT;
    let mut socket: Option<PathBuf> = None;
    let mut db_name: Option<String> = None;
    let mut password: Option<String> = None;
    let mut dir: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut json_out = false;
    let mut ai_out = false;
    let mut top = ai::DEFAULT_TOP;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--host" => {
                i += 1;
                host = args.get(i).cloned();
            }
            "-P" | "--port" => {
                i += 1;
                if let Some(p) = args.get(i).and_then(|s| s.parse::<u16>().ok()) {
                    port = p;
                } else {
                    ai::print_err("invalid --port", None);
                    return ExitCode::FAILURE;
                }
            }
            "-S" | "--socket" => {
                i += 1;
                socket = args.get(i).map(PathBuf::from);
            }
            "-D" | "--database" => {
                i += 1;
                db_name = args.get(i).cloned();
            }
            "-p" | "--password" => {
                i += 1;
                password = args.get(i).cloned();
            }
            "--dir" | "-d" => {
                i += 1;
                dir = args.get(i).map(PathBuf::from);
            }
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
    let Some(dir) = dir else {
        ai::print_err("missing required --dir <migrations/>", None);
        return ExitCode::FAILURE;
    };

    let files = match load_migration_files(&dir) {
        Ok(f) => f,
        Err(e) => {
            ai::print_err(&e, None);
            return ExitCode::FAILURE;
        }
    };

    let read_only = action != "up" || dry_run;
    let mut target = if host.is_some() || socket.is_some() {
        let client_res = if let Some(ref sock) = socket {
            if let Some(ref dbn) = db_name {
                DinkyClient::connect_db(sock, dbn, password.as_deref())
            } else {
                DinkyClient::connect(sock)
            }
        } else {
            let h = host.as_deref().unwrap_or("127.0.0.1");
            let addr_str = format!("{h}:{port}");
            let Ok(addr) = addr_str.parse::<SocketAddr>() else {
                ai::print_err(&format!("invalid host:port '{addr_str}'"), None);
                return ExitCode::FAILURE;
            };
            if let Some(ref dbn) = db_name {
                DinkyClient::connect_tcp_db(addr, dbn, password.as_deref())
            } else {
                DinkyClient::connect_tcp(addr)
            }
        };
        match client_res {
            Ok(c) => MigrateTarget::Remote(c),
            Err(e) => {
                ai::print_err(&format!("remote connect failed: {e}"), None);
                return ExitCode::FAILURE;
            }
        }
    } else if let Some(p) = pos.first() {
        let path = Path::new(p);
        let db = if read_only {
            open_ro(path)
        } else {
            open_rw(path)
        };
        match db {
            Ok(d) => MigrateTarget::Local(d),
            Err(e) => {
                ai::print_err(&e, None);
                return ExitCode::FAILURE;
            }
        }
    } else {
        ai::print_err(
            "missing database target (<path.dinky> or -h <HOST> -D <DB>)",
            None,
        );
        return ExitCode::FAILURE;
    };

    let applied = match target.query_applied() {
        Ok(m) => m,
        Err(e) => {
            ai::print_err(&e, None);
            return ExitCode::FAILURE;
        }
    };

    struct MigRow {
        version: String,
        name: String,
        status: &'static str,
        checksum: String,
        applied_at: Option<i64>,
    }

    let mut rows: Vec<MigRow> = Vec::new();
    let mut drift_count = 0usize;
    let mut applied_now = 0usize;
    let mut pending_count = 0usize;

    // 1. Check all files on disk against applied records.
    let mut seen_versions = std::collections::HashSet::new();
    for mf in &files {
        seen_versions.insert(mf.version.clone());
        if let Some(rec) = applied.get(&mf.version) {
            if rec.checksum != mf.checksum {
                drift_count += 1;
                rows.push(MigRow {
                    version: mf.version.clone(),
                    name: mf.name.clone(),
                    status: "checksum_drift",
                    checksum: mf.checksum.clone(),
                    applied_at: Some(rec.applied_at),
                });
            } else {
                rows.push(MigRow {
                    version: mf.version.clone(),
                    name: mf.name.clone(),
                    status: "applied",
                    checksum: mf.checksum.clone(),
                    applied_at: Some(rec.applied_at),
                });
            }
        } else {
            pending_count += 1;
            rows.push(MigRow {
                version: mf.version.clone(),
                name: mf.name.clone(),
                status: "pending",
                checksum: mf.checksum.clone(),
                applied_at: None,
            });
        }
    }
    // Also detect applied migrations missing from `--dir`.
    for (ver, rec) in &applied {
        if !seen_versions.contains(ver) {
            drift_count += 1;
            rows.push(MigRow {
                version: ver.clone(),
                name: rec.name.clone(),
                status: "missing_file",
                checksum: rec.checksum.clone(),
                applied_at: Some(rec.applied_at),
            });
        }
    }
    rows.sort_by(|a, b| a.version.cmp(&b.version));

    // 2. For `up`, refuse to run if any applied migration drifted; otherwise execute pending ones.
    if action == "up" {
        if drift_count > 0 {
            ai::print_err(
                &format!("refusing to migrate: {drift_count} applied migration(s) have checksum drift or missing files"),
                Some("run `dinky migrate verify` to inspect drift"),
            );
            return ExitCode::FAILURE;
        }
        if pending_count > 0 && !dry_run {
            if let Err(e) = target.ensure_table() {
                ai::print_err(&format!("failed to create {MIGRATIONS_TABLE}: {e}"), None);
                return ExitCode::FAILURE;
            }
            for mf in &files {
                if applied.contains_key(&mf.version) {
                    continue;
                }
                // Parse and execute each SQL statement in the migration script in order.
                let stmts = match parse_sql(&mf.sql) {
                    Ok(s) => s,
                    Err(e) => {
                        ai::print_err(&format!("migration {} parse error: {e}", mf.version), None);
                        return ExitCode::FAILURE;
                    }
                };
                if !stmts.is_empty() {
                    // Split by statement boundaries cleanly using naive semicolon splitter respecting quotes.
                    for stmt_sql in split_sql_statements(&mf.sql) {
                        if let Err(e) = target.exec_sql(&stmt_sql) {
                            ai::print_err(&format!("migration {} failed: {e}", mf.version), None);
                            return ExitCode::FAILURE;
                        }
                    }
                }
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                if let Err(e) = target.record_applied(mf, now) {
                    ai::print_err(
                        &format!("failed to record migration {}: {e}", mf.version),
                        None,
                    );
                    return ExitCode::FAILURE;
                }
                applied_now += 1;
                if let Some(r) = rows.iter_mut().find(|r| r.version == mf.version) {
                    r.status = "applied_now";
                    r.applied_at = Some(now);
                }
            }
            if let Err(e) = target.checkpoint() {
                ai::print_err(&e, None);
                return ExitCode::FAILURE;
            }
            pending_count = 0;
        }
    }

    let ok = !(action == "verify" && drift_count > 0);
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let total = rows.len();
    let shown = ai::effective_limit(top, total);

    if json_out {
        let items: Vec<serde_json::Value> = rows
            .iter()
            .take(shown)
            .map(|r| {
                serde_json::json!({
                    "version": r.version,
                    "name": r.name,
                    "status": r.status,
                    "checksum": r.checksum,
                    "applied_at": r.applied_at,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "ok": ok,
                "action": action,
                "dry_run": dry_run,
                "migrations_total": total,
                "applied_now": applied_now,
                "pending": pending_count,
                "drift": drift_count,
                "migrations": items,
                "elapsed_ms": elapsed_ms,
            })
        );
    } else if ai_out {
        println!(
            "@dinky cmd=migrate action={action} ok={ok} dry_run={dry_run} total={total} applied_now={applied_now} pending={pending_count} drift={drift_count} ms={}",
            ai::format_f64_2(elapsed_ms),
        );
        if total > 0 {
            println!("#migrations[{shown}/{total}]\tversion\tname\tstatus\tchecksum\tapplied_at");
            for r in rows.iter().take(shown) {
                println!(
                    "{}\t{}\t{}\t{}\t{}",
                    ai::sanitize_ai_cell(&r.version, 32),
                    ai::sanitize_ai_cell(&r.name, 48),
                    r.status,
                    &r.checksum[..12.min(r.checksum.len())],
                    r.applied_at
                        .map_or_else(|| "-".to_string(), |t| t.to_string()),
                );
            }
            let mut tail = String::new();
            ai::emit_omitted(&mut tail, shown, total, &format!("--top {total}"));
            print!("{tail}");
        }
    } else {
        println!(
            "Migrations [{action}] (total={total}, applied_now={applied_now}, pending={pending_count}, drift={drift_count}, {:.2} ms):",
            elapsed_ms
        );
        for r in rows.iter().take(shown) {
            println!(
                "  {:<12} {:<24} {:<15} {}",
                r.version,
                r.name,
                r.status,
                &r.checksum[..12.min(r.checksum.len())],
            );
        }
    }

    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Splits a multi-statement SQL migration script on top-level `;` respecting single/double quotes and `--` comments.
fn split_sql_statements(sql: &str) -> Vec<String> {
    let mut stmts = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut in_line_comment = false;
    let bytes = sql.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if in_line_comment {
            if ch == '\n' {
                in_line_comment = false;
                cur.push(ch);
            }
            i += 1;
            continue;
        }
        if !in_single && !in_double && ch == '-' && bytes.get(i + 1) == Some(&b'-') {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            cur.push(ch);
            i += 1;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            cur.push(ch);
            i += 1;
            continue;
        }
        if ch == ';' && !in_single && !in_double {
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                stmts.push(trimmed.to_string());
            }
            cur.clear();
            i += 1;
            continue;
        }
        cur.push(ch);
        i += 1;
    }
    let trimmed = cur.trim();
    if !trimmed.is_empty() {
        stmts.push(trimmed.to_string());
    }
    stmts
}
