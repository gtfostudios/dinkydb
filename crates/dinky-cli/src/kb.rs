//! Persistent Markdown knowledge-base engine (`dinky kb`) backed by `.dinky` (`EdgeFlash`).
//!
//! Markdown files on disk remain the source of truth; `kb.dinky` is a disposable compiled index
//! storing metadata, sections, tag/category inverted rows, and BLAKE3 incremental sync state.
//! Queries use `dinkydb_search::Bm25Index` (Block-Max WAND) after tag/category/os intersection.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use dinkydb::{Database, DinkyConfig, DurabilityMode, NamedProfile};
use dinkydb_search::Bm25Index;
use dinkydb_sec::blake3_bytes;
use serde::{Deserialize, Serialize};

use crate::ai;

const TBL_DOCS: &str = "kb_docs";
const TBL_SECTIONS: &str = "kb_sections";
const TBL_TAGS: &str = "kb_tags";
const TBL_CATS: &str = "kb_cats";
const DEFAULT_TTL_DAYS: i64 = 180;
const AUTO_FULL_TOKEN_LIMIT: usize = 400;
const RANGE_HI_BYTE: u8 = 0xFF;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DocRecord {
    doc_id: u64,
    id: String,
    path: String,
    title: String,
    category: String,
    tags: Vec<String>,
    os: Vec<String>,
    verified_at: Option<String>,
    freshness_days: i64,
    summary: String,
    refs: Vec<String>,
    est_tokens: usize,
    section_count: usize,
    mtime_secs: u64,
    file_len: u64,
    blake3_hex: String,
    body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SectionRecord {
    doc_id: u64,
    idx: u32,
    heading: String,
    level: u8,
    start_line: usize,
    end_line: usize,
    est_tokens: usize,
    body: String,
}

#[derive(Debug, Default)]
struct KbOptions {
    sources: Vec<PathBuf>,
    index_path: Option<PathBuf>,
    config_path: Option<PathBuf>,
    default_ttl_days: i64,
    ai_out: bool,
    json_out: bool,
    top_override: Option<usize>,
    rest: Vec<String>,
}

impl KbOptions {
    fn effective_top(&self) -> usize {
        self.top_override.unwrap_or(ai::DEFAULT_TOP)
    }
}

#[derive(Debug, Default)]
struct SyncStats {
    added: usize,
    updated: usize,
    pruned: usize,
    unchanged: usize,
    total_docs: usize,
    total_sections: usize,
    total_tags: usize,
    checkpointed: bool,
}

pub fn run(args: &[String]) -> ExitCode {
    let wants_ai = args.iter().any(|a| a == "--ai");
    let opts = match parse_options(args) {
        Ok(o) => o,
        Err(msg) => {
            if wants_ai {
                ai::print_err(&msg, None);
            } else {
                eprintln!("dinky kb: {msg}");
            }
            return ExitCode::from(2);
        }
    };

    if let Err(code) = ai::check_ai_json_conflict(opts.ai_out, opts.json_out) {
        return code;
    }
    if opts.json_out {
        eprintln!("dinky kb: --json is not supported on 'dinky kb' (use --ai)");
        return ExitCode::from(2);
    }

    if opts.rest.is_empty() || matches!(opts.rest[0].as_str(), "-h" | "--help" | "help") {
        if opts.rest.is_empty() && opts.ai_out {
            ai::print_err(
                "missing kb subcommand",
                Some("index|search|tags|peek|get|refs|stale|status"),
            );
            return ExitCode::from(2);
        }
        print_usage();
        return if opts.rest.is_empty() {
            ExitCode::from(2)
        } else {
            ExitCode::SUCCESS
        };
    }

    let Some(index_path) = opts.index_path.clone() else {
        let msg = "no index path configured (pass --index <kb.dinky> or set ZING_KB_INDEX)";
        if opts.ai_out {
            ai::print_err(msg, None);
        } else {
            eprintln!("dinky kb: {msg}");
        }
        return ExitCode::from(2);
    };

    let db = match open_kb_db(&index_path) {
        Ok(d) => d,
        Err(e) => {
            if opts.ai_out {
                ai::print_err(
                    &format!("failed to open {}: {e}", index_path.display()),
                    None,
                );
            } else {
                eprintln!("dinky kb: failed to open {}: {e}", index_path.display());
            }
            return ExitCode::FAILURE;
        }
    };

    let today = current_epoch_day();
    match opts.rest[0].as_str() {
        "index" => match sync_sources(&db, &opts.sources, opts.default_ttl_days) {
            Ok(st) => {
                if opts.ai_out {
                    println!(
                        "@dinky cmd=kb sub=index docs={} sections={} tags={} added={} updated={} pruned={} unchanged={} checkpointed={}",
                        st.total_docs,
                        st.total_sections,
                        st.total_tags,
                        st.added,
                        st.updated,
                        st.pruned,
                        st.unchanged,
                        st.checkpointed
                    );
                } else {
                    println!(
                        "indexed {} docs ({} sections, {} tags) [added={}, updated={}, pruned={}, unchanged={}, checkpointed={}]",
                        st.total_docs,
                        st.total_sections,
                        st.total_tags,
                        st.added,
                        st.updated,
                        st.pruned,
                        st.unchanged,
                        st.checkpointed
                    );
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                if opts.ai_out {
                    ai::print_err(&format!("kb index error: {e}"), None);
                } else {
                    eprintln!("dinky kb index: {e}");
                }
                ExitCode::FAILURE
            }
        },
        "status" => cmd_status(&db, &opts, &index_path),
        "tags" => {
            if let Err(e) = ensure_populated(&db, &opts.sources, opts.default_ttl_days) {
                if opts.ai_out {
                    ai::print_err(&e, None);
                } else {
                    eprintln!("dinky kb: {e}");
                }
                return ExitCode::FAILURE;
            }
            cmd_tags(&db, &opts)
        }
        "search" => {
            if let Err(e) = ensure_populated(&db, &opts.sources, opts.default_ttl_days) {
                if opts.ai_out {
                    ai::print_err(&e, None);
                } else {
                    eprintln!("dinky kb: {e}");
                }
                return ExitCode::FAILURE;
            }
            cmd_search(&db, &opts.rest[1..], today, &opts)
        }
        "peek" => {
            if let Err(e) = ensure_populated(&db, &opts.sources, opts.default_ttl_days) {
                if opts.ai_out {
                    ai::print_err(&e, None);
                } else {
                    eprintln!("dinky kb: {e}");
                }
                return ExitCode::FAILURE;
            }
            cmd_peek(&db, &opts.rest[1..], today, &opts)
        }
        "get" => {
            if let Err(e) = ensure_populated(&db, &opts.sources, opts.default_ttl_days) {
                if opts.ai_out {
                    ai::print_err(&e, None);
                } else {
                    eprintln!("dinky kb: {e}");
                }
                return ExitCode::FAILURE;
            }
            cmd_get(&db, &opts.rest[1..], today)
        }
        "refs" => {
            if let Err(e) = ensure_populated(&db, &opts.sources, opts.default_ttl_days) {
                if opts.ai_out {
                    ai::print_err(&e, None);
                } else {
                    eprintln!("dinky kb: {e}");
                }
                return ExitCode::FAILURE;
            }
            cmd_refs(&db, &opts.rest[1..], &opts)
        }
        "stale" => {
            if let Err(e) = ensure_populated(&db, &opts.sources, opts.default_ttl_days) {
                if opts.ai_out {
                    ai::print_err(&e, None);
                } else {
                    eprintln!("dinky kb: {e}");
                }
                return ExitCode::FAILURE;
            }
            cmd_stale(&db, &opts.rest[1..], today, &opts)
        }
        other => {
            if opts.ai_out {
                ai::print_err(
                    &format!("unknown kb subcommand '{other}'"),
                    Some("index|search|tags|peek|get|refs|stale|status"),
                );
            } else {
                eprintln!("dinky kb: unknown subcommand '{other}'");
                print_usage();
            }
            ExitCode::from(2)
        }
    }
}

fn print_usage() {
    eprintln!(
        "\
USAGE:
  dinky kb [--source <dir>]... [--index <kb.dinky>] [--config <kb.toml>] [--ai] [--top <N>] <subcommand> [args...]

SUBCOMMANDS:
  index                                   Incrementally sync Markdown sources into kb.dinky
  search [--tag <t>] [--cat <c>] [--os <o>] [--limit <N>] [--stale-only] <query...>
  tags                                    List categories and tags with doc counts
  peek <id>                               Print Level-0 card (summary + section line ranges)
  get <id> [--section <name> | --full]    Read a single section slice or full document
  refs <id>                               Print referenced source docs and check existence
  stale [--days <N>]                      List docs exceeding freshness TTL or unverified
  status                                  Show index path, sources, and row counts"
    );
}

fn parse_options(args: &[String]) -> Result<KbOptions, String> {
    let mut opts = KbOptions {
        default_ttl_days: DEFAULT_TTL_DAYS,
        ..KbOptions::default()
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--source" | "--sources" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--source requires a directory path".to_string())?;
                opts.sources.push(expand_tilde(val));
                i += 2;
            }
            "--index" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--index requires a .dinky file path".to_string())?;
                opts.index_path = Some(expand_tilde(val));
                i += 2;
            }
            "--config" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--config requires a TOML file path".to_string())?;
                opts.config_path = Some(expand_tilde(val));
                i += 2;
            }
            "--ai" => {
                opts.ai_out = true;
                i += 1;
            }
            "--json" => {
                opts.json_out = true;
                i += 1;
            }
            "--top" => {
                let n = ai::parse_top_arg(args.get(i + 1))?;
                opts.top_override = Some(n);
                i += 2;
            }
            other => {
                opts.rest.push(other.to_string());
                i += 1;
            }
        }
    }

    if opts.sources.is_empty() {
        if let Some(raw) = env::var_os("ZING_KB_SOURCES") {
            for p in env::split_paths(&raw) {
                if !p.as_os_str().is_empty() {
                    opts.sources.push(p);
                }
            }
        }
    }
    if opts.index_path.is_none() {
        if let Ok(p) = env::var("ZING_KB_INDEX") {
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                opts.index_path = Some(expand_tilde(trimmed));
            }
        }
    }
    if opts.config_path.is_none() {
        if let Ok(p) = env::var("ZING_KB_CONFIG") {
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                opts.config_path = Some(expand_tilde(trimmed));
            }
        }
    }

    // Load kb.toml defaults if explicit flags/env left fields unset.
    if opts.sources.is_empty() || opts.index_path.is_none() {
        if let Some(cfg_path) = opts.config_path.clone().or_else(default_kb_config_path) {
            if let Ok(raw) = fs::read_to_string(&cfg_path) {
                apply_kb_toml(&raw, &mut opts);
            }
        }
    }
    if opts.index_path.is_none() {
        opts.index_path = default_cache_index_path();
    }

    Ok(opts)
}

fn default_kb_config_path() -> Option<PathBuf> {
    if let Ok(d) = env::var("ZING_CONFIG_DIR") {
        let t = d.trim();
        if !t.is_empty() {
            return Some(PathBuf::from(t).join("kb.toml"));
        }
    }
    #[cfg(windows)]
    {
        if let Ok(appdata) = env::var("APPDATA") {
            if !appdata.trim().is_empty() {
                return Some(PathBuf::from(appdata).join("zing").join("kb.toml"));
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
            if !xdg.trim().is_empty() {
                return Some(PathBuf::from(xdg).join("zing").join("kb.toml"));
            }
        }
        if let Ok(home) = env::var("HOME") {
            if !home.trim().is_empty() {
                #[cfg(target_os = "macos")]
                return Some(
                    PathBuf::from(home)
                        .join("Library")
                        .join("Application Support")
                        .join("zing")
                        .join("kb.toml"),
                );
                #[cfg(not(target_os = "macos"))]
                return Some(
                    PathBuf::from(home)
                        .join(".config")
                        .join("zing")
                        .join("kb.toml"),
                );
            }
        }
    }
    None
}

fn default_cache_index_path() -> Option<PathBuf> {
    if let Ok(d) = env::var("ZING_CACHE_DIR") {
        let t = d.trim();
        if !t.is_empty() {
            return Some(PathBuf::from(t).join("kb.dinky"));
        }
    }
    #[cfg(windows)]
    {
        if let Ok(local) = env::var("LOCALAPPDATA") {
            if !local.trim().is_empty() {
                return Some(
                    PathBuf::from(local)
                        .join("zing")
                        .join("cache")
                        .join("kb.dinky"),
                );
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(xdg) = env::var("XDG_CACHE_HOME") {
            if !xdg.trim().is_empty() {
                return Some(PathBuf::from(xdg).join("zing").join("kb.dinky"));
            }
        }
        if let Ok(home) = env::var("HOME") {
            if !home.trim().is_empty() {
                #[cfg(target_os = "macos")]
                return Some(
                    PathBuf::from(home)
                        .join("Library")
                        .join("Caches")
                        .join("zing")
                        .join("kb.dinky"),
                );
                #[cfg(not(target_os = "macos"))]
                return Some(
                    PathBuf::from(home)
                        .join(".cache")
                        .join("zing")
                        .join("kb.dinky"),
                );
            }
        }
    }
    None
}

fn expand_tilde(path: &str) -> PathBuf {
    let home = env::var("HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            env::var("USERPROFILE")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });
    if path == "~" {
        if let Some(h) = home {
            return PathBuf::from(h);
        }
    } else if let Some(rest) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\")) {
        if let Some(h) = home {
            return PathBuf::from(h).join(rest);
        }
    }
    PathBuf::from(path)
}

fn apply_kb_toml(raw: &str, opts: &mut KbOptions) {
    for line in raw.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        if clean.is_empty() || clean.starts_with('[') {
            continue;
        }
        let Some((k, v)) = clean.split_once('=') else {
            continue;
        };
        let val = v.trim();
        match k.trim() {
            "sources" | "source" if opts.sources.is_empty() => {
                if val.starts_with('[') && val.ends_with(']') {
                    for part in val[1..val.len() - 1].split(',') {
                        let s = unquote(part.trim());
                        if !s.is_empty() {
                            opts.sources.push(expand_tilde(&s));
                        }
                    }
                } else {
                    let s = unquote(val);
                    if !s.is_empty() {
                        opts.sources.push(expand_tilde(&s));
                    }
                }
            }
            "index_path" if opts.index_path.is_none() => {
                let s = unquote(val);
                if !s.is_empty() {
                    opts.index_path = Some(expand_tilde(&s));
                }
            }
            "default_ttl_days" => {
                if let Ok(n) = val.parse::<i64>() {
                    opts.default_ttl_days = n.max(1);
                }
            }
            _ => {}
        }
    }
}

fn open_kb_db(index_path: &Path) -> Result<Database, String> {
    if let Some(parent) = index_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let mut cfg = DinkyConfig::for_profile(NamedProfile::EdgeFlash);
    cfg.buffer_pool_mib = 8;
    cfg.durability = DurabilityMode::CheckpointSync;
    let db = Database::open(index_path, cfg).map_err(|e| e.to_string())?;
    for table in [TBL_DOCS, TBL_SECTIONS, TBL_TAGS, TBL_CATS] {
        db.create_table(table).map_err(|e| e.to_string())?;
    }
    Ok(db)
}

fn ensure_populated(
    db: &Database,
    sources: &[PathBuf],
    default_ttl_days: i64,
) -> Result<(), String> {
    if sources.is_empty() {
        return Ok(());
    }
    let existing = load_all_docs(db)?;
    if existing.is_empty() {
        sync_sources(db, sources, default_ttl_days)?;
    }
    Ok(())
}

fn sync_sources(
    db: &Database,
    sources: &[PathBuf],
    default_ttl_days: i64,
) -> Result<SyncStats, String> {
    let existing_docs = load_all_docs(db)?;
    let mut by_id: HashMap<String, DocRecord> = existing_docs
        .into_iter()
        .map(|d| (d.id.clone(), d))
        .collect();
    let mut next_doc_id = by_id.values().map(|d| d.doc_id).max().unwrap_or(0) + 1;

    let any_source_dir = sources.iter().any(|s| s.is_dir());
    let mut files = Vec::new();
    for root in sources {
        if root.is_dir() {
            collect_md_files(root, root, &mut files);
        }
    }
    files.sort_by(|a, b| a.1.cmp(&b.1));

    let mut seen_ids = HashSet::new();
    let mut stats = SyncStats::default();
    let mut to_upsert: Vec<(DocRecord, Vec<SectionRecord>, Option<DocRecord>)> = Vec::new();

    // 1. Stat files and re-parse only when (mtime_secs, file_len, path) changed and BLAKE3 differs.
    for (root, path) in files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let id = rel.strip_suffix(".md").unwrap_or(&rel).to_string();
        let path_str = path.to_string_lossy().to_string();
        seen_ids.insert(id.clone());

        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        let file_len = meta.len();
        let mtime_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        if let Some(prev) = by_id.get(&id) {
            if prev.mtime_secs == mtime_secs && prev.file_len == file_len && prev.path == path_str {
                stats.unchanged += 1;
                continue;
            }
        }

        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let hash_hex = hex_encode(&blake3_bytes(raw.as_bytes()));

        if let Some(prev) = by_id.get(&id).cloned() {
            if prev.blake3_hex == hash_hex && prev.path == path_str {
                let mut refreshed = prev.clone();
                refreshed.mtime_secs = mtime_secs;
                refreshed.file_len = file_len;
                to_upsert.push((refreshed, Vec::new(), None));
                stats.unchanged += 1;
                continue;
            }
            let (doc, sections) = parse_kb_doc(
                prev.doc_id,
                id,
                path_str,
                &raw,
                default_ttl_days,
                mtime_secs,
                file_len,
                hash_hex,
            );
            to_upsert.push((doc, sections, Some(prev)));
            stats.updated += 1;
        } else {
            let doc_id = next_doc_id;
            next_doc_id += 1;
            let (doc, sections) = parse_kb_doc(
                doc_id,
                id,
                path_str,
                &raw,
                default_ttl_days,
                mtime_secs,
                file_len,
                hash_hex,
            );
            to_upsert.push((doc, sections, None));
            stats.added += 1;
        }
    }

    // 2. Collect removed docs only when at least one source directory is reachable.
    let to_prune: Vec<DocRecord> = if any_source_dir {
        by_id
            .values()
            .filter(|d| !seen_ids.contains(&d.id))
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    stats.pruned = to_prune.len();

    // 3. Apply all mutations in one MVCC transaction; checkpoint only on actual changes.
    let dirty = !to_upsert.is_empty() || !to_prune.is_empty();
    if dirty {
        db.run_tx(4, |tx| {
            for old in &to_prune {
                tx.delete(TBL_DOCS, old.id.as_bytes())?;
                for idx in 0..old.section_count {
                    tx.delete(TBL_SECTIONS, section_key(old.doc_id, idx as u32).as_bytes())?;
                }
                for tag in &old.tags {
                    tx.delete(TBL_TAGS, inverted_key(tag, old.doc_id).as_bytes())?;
                }
                tx.delete(TBL_CATS, inverted_key(&old.category, old.doc_id).as_bytes())?;
            }

            for (doc, sections, old_opt) in &to_upsert {
                if let Some(old) = old_opt {
                    for idx in 0..old.section_count {
                        tx.delete(TBL_SECTIONS, section_key(old.doc_id, idx as u32).as_bytes())?;
                    }
                    for tag in &old.tags {
                        tx.delete(TBL_TAGS, inverted_key(tag, old.doc_id).as_bytes())?;
                    }
                    tx.delete(TBL_CATS, inverted_key(&old.category, old.doc_id).as_bytes())?;
                }

                let doc_json = serde_json::to_vec(doc).unwrap_or_default();
                tx.put(TBL_DOCS, doc.id.as_bytes(), &doc_json)?;

                // Empty sections slice signals a metadata-only mtime refresh (BLAKE3 unchanged).
                if !sections.is_empty() || old_opt.is_some() || !by_id.contains_key(&doc.id) {
                    for sec in sections {
                        let sec_json = serde_json::to_vec(sec).unwrap_or_default();
                        tx.put(
                            TBL_SECTIONS,
                            section_key(doc.doc_id, sec.idx).as_bytes(),
                            &sec_json,
                        )?;
                    }
                    for tag in &doc.tags {
                        tx.put(TBL_TAGS, inverted_key(tag, doc.doc_id).as_bytes(), &[])?;
                    }
                    tx.put(
                        TBL_CATS,
                        inverted_key(&doc.category, doc.doc_id).as_bytes(),
                        &[],
                    )?;
                }
            }
            Ok(())
        })
        .map_err(|e| e.to_string())?;

        db.checkpoint().map_err(|e| e.to_string())?;
        stats.checkpointed = true;
    }

    // 4. Refresh summary counters for caller output.
    for old in &to_prune {
        by_id.remove(&old.id);
    }
    for (doc, _, _) in to_upsert {
        by_id.insert(doc.id.clone(), doc);
    }
    stats.total_docs = by_id.len();
    stats.total_sections = by_id.values().map(|d| d.section_count).sum();
    let tags: HashSet<&str> = by_id
        .values()
        .flat_map(|d| d.tags.iter().map(String::as_str))
        .collect();
    stats.total_tags = tags.len();
    Ok(stats)
}

fn load_all_docs(db: &Database) -> Result<Vec<DocRecord>, String> {
    let pairs = db
        .run_tx(4, |tx| tx.scan_range(TBL_DOCS, &[], &[RANGE_HI_BYTE]))
        .map_err(|e| e.to_string())?;
    let mut docs = Vec::with_capacity(pairs.len());
    for (_, val) in pairs {
        if let Ok(doc) = serde_json::from_slice::<DocRecord>(&val) {
            docs.push(doc);
        }
    }
    docs.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(docs)
}

fn load_doc_sections(db: &Database, doc_id: u64) -> Result<Vec<SectionRecord>, String> {
    let lo = format!("{doc_id:016x}:");
    let hi = format!("{doc_id:016x};"); // ';' immediately follows ':' in ASCII
    let pairs = db
        .run_tx(4, |tx| {
            tx.scan_range(TBL_SECTIONS, lo.as_bytes(), hi.as_bytes())
        })
        .map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(pairs.len());
    for (_, val) in pairs {
        if let Ok(sec) = serde_json::from_slice::<SectionRecord>(&val) {
            out.push(sec);
        }
    }
    out.sort_by_key(|s| s.idx);
    Ok(out)
}

fn load_ids_for_prefix(
    db: &Database,
    table: &str,
    key_term: &str,
) -> Result<BTreeSet<u64>, String> {
    let lower = key_term.to_ascii_lowercase();
    let mut lo = lower.into_bytes();
    lo.push(0);
    let mut hi = lo.clone();
    hi.push(RANGE_HI_BYTE);
    // Use 0x01 delimiter end so prefix never crosses into another term.
    let pairs = db
        .run_tx(4, |tx| tx.scan_range(table, &lo, &hi))
        .map_err(|e| e.to_string())?;
    let mut ids = BTreeSet::new();
    for (k, _) in pairs {
        if let Some(pos) = k.iter().position(|&b| b == 0) {
            if let Ok(id_str) = std::str::from_utf8(&k[pos + 1..]) {
                if let Ok(doc_id) = u64::from_str_radix(id_str, 16) {
                    ids.insert(doc_id);
                }
            }
        }
    }
    Ok(ids)
}

fn cmd_status(db: &Database, opts: &KbOptions, index_path: &Path) -> ExitCode {
    let docs = match load_all_docs(db) {
        Ok(d) => d,
        Err(e) => {
            if opts.ai_out {
                ai::print_err(&format!("kb status error: {e}"), None);
            } else {
                eprintln!("dinky kb status: {e}");
            }
            return ExitCode::FAILURE;
        }
    };
    let sections: usize = docs.iter().map(|d| d.section_count).sum();
    let size = fs::metadata(index_path).map(|m| m.len()).unwrap_or(0);
    if opts.ai_out {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "@dinky cmd=kb sub=status mode=dinkydb index={} size_kib={} docs={} sections={} sources={}",
            ai::sanitize_ai_path_scalar(&index_path.display().to_string(), ai::DEFAULT_AI_PATH_CAP),
            ai::format_kib_1(size),
            docs.len(),
            sections,
            opts.sources.len()
        );
        if !opts.sources.is_empty() {
            let total = opts.sources.len();
            let shown = ai::effective_limit(opts.effective_top(), total);
            let _ = writeln!(out, "#sources[{shown}/{total}]\tpath");
            for p in opts.sources.iter().take(shown) {
                let _ = writeln!(
                    out,
                    "{}",
                    ai::sanitize_ai_path(&p.display().to_string(), ai::DEFAULT_AI_PATH_CAP)
                );
            }
            ai::emit_omitted(&mut out, shown, total, &format!("--top {total}"));
        }
        print!("{out}");
        return ExitCode::SUCCESS;
    }
    println!("mode:    dinkydb ({} B)", size);
    println!("index:   {}", index_path.display());
    println!(
        "sources: {}",
        opts.sources
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("docs:    {} ({} sections)", docs.len(), sections);
    ExitCode::SUCCESS
}

fn cmd_tags(db: &Database, opts: &KbOptions) -> ExitCode {
    let docs = match load_all_docs(db) {
        Ok(d) => d,
        Err(e) => {
            if opts.ai_out {
                ai::print_err(&format!("kb tags error: {e}"), None);
            } else {
                eprintln!("dinky kb tags: {e}");
            }
            return ExitCode::FAILURE;
        }
    };
    let mut cats: BTreeMap<String, usize> = BTreeMap::new();
    let mut tags: BTreeMap<String, usize> = BTreeMap::new();
    for doc in &docs {
        *cats.entry(doc.category.clone()).or_default() += 1;
        for t in &doc.tags {
            *tags.entry(t.clone()).or_default() += 1;
        }
    }
    let mut cat_list: Vec<_> = cats.into_iter().collect();
    cat_list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut tag_list: Vec<_> = tags.into_iter().collect();
    tag_list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    if opts.ai_out {
        let top = opts.effective_top();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "@dinky cmd=kb sub=tags categories={} tags={}",
            cat_list.len(),
            tag_list.len()
        );
        if !cat_list.is_empty() {
            let total = cat_list.len();
            let shown = ai::effective_limit(top, total);
            let _ = writeln!(out, "#categories[{shown}/{total}]\tcategory\tdocs");
            for (c, n) in cat_list.iter().take(shown) {
                let _ = writeln!(out, "{}\t{n}", ai::sanitize_ai_cell(c, 64));
            }
            ai::emit_omitted(&mut out, shown, total, &format!("--top {total}"));
        }
        if !tag_list.is_empty() {
            let total = tag_list.len();
            let shown = ai::effective_limit(top, total);
            let _ = writeln!(out, "#tags[{shown}/{total}]\ttag\tdocs");
            for (t, n) in tag_list.iter().take(shown) {
                let _ = writeln!(out, "{}\t{n}", ai::sanitize_ai_cell(t, 64));
            }
            ai::emit_omitted(&mut out, shown, total, &format!("--top {total}"));
        }
        print!("{out}");
        return ExitCode::SUCCESS;
    }

    println!("categories ({}):", cat_list.len());
    for (c, n) in cat_list {
        println!("  {c}: {n}");
    }
    println!("tags ({}):", tag_list.len());
    for (t, n) in tag_list {
        println!("  {t}: {n}");
    }
    ExitCode::SUCCESS
}

fn cmd_search(db: &Database, args: &[String], today: i64, opts: &KbOptions) -> ExitCode {
    let mut tag_filter: Option<String> = None;
    let mut cat_filter: Option<String> = None;
    let mut os_filter: Option<String> = None;
    let mut limit_override: Option<usize> = None;
    let mut stale_only = false;
    let mut query_parts = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tag" => {
                let Some(v) = args.get(i + 1) else {
                    if opts.ai_out {
                        ai::print_err("--tag requires a value", None);
                    } else {
                        eprintln!("dinky kb search: --tag requires a value");
                    }
                    return ExitCode::from(2);
                };
                tag_filter = Some(v.to_ascii_lowercase());
                i += 2;
            }
            "--cat" => {
                let Some(v) = args.get(i + 1) else {
                    if opts.ai_out {
                        ai::print_err("--cat requires a value", None);
                    } else {
                        eprintln!("dinky kb search: --cat requires a value");
                    }
                    return ExitCode::from(2);
                };
                cat_filter = Some(v.to_ascii_lowercase());
                i += 2;
            }
            "--os" => {
                let Some(v) = args.get(i + 1) else {
                    if opts.ai_out {
                        ai::print_err("--os requires a value", None);
                    } else {
                        eprintln!("dinky kb search: --os requires a value");
                    }
                    return ExitCode::from(2);
                };
                os_filter = Some(v.to_ascii_lowercase());
                i += 2;
            }
            "--limit" => {
                let Some(v) = args.get(i + 1).and_then(|s| s.parse::<usize>().ok()) else {
                    if opts.ai_out {
                        ai::print_err("--limit requires a positive integer", None);
                    } else {
                        eprintln!("dinky kb search: --limit requires a positive integer");
                    }
                    return ExitCode::from(2);
                };
                limit_override = Some(v.max(1));
                i += 2;
            }
            "--stale-only" => {
                stale_only = true;
                i += 1;
            }
            other => {
                query_parts.push(other.to_string());
                i += 1;
            }
        }
    }

    let docs = match load_all_docs(db) {
        Ok(d) => d,
        Err(e) => {
            if opts.ai_out {
                ai::print_err(&format!("kb search error: {e}"), None);
            } else {
                eprintln!("dinky kb search: {e}");
            }
            return ExitCode::FAILURE;
        }
    };

    // 1. Intersect inverted kb_tags and kb_cats sets before scoring.
    let mut allowed: Option<BTreeSet<u64>> = None;
    if let Some(ref tag) = tag_filter {
        let ids = match load_ids_for_prefix(db, TBL_TAGS, tag) {
            Ok(s) => s,
            Err(e) => {
                if opts.ai_out {
                    ai::print_err(&format!("kb search error: {e}"), None);
                } else {
                    eprintln!("dinky kb search: {e}");
                }
                return ExitCode::FAILURE;
            }
        };
        allowed = Some(ids);
    }
    if let Some(ref cat) = cat_filter {
        let ids = match load_ids_for_prefix(db, TBL_CATS, cat) {
            Ok(s) => s,
            Err(e) => {
                if opts.ai_out {
                    ai::print_err(&format!("kb search error: {e}"), None);
                } else {
                    eprintln!("dinky kb search: {e}");
                }
                return ExitCode::FAILURE;
            }
        };
        allowed = Some(match allowed {
            Some(prev) => prev.intersection(&ids).copied().collect(),
            None => ids,
        });
    }

    let candidates: Vec<&DocRecord> = docs
        .iter()
        .filter(|d| {
            if let Some(ref set) = allowed {
                if !set.contains(&d.doc_id) {
                    return false;
                }
            }
            if let Some(ref osf) = os_filter {
                if !d.os.is_empty() && !d.os.iter().any(|o| o.eq_ignore_ascii_case(osf)) {
                    return false;
                }
            }
            !(stale_only && !is_stale(d, today, None))
        })
        .collect();

    let query = query_parts.join(" ");
    if candidates.is_empty() {
        if opts.ai_out {
            println!(
                "@dinky cmd=kb sub=search query={} hits=0",
                ai::sanitize_ai_scalar(&query, 64)
            );
        } else {
            println!("0 hits");
        }
        return ExitCode::SUCCESS;
    }

    let q_lower = query.to_ascii_lowercase();

    let scored: Vec<(f32, &DocRecord)> = if query.trim().is_empty() {
        candidates.into_iter().map(|d| (1.0_f32, d)).collect()
    } else {
        // 2. Build Block-Max WAND BM25 index over candidate set with field weighting.
        let mut bm25 = Bm25Index::with_options(1.2, 0.75, true);
        let mut by_doc_id: HashMap<u64, &DocRecord> = HashMap::with_capacity(candidates.len());
        for doc in &candidates {
            let secs = load_doc_sections(db, doc.doc_id).unwrap_or_default();
            let headings: String = secs
                .iter()
                .map(|s| s.heading.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            let tags_str = doc.tags.join(" ");
            let weighted = format!(
                "{} {} {} {} {} {} {} {} {} {} {} {} {}",
                doc.title,
                doc.title,
                doc.title,
                tags_str,
                tags_str,
                tags_str,
                doc.category,
                doc.category,
                doc.summary,
                doc.summary,
                headings,
                headings,
                doc.body
            );
            bm25.index_doc(doc.doc_id, &weighted);
            by_doc_id.insert(doc.doc_id, *doc);
        }

        let raw_hits = bm25.search_bm25(&query, candidates.len());
        let mut hit_map: HashMap<u64, f32> =
            raw_hits.into_iter().map(|h| (h.doc_id, h.score)).collect();

        // 3. Apply exact title/id/tag phrase boosts.
        for doc in &candidates {
            let mut boost = 0.0_f32;
            if doc.title.to_ascii_lowercase().contains(&q_lower) {
                boost += 2.0;
            }
            if doc.id.to_ascii_lowercase().contains(&q_lower) {
                boost += 2.5;
            }
            if doc.tags.iter().any(|t| t.eq_ignore_ascii_case(&q_lower)) {
                boost += 2.5;
            }
            if boost > 0.0 {
                *hit_map.entry(doc.doc_id).or_insert(0.0) += boost;
            }
        }

        let mut list: Vec<(f32, &DocRecord)> = hit_map
            .into_iter()
            .filter_map(|(id, score)| by_doc_id.get(&id).map(|&d| (score, d)))
            .collect();
        list.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
        list
    };

    if scored.is_empty() {
        if opts.ai_out {
            println!(
                "@dinky cmd=kb sub=search query={} hits=0",
                ai::sanitize_ai_scalar(&query, 64)
            );
        } else {
            println!("0 hits for \"{query}\"");
        }
        return ExitCode::SUCCESS;
    }

    if opts.ai_out {
        let total = scored.len();
        let cap = opts
            .top_override
            .or(limit_override)
            .unwrap_or(ai::DEFAULT_TOP);
        let shown = ai::effective_limit(cap, total);
        let mut out = String::new();
        let _ = writeln!(
            out,
            "@dinky cmd=kb sub=search query={} hits={total}",
            ai::sanitize_ai_scalar(&query, 64)
        );
        let _ = writeln!(
            out,
            "#hits[{shown}/{total}]\tscore\tid\tfreshness\ttok\tcat\ttags\ttitle\tsummary"
        );
        for (score, doc) in scored.iter().take(shown) {
            let tags_csv = doc.tags.join(",");
            let _ = writeln!(
                out,
                "{:.2}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                score,
                ai::sanitize_ai_cell(&doc.id, 64),
                freshness_compact(doc, today),
                doc.est_tokens,
                ai::sanitize_ai_cell(&doc.category, 32),
                ai::sanitize_ai_cell(&tags_csv, 48),
                ai::sanitize_ai_cell(&doc.title, 72),
                ai::sanitize_ai_cell(&doc.summary, ai::DEFAULT_AI_CELL_CAP),
            );
        }
        ai::emit_omitted(&mut out, shown, total, &format!("--top {total}"));
        print!("{out}");
        return ExitCode::SUCCESS;
    }

    let limit = limit_override.unwrap_or(10);
    for (score, doc) in scored.into_iter().take(limit) {
        let sections = load_doc_sections(db, doc.doc_id).unwrap_or_default();
        println!(
            "[{score:.2}] {}  {}  ~{} tok",
            doc.id,
            freshness_badge(doc, today),
            doc.est_tokens
        );
        println!(
            "  {}  (cat: {} | tags: {})",
            doc.title,
            doc.category,
            doc.tags.join(", ")
        );
        if !doc.summary.is_empty() {
            println!("  {}", doc.summary);
        }
        if !sections.is_empty() {
            let toc: Vec<String> = sections
                .iter()
                .take(5)
                .map(|s| {
                    format!(
                        "{} (L{}-{}, ~{}t)",
                        s.heading, s.start_line, s.end_line, s.est_tokens
                    )
                })
                .collect();
            println!("  sections: {}", toc.join(", "));
        }
    }
    ExitCode::SUCCESS
}

fn find_doc(docs: &[DocRecord], raw_id: &str) -> Option<DocRecord> {
    let norm = raw_id.trim_end_matches(".md").replace('\\', "/");
    docs.iter()
        .find(|d| d.id == norm)
        .or_else(|| docs.iter().find(|d| d.id.ends_with(&format!("/{norm}"))))
        .or_else(|| docs.iter().find(|d| d.id.eq_ignore_ascii_case(&norm)))
        .cloned()
}

fn print_doc_card(doc: &DocRecord, sections: &[SectionRecord], today: i64) {
    println!(
        "{}  {}  ~{} tok",
        doc.id,
        freshness_badge(doc, today),
        doc.est_tokens
    );
    println!("title:    {}", doc.title);
    println!("path:     {}", doc.path);
    println!("category: {}", doc.category);
    println!("tags:     {}", doc.tags.join(", "));
    if !doc.os.is_empty() {
        println!("os:       {}", doc.os.join(", "));
    }
    if !doc.summary.is_empty() {
        println!("summary:  {}", doc.summary);
    }
    if !doc.refs.is_empty() {
        println!("refs:     {}", doc.refs.join(", "));
    }
    if !sections.is_empty() {
        println!("sections:");
        for sec in sections {
            let indent = if sec.level == 3 { "    " } else { "  " };
            println!(
                "{indent}{} (L{}-{}, ~{} tok)",
                sec.heading, sec.start_line, sec.end_line, sec.est_tokens
            );
        }
    }
}

fn cmd_peek(db: &Database, args: &[String], today: i64, opts: &KbOptions) -> ExitCode {
    let Some(id) = args.first() else {
        if opts.ai_out {
            ai::print_err("missing <id>", Some("dinky kb peek <id>"));
        } else {
            eprintln!("usage: dinky kb peek <id>");
        }
        return ExitCode::from(2);
    };
    let docs = match load_all_docs(db) {
        Ok(d) => d,
        Err(e) => {
            if opts.ai_out {
                ai::print_err(&format!("kb peek error: {e}"), None);
            } else {
                eprintln!("dinky kb peek: {e}");
            }
            return ExitCode::FAILURE;
        }
    };
    let Some(doc) = find_doc(&docs, id) else {
        if opts.ai_out {
            ai::print_err(&format!("doc '{id}' not found"), None);
        } else {
            eprintln!("dinky kb: doc '{id}' not found");
        }
        return ExitCode::FAILURE;
    };
    let sections = load_doc_sections(db, doc.doc_id).unwrap_or_default();
    if opts.ai_out {
        let mut out = String::new();
        let tags_csv = doc.tags.join(",");
        let _ = writeln!(
            out,
            "@dinky cmd=kb sub=peek id={} freshness={} tok={} cat={} tags={} sections={}",
            ai::sanitize_ai_scalar(&doc.id, 64),
            freshness_compact(&doc, today),
            doc.est_tokens,
            ai::sanitize_ai_scalar(&doc.category, 32),
            ai::sanitize_ai_scalar(&tags_csv, 48),
            sections.len()
        );
        if !sections.is_empty() {
            let total = sections.len();
            let shown = ai::effective_limit(opts.effective_top(), total);
            let _ = writeln!(
                out,
                "#sections[{shown}/{total}]\tlevel\tlines\ttok\theading"
            );
            for sec in sections.iter().take(shown) {
                let _ = writeln!(
                    out,
                    "h{}\tL{}-{}\t{}\t{}",
                    sec.level,
                    sec.start_line,
                    sec.end_line,
                    sec.est_tokens,
                    ai::sanitize_ai_cell(&sec.heading, ai::DEFAULT_AI_CELL_CAP)
                );
            }
            ai::emit_omitted(&mut out, shown, total, &format!("--top {total}"));
        }
        print!("{out}");
        return ExitCode::SUCCESS;
    }
    print_doc_card(&doc, &sections, today);
    ExitCode::SUCCESS
}

fn cmd_get(db: &Database, args: &[String], today: i64) -> ExitCode {
    let mut id: Option<String> = None;
    let mut section_q: Option<String> = None;
    let mut full = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--section" => {
                let Some(s) = args.get(i + 1) else {
                    eprintln!("dinky kb get: --section requires a heading substring");
                    return ExitCode::from(2);
                };
                section_q = Some(s.to_ascii_lowercase());
                i += 2;
            }
            "--full" => {
                full = true;
                i += 1;
            }
            other => {
                if id.is_none() {
                    id = Some(other.to_string());
                }
                i += 1;
            }
        }
    }

    let Some(id) = id else {
        eprintln!("usage: dinky kb get <id> [--section <name> | --full]");
        return ExitCode::from(2);
    };
    let docs = match load_all_docs(db) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("dinky kb get: {e}");
            return ExitCode::FAILURE;
        }
    };
    let Some(doc) = find_doc(&docs, &id) else {
        eprintln!("dinky kb: doc '{id}' not found");
        return ExitCode::FAILURE;
    };
    let sections = load_doc_sections(db, doc.doc_id).unwrap_or_default();

    if let Some(ref sq) = section_q {
        let matched: Vec<&SectionRecord> = sections
            .iter()
            .filter(|s| s.heading.to_ascii_lowercase().contains(sq))
            .collect();
        if matched.is_empty() {
            eprintln!("dinky kb: no section matching '{sq}' in '{}'", doc.id);
            return ExitCode::FAILURE;
        }
        for sec in matched {
            println!(
                "=== {} :: {} (L{}-{}, ~{} tok) {} ===",
                doc.id,
                sec.heading,
                sec.start_line,
                sec.end_line,
                sec.est_tokens,
                freshness_badge(&doc, today)
            );
            println!("{}", sec.body);
        }
        return ExitCode::SUCCESS;
    }

    if full || doc.est_tokens <= AUTO_FULL_TOKEN_LIMIT {
        println!(
            "=== {}  {}  ~{} tok ===",
            doc.id,
            freshness_badge(&doc, today),
            doc.est_tokens
        );
        println!("{}", doc.body);
    } else {
        print_doc_card(&doc, &sections, today);
        println!(
            "\nhint: doc exceeds {} tok; use `--section <heading>` or `--full`",
            AUTO_FULL_TOKEN_LIMIT
        );
    }
    ExitCode::SUCCESS
}

fn cmd_refs(db: &Database, args: &[String], opts: &KbOptions) -> ExitCode {
    let Some(id) = args.first() else {
        if opts.ai_out {
            ai::print_err("missing <id>", Some("dinky kb refs <id>"));
        } else {
            eprintln!("usage: dinky kb refs <id>");
        }
        return ExitCode::from(2);
    };
    let docs = match load_all_docs(db) {
        Ok(d) => d,
        Err(e) => {
            if opts.ai_out {
                ai::print_err(&format!("kb refs error: {e}"), None);
            } else {
                eprintln!("dinky kb refs: {e}");
            }
            return ExitCode::FAILURE;
        }
    };
    let Some(doc) = find_doc(&docs, id) else {
        if opts.ai_out {
            ai::print_err(&format!("doc '{id}' not found"), None);
        } else {
            eprintln!("dinky kb: doc '{id}' not found");
        }
        return ExitCode::FAILURE;
    };
    if doc.refs.is_empty() {
        if opts.ai_out {
            println!(
                "@dinky cmd=kb sub=refs id={} refs=0 missing=0",
                ai::sanitize_ai_scalar(&doc.id, 64)
            );
        } else {
            println!("{}: no refs", doc.id);
        }
        return ExitCode::SUCCESS;
    }
    let parent = Path::new(&doc.path)
        .parent()
        .unwrap_or_else(|| Path::new("."));
    let checked: Vec<(&str, &str)> = doc
        .refs
        .iter()
        .map(|r| {
            let p = expand_tilde(r);
            let exists = if p.is_absolute() {
                p.exists()
            } else {
                parent.join(&p).exists() || Path::new(r).exists()
            };
            (if exists { "ok" } else { "missing" }, r.as_str())
        })
        .collect();
    if opts.ai_out {
        let total = checked.len();
        let missing = checked.iter().filter(|(s, _)| *s != "ok").count();
        let shown = ai::effective_limit(opts.effective_top(), total);
        let mut out = String::new();
        let _ = writeln!(
            out,
            "@dinky cmd=kb sub=refs id={} refs={total} missing={missing}",
            ai::sanitize_ai_scalar(&doc.id, 64)
        );
        let _ = writeln!(out, "#refs[{shown}/{total}]\tstatus\tpath");
        for (status, path_str) in checked.iter().take(shown) {
            let _ = writeln!(
                out,
                "{status}\t{}",
                ai::sanitize_ai_path(path_str, ai::DEFAULT_AI_PATH_CAP)
            );
        }
        ai::emit_omitted(&mut out, shown, total, &format!("--top {total}"));
        print!("{out}");
        return ExitCode::SUCCESS;
    }
    println!("refs for {} ({}):", doc.id, doc.refs.len());
    for (status, r) in checked {
        println!("  [{status}] {r}");
    }
    ExitCode::SUCCESS
}

fn cmd_stale(db: &Database, args: &[String], today: i64, opts: &KbOptions) -> ExitCode {
    let mut override_days: Option<i64> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--days" {
            let Some(n) = args.get(i + 1).and_then(|s| s.parse::<i64>().ok()) else {
                if opts.ai_out {
                    ai::print_err("--days requires an integer", None);
                } else {
                    eprintln!("dinky kb stale: --days requires an integer");
                }
                return ExitCode::from(2);
            };
            override_days = Some(n.max(0));
            i += 2;
        } else {
            i += 1;
        }
    }
    let docs = match load_all_docs(db) {
        Ok(d) => d,
        Err(e) => {
            if opts.ai_out {
                ai::print_err(&format!("kb stale error: {e}"), None);
            } else {
                eprintln!("dinky kb stale: {e}");
            }
            return ExitCode::FAILURE;
        }
    };
    let stale: Vec<&DocRecord> = docs
        .iter()
        .filter(|d| is_stale(d, today, override_days))
        .collect();
    if opts.ai_out {
        let total = stale.len();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "@dinky cmd=kb sub=stale total_docs={} stale={total}",
            docs.len()
        );
        if total > 0 {
            let shown = ai::effective_limit(opts.effective_top(), total);
            let _ = writeln!(out, "#stale[{shown}/{total}]\tid\tfreshness\tcat\ttitle");
            for doc in stale.iter().take(shown) {
                let _ = writeln!(
                    out,
                    "{}\t{}\t{}\t{}",
                    ai::sanitize_ai_cell(&doc.id, 64),
                    freshness_compact(doc, today),
                    ai::sanitize_ai_cell(&doc.category, 32),
                    ai::sanitize_ai_cell(&doc.title, ai::DEFAULT_AI_CELL_CAP),
                );
            }
            ai::emit_omitted(&mut out, shown, total, &format!("--top {total}"));
        }
        print!("{out}");
        return ExitCode::SUCCESS;
    }
    if stale.is_empty() {
        println!("all {} docs fresh", docs.len());
        return ExitCode::SUCCESS;
    }
    for doc in stale {
        println!("{}  {}  {}", doc.id, freshness_badge(doc, today), doc.title);
    }
    ExitCode::SUCCESS
}

fn collect_md_files(root: &Path, dir: &Path, out: &mut Vec<(PathBuf, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            if matches!(name.as_str(), ".git" | "target" | "node_modules" | ".hg") {
                continue;
            }
            collect_md_files(root, &path, out);
        } else if name.ends_with(".md") && !name.eq_ignore_ascii_case("README.md") {
            out.push((root.to_path_buf(), path));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_kb_doc(
    doc_id: u64,
    id: String,
    path: String,
    raw: &str,
    default_ttl_days: i64,
    mtime_secs: u64,
    file_len: u64,
    blake3_hex: String,
) -> (DocRecord, Vec<SectionRecord>) {
    let lines: Vec<&str> = raw.lines().collect();
    let (fm_end, fm_map, fm_lists) = parse_frontmatter(&lines);

    let default_cat = id
        .split('/')
        .next()
        .filter(|_| id.contains('/'))
        .unwrap_or("general")
        .to_string();
    let title = fm_map
        .get("title")
        .cloned()
        .or_else(|| {
            lines[fm_end..]
                .iter()
                .find_map(|l| l.strip_prefix("# ").map(|s| s.trim().to_string()))
        })
        .unwrap_or_else(|| id.clone());
    let category = fm_map
        .get("category")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or(default_cat)
        .to_ascii_lowercase();
    let tags: Vec<String> = fm_lists
        .get("tags")
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|t| t.to_ascii_lowercase())
        .collect();
    let os: Vec<String> = fm_lists
        .get("os")
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|o| o.to_ascii_lowercase())
        .collect();
    let verified_at = fm_map.get("verified_at").cloned().filter(|s| !s.is_empty());
    let freshness_days = fm_map
        .get("freshness_days")
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default_ttl_days);
    let mut refs = fm_lists.get("refs").cloned().unwrap_or_default();

    let body_lines = &lines[fm_end..];
    let body = body_lines.join("\n");
    let sections = parse_sections(doc_id, &lines, fm_end);

    for r in extract_markdown_links(&body) {
        if !refs.contains(&r) {
            refs.push(r);
        }
    }

    let summary = fm_map
        .get("summary")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| derive_summary(body_lines));
    let est_tokens = body.len().div_ceil(4);

    let doc = DocRecord {
        doc_id,
        id,
        path,
        title,
        category,
        tags,
        os,
        verified_at,
        freshness_days,
        summary,
        refs,
        est_tokens,
        section_count: sections.len(),
        mtime_secs,
        file_len,
        blake3_hex,
        body,
    };
    (doc, sections)
}

fn parse_frontmatter(
    lines: &[&str],
) -> (usize, HashMap<String, String>, HashMap<String, Vec<String>>) {
    let mut scalars = HashMap::new();
    let mut lists: HashMap<String, Vec<String>> = HashMap::new();
    if lines.first().map(|s| s.trim()) != Some("---") {
        return (0, scalars, lists);
    }
    let Some(close_idx) = lines.iter().skip(1).position(|s| s.trim() == "---") else {
        return (0, scalars, lists);
    };
    let end = close_idx + 1;
    let mut current_list_key: Option<String> = None;

    for line in &lines[1..end] {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(item) = trimmed.strip_prefix("- ") {
            if let Some(ref key) = current_list_key {
                let clean = unquote(item.trim());
                if !clean.is_empty() {
                    lists.entry(key.clone()).or_default().push(clean);
                }
            }
            continue;
        }
        current_list_key = None;
        let Some((k, v)) = trimmed.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if val.is_empty() {
            current_list_key = Some(key);
        } else if val.starts_with('[') && val.ends_with(']') {
            let items: Vec<String> = val[1..val.len() - 1]
                .split(',')
                .map(|s| unquote(s.trim()))
                .filter(|s| !s.is_empty())
                .collect();
            lists.insert(key, items);
        } else {
            scalars.insert(key, unquote(val));
        }
    }
    (end + 1, scalars, lists)
}

fn parse_sections(doc_id: u64, lines: &[&str], fm_end: usize) -> Vec<SectionRecord> {
    let mut heads: Vec<(usize, u8, String)> = Vec::new();
    let mut in_fence = false;

    for (idx, line) in lines.iter().enumerate().skip(fm_end) {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("### ") {
            heads.push((idx + 1, 3, rest.trim().to_string()));
        } else if let Some(rest) = trimmed.strip_prefix("## ") {
            heads.push((idx + 1, 2, rest.trim().to_string()));
        }
    }

    let total_lines = lines.len();
    let mut sections = Vec::with_capacity(heads.len());
    for (i, (start_line, level, heading)) in heads.iter().enumerate() {
        let end_line = heads
            .get(i + 1)
            .map(|(next_start, _, _)| next_start.saturating_sub(1))
            .unwrap_or(total_lines)
            .max(*start_line);
        let slice = &lines[start_line.saturating_sub(1)..end_line.min(total_lines)];
        let body = slice.join("\n");
        let est_tokens = body.len().div_ceil(4);
        sections.push(SectionRecord {
            doc_id,
            idx: i as u32,
            heading: heading.clone(),
            level: *level,
            start_line: *start_line,
            end_line,
            est_tokens,
            body,
        });
    }
    sections
}

fn extract_markdown_links(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = body.as_bytes();
    let mut i = 0;
    while i + 3 < bytes.len() {
        if bytes[i] == b']' && bytes[i + 1] == b'(' {
            if let Some(rel_end) = body[i + 2..].find(')') {
                let raw_target = body[i + 2..i + 2 + rel_end].trim();
                let target = raw_target.split('#').next().unwrap_or("").trim();
                if !target.is_empty()
                    && !target.starts_with("http://")
                    && !target.starts_with("https://")
                    && !target.starts_with("mailto:")
                    && !out.iter().any(|x| x == target)
                {
                    out.push(target.to_string());
                }
                i = i + 2 + rel_end + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn derive_summary(body_lines: &[&str]) -> String {
    let mut in_fence = false;
    for line in body_lines {
        let t = line.trim();
        if t.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || t.is_empty() || t.starts_with('#') || t.starts_with('|') {
            continue;
        }
        let cleaned = t.trim_start_matches('>').trim();
        if !cleaned.is_empty() {
            return if cleaned.chars().count() <= 160 {
                cleaned.to_string()
            } else {
                let mut out: String = cleaned.chars().take(157).collect();
                out.push_str("...");
                out
            };
        }
    }
    String::new()
}

fn unquote(s: &str) -> String {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

fn section_key(doc_id: u64, idx: u32) -> String {
    format!("{doc_id:016x}:{idx:04x}")
}

fn inverted_key(term: &str, doc_id: u64) -> String {
    format!("{}\0{doc_id:016x}", term.to_ascii_lowercase())
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn is_stale(doc: &DocRecord, today: i64, override_days: Option<i64>) -> bool {
    let ttl = override_days.unwrap_or(doc.freshness_days);
    match doc.verified_at.as_deref().and_then(parse_iso_day) {
        Some(day) => (today - day) > ttl,
        None => true,
    }
}

fn freshness_badge(doc: &DocRecord, today: i64) -> String {
    match doc.verified_at.as_deref().and_then(parse_iso_day) {
        Some(day) => {
            let age = (today - day).max(0);
            if age > doc.freshness_days {
                format!("[STALE {age}d > {}d]", doc.freshness_days)
            } else {
                format!("[FRESH {age}d]")
            }
        }
        None => "[UNVERIFIED]".to_string(),
    }
}

fn freshness_compact(doc: &DocRecord, today: i64) -> String {
    match doc.verified_at.as_deref().and_then(parse_iso_day) {
        Some(day) => {
            let age = (today - day).max(0);
            if age > doc.freshness_days {
                format!("stale:{age}d/{}d", doc.freshness_days)
            } else {
                format!("fresh:{age}d")
            }
        }
        None => "unverified".to_string(),
    }
}

fn current_epoch_day() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
        .div_euclid(86_400)
}

fn parse_iso_day(s: &str) -> Option<i64> {
    let date = s.trim().get(..10)?;
    let mut parts = date.split('-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: u32 = parts.next()?.parse().ok()?;
    let d: u32 = parts.next()?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some(days_from_civil(y, m, d))
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!(
            "dinky-kb-{tag}-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn incremental_sync_update_prune_and_bm25_filter() {
        let dir = temp_dir("sync");
        let src = dir.join("kb");
        let sec_dir = src.join("security");
        let db_dir = src.join("databases");
        fs::create_dir_all(&sec_dir).unwrap();
        fs::create_dir_all(&db_dir).unwrap();

        let tpm_file = sec_dir.join("tpm2.md");
        fs::write(
            &tpm_file,
            "---\ntitle: \"TPM2 KMS\"\ncategory: security\ntags: [tpm2, kms]\nos: [linux]\nverified_at: 2026-12-28\nfreshness_days: 90\nsummary: \"Persistent handle lifetime notes.\"\n---\n\n## Overview\nUse /dev/tpmrm0 safely.\n\n## Landmines\nKeep the handle open across sessions.\n",
        )
        .unwrap();
        let db_file = db_dir.join("htap.md");
        fs::write(
            &db_file,
            "---\ntitle: \"HTAP Storage\"\ncategory: databases\ntags: [htap, btree]\nverified_at: 2020-01-01\nfreshness_days: 30\n---\n\n## Notes\nBounded CLOCK eviction.\n",
        )
        .unwrap();

        let idx_path = dir.join("kb.dinky");
        let db = open_kb_db(&idx_path).unwrap();

        // 1. Initial sync indexes both docs and checkpoints.
        let s1 = sync_sources(&db, std::slice::from_ref(&src), 180).unwrap();
        assert_eq!(s1.added, 2);
        assert_eq!(s1.total_docs, 2);
        assert!(s1.checkpointed);

        // 2. Immediate re-sync skips unchanged files with zero checkpoint.
        let s2 = sync_sources(&db, std::slice::from_ref(&src), 180).unwrap();
        assert_eq!(s2.added, 0);
        assert_eq!(s2.updated, 0);
        assert_eq!(s2.pruned, 0);
        assert_eq!(s2.unchanged, 2);
        assert!(!s2.checkpointed);

        // 3. Inverted tag/category sets return exact doc ids.
        let tpm_ids = load_ids_for_prefix(&db, TBL_TAGS, "tpm2").unwrap();
        assert_eq!(tpm_ids.len(), 1);
        let cat_ids = load_ids_for_prefix(&db, TBL_CATS, "databases").unwrap();
        assert_eq!(cat_ids.len(), 1);

        // 4. Updating content re-indexes and removing a file prunes cleanly.
        fs::write(
            &tpm_file,
            "---\ntitle: \"TPM2 KMS v2\"\ncategory: security\ntags: [tpm2, envelope]\nverified_at: 2026-12-28\n---\n\n## Landmines\nUpdated note on sealing.\n",
        )
        .unwrap();
        fs::remove_file(&db_file).unwrap();
        let s3 = sync_sources(&db, &[src], 180).unwrap();
        assert_eq!(s3.updated, 1);
        assert_eq!(s3.pruned, 1);
        assert_eq!(s3.total_docs, 1);
        assert!(s3.checkpointed);

        // Old tag removed, new tag indexed.
        assert!(load_ids_for_prefix(&db, TBL_TAGS, "kms")
            .unwrap()
            .is_empty());
        assert_eq!(
            load_ids_for_prefix(&db, TBL_TAGS, "envelope")
                .unwrap()
                .len(),
            1
        );
        assert!(load_ids_for_prefix(&db, TBL_CATS, "databases")
            .unwrap()
            .is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hinnant_epoch_and_freshness() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2026, 1, 1), 20_454);
        assert_eq!(
            parse_iso_day("2026-12-28"),
            Some(days_from_civil(2026, 12, 28))
        );
    }
}
