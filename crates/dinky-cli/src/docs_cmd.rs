//! Built-in offline documentation browser (`dinky docs`) backed by embedded
//! `docs/ai/topics.tsv` and `docs/ai/items.tsv` tables.
//!
//! Strictly `#![forbid(unsafe_code)]`, zero external parser dependencies, zero network calls,
//! and zero runtime filesystem reads. Also exports `DocsCatalog` and `embedded_catalog()` for
//! the read-only stdio MCP server (`src/mcp.rs`).

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::process::ExitCode;
use std::sync::OnceLock;

use serde::Serialize;

use crate::ai::{
    check_ai_json_conflict, effective_limit, emit_omitted, parse_top_arg, print_err,
    sanitize_ai_cell, sanitize_ai_scalar, DEFAULT_AI_CELL_CAP, DEFAULT_TOP,
};

const TOPICS_TSV: &str = include_str!("../../../docs/ai/topics.tsv");
const ITEMS_TSV: &str = include_str!("../../../docs/ai/items.tsv");
const GITHUB_BLOB_BASE: &str = "https://github.com/gtfostudios/dinkydb/blob/main/";
const MAX_SUGGESTIONS: usize = 3;
const MAX_EDIT_DISTANCE: usize = 3;
const SCALAR_CAP: usize = 64;

const DOCS_USAGE: &str = "\
usage:
  dinky docs [list] [--kind <KIND>] [--ai|--json] [--top <N>]
  dinky docs --list [--kind <KIND>] [--ai|--json] [--top <N>]
  dinky docs topic <name> [--ai|--json] [--top <N>]   (alias: module)
  dinky docs item <name> [--ai|--json]                (alias: directive)
  dinky docs search <query> [--ai|--json] [--top <N>]";

/// Output rendering mode for `dinky docs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputMode {
    Human,
    Ai,
    Json,
}

/// Embedded topic documentation record parsed from `docs/ai/topics.tsv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TopicDoc {
    pub name: String,
    pub kind: String,
    pub feature: String,
    pub item_count: usize,
    pub summary: String,
    pub doc_path: String,
}

/// Embedded item documentation record parsed from `docs/ai/items.tsv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ItemDoc {
    pub item: String,
    pub topic: String,
    pub syntax: String,
    pub scope: String,
    pub default: String,
    pub toml_key: String,
    pub summary: String,
}

/// Result of querying a topic with its associated items.
#[derive(Debug, Clone, Serialize)]
pub struct TopicDetail<'a> {
    pub topic: &'a TopicDoc,
    pub github_url: String,
    pub total_items: usize,
    pub shown_items: usize,
    pub items: Vec<&'a ItemDoc>,
}

/// Result of searching both topics and items.
#[derive(Debug, Clone, Serialize)]
pub struct SearchResults<'a> {
    pub query: String,
    pub total_topics: usize,
    pub total_items: usize,
    pub topics: Vec<&'a TopicDoc>,
    pub items: Vec<&'a ItemDoc>,
}

/// Error returned on topic or item lookup miss, carrying up to 3 Levenshtein `<= 3` suggestions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupNotFound {
    pub entity: &'static str,
    pub query: String,
    pub suggestions: Vec<String>,
}

impl std::fmt::Display for LookupNotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.suggestions.is_empty() {
            write!(f, "{} '{}' not found", self.entity, self.query)
        } else {
            write!(
                f,
                "{} '{}' not found; did you mean: {}?",
                self.entity,
                self.query,
                self.suggestions.join(", ")
            )
        }
    }
}

/// Parsed in-memory catalog of embedded topic and item documentation rows.
#[derive(Debug, Clone)]
pub struct DocsCatalog {
    pub topics: Vec<TopicDoc>,
    pub items: Vec<ItemDoc>,
}

impl DocsCatalog {
    /// Parses `topics.tsv` (6 columns) and `items.tsv` (7 columns), skipping header and blank lines.
    pub fn parse(topics_tsv: &str, items_tsv: &str) -> Self {
        Self {
            topics: parse_topics_tsv(topics_tsv),
            items: parse_items_tsv(items_tsv),
        }
    }

    /// Lists topics matching an optional case-insensitive `kind` substring filter.
    /// Returns `(shown_rows, total_matching)`. A limit of `None` or `Some(0)` returns all matches.
    pub fn list_topics(&self, kind: Option<&str>, limit: Option<usize>) -> (Vec<&TopicDoc>, usize) {
        let kind_lower = kind
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let matched: Vec<&TopicDoc> = self
            .topics
            .iter()
            .filter(|t| match &kind_lower {
                Some(k) => t.kind.to_ascii_lowercase().contains(k),
                None => true,
            })
            .collect();
        let total = matched.len();
        let cap = match limit {
            Some(n) if n > 0 => total.min(n),
            _ => total,
        };
        (matched.into_iter().take(cap).collect(), total)
    }

    /// Finds a topic by case-insensitive exact match, returning up to 3 Levenshtein `<= 3` suggestions on miss.
    pub fn find_topic(&self, raw_name: &str) -> Result<&TopicDoc, LookupNotFound> {
        let query = raw_name.trim();
        if let Some(found) = self
            .topics
            .iter()
            .find(|t| t.name.eq_ignore_ascii_case(query))
        {
            return Ok(found);
        }
        Err(LookupNotFound {
            entity: "topic",
            query: query.to_string(),
            suggestions: suggest_names(query, self.topics.iter().map(|t| t.name.as_str())),
        })
    }

    /// Returns items belonging to `topic_name` (case-insensitive) plus total count.
    /// A limit of `None` or `Some(0)` returns all items for the topic.
    pub fn items_for_topic(
        &self,
        topic_name: &str,
        limit: Option<usize>,
    ) -> (Vec<&ItemDoc>, usize) {
        let matched: Vec<&ItemDoc> = self
            .items
            .iter()
            .filter(|i| i.topic.eq_ignore_ascii_case(topic_name))
            .collect();
        let total = matched.len();
        let cap = match limit {
            Some(n) if n > 0 => total.min(n),
            _ => total,
        };
        (matched.into_iter().take(cap).collect(), total)
    }

    /// Finds an item by case-insensitive exact match, returning up to 3 Levenshtein `<= 3` suggestions on miss.
    pub fn find_item(&self, raw_name: &str) -> Result<&ItemDoc, LookupNotFound> {
        let query = raw_name.trim();
        if let Some(found) = self
            .items
            .iter()
            .find(|i| i.item.eq_ignore_ascii_case(query))
        {
            return Ok(found);
        }
        Err(LookupNotFound {
            entity: "item",
            query: query.to_string(),
            suggestions: suggest_names(query, self.items.iter().map(|i| i.item.as_str())),
        })
    }

    /// Performs a ranked case-insensitive substring search across topics and items.
    pub fn search(&self, raw_query: &str, limit: Option<usize>) -> SearchResults<'_> {
        let query = raw_query.trim();
        let q = query.to_ascii_lowercase();

        let mut topic_hits: Vec<(u8, &TopicDoc)> = Vec::new();
        let mut item_hits: Vec<(u8, &ItemDoc)> = Vec::new();

        if !q.is_empty() {
            for t in &self.topics {
                let name_l = t.name.to_ascii_lowercase();
                let rank = if name_l == q {
                    0
                } else if name_l.starts_with(&q) {
                    1
                } else if name_l.contains(&q)
                    || t.kind.to_ascii_lowercase().contains(&q)
                    || t.feature.to_ascii_lowercase().contains(&q)
                    || t.summary.to_ascii_lowercase().contains(&q)
                    || t.doc_path.to_ascii_lowercase().contains(&q)
                {
                    2
                } else {
                    continue;
                };
                topic_hits.push((rank, t));
            }
            topic_hits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.name.cmp(&b.1.name)));

            for item in &self.items {
                let name_l = item.item.to_ascii_lowercase();
                let rank = if name_l == q {
                    0
                } else if name_l.starts_with(&q) {
                    1
                } else if name_l.contains(&q)
                    || item.topic.to_ascii_lowercase().contains(&q)
                    || item.syntax.to_ascii_lowercase().contains(&q)
                    || item.scope.to_ascii_lowercase().contains(&q)
                    || item.toml_key.to_ascii_lowercase().contains(&q)
                    || item.summary.to_ascii_lowercase().contains(&q)
                {
                    2
                } else {
                    continue;
                };
                item_hits.push((rank, item));
            }
            item_hits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.item.cmp(&b.1.item)));
        }

        let total_topics = topic_hits.len();
        let total_items = item_hits.len();
        let topic_cap = match limit {
            Some(n) if n > 0 => total_topics.min(n),
            _ => total_topics,
        };
        let item_cap = match limit {
            Some(n) if n > 0 => total_items.min(n),
            _ => total_items,
        };

        SearchResults {
            query: query.to_string(),
            total_topics,
            total_items,
            topics: topic_hits
                .into_iter()
                .take(topic_cap)
                .map(|(_, t)| t)
                .collect(),
            items: item_hits
                .into_iter()
                .take(item_cap)
                .map(|(_, i)| i)
                .collect(),
        }
    }
}

/// Returns the lazily parsed singleton documentation catalog embedded in this binary.
pub(crate) fn embedded_catalog() -> &'static DocsCatalog {
    static CATALOG: OnceLock<DocsCatalog> = OnceLock::new();
    CATALOG.get_or_init(|| DocsCatalog::parse(TOPICS_TSV, ITEMS_TSV))
}

/// Builds the full GitHub blob URL for a relative `doc_path` from `topics.tsv`.
pub(crate) fn github_doc_url(doc_path: &str) -> String {
    format!("{GITHUB_BLOB_BASE}{}", doc_path.trim_start_matches('/'))
}

fn parse_topics_tsv(raw: &str) -> Vec<TopicDoc> {
    let mut out = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.trim().is_empty() {
            continue;
        }
        if idx == 0 && trimmed.starts_with("name\t") {
            continue;
        }
        let mut cols = trimmed.split('\t');
        let Some(name) = cols.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let kind = cols.next().unwrap_or("").trim().to_string();
        let feature = cols.next().unwrap_or("").trim().to_string();
        let item_count = cols
            .next()
            .unwrap_or("0")
            .trim()
            .parse::<usize>()
            .unwrap_or(0);
        let summary = cols.next().unwrap_or("").trim().to_string();
        let doc_path = cols.next().unwrap_or("").trim().to_string();
        out.push(TopicDoc {
            name: name.to_string(),
            kind,
            feature,
            item_count,
            summary,
            doc_path,
        });
    }
    out
}

fn parse_items_tsv(raw: &str) -> Vec<ItemDoc> {
    let mut out = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.trim().is_empty() {
            continue;
        }
        if idx == 0 && trimmed.starts_with("item\t") {
            continue;
        }
        let mut cols = trimmed.split('\t');
        let Some(item) = cols.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        out.push(ItemDoc {
            item: item.to_string(),
            topic: cols.next().unwrap_or("").trim().to_string(),
            syntax: cols.next().unwrap_or("").trim().to_string(),
            scope: cols.next().unwrap_or("").trim().to_string(),
            default: cols.next().unwrap_or("").trim().to_string(),
            toml_key: cols.next().unwrap_or("").trim().to_string(),
            summary: cols.next().unwrap_or("").trim().to_string(),
        });
    }
    out
}

/// Computes Levenshtein edit distance between two strings.
fn edit_distance(a: &str, b: &str) -> usize {
    let b_chars: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0; b_chars.len() + 1];

    for (i, ca) in a.chars().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_chars.len()]
}

/// Returns up to 3 closest names with Levenshtein edit distance `<= 3`.
fn suggest_names<'a>(query: &str, candidates: impl Iterator<Item = &'a str>) -> Vec<String> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    let mut scored: Vec<(usize, &str)> = Vec::new();
    for cand in candidates {
        let c = cand.to_ascii_lowercase();
        if c == q {
            continue;
        }
        let dist = edit_distance(&q, &c);
        if dist <= MAX_EDIT_DISTANCE {
            scored.push((dist, cand));
        }
    }
    scored.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    scored
        .into_iter()
        .take(MAX_SUGGESTIONS)
        .map(|(_, s)| s.to_string())
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
enum DocsAction {
    Help,
    List,
    Topic(String),
    Item(String),
    Search(String),
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedDocsArgs {
    action: DocsAction,
    kind: Option<String>,
    ai_out: bool,
    json_out: bool,
    top: Option<usize>,
}

/// Hand-rolled argument parser for `dinky docs` supporting flags in any position.
fn parse_docs_args(args: &[String]) -> Result<ParsedDocsArgs, (String, bool)> {
    let mut ai_out = false;
    let mut json_out = false;
    let mut top: Option<usize> = None;
    let mut kind: Option<String> = None;
    let mut list_flag = false;
    let mut help_flag = false;
    let mut positionals: Vec<String> = Vec::new();

    // 1. Scan flags in any position and collect positional tokens in order.
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--ai" => {
                ai_out = true;
                i += 1;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            "--list" => {
                list_flag = true;
                i += 1;
            }
            "-h" | "--help" => {
                help_flag = true;
                i += 1;
            }
            "--top" => {
                let n = parse_top_arg(args.get(i + 1)).map_err(|e| (e, ai_out))?;
                top = Some(n);
                i += 2;
            }
            "--kind" => {
                let Some(val) = args.get(i + 1) else {
                    return Err(("--kind requires a value".to_string(), ai_out));
                };
                kind = Some(val.clone());
                i += 2;
            }
            other if other.starts_with("--top=") => {
                let val = other.trim_start_matches("--top=").to_string();
                let n = parse_top_arg(Some(&val)).map_err(|e| (e, ai_out))?;
                top = Some(n);
                i += 1;
            }
            other if other.starts_with("--kind=") => {
                let val = other.trim_start_matches("--kind=");
                if val.is_empty() {
                    return Err(("--kind requires a non-empty value".to_string(), ai_out));
                }
                kind = Some(val.to_string());
                i += 1;
            }
            other if other.starts_with('-') => {
                return Err((format!("unknown flag '{other}'"), ai_out));
            }
            other => {
                positionals.push(other.to_string());
                i += 1;
            }
        }
    }

    if help_flag {
        return Ok(ParsedDocsArgs {
            action: DocsAction::Help,
            kind,
            ai_out,
            json_out,
            top,
        });
    }

    // 2. Resolve subcommand and required positional arguments.
    let action = match positionals.first().map(String::as_str) {
        None => DocsAction::List,
        Some("list") => {
            if positionals.len() > 1 {
                return Err((
                    format!("unexpected argument '{}' for 'docs list'", positionals[1]),
                    ai_out,
                ));
            }
            DocsAction::List
        }
        Some("topic" | "module") => {
            if list_flag {
                return Err((
                    "--list cannot be combined with 'docs topic'".to_string(),
                    ai_out,
                ));
            }
            if positionals.len() < 2 {
                return Err(("missing <name> for 'dinky docs topic'".to_string(), ai_out));
            }
            if positionals.len() > 2 {
                return Err((
                    format!("unexpected argument '{}' for 'docs topic'", positionals[2]),
                    ai_out,
                ));
            }
            DocsAction::Topic(positionals[1].clone())
        }
        Some("item" | "directive") => {
            if list_flag {
                return Err((
                    "--list cannot be combined with 'docs item'".to_string(),
                    ai_out,
                ));
            }
            if positionals.len() < 2 {
                return Err(("missing <name> for 'dinky docs item'".to_string(), ai_out));
            }
            // Join multi-word SQL item names like `CREATE TABLE` if unquoted.
            DocsAction::Item(positionals[1..].join(" "))
        }
        Some("search") => {
            if list_flag {
                return Err((
                    "--list cannot be combined with 'docs search'".to_string(),
                    ai_out,
                ));
            }
            if positionals.len() < 2 {
                return Err((
                    "missing <query> for 'dinky docs search'".to_string(),
                    ai_out,
                ));
            }
            let query = positionals[1..].join(" ");
            if query.trim().is_empty() {
                return Err(("search query must not be empty".to_string(), ai_out));
            }
            DocsAction::Search(query)
        }
        Some(other) => {
            return Err((
                format!(
                    "unknown docs subcommand '{other}' (expected list, topic, item, or search)"
                ),
                ai_out,
            ));
        }
    };

    Ok(ParsedDocsArgs {
        action,
        kind,
        ai_out,
        json_out,
        top,
    })
}

/// Entrypoint for `dinky docs ...`.
pub fn run_docs(args: &[String]) -> ExitCode {
    let ai_hint = args.iter().any(|a| a == "--ai");
    let parsed = match parse_docs_args(args) {
        Ok(p) => p,
        Err((msg, seen_ai)) => {
            if seen_ai || ai_hint {
                print_err(&msg, Some("run 'dinky docs --help'"));
            } else {
                eprintln!("error: {msg}\n{DOCS_USAGE}");
            }
            return ExitCode::FAILURE;
        }
    };

    if matches!(parsed.action, DocsAction::Help) {
        println!("{DOCS_USAGE}");
        return ExitCode::SUCCESS;
    }

    if let Err(code) = check_ai_json_conflict(parsed.ai_out, parsed.json_out) {
        return code;
    }

    let mode = if parsed.ai_out {
        OutputMode::Ai
    } else if parsed.json_out {
        OutputMode::Json
    } else {
        OutputMode::Human
    };

    match execute_docs(embedded_catalog(), &parsed, mode) {
        Ok(rendered) => {
            print!("{rendered}");
            ExitCode::SUCCESS
        }
        Err(DocsRunError::NotFound(err)) => {
            if mode == OutputMode::Ai {
                print_err(&format!("not_found: {err}"), None);
            } else {
                eprintln!("error: {err}");
            }
            ExitCode::FAILURE
        }
        Err(DocsRunError::Internal(msg)) => {
            if mode == OutputMode::Ai {
                print_err(&msg, None);
            } else {
                eprintln!("error: {msg}");
            }
            ExitCode::FAILURE
        }
    }
}

#[derive(Debug)]
enum DocsRunError {
    NotFound(LookupNotFound),
    Internal(String),
}

fn resolve_limit(mode: OutputMode, explicit_top: Option<usize>) -> Option<usize> {
    match (mode, explicit_top) {
        (_, Some(0)) => None,
        (_, Some(n)) => Some(n),
        (OutputMode::Ai, None) => Some(DEFAULT_TOP),
        (OutputMode::Human | OutputMode::Json, None) => None,
    }
}

fn execute_docs(
    catalog: &DocsCatalog,
    parsed: &ParsedDocsArgs,
    mode: OutputMode,
) -> Result<String, DocsRunError> {
    let limit = resolve_limit(mode, parsed.top);
    let ai_top = parsed.top.unwrap_or(DEFAULT_TOP);

    match &parsed.action {
        DocsAction::Help => Ok(format!("{DOCS_USAGE}\n")),
        DocsAction::List => {
            let (rows, total) = catalog.list_topics(parsed.kind.as_deref(), limit);
            render_list(&rows, total, parsed.kind.as_deref(), mode, ai_top)
        }
        DocsAction::Topic(name) => {
            let topic = catalog.find_topic(name).map_err(DocsRunError::NotFound)?;
            let (items, total_items) = catalog.items_for_topic(&topic.name, limit);
            let detail = TopicDetail {
                topic,
                github_url: github_doc_url(&topic.doc_path),
                total_items,
                shown_items: items.len(),
                items,
            };
            render_topic(&detail, mode)
        }
        DocsAction::Item(name) => {
            let item = catalog.find_item(name).map_err(DocsRunError::NotFound)?;
            render_item(item, mode)
        }
        DocsAction::Search(query) => {
            let results = catalog.search(query, limit);
            render_search(&results, mode)
        }
    }
}

fn render_list(
    rows: &[&TopicDoc],
    total: usize,
    kind: Option<&str>,
    mode: OutputMode,
    ai_top: usize,
) -> Result<String, DocsRunError> {
    match mode {
        OutputMode::Json => {
            #[derive(Serialize)]
            struct Payload<'a> {
                total: usize,
                shown: usize,
                kind: Option<&'a str>,
                topics: &'a [&'a TopicDoc],
            }
            serde_json::to_string_pretty(&Payload {
                total,
                shown: rows.len(),
                kind,
                topics: rows,
            })
            .map(|s| format!("{s}\n"))
            .map_err(|e| DocsRunError::Internal(format!("json encode failed: {e}")))
        }
        OutputMode::Ai => {
            let shown = effective_limit(ai_top, rows.len());
            let mut out = String::with_capacity(128 + shown * 96);
            let _ = write!(
                out,
                "@dinky cmd=docs action=list total={total} shown={shown}"
            );
            if let Some(k) = kind.filter(|s| !s.trim().is_empty()) {
                let _ = write!(out, " kind={}", sanitize_ai_scalar(k, SCALAR_CAP));
            }
            out.push('\n');
            if total == 0 {
                return Ok(out);
            }
            let _ = writeln!(
                out,
                "#topics[{shown}/{total}]\tname\tkind\tfeature\titems\tsummary"
            );
            for t in rows.iter().take(shown) {
                write_topic_tsv_row(&mut out, t);
            }
            let next_hint = if let Some(k) = kind.filter(|s| !s.trim().is_empty()) {
                format!("dinky docs list --kind {k} --ai --top {total}")
            } else {
                format!("dinky docs list --ai --top {total}")
            };
            emit_omitted(&mut out, shown, total, &next_hint);
            Ok(out)
        }
        OutputMode::Human => {
            let mut out = String::new();
            let _ = writeln!(out, "Topics ({}/{total}):", rows.len());
            for t in rows {
                let _ = writeln!(
                    out,
                    "  {:<22} [{}] ({}, {} items) {}",
                    t.name, t.kind, t.feature, t.item_count, t.summary
                );
            }
            if total > rows.len() {
                let _ = writeln!(
                    out,
                    "  ... {} more omitted (pass --top 0 to show all)",
                    total - rows.len()
                );
            }
            Ok(out)
        }
    }
}

fn render_topic(detail: &TopicDetail<'_>, mode: OutputMode) -> Result<String, DocsRunError> {
    match mode {
        OutputMode::Json => serde_json::to_string_pretty(detail)
            .map(|s| format!("{s}\n"))
            .map_err(|e| DocsRunError::Internal(format!("json encode failed: {e}"))),
        OutputMode::Ai => {
            let t = detail.topic;
            let mut out = String::with_capacity(256 + detail.items.len() * 96);
            let _ = writeln!(
                out,
                "@dinky cmd=docs action=topic name={} kind={} feature={} items={} shown={} doc_path={}",
                sanitize_ai_scalar(&t.name, SCALAR_CAP),
                sanitize_ai_scalar(&t.kind, SCALAR_CAP),
                sanitize_ai_scalar(&t.feature, SCALAR_CAP),
                detail.total_items,
                detail.shown_items,
                sanitize_ai_scalar(&t.doc_path, DEFAULT_AI_CELL_CAP),
            );
            let _ = writeln!(out, "#topics[1/1]\tname\tkind\tfeature\titems\tsummary");
            write_topic_tsv_row(&mut out, t);
            if detail.total_items > 0 {
                let _ = writeln!(
                    out,
                    "#items[{}/{}]\titem\ttopic\tsyntax\tscope\tdefault\ttoml_key\tsummary",
                    detail.shown_items, detail.total_items
                );
                for item in &detail.items {
                    write_item_tsv_row(&mut out, item);
                }
                emit_omitted(
                    &mut out,
                    detail.shown_items,
                    detail.total_items,
                    &format!(
                        "dinky docs topic {} --ai --top {}",
                        t.name, detail.total_items
                    ),
                );
            }
            Ok(out)
        }
        OutputMode::Human => {
            let t = detail.topic;
            let mut out = String::new();
            let _ = writeln!(out, "Topic: {}", t.name);
            let _ = writeln!(out, "  Kind:     {}", t.kind);
            let _ = writeln!(out, "  Feature:  {}", t.feature);
            let _ = writeln!(out, "  Summary:  {}", t.summary);
            let _ = writeln!(out, "  Doc Path: {}", t.doc_path);
            let _ = writeln!(out, "  GitHub:   {}", detail.github_url);
            if detail.total_items == 0 {
                let _ = writeln!(out, "\nItems: (none indexed)");
            } else {
                let _ = writeln!(
                    out,
                    "\nItems ({}/{}):",
                    detail.shown_items, detail.total_items
                );
                for item in &detail.items {
                    let _ = writeln!(
                        out,
                        "  {}  [scope: {} | default: {} | toml: {}]",
                        item.item, item.scope, item.default, item.toml_key
                    );
                    let _ = writeln!(out, "    Syntax:  {}", item.syntax);
                    let _ = writeln!(out, "    Summary: {}", item.summary);
                }
                if detail.total_items > detail.shown_items {
                    let _ = writeln!(
                        out,
                        "  ... {} more omitted (pass --top 0 to show all)",
                        detail.total_items - detail.shown_items
                    );
                }
            }
            Ok(out)
        }
    }
}

fn render_item(item: &ItemDoc, mode: OutputMode) -> Result<String, DocsRunError> {
    match mode {
        OutputMode::Json => serde_json::to_string_pretty(item)
            .map(|s| format!("{s}\n"))
            .map_err(|e| DocsRunError::Internal(format!("json encode failed: {e}"))),
        OutputMode::Ai => {
            let mut out = String::with_capacity(256);
            let _ = writeln!(
                out,
                "@dinky cmd=docs action=item name={} topic={}",
                sanitize_ai_scalar(&item.item, SCALAR_CAP),
                sanitize_ai_scalar(&item.topic, SCALAR_CAP),
            );
            let _ = writeln!(
                out,
                "#items[1/1]\titem\ttopic\tsyntax\tscope\tdefault\ttoml_key\tsummary"
            );
            write_item_tsv_row(&mut out, item);
            Ok(out)
        }
        OutputMode::Human => {
            let mut out = String::new();
            let _ = writeln!(out, "Item: {}", item.item);
            let _ = writeln!(out, "  Topic:    {}", item.topic);
            let _ = writeln!(out, "  Syntax:   {}", item.syntax);
            let _ = writeln!(out, "  Scope:    {}", item.scope);
            let _ = writeln!(out, "  Default:  {}", item.default);
            let _ = writeln!(out, "  TOML Key: {}", item.toml_key);
            let _ = writeln!(out, "  Summary:  {}", item.summary);
            Ok(out)
        }
    }
}

fn render_search(res: &SearchResults<'_>, mode: OutputMode) -> Result<String, DocsRunError> {
    match mode {
        OutputMode::Json => serde_json::to_string_pretty(res)
            .map(|s| format!("{s}\n"))
            .map_err(|e| DocsRunError::Internal(format!("json encode failed: {e}"))),
        OutputMode::Ai => {
            let mut out = String::with_capacity(256 + (res.topics.len() + res.items.len()) * 96);
            let _ = writeln!(
                out,
                "@dinky cmd=docs action=search query={} topics={}/{} items={}/{}",
                sanitize_ai_scalar(&res.query, SCALAR_CAP),
                res.topics.len(),
                res.total_topics,
                res.items.len(),
                res.total_items,
            );
            if !res.topics.is_empty() {
                let _ = writeln!(
                    out,
                    "#topics[{}/{}]\tname\tkind\tfeature\titems\tsummary",
                    res.topics.len(),
                    res.total_topics
                );
                for t in &res.topics {
                    write_topic_tsv_row(&mut out, t);
                }
                emit_omitted(
                    &mut out,
                    res.topics.len(),
                    res.total_topics,
                    &format!(
                        "dinky docs search {} --ai --top {}",
                        res.query, res.total_topics
                    ),
                );
            }
            if !res.items.is_empty() {
                let _ = writeln!(
                    out,
                    "#items[{}/{}]\titem\ttopic\tsyntax\tscope\tdefault\ttoml_key\tsummary",
                    res.items.len(),
                    res.total_items
                );
                for item in &res.items {
                    write_item_tsv_row(&mut out, item);
                }
                emit_omitted(
                    &mut out,
                    res.items.len(),
                    res.total_items,
                    &format!(
                        "dinky docs search {} --ai --top {}",
                        res.query, res.total_items
                    ),
                );
            }
            Ok(out)
        }
        OutputMode::Human => {
            let mut out = String::new();
            let _ = writeln!(out, "Search results for '{}':", res.query);
            let _ = writeln!(out, "\nTopics ({}/{}):", res.topics.len(), res.total_topics);
            if res.topics.is_empty() {
                let _ = writeln!(out, "  (none)");
            } else {
                for t in &res.topics {
                    let _ = writeln!(out, "  {:<22} [{}] {}", t.name, t.kind, t.summary);
                }
            }
            let _ = writeln!(out, "\nItems ({}/{}):", res.items.len(), res.total_items);
            if res.items.is_empty() {
                let _ = writeln!(out, "  (none)");
            } else {
                for item in &res.items {
                    let _ = writeln!(out, "  {:<22} ({}) {}", item.item, item.topic, item.summary);
                }
            }
            Ok(out)
        }
    }
}

fn write_topic_tsv_row(out: &mut String, t: &TopicDoc) {
    let _ = writeln!(
        out,
        "{}\t{}\t{}\t{}\t{}",
        sanitize_ai_cell(&t.name, SCALAR_CAP),
        sanitize_ai_cell(&t.kind, SCALAR_CAP),
        sanitize_ai_cell(&t.feature, SCALAR_CAP),
        t.item_count,
        sanitize_ai_cell(&t.summary, DEFAULT_AI_CELL_CAP),
    );
}

fn write_item_tsv_row(out: &mut String, item: &ItemDoc) {
    let _ = writeln!(
        out,
        "{}\t{}\t{}\t{}\t{}\t{}\t{}",
        sanitize_ai_cell(&item.item, SCALAR_CAP),
        sanitize_ai_cell(&item.topic, SCALAR_CAP),
        sanitize_ai_cell(&item.syntax, DEFAULT_AI_CELL_CAP),
        sanitize_ai_cell(&item.scope, SCALAR_CAP),
        sanitize_ai_cell(&item.default, SCALAR_CAP),
        sanitize_ai_cell(&item.toml_key, SCALAR_CAP),
        sanitize_ai_cell(&item.summary, DEFAULT_AI_CELL_CAP),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_TOPICS: &str = "\
name\tkind\tfeature\titem_count\tsummary\tdoc_path
toml-config\tConfiguration\tBuilt-in\t2\tTOML v1.1 profiles and tuning.\tdocs/reference/toml-config.md
sql-ddl-dml\tSQL\tBuilt-in\t2\tStrict SQL DDL and DML statements.\tdocs/reference/sql-ddl-dml.md
hybrid-search\tSearch\tBuilt-in\t1\tBM25 and Vamana hybrid search.\tdocs/reference/hybrid-search.md
dinky-cli\tCLI\tBuilt-in\t1\tStandalone CLI commands.\tdocs/reference/dinky-cli.md
";

    const SAMPLE_ITEMS: &str = "\
item\ttopic\tsyntax\tscope\tdefault\ttoml_key\tsummary
buffer_pool_mib\ttoml-config\tbuffer_pool_mib = <usize>\tTOML [memory]\t64\tmemory.buffer_pool_mib\tShared buffer pool cap in MiB.
wal_max_mib\ttoml-config\twal_max_mib = <usize>\tTOML [concurrency]\t64\tconcurrency.wal_max_mib\tMaximum WAL size before checkpoint.
CREATE TABLE\tsql-ddl-dml\tCREATE TABLE <name> (...)\tSQL DDL\t-\t-\tCreates a strict-typed table.
EXPLAIN\tsql-ddl-dml\tEXPLAIN <query>\tSQL Query\t-\t-\tShows physical execution plan.
VEC_COSINE\thybrid-search\tVEC_COSINE(a, b)\tSQL Scalar\t-\t-\tComputes cosine similarity.
dinky docs\tdinky-cli\tdinky docs <subcmd>\tCLI\t-\t-\tOffline docs browser.
";

    fn sample_catalog() -> DocsCatalog {
        DocsCatalog::parse(SAMPLE_TOPICS, SAMPLE_ITEMS)
    }

    fn svec(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn embedded_tsv_parses_cleanly() {
        let cat = embedded_catalog();
        assert!(
            !cat.topics.is_empty(),
            "embedded topics.tsv must have >=1 row"
        );
        assert!(
            !cat.items.is_empty(),
            "embedded items.tsv must have >=1 row"
        );
    }

    #[test]
    fn exact_and_fuzzy_levenshtein_lookup() {
        let cat = sample_catalog();

        // Case-insensitive exact match
        assert_eq!(cat.find_topic("TOML-CONFIG").unwrap().name, "toml-config");
        assert_eq!(cat.find_item("explain").unwrap().item, "EXPLAIN");

        // Typo within edit distance <= 3 suggests closest names (up to 3)
        let t_err = cat.find_topic("toml-cnfg").unwrap_err();
        assert!(t_err.suggestions.contains(&"toml-config".to_string()));
        assert!(t_err.suggestions.len() <= 3);

        let i_err = cat.find_item("EXPLIAN").unwrap_err();
        assert!(i_err.suggestions.contains(&"EXPLAIN".to_string()));
        assert!(i_err.to_string().contains("did you mean"));

        // Far miss (> 3 edits) yields no bogus suggestions
        let far_err = cat.find_item("zzzzzzzzzzzz").unwrap_err();
        assert!(far_err.suggestions.is_empty());
    }

    #[test]
    fn arg_parser_accepts_flags_in_any_position_and_aliases() {
        let p1 = parse_docs_args(&svec(&["--ai", "list", "--kind", "SQL", "--top", "5"])).unwrap();
        assert_eq!(p1.action, DocsAction::List);
        assert!(p1.ai_out);
        assert!(!p1.json_out);
        assert_eq!(p1.kind.as_deref(), Some("SQL"));
        assert_eq!(p1.top, Some(5));

        let p2 = parse_docs_args(&svec(&["module", "toml-config", "--json", "--top=2"])).unwrap();
        assert_eq!(p2.action, DocsAction::Topic("toml-config".to_string()));
        assert!(p2.json_out);
        assert_eq!(p2.top, Some(2));

        let p3 = parse_docs_args(&svec(&["directive", "buffer_pool_mib", "--ai"])).unwrap();
        assert_eq!(p3.action, DocsAction::Item("buffer_pool_mib".to_string()));
        assert!(p3.ai_out);

        let p4 = parse_docs_args(&svec(&["--list"])).unwrap();
        assert_eq!(p4.action, DocsAction::List);

        let p5 = parse_docs_args(&svec(&[])).unwrap();
        assert_eq!(p5.action, DocsAction::List);

        let p6 = parse_docs_args(&svec(&["--ai", "--json", "list"])).unwrap();
        assert!(p6.ai_out && p6.json_out);
        assert!(check_ai_json_conflict(p6.ai_out, p6.json_out).is_err());
    }

    #[test]
    fn ai_and_json_rendering_and_top_omission() {
        let cat = sample_catalog();
        let parsed = parse_docs_args(&svec(&["list", "--ai", "--top", "2"])).unwrap();
        let out = execute_docs(&cat, &parsed, OutputMode::Ai).unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], "@dinky cmd=docs action=list total=4 shown=2");
        assert_eq!(
            lines[1],
            "#topics[2/4]\tname\tkind\tfeature\titems\tsummary"
        );
        assert_eq!(lines[2].split('\t').count(), 5);
        assert_eq!(lines[3].split('\t').count(), 5);
        assert!(lines[4].starts_with("> omitted=2 "));
        assert!(!out.contains('\x1b'));

        // Topic with --top 1 caps items and emits omitted receipt
        let t_parsed =
            parse_docs_args(&svec(&["topic", "toml-config", "--ai", "--top", "1"])).unwrap();
        let t_out = execute_docs(&cat, &t_parsed, OutputMode::Ai).unwrap();
        assert!(t_out.starts_with("@dinky cmd=docs action=topic name=toml-config "));
        assert!(
            t_out.contains("#items[1/2]\titem\ttopic\tsyntax\tscope\tdefault\ttoml_key\tsummary")
        );
        assert!(t_out.contains("> omitted=1 "));

        // JSON mode parses cleanly
        let j_parsed = parse_docs_args(&svec(&["search", "buffer", "--json"])).unwrap();
        let j_out = execute_docs(&cat, &j_parsed, OutputMode::Json).unwrap();
        let j_val: serde_json::Value = serde_json::from_str(&j_out).unwrap();
        assert_eq!(j_val["total_items"], 1);
        assert_eq!(j_val["items"][0]["item"], "buffer_pool_mib");
    }

    #[test]
    fn run_docs_rejects_ai_and_json_conflict_and_missing_topic() {
        assert_eq!(
            run_docs(&svec(&["list", "--ai", "--json"])),
            ExitCode::FAILURE
        );
        assert_eq!(
            run_docs(&svec(&["topic", "nonexistent-xyz", "--ai"])),
            ExitCode::FAILURE
        );
        assert_eq!(
            run_docs(&svec(&["list", "--ai", "--top", "2"])),
            ExitCode::SUCCESS
        );
    }
}
