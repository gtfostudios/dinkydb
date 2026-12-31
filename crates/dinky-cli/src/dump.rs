//! Wave 1 & Wave A portable data movement: streaming `dinky dump` / `dinkydump` (local & remote
//! SQL dump with streaming zstd/gzip, `--all-databases`, `--exclude-table`, `--where`,
//! `--drop-table`, `--if-not-exists`, `--dry-run`, and `--ai`/`--json` receipts) and
//! `dinky restore` / `dinkyrestore` (SQL replay + fast streaming CSV/TSV/NDJSON loader).

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs::{self, File};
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
use dinkydb_sec::Blake3Hasher;
use dinkydb_server::DinkyClient;
use serde::Serialize;

use crate::ai;
use crate::ops::{encode_hex, read_password_file, RemoteConnArgs};

const CATALOG_TABLE: &str = "_dinky_catalog";
const STATS_TABLE: &str = "_dinky_stats";
const STREAM_BUF_BYTES: usize = 64 * 1024;

pub(crate) enum Target {
    Local(PathBuf),
    Remote(RemoteConnArgs),
}

// ============================================================================
// Streaming Output Sink (plain, atomic file, streaming zstd/gzip, or dry-run)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StreamCompression {
    None,
    Zstd,
    Gzip,
}

impl StreamCompression {
    pub(crate) fn from_path(path: &Path) -> Self {
        match path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref()
        {
            Some("zst") => Self::Zstd,
            Some("gz") => Self::Gzip,
            _ => Self::None,
        }
    }

    pub(crate) fn parse_flag(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" | "plain" | "off" => Some(Self::None),
            "zst" | "zstd" => Some(Self::Zstd),
            "gz" | "gzip" => Some(Self::Gzip),
            _ => None,
        }
    }

    pub(crate) fn ext(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Zstd => ".zst",
            Self::Gzip => ".gz",
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Zstd => "zstd",
            Self::Gzip => "gzip",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct SinkStats {
    pub raw_bytes: u64,
    pub out_bytes: u64,
    pub blake3_hex: String,
}

enum SinkDest {
    Stdout(BufWriter<io::Stdout>),
    TempFile {
        writer: BufWriter<File>,
        tmp_path: PathBuf,
        final_path: PathBuf,
    },
    Null,
}

/// Streaming byte sink with optional zstd/gzip compression, atomic file rename,
/// and incremental BLAKE3 hashing of emitted output bytes.
pub(crate) struct DumpSink {
    dest: SinkDest,
    encoder: Option<HttpEncoder>,
    scratch: BytesMut,
    hasher: Blake3Hasher,
    raw_bytes: u64,
    out_bytes: u64,
    finished: bool,
}

impl DumpSink {
    pub(crate) fn stdout() -> Self {
        Self {
            dest: SinkDest::Stdout(BufWriter::with_capacity(STREAM_BUF_BYTES, io::stdout())),
            encoder: None,
            scratch: BytesMut::new(),
            hasher: Blake3Hasher::new(),
            raw_bytes: 0,
            out_bytes: 0,
            finished: false,
        }
    }

    pub(crate) fn null(compression: StreamCompression) -> Result<Self, String> {
        let encoder = Self::make_encoder(compression)?;
        Ok(Self {
            dest: SinkDest::Null,
            encoder,
            scratch: BytesMut::with_capacity(STREAM_BUF_BYTES),
            hasher: Blake3Hasher::new(),
            raw_bytes: 0,
            out_bytes: 0,
            finished: false,
        })
    }

    pub(crate) fn file(dest_path: &Path, compression: StreamCompression) -> Result<Self, String> {
        if let Some(parent) = dest_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!("failed creating directory '{}': {e}", parent.display())
                })?;
            }
        }
        let mut tmp_os = dest_path.as_os_str().to_os_string();
        tmp_os.push(format!(".tmp.{}", std::process::id()));
        let tmp_path = PathBuf::from(tmp_os);
        let file = File::create(&tmp_path)
            .map_err(|e| format!("failed creating '{}': {e}", tmp_path.display()))?;
        let encoder = Self::make_encoder(compression)?;
        Ok(Self {
            dest: SinkDest::TempFile {
                writer: BufWriter::with_capacity(STREAM_BUF_BYTES, file),
                tmp_path,
                final_path: dest_path.to_path_buf(),
            },
            encoder,
            scratch: BytesMut::with_capacity(STREAM_BUF_BYTES),
            hasher: Blake3Hasher::new(),
            raw_bytes: 0,
            out_bytes: 0,
            finished: false,
        })
    }

    fn make_encoder(compression: StreamCompression) -> Result<Option<HttpEncoder>, String> {
        match compression {
            StreamCompression::None => Ok(None),
            StreamCompression::Zstd => {
                HttpEncoder::new(HttpEncoding::Zstd, HttpCompressionPreset::Balanced)
                    .map(Some)
                    .map_err(|e| format!("zstd encoder init failed: {e}"))
            }
            StreamCompression::Gzip => {
                HttpEncoder::new(HttpEncoding::Gzip, HttpCompressionPreset::Balanced)
                    .map(Some)
                    .map_err(|e| format!("gzip encoder init failed: {e}"))
            }
        }
    }

    pub(crate) fn raw_bytes(&self) -> u64 {
        self.raw_bytes
    }

    pub(crate) fn write_bytes(&mut self, data: &[u8]) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        self.raw_bytes = self.raw_bytes.saturating_add(data.len() as u64);
        if let Some(ref mut enc) = self.encoder {
            enc.push_chunk(data, &mut self.scratch)
                .map_err(|e| format!("compression failed: {e}"))?;
            if self.scratch.len() >= STREAM_BUF_BYTES {
                self.flush_scratch()?;
            }
        } else {
            self.write_encoded(data)?;
        }
        Ok(())
    }

    pub(crate) fn write_str(&mut self, s: &str) -> Result<(), String> {
        self.write_bytes(s.as_bytes())
    }

    fn flush_scratch(&mut self) -> Result<(), String> {
        if self.scratch.is_empty() {
            return Ok(());
        }
        let chunk = self.scratch.split();
        self.write_encoded(&chunk)
    }

    fn write_encoded(&mut self, encoded: &[u8]) -> Result<(), String> {
        if encoded.is_empty() {
            return Ok(());
        }
        self.hasher.update(encoded);
        self.out_bytes = self.out_bytes.saturating_add(encoded.len() as u64);
        match &mut self.dest {
            SinkDest::Stdout(w) => w
                .write_all(encoded)
                .map_err(|e| format!("stdout write error: {e}")),
            SinkDest::TempFile { writer, .. } => writer
                .write_all(encoded)
                .map_err(|e| format!("file write error: {e}")),
            SinkDest::Null => Ok(()),
        }
    }

    pub(crate) fn finish(mut self) -> Result<SinkStats, String> {
        if let Some(mut enc) = self.encoder.take() {
            enc.finish(&mut self.scratch)
                .map_err(|e| format!("compression finish failed: {e}"))?;
        }
        self.flush_scratch()?;

        match &mut self.dest {
            SinkDest::Stdout(w) => w.flush().map_err(|e| format!("stdout flush error: {e}"))?,
            SinkDest::TempFile {
                writer,
                tmp_path,
                final_path,
            } => {
                writer
                    .flush()
                    .map_err(|e| format!("file flush error: {e}"))?;
                let tmp = tmp_path.clone();
                let dst = final_path.clone();
                // Drop writer handle before rename (required on Windows).
                self.dest = SinkDest::Null;
                fs::rename(&tmp, &dst).map_err(|e| {
                    let _ = fs::remove_file(&tmp);
                    format!("atomic rename to '{}' failed: {e}", dst.display())
                })?;
            }
            SinkDest::Null => {}
        }
        self.finished = true;
        Ok(SinkStats {
            raw_bytes: self.raw_bytes,
            out_bytes: self.out_bytes,
            blake3_hex: self.hasher.finalize_hex(),
        })
    }
}

impl Drop for DumpSink {
    fn drop(&mut self) {
        if !self.finished {
            if let SinkDest::TempFile { tmp_path, .. } = &self.dest {
                let _ = fs::remove_file(tmp_path);
            }
        }
    }
}

// ============================================================================
// 1. `dinky dump` / `dinkydump` — Streaming Portable SQL DDL + Data Dump
// ============================================================================

#[derive(Debug, Clone)]
struct DumpOptions {
    schema_only: bool,
    data_only: bool,
    include_tables: HashSet<String>,
    exclude_tables: HashSet<String>,
    where_clause: Option<String>,
    drop_table: bool,
    if_not_exists: bool,
    batch_size: usize,
}

impl DumpOptions {
    fn allows_table(&self, name: &str) -> bool {
        if self.exclude_tables.contains(name) {
            return false;
        }
        self.include_tables.is_empty() || self.include_tables.contains(name)
    }
}

#[derive(Debug, Clone, Serialize)]
struct TableDumpStat {
    database: Option<String>,
    table: String,
    rows: u64,
    raw_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
struct DumpFileSummary {
    database: String,
    output: String,
    tables: usize,
    rows: u64,
    raw_bytes: u64,
    out_bytes: u64,
    blake3: String,
}

pub fn run_dump(args: &[String]) -> ExitCode {
    let usage = "usage: dinky dump (<path.dinky> | -h <HOST> [-P <PORT>] (-D <DB> | --all-databases) | -S <SOCK> (-D <DB> | --all-databases)) [-p <PW> | --password-file <PATH>] [--schema-only | --data-only] [--table <NAME>]... [--exclude-table <NAME>]... [--where <EXPR>] [--drop-table] [--if-not-exists] [--batch-size <N>] [--compress none|zst|gz] [--dry-run] [-o <out.sql[.zst|.gz] | dir/>] [--json | --ai] [--top <N>]";
    let wants_ai = args.iter().any(|a| a == "--ai");

    let mut local_path: Option<PathBuf> = None;
    let mut remote = RemoteConnArgs::default();
    let mut is_remote = false;
    let mut all_databases = false;
    let mut schema_only = false;
    let mut data_only = false;
    let mut only_tables: Vec<String> = Vec::new();
    let mut exclude_tables: Vec<String> = Vec::new();
    let mut where_clause: Option<String> = None;
    let mut drop_table = false;
    let mut if_not_exists = false;
    let mut batch_size: usize = 250;
    let mut compress_override: Option<StreamCompression> = None;
    let mut dry_run = false;
    let mut out_path: Option<PathBuf> = None;
    let mut json_out = false;
    let mut ai_out = false;
    let mut top = ai::DEFAULT_TOP;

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
            "--all-databases" | "-A" => {
                all_databases = true;
                is_remote = true;
                i += 1;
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
                    return fail("--table requires a table name", None);
                };
                only_tables.push(v.clone());
                i += 2;
            }
            "--exclude-table" | "--ignore-table" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--exclude-table requires a table name", None);
                };
                exclude_tables.push(v.clone());
                i += 2;
            }
            "-w" | "--where" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--where requires a SQL predicate expression", None);
                };
                where_clause = Some(v.clone());
                i += 2;
            }
            "--drop-table" | "--add-drop-table" => {
                drop_table = true;
                i += 1;
            }
            "--if-not-exists" => {
                if_not_exists = true;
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
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "-o" | "--output" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--output requires a file or directory path", None);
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
            other if !other.starts_with('-') && local_path.is_none() => {
                local_path = Some(PathBuf::from(other));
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
    if schema_only && data_only {
        return fail("--schema-only and --data-only are mutually exclusive", None);
    }
    if all_databases && local_path.is_some() {
        return fail(
            "--all-databases is for remote servers (omit local <path.dinky>)",
            None,
        );
    }
    if all_databases && remote.database.is_some() {
        return fail(
            "--all-databases and -D/--database are mutually exclusive",
            None,
        );
    }
    if (ai_out || json_out) && out_path.is_none() && !dry_run {
        return fail(
            "--ai and --json require -o <path> or --dry-run (cannot mix raw SQL stdout with structured metadata)",
            Some("pass -o dump.sql.zst --ai or --dry-run --ai"),
        );
    }

    let opts = DumpOptions {
        schema_only,
        data_only,
        include_tables: only_tables.into_iter().collect(),
        exclude_tables: exclude_tables.into_iter().collect(),
        where_clause,
        drop_table,
        if_not_exists,
        batch_size,
    };

    let t0 = Instant::now();

    // 1. Multi-database remote dump (`--all-databases`)
    if all_databases {
        return run_dump_all_databases(
            &remote,
            &opts,
            out_path.as_deref(),
            compress_override,
            dry_run,
            ai_out,
            json_out,
            top,
            t0,
        );
    }

    let target = if let Some(p) = local_path {
        Target::Local(p)
    } else if is_remote {
        if remote.database.is_none() {
            return fail(
                "remote dump requires -D <database> or --all-databases",
                Some(usage),
            );
        }
        Target::Remote(remote)
    } else {
        return fail(
            "missing <path.dinky> or remote connection flags",
            Some(usage),
        );
    };

    let compression = match (compress_override, out_path.as_deref()) {
        (Some(c), _) => c,
        (None, Some(p)) => StreamCompression::from_path(p),
        (None, None) => StreamCompression::None,
    };

    let mut sink = match (dry_run, out_path.as_deref()) {
        (true, _) => match DumpSink::null(compression) {
            Ok(s) => s,
            Err(e) => return fail(&e, None),
        },
        (false, Some(dest)) => match DumpSink::file(dest, compression) {
            Ok(s) => s,
            Err(e) => return fail(&e, None),
        },
        (false, None) => DumpSink::stdout(),
    };

    let mut table_stats = Vec::new();
    let res = match target {
        Target::Local(ref p) => dump_local_into(p, &opts, &mut sink, &mut table_stats),
        Target::Remote(ref r) => dump_remote_into(r, &opts, &mut sink, &mut table_stats),
    };

    let (tables_dumped, rows_dumped) = match res {
        Ok(counts) => counts,
        Err(e) => return fail(&format!("dump error: {e}"), None),
    };

    let stats = match sink.finish() {
        Ok(s) => s,
        Err(e) => return fail(&format!("dump finalize error: {e}"), None),
    };
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    let ratio = if stats.out_bytes > 0 {
        stats.raw_bytes as f64 / stats.out_bytes as f64
    } else {
        1.0
    };
    let out_label = if dry_run {
        "(dry-run)".to_string()
    } else {
        out_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "stdout".to_string())
    };

    if ai_out {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "@dinky cmd=dump ok=true output={} compress={} dry_run={} tables={} rows={} raw_kib={} out_kib={} ratio={} blake3={} ms={}",
            ai::sanitize_ai_path_scalar(&out_label, ai::DEFAULT_AI_PATH_CAP),
            compression.as_str(),
            dry_run,
            tables_dumped,
            rows_dumped,
            ai::format_kib_1(stats.raw_bytes),
            ai::format_kib_1(stats.out_bytes),
            ai::format_f64_2(ratio),
            &stats.blake3_hex[..16],
            ai::format_f64_2(ms),
        );
        emit_table_stats_ai(&mut out, &table_stats, top);
        print!("{out}");
    } else if json_out {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "output": out_label,
                "compression": compression.as_str(),
                "dry_run": dry_run,
                "tables": tables_dumped,
                "rows": rows_dumped,
                "raw_bytes": stats.raw_bytes,
                "out_bytes": stats.out_bytes,
                "compression_ratio": ratio,
                "blake3": stats.blake3_hex,
                "elapsed_ms": ms,
                "table_stats": table_stats,
            })
        );
    } else if out_path.is_some() || dry_run {
        eprintln!(
            "dumped {tables_dumped} table(s), {rows_dumped} row(s) -> {out_label} (raw={} B, out={} B, blake3={}, {ms:.2} ms)",
            stats.raw_bytes,
            stats.out_bytes,
            &stats.blake3_hex[..16]
        );
    }

    ExitCode::SUCCESS
}

#[allow(clippy::too_many_arguments)]
fn run_dump_all_databases(
    remote: &RemoteConnArgs,
    opts: &DumpOptions,
    out_path: Option<&Path>,
    compress_override: Option<StreamCompression>,
    dry_run: bool,
    ai_out: bool,
    json_out: bool,
    top: usize,
    t0: Instant,
) -> ExitCode {
    let fail = |msg: &str| -> ExitCode {
        if ai_out {
            ai::print_err(msg, None);
        } else {
            eprintln!("dump error: {msg}");
        }
        ExitCode::FAILURE
    };

    let mut client = match remote.connect() {
        Ok(c) => c,
        Err(e) => return fail(&e),
    };
    let mut dbs = match client.list_databases() {
        Ok(list) => list,
        Err(e) => return fail(&format!("list_databases failed: {e}")),
    };
    dbs.sort_by(|a, b| a.name.cmp(&b.name));
    drop(client);

    // Determine directory-per-DB mode vs single combined stream.
    let dir_target = out_path.filter(|p| {
        p.is_dir() || p.to_string_lossy().ends_with('/') || p.to_string_lossy().ends_with('\\')
    });

    let mut table_stats = Vec::new();
    let mut files = Vec::new();
    let mut total_tables = 0usize;
    let mut total_rows = 0u64;
    let mut total_raw = 0u64;
    let mut total_out = 0u64;
    let mut final_blake3 = String::new();

    if let Some(dir) = dir_target {
        if !dry_run {
            if let Err(e) = fs::create_dir_all(dir) {
                return fail(&format!("failed creating '{}': {e}", dir.display()));
            }
        }
        let comp = compress_override.unwrap_or(StreamCompression::None);
        for db_info in &dbs {
            let file_name = format!("{}.sql{}", db_info.name, comp.ext());
            let file_path = dir.join(file_name);
            let mut sink = if dry_run {
                match DumpSink::null(comp) {
                    Ok(s) => s,
                    Err(e) => return fail(&e),
                }
            } else {
                match DumpSink::file(&file_path, comp) {
                    Ok(s) => s,
                    Err(e) => return fail(&e),
                }
            };
            let mut db_conn = remote.clone();
            db_conn.database = Some(db_info.name.clone());
            let (t_cnt, r_cnt) = match dump_remote_into(&db_conn, opts, &mut sink, &mut table_stats)
            {
                Ok(c) => c,
                Err(e) => return fail(&format!("database '{}': {e}", db_info.name)),
            };
            let st = match sink.finish() {
                Ok(s) => s,
                Err(e) => return fail(&e),
            };
            total_tables += t_cnt;
            total_rows += r_cnt;
            total_raw = total_raw.saturating_add(st.raw_bytes);
            total_out = total_out.saturating_add(st.out_bytes);
            files.push(DumpFileSummary {
                database: db_info.name.clone(),
                output: if dry_run {
                    format!("(dry-run)/{}.sql{}", db_info.name, comp.ext())
                } else {
                    file_path.display().to_string()
                },
                tables: t_cnt,
                rows: r_cnt,
                raw_bytes: st.raw_bytes,
                out_bytes: st.out_bytes,
                blake3: st.blake3_hex,
            });
        }
    } else {
        let comp = match (compress_override, out_path) {
            (Some(c), _) => c,
            (None, Some(p)) => StreamCompression::from_path(p),
            (None, None) => StreamCompression::None,
        };
        let mut sink = match (dry_run, out_path) {
            (true, _) => match DumpSink::null(comp) {
                Ok(s) => s,
                Err(e) => return fail(&e),
            },
            (false, Some(p)) => match DumpSink::file(p, comp) {
                Ok(s) => s,
                Err(e) => return fail(&e),
            },
            (false, None) => DumpSink::stdout(),
        };
        for db_info in &dbs {
            if let Err(e) = sink.write_str(&format!(
                "\n-- ============================================================================\n-- Database: {}\n-- ============================================================================\n",
                db_info.name
            )) {
                return fail(&e);
            }
            let mut db_conn = remote.clone();
            db_conn.database = Some(db_info.name.clone());
            let (t_cnt, r_cnt) = match dump_remote_into(&db_conn, opts, &mut sink, &mut table_stats)
            {
                Ok(c) => c,
                Err(e) => return fail(&format!("database '{}': {e}", db_info.name)),
            };
            total_tables += t_cnt;
            total_rows += r_cnt;
        }
        let st = match sink.finish() {
            Ok(s) => s,
            Err(e) => return fail(&e),
        };
        total_raw = st.raw_bytes;
        total_out = st.out_bytes;
        final_blake3 = st.blake3_hex;
    }

    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    let ratio = if total_out > 0 {
        total_raw as f64 / total_out as f64
    } else {
        1.0
    };
    let out_label = if dry_run {
        "(dry-run)".to_string()
    } else {
        out_path
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "stdout".to_string())
    };

    if ai_out {
        let mut out = String::new();
        let hash_short = if final_blake3.len() >= 16 {
            &final_blake3[..16]
        } else {
            "per-db"
        };
        let _ = writeln!(
            out,
            "@dinky cmd=dump ok=true all_databases=true dbs={} output={} dry_run={} tables={} rows={} raw_kib={} out_kib={} ratio={} blake3={} ms={}",
            dbs.len(),
            ai::sanitize_ai_path_scalar(&out_label, ai::DEFAULT_AI_PATH_CAP),
            dry_run,
            total_tables,
            total_rows,
            ai::format_kib_1(total_raw),
            ai::format_kib_1(total_out),
            ai::format_f64_2(ratio),
            hash_short,
            ai::format_f64_2(ms),
        );
        emit_table_stats_ai(&mut out, &table_stats, top);
        print!("{out}");
    } else if json_out {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "all_databases": true,
                "databases": dbs.len(),
                "output": out_label,
                "dry_run": dry_run,
                "tables": total_tables,
                "rows": total_rows,
                "raw_bytes": total_raw,
                "out_bytes": total_out,
                "compression_ratio": ratio,
                "blake3": (!final_blake3.is_empty()).then_some(&final_blake3),
                "files": (!files.is_empty()).then_some(&files),
                "elapsed_ms": ms,
                "table_stats": table_stats,
            })
        );
    } else if out_path.is_some() || dry_run {
        eprintln!(
            "dumped {} database(s), {total_tables} table(s), {total_rows} row(s) -> {out_label} ({ms:.2} ms)",
            dbs.len()
        );
    }

    ExitCode::SUCCESS
}

fn emit_table_stats_ai(out: &mut String, stats: &[TableDumpStat], top: usize) {
    if stats.is_empty() {
        return;
    }
    let total = stats.len();
    let shown = ai::effective_limit(top, total);
    let has_db = stats.iter().any(|s| s.database.is_some());
    if has_db {
        let _ = writeln!(out, "#tables[{shown}/{total}]\tdb\tname\trows\traw_kib");
        for ts in stats.iter().take(shown) {
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}",
                ai::sanitize_ai_cell(ts.database.as_deref().unwrap_or("-"), 48),
                ai::sanitize_ai_cell(&ts.table, 64),
                ts.rows,
                ai::format_kib_1(ts.raw_bytes),
            );
        }
    } else {
        let _ = writeln!(out, "#tables[{shown}/{total}]\tname\trows\traw_kib");
        for ts in stats.iter().take(shown) {
            let _ = writeln!(
                out,
                "{}\t{}\t{}",
                ai::sanitize_ai_cell(&ts.table, 64),
                ts.rows,
                ai::format_kib_1(ts.raw_bytes),
            );
        }
    }
    ai::emit_omitted(out, shown, total, &format!("--top {total}"));
}

struct CatalogDdl {
    tables: Vec<(String, String)>,
    indexes: Vec<(Option<String>, String)>,
    views: Vec<String>,
    triggers: Vec<(Option<String>, String)>,
}

fn parse_catalog_entries(entries: Vec<(Vec<u8>, Vec<u8>)>) -> CatalogDdl {
    let mut tables: Vec<(i64, String, String)> = Vec::new();
    let mut indexes: Vec<(i64, Option<String>, String)> = Vec::new();
    let mut views: Vec<(i64, String)> = Vec::new();
    let mut triggers: Vec<(i64, Option<String>, String)> = Vec::new();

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
            let owner = extract_on_table_name(ddl);
            indexes.push((*seq, owner, ddl.clone()));
        } else if key_str.starts_with("view:") {
            views.push((*seq, ddl.clone()));
        } else if key_str.starts_with("trigger:") {
            let owner = extract_on_table_name(ddl);
            triggers.push((*seq, owner, ddl.clone()));
        }
    }

    tables.sort_by_key(|(s, _, _)| *s);
    indexes.sort_by_key(|(s, _, _)| *s);
    views.sort_by_key(|(s, _)| *s);
    triggers.sort_by_key(|(s, _, _)| *s);

    CatalogDdl {
        tables: tables.into_iter().map(|(_, n, d)| (n, d)).collect(),
        indexes: indexes.into_iter().map(|(_, o, d)| (o, d)).collect(),
        views: views.into_iter().map(|(_, d)| d).collect(),
        triggers: triggers.into_iter().map(|(_, o, d)| (o, d)).collect(),
    }
}

/// Extracts the target table name after `ON` in `CREATE [UNIQUE] INDEX ... ON <tbl>` or
/// `CREATE TRIGGER ... ON <tbl>` DDL so `--table` / `--exclude-table` filters preserve them.
fn extract_on_table_name(ddl: &str) -> Option<String> {
    let mut tokens = ddl.split_whitespace();
    while let Some(tok) = tokens.next() {
        if tok.eq_ignore_ascii_case("ON") {
            let next = tokens.next()?;
            let cleaned = next
                .split('(')
                .next()
                .unwrap_or(next)
                .trim_matches(|c| matches!(c, '"' | '`' | '[' | ']' | ';'));
            if !cleaned.is_empty() {
                return Some(cleaned.to_string());
            }
        }
    }
    None
}

fn rewrite_create_table_if_not_exists(ddl: &str) -> String {
    let trimmed = ddl.trim();
    let upper = trimmed.to_ascii_uppercase();
    if upper.starts_with("CREATE TABLE ") && !upper.starts_with("CREATE TABLE IF NOT EXISTS ") {
        format!(
            "CREATE TABLE IF NOT EXISTS {}",
            &trimmed["CREATE TABLE ".len()..]
        )
    } else if upper.starts_with("CREATE VIRTUAL TABLE ")
        && !upper.starts_with("CREATE VIRTUAL TABLE IF NOT EXISTS ")
    {
        format!(
            "CREATE VIRTUAL TABLE IF NOT EXISTS {}",
            &trimmed["CREATE VIRTUAL TABLE ".len()..]
        )
    } else {
        trimmed.to_string()
    }
}

fn dump_local_into(
    path: &Path,
    opts: &DumpOptions,
    sink: &mut DumpSink,
    table_stats: &mut Vec<TableDumpStat>,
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

    write_dump_header(sink, &path.display().to_string())?;
    if !opts.data_only {
        for (tbl, ddl) in &catalog.tables {
            if !opts.allows_table(tbl) {
                continue;
            }
            if opts.drop_table {
                sink.write_str(&format!("DROP TABLE IF EXISTS {};\n", quote_ident(tbl)))?;
            }
            let stmt = if opts.if_not_exists {
                rewrite_create_table_if_not_exists(ddl)
            } else {
                ddl.clone()
            };
            emit_ddl_stmt(sink, &stmt)?;
        }
    }

    let mut tables_dumped = 0usize;
    let mut rows_dumped = 0u64;

    if !opts.schema_only {
        let target_tables: Vec<String> = if !catalog.tables.is_empty() {
            catalog.tables.iter().map(|(n, _)| n.clone()).collect()
        } else {
            all_tables
                .into_iter()
                .filter(|t| t != CATALOG_TABLE && t != STATS_TABLE && !t.starts_with("_dinky_"))
                .collect()
        };

        sink.write_str("\nBEGIN;\n")?;
        for tbl in target_tables {
            if !opts.allows_table(&tbl) {
                continue;
            }
            let before_bytes = sink.raw_bytes();
            let sql = match opts.where_clause.as_deref() {
                Some(w) => format!("SELECT * FROM {} WHERE {w};", quote_ident(&tbl)),
                None => format!("SELECT * FROM {};", quote_ident(&tbl)),
            };
            match qe.execute_sql(&sql) {
                Ok(ExecResult::Rows { columns, rows }) => {
                    tables_dumped += 1;
                    let r_cnt = rows.len() as u64;
                    rows_dumped += r_cnt;
                    emit_insert_batches(sink, &tbl, &columns, &rows, opts.batch_size)?;
                    table_stats.push(TableDumpStat {
                        database: None,
                        table: tbl,
                        rows: r_cnt,
                        raw_bytes: sink.raw_bytes().saturating_sub(before_bytes),
                    });
                }
                Ok(_) => {
                    tables_dumped += 1;
                    table_stats.push(TableDumpStat {
                        database: None,
                        table: tbl,
                        rows: 0,
                        raw_bytes: 0,
                    });
                }
                Err(e) => return Err(format!("SELECT from '{tbl}' failed: {e}")),
            }
        }
        sink.write_str("COMMIT;\n")?;
    } else {
        for (tbl, _) in &catalog.tables {
            if opts.allows_table(tbl) {
                tables_dumped += 1;
                table_stats.push(TableDumpStat {
                    database: None,
                    table: tbl.clone(),
                    rows: 0,
                    raw_bytes: 0,
                });
            }
        }
    }

    if !opts.data_only {
        emit_secondary_objects(sink, &catalog, opts)?;
    }
    Ok((tables_dumped, rows_dumped))
}

fn dump_remote_into(
    conn: &RemoteConnArgs,
    opts: &DumpOptions,
    sink: &mut DumpSink,
    table_stats: &mut Vec<TableDumpStat>,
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

    let db_name = conn.database.clone();
    let label = format!(
        "{}:{}/{}",
        conn.host,
        conn.port,
        db_name.as_deref().unwrap_or("")
    );
    write_dump_header(sink, &label)?;

    if !opts.data_only {
        for (tbl, ddl) in &catalog.tables {
            if !opts.allows_table(tbl) {
                continue;
            }
            if opts.drop_table {
                sink.write_str(&format!("DROP TABLE IF EXISTS {};\n", quote_ident(tbl)))?;
            }
            let stmt = if opts.if_not_exists {
                rewrite_create_table_if_not_exists(ddl)
            } else {
                ddl.clone()
            };
            emit_ddl_stmt(sink, &stmt)?;
        }
    }

    let mut tables_dumped = 0usize;
    let mut rows_dumped = 0u64;

    if !opts.schema_only {
        let target_tables: Vec<String> = if !catalog.tables.is_empty() {
            catalog.tables.iter().map(|(n, _)| n.clone()).collect()
        } else {
            all_tables
                .into_iter()
                .filter(|t| t != CATALOG_TABLE && t != STATS_TABLE && !t.starts_with("_dinky_"))
                .collect()
        };

        sink.write_str("\nBEGIN;\n")?;
        for tbl in target_tables {
            if !opts.allows_table(&tbl) {
                continue;
            }
            let before_bytes = sink.raw_bytes();
            let sql = match opts.where_clause.as_deref() {
                Some(w) => format!("SELECT * FROM {} WHERE {w};", quote_ident(&tbl)),
                None => format!("SELECT * FROM {};", quote_ident(&tbl)),
            };
            let res = client
                .query_sql(&sql, &[])
                .map_err(|e| format!("remote SELECT on '{tbl}' failed: {e}"))?;
            let cols: Vec<String> = res.columns.to_vec();
            let raw_rows: Vec<Vec<Value>> = res.into_iter().map(|r| r.into_values()).collect();
            tables_dumped += 1;
            let r_cnt = raw_rows.len() as u64;
            rows_dumped += r_cnt;
            emit_insert_batches(sink, &tbl, &cols, &raw_rows, opts.batch_size)?;
            table_stats.push(TableDumpStat {
                database: db_name.clone(),
                table: tbl,
                rows: r_cnt,
                raw_bytes: sink.raw_bytes().saturating_sub(before_bytes),
            });
        }
        sink.write_str("COMMIT;\n")?;
    } else {
        for (tbl, _) in &catalog.tables {
            if opts.allows_table(tbl) {
                tables_dumped += 1;
                table_stats.push(TableDumpStat {
                    database: db_name.clone(),
                    table: tbl.clone(),
                    rows: 0,
                    raw_bytes: 0,
                });
            }
        }
    }

    if !opts.data_only {
        emit_secondary_objects(sink, &catalog, opts)?;
    }
    Ok((tables_dumped, rows_dumped))
}

fn emit_secondary_objects(
    sink: &mut DumpSink,
    catalog: &CatalogDdl,
    opts: &DumpOptions,
) -> Result<(), String> {
    let unfiltered = opts.include_tables.is_empty() && opts.exclude_tables.is_empty();
    for (owner, ddl) in &catalog.indexes {
        let include = match owner {
            Some(tbl) => opts.allows_table(tbl),
            None => unfiltered,
        };
        if include {
            emit_ddl_stmt(sink, ddl)?;
        }
    }
    if unfiltered {
        for ddl in &catalog.views {
            emit_ddl_stmt(sink, ddl)?;
        }
    }
    for (owner, ddl) in &catalog.triggers {
        let include = match owner {
            Some(tbl) => opts.allows_table(tbl),
            None => unfiltered,
        };
        if include {
            emit_ddl_stmt(sink, ddl)?;
        }
    }
    Ok(())
}

fn write_dump_header(sink: &mut DumpSink, source: &str) -> Result<(), String> {
    sink.write_str(&format!(
        "-- DinkyDB {} SQL Dump\n-- Source: {source}\n\n",
        env!("CARGO_PKG_VERSION")
    ))
}

fn emit_ddl_stmt(sink: &mut DumpSink, ddl: &str) -> Result<(), String> {
    let trimmed = ddl.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    sink.write_str(trimmed)?;
    if !trimmed.ends_with(';') {
        sink.write_bytes(b";")?;
    }
    sink.write_bytes(b"\n")
}

pub(crate) fn emit_insert_batches(
    sink: &mut DumpSink,
    table: &str,
    columns: &[String],
    rows: &[Vec<Value>],
    batch_size: usize,
) -> Result<(), String> {
    if rows.is_empty() || columns.is_empty() {
        return Ok(());
    }
    let col_list = columns
        .iter()
        .map(|c| quote_ident(c))
        .collect::<Vec<_>>()
        .join(", ");
    let q_tbl = quote_ident(table);
    let mut chunk_buf = Vec::<u8>::with_capacity(batch_size * 64);
    for chunk in rows.chunks(batch_size) {
        chunk_buf.clear();
        let _ = writeln!(chunk_buf, "INSERT INTO {q_tbl} ({col_list}) VALUES");
        for (idx, row) in chunk.iter().enumerate() {
            chunk_buf.extend_from_slice(b"  (");
            for (ci, val) in row.iter().enumerate() {
                if ci > 0 {
                    chunk_buf.extend_from_slice(b", ");
                }
                format_sql_literal(&mut chunk_buf, val);
            }
            if idx + 1 == chunk.len() {
                chunk_buf.extend_from_slice(b");\n");
            } else {
                chunk_buf.extend_from_slice(b"),\n");
            }
        }
        sink.write_bytes(&chunk_buf)?;
    }
    Ok(())
}

pub fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

pub fn format_sql_literal(out: &mut Vec<u8>, val: &Value) {
    match val {
        Value::Null => out.extend_from_slice(b"NULL"),
        Value::Bool(true) => out.extend_from_slice(b"TRUE"),
        Value::Bool(false) => out.extend_from_slice(b"FALSE"),
        Value::Int(i) => {
            let _ = write!(out, "{i}");
        }
        Value::Float(f) => {
            if f.is_finite() {
                let _ = write!(out, "{f}");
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

pub(crate) fn write_sql_string(out: &mut Vec<u8>, s: &str) {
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
// 2. `dinky restore` / `dinkyrestore` — Replay SQL or Bulk-Load CSV/TSV/NDJSON
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RestoreFormat {
    Sql,
    Csv,
    Tsv,
    Ndjson,
}

impl RestoreFormat {
    fn as_str(self) -> &'static str {
        match self {
            Self::Sql => "sql",
            Self::Csv => "csv",
            Self::Tsv => "tsv",
            Self::Ndjson => "ndjson",
        }
    }
}

pub fn run_restore(args: &[String]) -> ExitCode {
    let usage = "usage: dinky restore (<path.dinky> | -h <HOST> [-P <PORT>] -D <DB> | -S <SOCK> -D <DB>) [-p <PW> | --password-file <PATH>] [--format sql|csv|tsv|ndjson] [--table <NAME>] [--no-header] [--batch-size <N>] [--json | --ai] <in_file | ->";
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
    let mut format: Option<RestoreFormat> = None;
    let mut table_name: Option<String> = None;
    let mut has_header = true;
    let mut batch_size: usize = 250;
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
            "--format" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--format requires sql|csv|tsv|ndjson", None);
                };
                format = match v.to_ascii_lowercase().as_str() {
                    "sql" => Some(RestoreFormat::Sql),
                    "csv" => Some(RestoreFormat::Csv),
                    "tsv" => Some(RestoreFormat::Tsv),
                    "ndjson" | "jsonl" => Some(RestoreFormat::Ndjson),
                    other => return fail(&format!("unknown restore format '{other}'"), None),
                };
                i += 2;
            }
            "-t" | "--table" => {
                let Some(v) = args.get(i + 1) else {
                    return fail("--table requires a table name", None);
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
                    return fail("--batch-size requires an integer", None);
                };
                let Ok(n) = v.parse::<usize>() else {
                    return fail(&format!("invalid --batch-size '{v}'"), None);
                };
                batch_size = n.max(1);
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
            other => {
                positionals.push(other.to_string());
                i += 1;
            }
        }
    }

    if let Err(code) = ai::check_ai_json_conflict(ai_out, json_out) {
        return code;
    }

    let (target, input_arg) = if is_remote {
        if remote.database.is_none() {
            return fail("remote restore requires -D <database>", Some(usage));
        }
        let Some(inp) = positionals.first() else {
            return fail("missing <in_file | ->", Some(usage));
        };
        (Target::Remote(remote), inp.clone())
    } else {
        if positionals.len() < 2 {
            return fail("missing <path.dinky> or <in_file | ->", Some(usage));
        }
        (
            Target::Local(PathBuf::from(&positionals[0])),
            positionals[1].clone(),
        )
    };

    let fmt = format.unwrap_or_else(|| infer_format(&input_arg));
    let raw_text = match read_input_text(&input_arg) {
        Ok(t) => t,
        Err(e) => return fail(&format!("restore error: {e}"), None),
    };

    let t0 = Instant::now();
    let mut exec_fn = match build_sql_executor(target) {
        Ok(f) => f,
        Err(e) => return fail(&format!("restore error: {e}"), None),
    };

    let res = match fmt {
        RestoreFormat::Sql => replay_sql_script(&raw_text, &mut *exec_fn),
        RestoreFormat::Csv => {
            let Some(tbl) = table_name.as_deref() else {
                return fail("CSV restore requires --table <name>", None);
            };
            import_delimited(&raw_text, tbl, b',', has_header, batch_size, &mut *exec_fn)
        }
        RestoreFormat::Tsv => {
            let Some(tbl) = table_name.as_deref() else {
                return fail("TSV restore requires --table <name>", None);
            };
            import_delimited(&raw_text, tbl, b'\t', has_header, batch_size, &mut *exec_fn)
        }
        RestoreFormat::Ndjson => {
            let Some(tbl) = table_name.as_deref() else {
                return fail("NDJSON restore requires --table <name>", None);
            };
            import_ndjson(&raw_text, tbl, batch_size, &mut *exec_fn)
        }
    };

    match res {
        Ok((stmts, rows)) => {
            let secs = t0.elapsed().as_secs_f64();
            let ms = secs * 1000.0;
            let rps = if secs > 0.0 && rows > 0 {
                (rows as f64 / secs).round() as u64
            } else {
                0
            };
            if ai_out {
                println!(
                    "@dinky cmd=restore ok=true format={} input={} table={} stmts={} rows={} rows_per_sec={} ms={}",
                    fmt.as_str(),
                    ai::sanitize_ai_path_scalar(&input_arg, ai::DEFAULT_AI_PATH_CAP),
                    ai::sanitize_ai_scalar(table_name.as_deref().unwrap_or(""), 64),
                    stmts,
                    rows,
                    rps,
                    ai::format_f64_2(ms)
                );
            } else if json_out {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "format": fmt.as_str(),
                        "input": input_arg,
                        "table": table_name,
                        "statements": stmts,
                        "rows": rows,
                        "rows_per_sec": rps,
                        "elapsed_ms": ms,
                    })
                );
            } else {
                let rps_str = if rps > 0 {
                    format!(", {rps} rows/s")
                } else {
                    String::new()
                };
                println!(
                    "restore complete: {stmts} statement(s), {rows} row(s) in {ms:.2} ms{rps_str}"
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(&format!("restore error: {e}"), None),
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
    let _ = write!(sql, "INSERT INTO {q_tbl}{col_clause} VALUES ");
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
    let _ = write!(sql, "INSERT INTO {q_tbl} ({col_list}) VALUES ");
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
        let zst_dump = dir.join("dump.sql.zst");

        {
            let db =
                Database::open(&src, DinkyConfig::for_profile(NamedProfile::HtapFast)).unwrap();
            let qe = db.query_engine();
            qe.execute_sql("CREATE TABLE users (id INT PRIMARY KEY, name TEXT, score DOUBLE);")
                .unwrap();
            qe.execute_sql("CREATE INDEX idx_users_name ON users (name);")
                .unwrap();
            qe.execute_sql("CREATE TABLE logs (id INT PRIMARY KEY, msg TEXT);")
                .unwrap();
            qe.execute_sql(
                "INSERT INTO users VALUES (1, 'Alice O''Brien', 99.5), (2, 'Bob', 87.0);",
            )
            .unwrap();
            qe.execute_sql("INSERT INTO logs VALUES (10, 'skip me');")
                .unwrap();
            db.checkpoint().unwrap();
        }

        // Streaming zstd dump with --table users + --drop-table + --if-not-exists + --where
        let code = run_dump(&[
            src.display().to_string(),
            "--table".to_string(),
            "users".to_string(),
            "--drop-table".to_string(),
            "--if-not-exists".to_string(),
            "--where".to_string(),
            "id >= 1".to_string(),
            "-o".to_string(),
            zst_dump.display().to_string(),
            "--ai".to_string(),
        ]);
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(zst_dump.is_file());

        // Decompress and verify single-table index preservation, drop-table, and if-not-exists.
        let script = read_input_text(&zst_dump.display().to_string()).unwrap();
        assert!(script.contains("DROP TABLE IF EXISTS \"users\";"));
        assert!(script.contains("CREATE TABLE IF NOT EXISTS users"));
        assert!(script.contains("CREATE INDEX idx_users_name ON users"));
        assert!(script.contains("'Alice O''Brien'"));
        assert!(!script.contains("skip me"));

        // Replay compressed dump via `run_restore --ai` into fresh destination DB.
        assert_eq!(
            run_restore(&[
                dst.display().to_string(),
                zst_dump.display().to_string(),
                "--ai".to_string(),
            ]),
            ExitCode::SUCCESS
        );

        // Append CSV row via helper.
        {
            let mut exec = build_sql_executor(Target::Local(dst.clone())).unwrap();
            let csv = "id,name,score\n3,\"Charlie, Jr.\",91.25\n";
            let (_, loaded) = import_delimited(csv, "users", b',', true, 10, &mut *exec).unwrap();
            assert_eq!(loaded, 1);
        }

        // Verify dry-run + --exclude-table + --ai succeeds without writing a file.
        let dry_code = run_dump(&[
            src.display().to_string(),
            "--exclude-table".to_string(),
            "logs".to_string(),
            "--dry-run".to_string(),
            "--ai".to_string(),
        ]);
        assert_eq!(dry_code, ExitCode::SUCCESS);

        // Reject --ai without -o or --dry-run.
        assert_eq!(
            run_dump(&[src.display().to_string(), "--ai".to_string()]),
            ExitCode::FAILURE
        );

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

    #[test]
    fn extract_on_table_name_handles_index_and_trigger_ddl() {
        assert_eq!(
            extract_on_table_name("CREATE UNIQUE INDEX idx_u ON \"users\" (email)"),
            Some("users".to_string())
        );
        assert_eq!(
            extract_on_table_name(
                "CREATE TRIGGER trg_a AFTER INSERT ON orders BEGIN SELECT 1; END"
            ),
            Some("orders".to_string())
        );
    }
}
