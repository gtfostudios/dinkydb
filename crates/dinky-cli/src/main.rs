//! `dinky` CLI for `dinkydb`.

#![forbid(unsafe_code)]

mod ai;
mod docs_cmd;
mod dump;
mod extra;
mod kb;
mod maint;
mod mcp;
mod ops;

use std::env;
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
#[cfg(unix)]
use std::sync::Arc;

use dinkydb::{Database, DinkyConfig, ExecResult, IsolationMode, NamedProfile};
#[cfg(unix)]
use dinkydb_server::DinkyServer;
use dinkydb_server::{DinkySqlServer, SqlServerConfig, DEFAULT_DINKY_PORT, DEFAULT_DINKY_RPC_PORT};

#[cfg(feature = "legacy-file-import")]
use dinkydb_server::{convert_from_legacy_file, convert_to_legacy_file};
#[cfg(feature = "legacy-wire-import")]
use dinkydb_server::{
    import_from_legacy_wire, LegacyWireImportConfig, DEFAULT_WIRE_IMPORT_BATCH_SIZE,
};

const TAGLINE: &str = "That's what it does: it stores and it knows things.";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--version") | Some("-V") => {
            println!("dinkydb {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--about") | Some("about") => {
            println!("dinkydb {}\n{TAGLINE}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("init") => {
            let Some(path) = args.get(1) else {
                eprintln!("usage: dinky init <path.dinky> [--config <dinkydb.toml>]");
                return ExitCode::FAILURE;
            };
            let cfg = match parse_optional_config(&args[2..]) {
                Ok(c) => c,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::FAILURE;
                }
            };
            match Database::open(path, cfg) {
                Ok(db) => {
                    println!(
                        "initialized {} (v{}, page_size={} B, isolation={:?})",
                        path,
                        db.superblock().format_version,
                        db.superblock().page_size,
                        db.superblock().isolation
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("inspect") => maint::run_inspect(&args[1..]),
        Some("vacuum") => maint::run_vacuum(&args[1..]),
        Some("analyze") => maint::run_analyze(&args[1..]),
        Some("kms") => maint::run_kms(&args[1..]),
        Some("completions") => maint::run_completions(&args[1..]),
        Some("wal") => extra::run_wal(&args[1..]),
        Some("diff") => extra::run_diff(&args[1..]),
        Some("top") => extra::run_top(&args[1..]),
        Some("bench") => extra::run_bench(&args[1..]),
        Some("exec") => run_exec(&args[1..]),
        Some("admin") => ops::run_admin(&args[1..]),
        Some("check") | Some("verify") => ops::run_check(&args[1..]),
        Some("dump") => dump::run_dump(&args[1..]),
        Some("restore") | Some("load") => dump::run_restore(&args[1..]),
        Some("backup") => run_backup(&args[1..]),
        Some("convert") => run_convert(&args[1..]),
        Some("serve") => run_serve(&args[1..]),
        Some("serve-rpc") => run_serve_rpc(&args[1..]),
        Some("kb") => kb::run(&args[1..]),
        Some("docs") => docs_cmd::run_docs(&args[1..]),
        Some("mcp") => mcp::run_mcp(&args[1..]),
        _ => {
            println!("dinky {}\n{TAGLINE}\n", env!("CARGO_PKG_VERSION"));
            println!("Commands:");
            println!("  dinky --version | -V");
            println!("  dinky about");
            println!("  dinky init <path.dinky> [--config <dinkydb.toml>]");
            println!("  dinky inspect <path.dinky> [--deep] [--json | --ai] [--top <N>]");
            println!("  dinky check <path.dinky> [--json | --ai] [--quiet] [--top <N>]");
            println!("  dinky vacuum <path.dinky> [--into <dst.dinky>] [--json]");
            println!("  dinky analyze <path.dinky> [table] [--json | --ai]");
            println!("  dinky kms <tpm-status|status|init|rekey> ...");
            println!("  dinky wal <inspect|checkpoint> <path.dinky> [--json | --ai]");
            println!(
                "  dinky diff <left.dinky> <right.dinky> [--table <T>] [--json | --ai] [--top <N>]"
            );
            println!("  dinky top [-h <HOST>] [-P <PORT>] [-S <SOCK>] [--once] [--json | --ai] [--top <N>]");
            println!(
                "  dinky bench [--rows <N>] [--reads <N>] [--path <file.dinky>] [--json | --ai]"
            );
            println!("  dinky completions <bash|zsh|fish|powershell>");
            println!("  dinky exec <path.dinky> \"<SQL>\" [--ai] [--top <N>]");
            println!("  dinky backup <src.dinky> <dst.dinky>");
            println!("  dinky dump (<path.dinky> | -h <HOST> -D <DB>) [--schema-only|--data-only] [--table <T>] [-o <file.sql[.zst]>]");
            println!("  dinky restore (<path.dinky> | -h <HOST> -D <DB>) [--format sql|csv|tsv|ndjson] [--table <T>] <in_file | ->");
            println!("  dinky admin [-h <HOST>] [-P <PORT>] [-S <SOCK>] [-D <DB>] [--json | --ai] [--top <N>] <ping|status|databases|stats|checkpoint|vacuum|analyze>");
            println!(
                "  dinky serve --data-dir <DIR> [--socket <PATH>] [--tcp <HOST:PORT>] [--buffer-pool-mib <MIB>] [--max-connections <N>] [--password <PW>] [--password-file <PATH>] [--config <dinkydb.toml>]"
            );
            println!("  dinky serve-rpc <path.dinky> --socket <path.sock>");
            println!(
                "  dinky kb [--source <DIR>]... [--index <kb.dinky>] [--ai] [--top <N>] <index|search|tags|peek|get|refs|stale|status>"
            );
            println!(
                "  dinky docs <list|topic|item|search> [--kind <KIND>] [--ai|--json] [--top <N>]"
            );
            println!("  dinky mcp");
            #[cfg(feature = "legacy-file-import")]
            {
                println!("  dinky convert --from-legacy-file <in.db> <out.dinky>");
                println!("  dinky convert --to-legacy-file <in.dinky> <out.db>");
            }
            #[cfg(feature = "legacy-wire-import")]
            {
                println!(
                    "  dinky convert --from-wire <db_name> [--socket <PATH> | --host <HOST:PORT>] [--user <USER>] [--password <PW>] [--batch-size <N>] --to <out.dinky>"
                );
            }
            ExitCode::SUCCESS
        }
    }
}

fn run_exec(args: &[String]) -> ExitCode {
    let usage = "usage: dinky exec <path.dinky> \"<SQL>\" [--ai] [--top <N>]";
    let mut path_arg: Option<String> = None;
    let mut sql_arg: Option<String> = None;
    let mut ai_out = false;
    let mut json_out = false;
    let mut top = ai::DEFAULT_TOP;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ai" => {
                ai_out = true;
                i += 1;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            "--top" => {
                match ai::parse_top_arg(args.get(i + 1)) {
                    Ok(n) => top = n,
                    Err(msg) => {
                        if ai_out || args.iter().any(|a| a == "--ai") {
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
            other if path_arg.is_none() && !other.starts_with('-') => {
                path_arg = Some(other.to_string());
                i += 1;
            }
            other if path_arg.is_some() && sql_arg.is_none() => {
                sql_arg = Some(other.to_string());
                i += 1;
            }
            other => {
                if ai_out || args.iter().any(|a| a == "--ai") {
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
    if json_out {
        eprintln!("error: --json is not supported on 'dinky exec' (use --ai or dinky-client --format json)");
        return ExitCode::FAILURE;
    }

    let (Some(path), Some(sql)) = (path_arg, sql_arg) else {
        if ai_out {
            ai::print_err("missing <path.dinky> or <SQL>", Some(usage));
        } else {
            eprintln!("{usage}");
        }
        return ExitCode::FAILURE;
    };

    let t0 = std::time::Instant::now();
    let cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
    let db = match Database::open(&path, cfg) {
        Ok(d) => d,
        Err(e) => {
            if ai_out {
                ai::print_err(&format!("open failed: {e}"), None);
            } else {
                eprintln!("error: {e}");
            }
            return ExitCode::FAILURE;
        }
    };
    let engine = db.query_engine();
    match engine.execute_sql(&sql) {
        Ok(ExecResult::Rows { columns, rows }) => {
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            if ai_out {
                print!("{}", ai::render_exec_rows(&columns, &rows, top, ms));
            } else {
                println!("{}", columns.join(" | "));
                for row in rows {
                    let rendered: Vec<String> = row.iter().map(|v| format!("{v:?}")).collect();
                    println!("{}", rendered.join(" | "));
                }
            }
            ExitCode::SUCCESS
        }
        Ok(ExecResult::Affected { count, returning }) => {
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            if ai_out {
                print!(
                    "{}",
                    ai::render_exec_affected(count, returning.as_ref(), top, ms)
                );
            } else {
                println!("affected: {count}");
                if let Some((cols, rows)) = returning {
                    println!("{}", cols.join(" | "));
                    for row in rows {
                        let rendered: Vec<String> = row.iter().map(|v| format!("{v:?}")).collect();
                        println!("{}", rendered.join(" | "));
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Ok(ExecResult::Explain(plan)) => {
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            if ai_out {
                print!("{}", ai::render_exec_explain(&plan, top, ms));
            } else {
                println!("{plan}");
            }
            ExitCode::SUCCESS
        }
        Ok(ExecResult::Ok(msg)) => {
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            if ai_out {
                print!("{}", ai::render_exec_ok(&msg, ms));
            } else {
                println!("{msg}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            if ai_out {
                ai::print_err(&format!("sql error: {e}"), None);
            } else {
                eprintln!("sql error: {e}");
            }
            ExitCode::FAILURE
        }
    }
}

fn run_backup(args: &[String]) -> ExitCode {
    let (Some(src_arg), Some(dst_arg)) = (args.first(), args.get(1)) else {
        eprintln!("usage: dinky backup <src.dinky> <dst.dinky>");
        return ExitCode::FAILURE;
    };
    let src_path = Path::new(src_arg);
    let dst_path = Path::new(dst_arg);
    if !src_path.is_file() {
        eprintln!(
            "backup error: source file '{}' does not exist",
            src_path.display()
        );
        return ExitCode::FAILURE;
    }
    if let (Ok(cs), Ok(cd)) = (fs::canonicalize(src_path), fs::canonicalize(dst_path)) {
        if cs == cd {
            eprintln!("backup error: source and destination paths must be distinct");
            return ExitCode::FAILURE;
        }
    }

    if let Some(parent) = dst_path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(e) = fs::create_dir_all(parent) {
                eprintln!("backup error: failed to create destination directory: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    let mut tmp_os = dst_path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);
    let mut tmp_wal_os = tmp_path.as_os_str().to_os_string();
    tmp_wal_os.push(".wal");
    let tmp_wal_path = PathBuf::from(tmp_wal_os);
    let _ = fs::remove_file(&tmp_path);
    let _ = fs::remove_file(&tmp_wal_path);

    let src_cfg = DinkyConfig::for_profile(NamedProfile::EdgeFlash);
    let src_db = match Database::open_read_only(src_path, src_cfg) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("backup error: failed to open source read-only: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mut dst_cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
    dst_cfg.page_size_bytes = src_db.superblock().page_size as usize;
    dst_cfg.isolation = src_db.superblock().isolation;
    dst_cfg.buffer_pool_mib = 16;

    let dst_db = match Database::open(&tmp_path, dst_cfg) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("backup error: failed to initialize temporary destination: {e}");
            return ExitCode::FAILURE;
        }
    };

    // Stream one table at a time from a single consistent MVCC SI snapshot into compacted B+Trees.
    let tables = src_db.table_names();
    let hi = vec![0xFFu8; 16_384];
    let mut total_rows = 0u64;
    let mut tx = src_db.begin_with(IsolationMode::Si);
    for tbl in &tables {
        if let Err(e) = dst_db.create_table(tbl) {
            tx.rollback();
            drop(dst_db);
            let _ = fs::remove_file(&tmp_path);
            let _ = fs::remove_file(&tmp_wal_path);
            eprintln!("backup error: failed creating table '{tbl}': {e}");
            return ExitCode::FAILURE;
        }
        let kvs = match tx.scan_range(tbl, &[], &hi) {
            Ok(rows) => rows,
            Err(e) => {
                tx.rollback();
                drop(dst_db);
                let _ = fs::remove_file(&tmp_path);
                let _ = fs::remove_file(&tmp_wal_path);
                eprintln!("backup error: failed scanning table '{tbl}': {e}");
                return ExitCode::FAILURE;
            }
        };
        total_rows = total_rows.saturating_add(kvs.len() as u64);
        if !kvs.is_empty() {
            if let Err(e) = dst_db.bulk_insert_table(tbl, kvs) {
                tx.rollback();
                drop(dst_db);
                let _ = fs::remove_file(&tmp_path);
                let _ = fs::remove_file(&tmp_wal_path);
                eprintln!("backup error: failed bulk-writing table '{tbl}': {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    tx.rollback();

    if let Err(e) = dst_db.checkpoint() {
        drop(dst_db);
        let _ = fs::remove_file(&tmp_path);
        let _ = fs::remove_file(&tmp_wal_path);
        eprintln!("backup error: failed checkpointing destination: {e}");
        return ExitCode::FAILURE;
    }
    drop(dst_db);
    let _ = fs::remove_file(&tmp_wal_path);

    let mut dst_wal_os = dst_path.as_os_str().to_os_string();
    dst_wal_os.push(".wal");
    let _ = fs::remove_file(PathBuf::from(dst_wal_os));

    if let Err(e) = fs::rename(&tmp_path, dst_path) {
        let _ = fs::remove_file(&tmp_path);
        eprintln!("backup error: atomic rename failed: {e}");
        return ExitCode::FAILURE;
    }

    let bytes = fs::metadata(dst_path).map(|m| m.len()).unwrap_or(0);
    println!(
        "backed up {} -> {} (tables={}, entries={}, bytes={} B)",
        src_path.display(),
        dst_path.display(),
        tables.len(),
        total_rows,
        bytes
    );
    ExitCode::SUCCESS
}

#[cfg(unix)]
fn run_serve_rpc(args: &[String]) -> ExitCode {
    let (Some(db_path), Some("--socket"), Some(sock_path)) =
        (args.first(), args.get(1).map(String::as_str), args.get(2))
    else {
        eprintln!("usage: dinky serve-rpc <path.dinky> --socket <path.sock>");
        return ExitCode::FAILURE;
    };
    let cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
    let db = match Database::open(db_path, cfg) {
        Ok(d) => Arc::new(d),
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    match DinkyServer::bind(Path::new(sock_path), db) {
        Ok(_srv) => {
            println!(
                "dinkydb {} RPC serving {db_path} on unix://{sock_path} (Ctrl-C to stop)",
                env!("CARGO_PKG_VERSION")
            );
            let _ = std::io::stdout().flush();
            loop {
                std::thread::park();
            }
        }
        Err(e) => {
            eprintln!("serve-rpc error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(unix))]
fn run_serve_rpc(_args: &[String]) -> ExitCode {
    eprintln!(
        "serve-rpc error: Unix domain sockets are not supported on this OS; use 'dinky serve --data-dir <DIR> --rpc-tcp 127.0.0.1:3466 --no-legacy-wire' instead"
    );
    ExitCode::FAILURE
}

fn run_convert(args: &[String]) -> ExitCode {
    match args.first().map(String::as_str) {
        #[cfg(feature = "legacy-file-import")]
        Some("--from-legacy-file") | Some("--from-sqlite") => {
            let (Some(src), Some(dst)) = (args.get(1), args.get(2)) else {
                eprintln!(
                    "usage: dinky convert --from-sqlite <in.db> <out.dinky> [--profile edge-flash|htap-fast] [--verify]"
                );
                return ExitCode::FAILURE;
            };
            let mut profile = NamedProfile::HtapFast;
            let mut verify = false;
            let mut i = 3usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--profile" => {
                        let Some(val) = args.get(i + 1) else {
                            eprintln!("error: --profile requires edge-flash or htap-fast");
                            return ExitCode::FAILURE;
                        };
                        match val.to_ascii_lowercase().as_str() {
                            "edge-flash" | "edge_flash" | "edge" => {
                                profile = NamedProfile::EdgeFlash;
                            }
                            "htap-fast" | "htap_fast" | "htap" => {
                                profile = NamedProfile::HtapFast;
                            }
                            other => {
                                eprintln!(
                                    "error: unknown --profile '{other}' (use edge-flash or htap-fast)"
                                );
                                return ExitCode::FAILURE;
                            }
                        }
                        i += 2;
                    }
                    "--verify" => {
                        verify = true;
                        i += 1;
                    }
                    other => {
                        eprintln!("error: unknown convert option '{other}'");
                        return ExitCode::FAILURE;
                    }
                }
            }
            let cfg = DinkyConfig::for_profile(profile);
            match convert_from_legacy_file(Path::new(src), Path::new(dst), cfg.clone()) {
                Ok(rep) => {
                    if verify {
                        match verify_converted_dinky(Path::new(dst), cfg, rep.total_rows) {
                            Ok(verified_rows) => {
                                println!(
                                    "imported {} -> {} (tables={}, rows={}, verified_rows={}, source={} B, dinky={} B)",
                                    src,
                                    dst,
                                    rep.tables,
                                    rep.total_rows,
                                    verified_rows,
                                    rep.source_bytes,
                                    rep.dinky_bytes
                                );
                                return ExitCode::SUCCESS;
                            }
                            Err(e) => {
                                eprintln!("convert verify error: {e}");
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                    println!(
                        "imported {} -> {} (tables={}, rows={}, source={} B, dinky={} B)",
                        src, dst, rep.tables, rep.total_rows, rep.source_bytes, rep.dinky_bytes
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("convert error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        #[cfg(feature = "legacy-file-import")]
        Some("--to-legacy-file") | Some("--to-sqlite") => match (args.get(1), args.get(2)) {
            (Some(src), Some(dst)) => {
                let cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
                match convert_to_legacy_file(Path::new(src), Path::new(dst), cfg) {
                    Ok(rep) => {
                        println!(
                            "exported {} -> {} (tables={}, rows={}, dinky={} B, target={} B)",
                            src, dst, rep.tables, rep.total_rows, rep.dinky_bytes, rep.source_bytes
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("convert error: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
            _ => {
                eprintln!("usage: dinky convert --to-sqlite <in.dinky> <out.db>");
                ExitCode::FAILURE
            }
        },
        #[cfg(feature = "legacy-wire-import")]
        Some("--from-wire") => run_import_wire(&args[1..]),
        _ => {
            eprintln!(
                "convert error: legacy importers are optional compile-time features (--features legacy-file-import,legacy-wire-import)"
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(feature = "legacy-file-import")]
fn verify_converted_dinky(
    dinky_path: &Path,
    cfg: DinkyConfig,
    expected_rows: u64,
) -> Result<u64, String> {
    let db = Database::open_read_only(dinky_path, cfg)
        .map_err(|e| format!("re-opening {} read-only: {e}", dinky_path.display()))?;
    let tables = db.table_names();
    let mut tx = db.begin();
    let hi = [0xFFu8; 256];
    let mut actual_rows = 0u64;
    for tbl in &tables {
        let rows = tx
            .scan_range(tbl, &[], &hi)
            .map_err(|e| format!("scanning table '{tbl}': {e}"))?;
        actual_rows = actual_rows.saturating_add(rows.len() as u64);
    }
    tx.rollback();
    if actual_rows != expected_rows {
        return Err(format!(
            "row count mismatch: expected {expected_rows}, verified {actual_rows} across {} table(s)",
            tables.len()
        ));
    }
    Ok(actual_rows)
}

#[cfg(feature = "legacy-wire-import")]
fn run_import_wire(args: &[String]) -> ExitCode {
    let Some(database) = args.first().cloned() else {
        eprintln!(
            "usage: dinky convert --from-wire <db_name> [--socket <PATH> | --host <HOST:PORT>] [--user <USER>] [--password <PW>] [--batch-size <N>] --to <out.dinky>"
        );
        return ExitCode::FAILURE;
    };

    let mut socket: Option<PathBuf> = None;
    let mut tcp_addr: Option<SocketAddr> = None;
    let mut user = "root".to_string();
    let mut password: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut batch_size: usize = DEFAULT_WIRE_IMPORT_BATCH_SIZE;
    let mut db_config = DinkyConfig::for_profile(NamedProfile::HtapFast);

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: --socket requires a path");
                    return ExitCode::FAILURE;
                };
                socket = Some(PathBuf::from(val));
                i += 2;
            }
            "--host" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: --host requires <HOST:PORT>");
                    return ExitCode::FAILURE;
                };
                match val.parse::<SocketAddr>() {
                    Ok(addr) => tcp_addr = Some(addr),
                    Err(e) => {
                        eprintln!("error: invalid --host address '{val}': {e}");
                        return ExitCode::FAILURE;
                    }
                }
                i += 2;
            }
            "--user" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: --user requires a value");
                    return ExitCode::FAILURE;
                };
                user = val.clone();
                i += 2;
            }
            "--password" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: --password requires a value");
                    return ExitCode::FAILURE;
                };
                password = Some(val.clone());
                i += 2;
            }
            "--batch-size" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: --batch-size requires an integer");
                    return ExitCode::FAILURE;
                };
                match val.parse::<usize>() {
                    Ok(n) if n > 0 => batch_size = n,
                    _ => {
                        eprintln!("error: --batch-size must be a positive integer");
                        return ExitCode::FAILURE;
                    }
                }
                i += 2;
            }
            "--to" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: --to requires an output .dinky path");
                    return ExitCode::FAILURE;
                };
                out_path = Some(PathBuf::from(val));
                i += 2;
            }
            "--config" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: --config requires a file path");
                    return ExitCode::FAILURE;
                };
                match DinkyConfig::from_toml_file(Path::new(val)) {
                    Ok(c) => db_config = c,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
                i += 2;
            }
            other => {
                eprintln!("error: unknown convert --from-wire option '{other}'");
                return ExitCode::FAILURE;
            }
        }
    }

    let Some(out_path) = out_path else {
        eprintln!("error: --to <out.dinky> is required");
        return ExitCode::FAILURE;
    };
    if socket.is_none() && tcp_addr.is_none() {
        eprintln!("error: --from-wire requires either --socket <PATH> or --host <HOST:PORT>");
        return ExitCode::FAILURE;
    }

    let cfg = LegacyWireImportConfig {
        socket,
        tcp_addr,
        user,
        password,
        database,
        batch_size,
    };

    match import_from_legacy_wire(&cfg, &out_path, db_config) {
        Ok(rep) => {
            let secs = (rep.elapsed_ms as f64 / 1000.0).max(0.001);
            let rows_per_sec = (rep.total_rows as f64 / secs) as u64;
            println!(
                "imported wire:{} -> {} (tables={}, rows={}, dinky={} B, elapsed={} ms, rate={} rows/s)",
                rep.database,
                out_path.display(),
                rep.tables,
                rep.total_rows,
                rep.dinky_bytes,
                rep.elapsed_ms,
                rows_per_sec
            );
            for (tbl, cnt) in &rep.table_counts {
                println!("  table {tbl}: {cnt} rows");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("convert error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn ensure_linux_malloc_arena_tuning() {
    use std::os::unix::process::CommandExt;
    // Glibc initializes `M_ARENA_MAX = 8 * cores` before `main()`, causing 32-64 connection
    // worker threads to fragment 32+ separate 64 MiB arenas (~60 MiB unreturned RSS overhead).
    // Re-exec in place (preserving exact PID for systemd and benchmarks) with 1 arena per core.
    if env::var_os("MALLOC_ARENA_MAX").is_none() && env::var_os("DINKY_NO_ARENA_TUNE").is_none() {
        if let Ok(exe) = env::current_exe() {
            let arenas = std::thread::available_parallelism()
                .map(|n| n.get().clamp(2, 8))
                .unwrap_or(4);
            let mut cmd = std::process::Command::new(exe);
            cmd.args(env::args_os().skip(1))
                .env("MALLOC_ARENA_MAX", arenas.to_string())
                .env("DINKY_NO_ARENA_TUNE", "1");
            if env::var_os("MALLOC_TRIM_THRESHOLD_").is_none() {
                cmd.env("MALLOC_TRIM_THRESHOLD_", "131072");
            }
            let _ = cmd.exec();
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn ensure_linux_malloc_arena_tuning() {}

fn run_serve(args: &[String]) -> ExitCode {
    ensure_linux_malloc_arena_tuning();
    let usage = "usage: dinky serve --data-dir <DIR> [--socket <PATH>] [--tcp <HOST:PORT>] [--rpc-socket <PATH> | --no-rpc-socket] [--rpc-tcp <HOST:PORT> | --no-rpc-tcp] [--no-legacy-wire] [--auto-tune <off|embedded|edge|server|dedicated>] [--buffer-pool-mib <MIB>] [--max-connections <N>] [--max-open-dbs <N>] [--idle-timeout <SECS>] [--idle-tx-timeout <SECS>] [--password <PW>] [--password-file <PATH>] [--config <dinkydb.toml>]";
    let mut data_dir: Option<PathBuf> = None;
    let mut unix_socket: Option<PathBuf> = None;
    let mut tcp_addr: Option<SocketAddr> = None;
    let mut rpc_unix_override: Option<Option<PathBuf>> = None;
    let mut rpc_tcp_override: Option<Option<SocketAddr>> = None;
    let mut enable_legacy_wire = true;
    let mut total_buffer_pool_mib: Option<usize> = None;
    let mut max_connections: Option<usize> = None;
    let mut max_open_dbs: Option<usize> = None;
    let mut idle_timeout_secs: Option<u64> = None;
    let mut idle_tx_timeout_secs: Option<u64> = None;
    let mut auto_tune_cli: Option<dinkydb::AutoTuneMode> = None;
    let mut password: Option<String> = None;
    let mut password_file: Option<PathBuf> = None;
    let mut db_config = DinkyConfig::for_profile(NamedProfile::HtapFast);

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--data-dir" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: --data-dir requires a directory path");
                    return ExitCode::FAILURE;
                };
                data_dir = Some(PathBuf::from(val));
                i += 2;
            }
            "--socket" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: --socket requires a socket path");
                    return ExitCode::FAILURE;
                };
                unix_socket = Some(PathBuf::from(val));
                i += 2;
            }
            "--tcp" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: --tcp requires <HOST:PORT>");
                    return ExitCode::FAILURE;
                };
                match val.parse::<SocketAddr>() {
                    Ok(addr) => tcp_addr = Some(addr),
                    Err(e) => {
                        eprintln!("error: invalid --tcp address '{val}': {e}");
                        return ExitCode::FAILURE;
                    }
                }
                i += 2;
            }
            "--rpc-socket" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: --rpc-socket requires a socket path");
                    return ExitCode::FAILURE;
                };
                rpc_unix_override = Some(Some(PathBuf::from(val)));
                i += 2;
            }
            "--no-rpc-socket" => {
                rpc_unix_override = Some(None);
                i += 1;
            }
            "--rpc-tcp" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: --rpc-tcp requires <HOST:PORT>");
                    return ExitCode::FAILURE;
                };
                match val.parse::<SocketAddr>() {
                    Ok(addr) => rpc_tcp_override = Some(Some(addr)),
                    Err(e) => {
                        eprintln!("error: invalid --rpc-tcp address '{val}': {e}");
                        return ExitCode::FAILURE;
                    }
                }
                i += 2;
            }
            "--no-rpc-tcp" => {
                rpc_tcp_override = Some(None);
                i += 1;
            }
            "--no-legacy-wire" => {
                enable_legacy_wire = false;
                i += 1;
            }
            "--auto-tune" => {
                let val = args
                    .get(i + 1)
                    .filter(|s| !s.starts_with("--"))
                    .map(String::as_str);
                if let Some(v) = val {
                    let Some(mode) = dinkydb::AutoTuneMode::parse_str(v) else {
                        eprintln!(
                            "error: invalid --auto-tune mode '{v}' (expected off|embedded|edge|server|dedicated)"
                        );
                        return ExitCode::FAILURE;
                    };
                    auto_tune_cli = Some(mode);
                    i += 2;
                } else {
                    auto_tune_cli = Some(dinkydb::AutoTuneMode::Server);
                    i += 1;
                }
            }
            "--buffer-pool-mib" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: --buffer-pool-mib requires an integer MiB budget");
                    return ExitCode::FAILURE;
                };
                match val.parse::<usize>() {
                    Ok(mib) if mib > 0 => total_buffer_pool_mib = Some(mib),
                    _ => {
                        eprintln!("error: --buffer-pool-mib must be a positive integer");
                        return ExitCode::FAILURE;
                    }
                }
                i += 2;
            }
            "--max-connections" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: --max-connections requires a positive integer");
                    return ExitCode::FAILURE;
                };
                match val.parse::<usize>() {
                    Ok(n) if n > 0 => max_connections = Some(n),
                    _ => {
                        eprintln!("error: --max-connections must be a positive integer");
                        return ExitCode::FAILURE;
                    }
                }
                i += 2;
            }
            "--max-open-dbs" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: --max-open-dbs requires a positive integer");
                    return ExitCode::FAILURE;
                };
                match val.parse::<usize>() {
                    Ok(n) if n > 0 => max_open_dbs = Some(n),
                    _ => {
                        eprintln!("error: --max-open-dbs must be a positive integer");
                        return ExitCode::FAILURE;
                    }
                }
                i += 2;
            }
            "--idle-timeout" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: --idle-timeout requires seconds (0 = disabled)");
                    return ExitCode::FAILURE;
                };
                match val.parse::<u64>() {
                    Ok(s) => idle_timeout_secs = Some(s),
                    Err(_) => {
                        eprintln!("error: --idle-timeout must be a non-negative integer");
                        return ExitCode::FAILURE;
                    }
                }
                i += 2;
            }
            "--idle-tx-timeout" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: --idle-tx-timeout requires seconds (0 = disabled)");
                    return ExitCode::FAILURE;
                };
                match val.parse::<u64>() {
                    Ok(s) => idle_tx_timeout_secs = Some(s),
                    Err(_) => {
                        eprintln!("error: --idle-tx-timeout must be a non-negative integer");
                        return ExitCode::FAILURE;
                    }
                }
                i += 2;
            }
            "--password" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: --password requires a value");
                    return ExitCode::FAILURE;
                };
                password = Some(val.clone());
                i += 2;
            }
            "--password-file" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: --password-file requires a file path");
                    return ExitCode::FAILURE;
                };
                password_file = Some(PathBuf::from(val));
                i += 2;
            }
            "--config" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: --config requires a file path");
                    return ExitCode::FAILURE;
                };
                match DinkyConfig::from_toml_file(Path::new(val)) {
                    Ok(c) => db_config = c,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
                i += 2;
            }
            other => {
                eprintln!("error: unknown serve option '{other}'");
                eprintln!("{usage}");
                return ExitCode::FAILURE;
            }
        }
    }

    let Some(data_dir) = data_dir else {
        eprintln!("{usage}");
        return ExitCode::FAILURE;
    };
    if password.is_some() && password_file.is_some() {
        eprintln!("error: cannot specify both --password and --password-file");
        return ExitCode::FAILURE;
    }
    if let Some(pw_path) = password_file {
        match fs::read_to_string(&pw_path) {
            Ok(raw) => {
                password = Some(raw.trim_end_matches(&['\r', '\n'][..]).to_string());
            }
            Err(e) => {
                eprintln!(
                    "error: failed to read --password-file '{}': {e}",
                    pw_path.display()
                );
                return ExitCode::FAILURE;
            }
        }
    }
    if unix_socket.is_none() && tcp_addr.is_none() {
        tcp_addr = Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            DEFAULT_DINKY_PORT,
        ));
    }

    let mut cfg = match (&unix_socket, tcp_addr) {
        (Some(sock), addr) => {
            let mut c = SqlServerConfig::unix(data_dir, sock);
            c.tcp_addr = addr;
            if let Some(a) = addr {
                if a.port() == DEFAULT_DINKY_PORT {
                    c.rpc_tcp_addr = Some(SocketAddr::new(a.ip(), DEFAULT_DINKY_RPC_PORT));
                }
            }
            c
        }
        (None, Some(addr)) => SqlServerConfig::tcp(data_dir, addr),
        (None, None) => unreachable!("defaulted tcp_addr above"),
    };
    if let Some(rpc_ux) = rpc_unix_override {
        cfg.rpc_unix_socket = rpc_ux;
    }
    if let Some(rpc_tcp) = rpc_tcp_override {
        cfg.rpc_tcp_addr = rpc_tcp;
    }
    cfg.password = password;
    if let Some(mode) = auto_tune_cli {
        cfg.auto_tune.mode = mode;
    } else if db_config.auto_tune.mode != dinkydb::AutoTuneMode::Off {
        cfg.auto_tune = db_config.auto_tune.clone();
    }
    cfg.auto_tune_overrides = dinkydb::AutoTuneOverrides {
        total_buffer_pool_mib,
        max_connections,
        max_open_dbs,
        work_mem_bytes: db_config.work_mem_bytes,
        idle_connection_timeout_secs: idle_timeout_secs,
        idle_in_tx_timeout_secs: idle_tx_timeout_secs,
        io_engine: Some(db_config.io_engine),
        ..Default::default()
    };
    cfg.db_config = db_config;
    cfg.total_buffer_pool_mib = total_buffer_pool_mib.unwrap_or(64);
    cfg.max_connections = max_connections.unwrap_or(64);
    if let Some(n) = max_open_dbs {
        cfg.max_open_dbs = n;
    }
    if let Some(s) = idle_timeout_secs {
        cfg.idle_connection_timeout = std::time::Duration::from_secs(s);
    }
    if let Some(s) = idle_tx_timeout_secs {
        cfg.idle_in_tx_timeout = std::time::Duration::from_secs(s);
    }
    cfg.enable_legacy_sql_wire = enable_legacy_wire;

    match DinkySqlServer::start(cfg) {
        Ok(srv) => {
            let mut endpoints = Vec::new();
            if let Some(sock) = srv.socket_path() {
                let scheme = if enable_legacy_wire {
                    "unix"
                } else {
                    "dnky+unix"
                };
                endpoints.push(format!("{scheme}://{}", sock.display()));
            }
            if let Some(addr) = srv.tcp_addr() {
                endpoints.push(format!("tcp://{addr}"));
            }
            if let Some(rpc_sock) = srv.rpc_socket_path() {
                endpoints.push(format!("dnky+unix://{}", rpc_sock.display()));
            }
            if let Some(rpc_addr) = srv.rpc_tcp_addr() {
                endpoints.push(format!("dnky+tcp://{rpc_addr}"));
            }
            println!(
                "dinkydb {} server listening on {} (data-dir: {}, buffer-pool: {} MiB, max-connections: {})",
                env!("CARGO_PKG_VERSION"),
                endpoints.join(", "),
                srv.data_dir().display(),
                srv.effective_buffer_pool_mib(),
                srv.effective_max_connections()
            );
            if let Some(plan) = srv.autotune_plan() {
                println!("dinkydb auto-tune: {}", plan.summary_line());
            }
            // Apply unprivileged Landlock FS + W^X seccomp self-confinement after socket bind.
            let mut sb_policy =
                dinkydb_sandbox::SandboxPolicy::standard(dinkydb_sandbox::SandboxMode::Auto)
                    .allow_rw(srv.data_dir())
                    .allow_rw(std::env::temp_dir());
            if let Some(p) = srv.socket_path().and_then(|s| s.parent()) {
                if !p.as_os_str().is_empty() {
                    sb_policy = sb_policy.allow_rw(p);
                }
            }
            if let Some(p) = srv.rpc_socket_path().and_then(|s| s.parent()) {
                if !p.as_os_str().is_empty() {
                    sb_policy = sb_policy.allow_rw(p);
                }
            }
            let _ = dinkydb_sandbox::apply_sandbox(&sb_policy);
            let _ = std::io::stdout().flush();
            loop {
                std::thread::park();
            }
        }
        Err(e) => {
            eprintln!("serve error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn parse_optional_config(rest: &[String]) -> Result<DinkyConfig, String> {
    if rest.first().map(String::as_str) == Some("--config") {
        let path = rest
            .get(1)
            .map(PathBuf::from)
            .ok_or_else(|| "--config requires a file path".to_string())?;
        DinkyConfig::from_toml_file(&path).map_err(|e| e.to_string())
    } else {
        Ok(DinkyConfig::for_profile(NamedProfile::HtapFast))
    }
}
