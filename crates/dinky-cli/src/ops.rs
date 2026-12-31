//! Wave 1 operational commands: `dinky admin` (remote `DNKY` v2 ops/healthchecks) and
//! `dinky check` (offline BLAKE3 page-frame, superblock, WAL, and B+Tree integrity verifier).

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use dinky_shell::resolve_tcp_addr;
use dinkydb::{Database, DinkyConfig, IsolationMode, NamedProfile, Superblock};
use dinkydb_core::wal::recover_wal_bytes;
use dinkydb_io::{verify_page_frame, PageKind};
#[cfg(unix)]
use dinkydb_server::DEFAULT_DINKY_RPC_SOCKET;
use dinkydb_server::{DinkyClient, TlsConfig, DEFAULT_DINKY_RPC_PORT};
use serde::Serialize;

use crate::ai;

/// Parsed connection flags shared by remote `dinky admin`, `dinky dump`, `dinky restore`, `dinky top`.
#[derive(Debug, Clone)]
pub struct RemoteConnArgs {
    pub host: String,
    pub port: u16,
    pub socket: Option<PathBuf>,
    pub database: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub tls: bool,
    pub tls_fingerprint: Option<String>,
    pub timeout_secs: u64,
}

impl Default for RemoteConnArgs {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: DEFAULT_DINKY_RPC_PORT,
            socket: None,
            database: None,
            username: None,
            password: None,
            tls: false,
            tls_fingerprint: None,
            timeout_secs: 15,
        }
    }
}

impl RemoteConnArgs {
    /// Opens a `DNKY` v2 `DinkyClient`, authenticating / selecting the requested database.
    pub fn connect(&self) -> Result<DinkyClient, String> {
        let mut client = if let Some(ref sock) = self.socket {
            DinkyClient::connect(sock)
                .map_err(|e| format!("failed connecting to {}: {e}", sock.display()))?
        } else {
            let addr = resolve_tcp_addr(&self.host, self.port)
                .map_err(|e| format!("invalid host '{}:{}': {e}", self.host, self.port))?;
            if self.tls || self.tls_fingerprint.is_some() {
                let tls_cfg = match &self.tls_fingerprint {
                    Some(fp) => TlsConfig::pinned(fp),
                    None => TlsConfig::accept_any(),
                };
                DinkyClient::connect_tls_timeout(
                    addr,
                    Duration::from_secs(self.timeout_secs),
                    tls_cfg,
                )
                .map_err(|e| format!("failed TLS connecting to {addr}: {e}"))?
            } else {
                match DinkyClient::connect_tcp_timeout(addr, Duration::from_secs(self.timeout_secs))
                {
                    Ok(c) => c,
                    Err(tcp_err) => {
                        #[cfg(unix)]
                        if addr.ip().is_loopback()
                            && self.port == DEFAULT_DINKY_RPC_PORT
                            && Path::new(DEFAULT_DINKY_RPC_SOCKET).exists()
                        {
                            DinkyClient::connect(DEFAULT_DINKY_RPC_SOCKET).map_err(|e| {
                                format!("TCP ({tcp_err}) and Unix socket ({e}) failed")
                            })?
                        } else {
                            return Err(format!("failed connecting to {addr}: {tcp_err}"));
                        }
                        #[cfg(not(unix))]
                        {
                            return Err(format!("failed connecting to {addr}: {tcp_err}"));
                        }
                    }
                }
            }
        };
        let _ = client.set_timeout(Some(Duration::from_secs(self.timeout_secs)));
        if let Some(ref user) = self.username {
            client
                .authenticate(
                    user,
                    self.password.as_deref().unwrap_or(""),
                    self.database.as_deref(),
                )
                .map_err(|e| format!("authentication failed: {e}"))?;
        } else if let Some(ref db) = self.database {
            client
                .select_db(db, self.password.as_deref())
                .map_err(|e| format!("database selection/auth failed: {e}"))?;
        } else if let Some(ref pw) = self.password {
            client
                .select_db("", Some(pw.as_str()))
                .map_err(|e| format!("authentication failed: {e}"))?;
        }
        Ok(client)
    }
}

/// Reads a trimmed password from `--password-file`.
pub fn read_password_file(path: &Path) -> Result<String, String> {
    fs::read_to_string(path)
        .map(|raw| raw.trim_end_matches(&['\r', '\n'][..]).to_string())
        .map_err(|e| format!("failed to read password file '{}': {e}", path.display()))
}

// ============================================================================
// 1. `dinky admin` — scriptable DNKY v2 server health & operations
// ============================================================================

pub fn run_admin(args: &[String]) -> ExitCode {
    let usage = "usage: dinky admin [-h <HOST>] [-P <PORT>] [-S <SOCK>] [-D <DB>] [-p <PW> | --password-file <PATH>] [--timeout <SECS>] [--json | --ai] [--top <N>] <ping|status|databases|stats|checkpoint|vacuum|analyze|create-db <DB> [--if-not-exists]|drop-db <DB> [--if-exists]|clone-db <SRC> <DST>|backup-db <DST.dinky>|queries|kill <CONN_ID>>";
    let wants_ai = args.iter().any(|a| a == "--ai");
    let mut conn = RemoteConnArgs::default();
    let mut json_out = false;
    let mut ai_out = false;
    let mut top = ai::DEFAULT_TOP;
    let mut subcmd: Option<String> = None;
    let mut sub_args: Vec<String> = Vec::new();
    let mut if_not_exists = false;
    let mut if_exists = false;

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
            "-D" | "--database" => {
                let Some(v) = args.get(i + 1) else {
                    if wants_ai {
                        ai::print_err("--database requires a name", None);
                    } else {
                        eprintln!("error: --database requires a name");
                    }
                    return ExitCode::FAILURE;
                };
                conn.database = Some(v.clone());
                i += 2;
            }
            "-u" | "--user" => {
                let Some(v) = args.get(i + 1) else {
                    if wants_ai {
                        ai::print_err("--user requires a username", None);
                    } else {
                        eprintln!("error: --user requires a username");
                    }
                    return ExitCode::FAILURE;
                };
                conn.username = Some(v.clone());
                i += 2;
            }
            "--tls" => {
                conn.tls = true;
                i += 1;
            }
            "--tls-fingerprint" => {
                let Some(v) = args.get(i + 1) else {
                    if wants_ai {
                        ai::print_err("--tls-fingerprint requires a SHA-256 hex digest", None);
                    } else {
                        eprintln!("error: --tls-fingerprint requires a SHA-256 hex digest");
                    }
                    return ExitCode::FAILURE;
                };
                conn.tls = true;
                conn.tls_fingerprint = Some(v.clone());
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
            "--timeout" => {
                let Some(v) = args.get(i + 1) else {
                    if wants_ai {
                        ai::print_err("--timeout requires seconds", None);
                    } else {
                        eprintln!("error: --timeout requires seconds");
                    }
                    return ExitCode::FAILURE;
                };
                let Ok(s) = v.parse::<u64>() else {
                    if wants_ai {
                        ai::print_err(&format!("invalid timeout '{v}'"), None);
                    } else {
                        eprintln!("error: invalid timeout '{v}'");
                    }
                    return ExitCode::FAILURE;
                };
                conn.timeout_secs = s.max(1);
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
            "--if-not-exists" => {
                if_not_exists = true;
                i += 1;
            }
            "--if-exists" => {
                if_exists = true;
                i += 1;
            }
            "--help" => {
                println!("{usage}");
                return ExitCode::SUCCESS;
            }
            other if !other.starts_with('-') && subcmd.is_none() => {
                subcmd = Some(other.to_string());
                i += 1;
            }
            other if !other.starts_with('-') => {
                sub_args.push(other.to_string());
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

    let Some(cmd) = subcmd.as_deref() else {
        if ai_out {
            ai::print_err("missing admin subcommand", Some(usage));
        } else {
            eprintln!("{usage}");
        }
        return ExitCode::FAILURE;
    };

    let t0 = Instant::now();
    let mut client = match conn.connect() {
        Ok(c) => c,
        Err(e) => {
            if ai_out {
                ai::print_err(&format!("admin error: {e}"), None);
            } else if json_out {
                println!("{}", serde_json::json!({ "ok": false, "error": e }));
            } else {
                eprintln!("admin error: {e}");
            }
            return ExitCode::FAILURE;
        }
    };

    match cmd {
        "ping" => match client.ping() {
            Ok(()) => {
                let rtt_ms = t0.elapsed().as_secs_f64() * 1000.0;
                if ai_out {
                    println!(
                        "@dinky cmd=admin sub=ping ok=true rtt_ms={}",
                        ai::format_f64_2(rtt_ms)
                    );
                } else if json_out {
                    println!("{}", serde_json::json!({ "ok": true, "rtt_ms": rtt_ms }));
                } else {
                    println!("pong ({rtt_ms:.2} ms)");
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                if ai_out {
                    ai::print_err(&format!("ping failed: {e}"), None);
                } else if json_out {
                    println!(
                        "{}",
                        serde_json::json!({ "ok": false, "error": e.to_string() })
                    );
                } else {
                    eprintln!("ping failed: {e}");
                }
                ExitCode::FAILURE
            }
        },
        "status" => match client.server_status() {
            Ok(st) => {
                if ai_out {
                    println!(
                        "@dinky cmd=admin sub=status ver={} up_s={} open_dbs={} conns={}/{} total_conns={} rej_conns={} pool_mib={} pages={}/{} swizzled={}/{} queries={} checkpoints={}",
                        ai::sanitize_ai_scalar(&st.version, 32),
                        st.uptime_secs,
                        st.open_databases,
                        st.active_connections,
                        st.max_connections,
                        st.total_connections,
                        st.rejected_connections,
                        st.buffer_pool_mib,
                        st.cached_pages,
                        st.capacity_pages,
                        st.swizzled_nodes,
                        st.max_swizzled_nodes,
                        st.total_queries,
                        st.checkpoints_run,
                    );
                } else if json_out {
                    println!(
                        "{}",
                        serde_json::json!({
                            "version": st.version,
                            "uptime_secs": st.uptime_secs,
                            "buffer_pool_mib": st.buffer_pool_mib,
                            "cached_pages": st.cached_pages,
                            "capacity_pages": st.capacity_pages,
                            "swizzled_nodes": st.swizzled_nodes,
                            "max_swizzled_nodes": st.max_swizzled_nodes,
                            "active_connections": st.active_connections,
                            "max_connections": st.max_connections,
                            "total_connections": st.total_connections,
                            "rejected_connections": st.rejected_connections,
                            "total_queries": st.total_queries,
                            "checkpoints_run": st.checkpoints_run,
                            "open_databases": st.open_databases,
                        })
                    );
                } else {
                    println!("version:              {}", st.version);
                    println!("uptime_secs:          {}", st.uptime_secs);
                    println!("open_databases:       {}", st.open_databases);
                    println!(
                        "connections:          {} / {} (total={}, rejected={})",
                        st.active_connections,
                        st.max_connections,
                        st.total_connections,
                        st.rejected_connections
                    );
                    println!(
                        "buffer_pool:          {} MiB ({} / {} pages)",
                        st.buffer_pool_mib, st.cached_pages, st.capacity_pages
                    );
                    println!(
                        "swizzled_nodes:       {} / {}",
                        st.swizzled_nodes, st.max_swizzled_nodes
                    );
                    println!("total_queries:        {}", st.total_queries);
                    println!("checkpoints_run:      {}", st.checkpoints_run);
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                if ai_out {
                    ai::print_err(&format!("status error: {e}"), None);
                } else {
                    eprintln!("status error: {e}");
                }
                ExitCode::FAILURE
            }
        },
        "databases" | "dbs" => match client.list_databases() {
            Ok(dbs) => {
                if ai_out {
                    let total = dbs.len();
                    let mut out = String::new();
                    let _ = writeln!(out, "@dinky cmd=admin sub=databases count={total}");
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
                } else if json_out {
                    let arr: Vec<_> = dbs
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
                    println!("{}", serde_json::to_string_pretty(&arr).unwrap_or_default());
                } else {
                    println!(
                        "{:<24} {:<6} {:>7} {:>12} {:>10} {:>8}",
                        "DATABASE", "OPEN", "TABLES", "FILE_BYTES", "WAL_BYTES", "EPOCH"
                    );
                    for d in dbs {
                        println!(
                            "{:<24} {:<6} {:>7} {:>12} {:>10} {:>8}",
                            d.name, d.is_open, d.table_count, d.file_bytes, d.wal_bytes, d.epoch
                        );
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                if ai_out {
                    ai::print_err(&format!("databases error: {e}"), None);
                } else {
                    eprintln!("databases error: {e}");
                }
                ExitCode::FAILURE
            }
        },
        "stats" => {
            if conn.database.is_none() {
                if ai_out {
                    ai::print_err("'dinky admin stats' requires -D <database>", None);
                } else {
                    eprintln!("error: 'dinky admin stats' requires -D <database>");
                }
                return ExitCode::FAILURE;
            }
            match client.stats() {
                Ok(st) => {
                    let total_reads = st.pool_hits.saturating_add(st.pool_misses);
                    let hit_rate = if total_reads == 0 {
                        100.0
                    } else {
                        (st.pool_hits as f64 / total_reads as f64) * 100.0
                    };
                    if ai_out {
                        println!(
                            "@dinky cmd=admin sub=stats db={} epoch={} tables={} wal_frames={} wal_syncs={} wal_batches={} wal_kib={} pool_pages={}/{} hit_pct={} hits={} misses={} evictions={} flushes={}",
                            ai::sanitize_ai_scalar(conn.database.as_deref().unwrap_or(""), 64),
                            st.epoch,
                            st.table_count,
                            st.wal_frames_written,
                            st.wal_sync_calls,
                            st.wal_group_batches,
                            ai::format_kib_1(st.wal_bytes_written),
                            st.pool_cached_pages,
                            st.pool_capacity_pages,
                            ai::format_f64_2(hit_rate),
                            st.pool_hits,
                            st.pool_misses,
                            st.pool_evictions,
                            st.pool_flushes,
                        );
                    } else if json_out {
                        println!(
                            "{}",
                            serde_json::json!({
                                "database": conn.database,
                                "epoch": st.epoch,
                                "table_count": st.table_count,
                                "wal_frames_written": st.wal_frames_written,
                                "wal_sync_calls": st.wal_sync_calls,
                                "wal_group_batches": st.wal_group_batches,
                                "wal_bytes_written": st.wal_bytes_written,
                                "pool_hits": st.pool_hits,
                                "pool_misses": st.pool_misses,
                                "pool_hit_rate_pct": hit_rate,
                                "pool_evictions": st.pool_evictions,
                                "pool_flushes": st.pool_flushes,
                                "pool_cached_pages": st.pool_cached_pages,
                                "pool_capacity_pages": st.pool_capacity_pages,
                            })
                        );
                    } else {
                        println!("database:          {}", conn.database.unwrap_or_default());
                        println!("epoch:             {}", st.epoch);
                        println!("tables:            {}", st.table_count);
                        println!(
                            "wal:               frames={} syncs={} batches={} bytes={}",
                            st.wal_frames_written,
                            st.wal_sync_calls,
                            st.wal_group_batches,
                            st.wal_bytes_written
                        );
                        println!(
                            "buffer_pool:       {}/{} pages (hit_rate={hit_rate:.2}%, hits={}, misses={}, evictions={}, flushes={})",
                            st.pool_cached_pages,
                            st.pool_capacity_pages,
                            st.pool_hits,
                            st.pool_misses,
                            st.pool_evictions,
                            st.pool_flushes
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    if ai_out {
                        ai::print_err(&format!("stats error: {e}"), None);
                    } else {
                        eprintln!("stats error: {e}");
                    }
                    ExitCode::FAILURE
                }
            }
        }
        "checkpoint" => {
            if conn.database.is_none() {
                if ai_out {
                    ai::print_err("'dinky admin checkpoint' requires -D <database>", None);
                } else {
                    eprintln!("error: 'dinky admin checkpoint' requires -D <database>");
                }
                return ExitCode::FAILURE;
            }
            match client.checkpoint() {
                Ok(flushed) => {
                    let ms = t0.elapsed().as_secs_f64() * 1000.0;
                    if ai_out {
                        println!(
                            "@dinky cmd=admin sub=checkpoint ok=true db={} flushed_pages={} ms={}",
                            ai::sanitize_ai_scalar(conn.database.as_deref().unwrap_or(""), 64),
                            flushed,
                            ai::format_f64_2(ms)
                        );
                    } else if json_out {
                        println!(
                            "{}",
                            serde_json::json!({
                                "ok": true,
                                "database": conn.database,
                                "pages_flushed": flushed,
                                "elapsed_ms": ms
                            })
                        );
                    } else {
                        println!("checkpoint complete: {flushed} pages flushed ({ms:.2} ms)");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    if ai_out {
                        ai::print_err(&format!("checkpoint error: {e}"), None);
                    } else {
                        eprintln!("checkpoint error: {e}");
                    }
                    ExitCode::FAILURE
                }
            }
        }
        "vacuum" | "analyze" => {
            if conn.database.is_none() {
                if ai_out {
                    ai::print_err(&format!("'dinky admin {cmd}' requires -D <database>"), None);
                } else {
                    eprintln!("error: 'dinky admin {cmd}' requires -D <database>");
                }
                return ExitCode::FAILURE;
            }
            let sql = if cmd == "vacuum" {
                "VACUUM;"
            } else {
                "ANALYZE;"
            };
            match client.exec_sql(sql, &[]) {
                Ok(_) => {
                    let ms = t0.elapsed().as_secs_f64() * 1000.0;
                    if ai_out {
                        println!(
                            "@dinky cmd=admin sub={} ok=true db={} ms={}",
                            cmd,
                            ai::sanitize_ai_scalar(conn.database.as_deref().unwrap_or(""), 64),
                            ai::format_f64_2(ms)
                        );
                    } else if json_out {
                        println!(
                            "{}",
                            serde_json::json!({
                                "ok": true,
                                "command": cmd,
                                "database": conn.database,
                                "elapsed_ms": ms
                            })
                        );
                    } else {
                        println!("{cmd} complete ({ms:.2} ms)");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    if ai_out {
                        ai::print_err(&format!("{cmd} error: {e}"), None);
                    } else {
                        eprintln!("{cmd} error: {e}");
                    }
                    ExitCode::FAILURE
                }
            }
        }
        "create-db" => {
            let Some(name) = sub_args.first() else {
                if ai_out {
                    ai::print_err("'dinky admin create-db' requires <DB>", Some(usage));
                } else {
                    eprintln!("error: 'dinky admin create-db' requires <DB>");
                }
                return ExitCode::FAILURE;
            };
            match client.create_db(name, if_not_exists) {
                Ok(()) => {
                    let ms = t0.elapsed().as_secs_f64() * 1000.0;
                    if ai_out {
                        println!(
                            "@dinky cmd=admin sub=create-db ok=true db={} if_not_exists={} ms={}",
                            ai::sanitize_ai_scalar(name, 64),
                            if_not_exists,
                            ai::format_f64_2(ms)
                        );
                    } else if json_out {
                        println!(
                            "{}",
                            serde_json::json!({
                                "ok": true,
                                "database": name,
                                "if_not_exists": if_not_exists,
                                "elapsed_ms": ms,
                            })
                        );
                    } else {
                        println!("created database '{name}' ({ms:.2} ms)");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    if ai_out {
                        ai::print_err(&format!("create-db error: {e}"), None);
                    } else {
                        eprintln!("create-db error: {e}");
                    }
                    ExitCode::FAILURE
                }
            }
        }
        "drop-db" => {
            let Some(name) = sub_args.first() else {
                if ai_out {
                    ai::print_err("'dinky admin drop-db' requires <DB>", Some(usage));
                } else {
                    eprintln!("error: 'dinky admin drop-db' requires <DB>");
                }
                return ExitCode::FAILURE;
            };
            match client.drop_db(name, if_exists) {
                Ok(()) => {
                    let ms = t0.elapsed().as_secs_f64() * 1000.0;
                    if ai_out {
                        println!(
                            "@dinky cmd=admin sub=drop-db ok=true db={} if_exists={} ms={}",
                            ai::sanitize_ai_scalar(name, 64),
                            if_exists,
                            ai::format_f64_2(ms)
                        );
                    } else if json_out {
                        println!(
                            "{}",
                            serde_json::json!({
                                "ok": true,
                                "database": name,
                                "if_exists": if_exists,
                                "elapsed_ms": ms,
                            })
                        );
                    } else {
                        println!("dropped database '{name}' ({ms:.2} ms)");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    if ai_out {
                        ai::print_err(&format!("drop-db error: {e}"), None);
                    } else {
                        eprintln!("drop-db error: {e}");
                    }
                    ExitCode::FAILURE
                }
            }
        }
        "clone-db" => {
            let (Some(src), Some(dst)) = (sub_args.first(), sub_args.get(1)) else {
                if ai_out {
                    ai::print_err("'dinky admin clone-db' requires <SRC> <DST>", Some(usage));
                } else {
                    eprintln!("error: 'dinky admin clone-db' requires <SRC> <DST>");
                }
                return ExitCode::FAILURE;
            };
            match client.clone_db(src, dst) {
                Ok((tables, entries)) => {
                    let ms = t0.elapsed().as_secs_f64() * 1000.0;
                    if ai_out {
                        println!(
                            "@dinky cmd=admin sub=clone-db ok=true src={} dst={} tables={} entries={} ms={}",
                            ai::sanitize_ai_scalar(src, 64),
                            ai::sanitize_ai_scalar(dst, 64),
                            tables,
                            entries,
                            ai::format_f64_2(ms)
                        );
                    } else if json_out {
                        println!(
                            "{}",
                            serde_json::json!({
                                "ok": true,
                                "source": src,
                                "destination": dst,
                                "tables": tables,
                                "entries": entries,
                                "elapsed_ms": ms,
                            })
                        );
                    } else {
                        println!(
                            "cloned '{src}' -> '{dst}' (tables={tables}, entries={entries}, {ms:.2} ms)"
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    if ai_out {
                        ai::print_err(&format!("clone-db error: {e}"), None);
                    } else {
                        eprintln!("clone-db error: {e}");
                    }
                    ExitCode::FAILURE
                }
            }
        }
        "backup-db" => {
            if conn.database.is_none() {
                if ai_out {
                    ai::print_err("'dinky admin backup-db' requires -D <database>", None);
                } else {
                    eprintln!("error: 'dinky admin backup-db' requires -D <database>");
                }
                return ExitCode::FAILURE;
            }
            let Some(dst) = sub_args.first() else {
                if ai_out {
                    ai::print_err("'dinky admin backup-db' requires <DST.dinky>", Some(usage));
                } else {
                    eprintln!("error: 'dinky admin backup-db' requires <DST.dinky>");
                }
                return ExitCode::FAILURE;
            };
            drop(client);
            match backup_remote_db(&conn, Path::new(dst)) {
                Ok((tables, entries, bytes)) => {
                    let ms = t0.elapsed().as_secs_f64() * 1000.0;
                    if ai_out {
                        println!(
                            "@dinky cmd=admin sub=backup-db ok=true db={} dst={} tables={} entries={} dst_kib={} ms={}",
                            ai::sanitize_ai_scalar(conn.database.as_deref().unwrap_or(""), 64),
                            ai::sanitize_ai_path_scalar(dst, ai::DEFAULT_AI_PATH_CAP),
                            tables,
                            entries,
                            ai::format_kib_1(bytes),
                            ai::format_f64_2(ms)
                        );
                    } else if json_out {
                        println!(
                            "{}",
                            serde_json::json!({
                                "ok": true,
                                "database": conn.database,
                                "destination": dst,
                                "tables": tables,
                                "entries": entries,
                                "backup_bytes": bytes,
                                "elapsed_ms": ms,
                            })
                        );
                    } else {
                        println!(
                            "online backup {} -> {} (tables={tables}, entries={entries}, bytes={bytes} B, {ms:.2} ms)",
                            conn.database.as_deref().unwrap_or(""),
                            dst
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    if ai_out {
                        ai::print_err(&format!("backup-db error: {e}"), None);
                    } else {
                        eprintln!("backup-db error: {e}");
                    }
                    ExitCode::FAILURE
                }
            }
        }
        "queries" | "sessions" | "processlist" => match client.list_sessions() {
            Ok(sessions) => {
                if ai_out {
                    let total = sessions.len();
                    let mut out = String::new();
                    let _ = writeln!(out, "@dinky cmd=admin sub=queries count={total}");
                    if total > 0 {
                        let shown = ai::effective_limit(top, total);
                        let _ = writeln!(
                            out,
                            "#sessions[{shown}/{total}]\tid\tproto\tdb\tstate\telapsed_ms\tquery"
                        );
                        for s in sessions.iter().take(shown) {
                            let _ = writeln!(
                                out,
                                "{}\t{}\t{}\t{}\t{}\t{}",
                                s.conn_id,
                                ai::sanitize_ai_cell(&s.protocol, 16),
                                ai::sanitize_ai_cell(&s.database, 48),
                                ai::sanitize_ai_cell(&s.state, 16),
                                s.elapsed_ms,
                                ai::sanitize_ai_cell(&s.current_query, ai::DEFAULT_AI_CELL_CAP),
                            );
                        }
                        ai::emit_omitted(&mut out, shown, total, &format!("--top {total}"));
                    }
                    print!("{out}");
                } else if json_out {
                    let items: Vec<_> = sessions
                        .iter()
                        .map(|s| {
                            serde_json::json!({
                                "conn_id": s.conn_id,
                                "protocol": s.protocol,
                                "database": s.database,
                                "state": s.state,
                                "elapsed_ms": s.elapsed_ms,
                                "current_query": s.current_query,
                            })
                        })
                        .collect();
                    println!("{}", serde_json::json!({ "sessions": items }));
                } else {
                    println!(
                        "{:<6} {:<8} {:<16} {:<8} {:>10}  QUERY",
                        "ID", "PROTO", "DB", "STATE", "ELAPSED_MS"
                    );
                    for s in &sessions {
                        println!(
                            "{:<6} {:<8} {:<16} {:<8} {:>10}  {}",
                            s.conn_id,
                            s.protocol,
                            if s.database.is_empty() {
                                "-"
                            } else {
                                &s.database
                            },
                            s.state,
                            s.elapsed_ms,
                            if s.current_query.is_empty() {
                                "-"
                            } else {
                                &s.current_query
                            }
                        );
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                if ai_out {
                    ai::print_err(&format!("queries error: {e}"), None);
                } else {
                    eprintln!("queries error: {e}");
                }
                ExitCode::FAILURE
            }
        },
        "kill" => {
            let Some(raw_id) = sub_args.first() else {
                if ai_out {
                    ai::print_err("'dinky admin kill' requires <CONN_ID>", Some(usage));
                } else {
                    eprintln!("error: 'dinky admin kill' requires <CONN_ID>");
                }
                return ExitCode::FAILURE;
            };
            let Ok(conn_id) = raw_id.parse::<u32>() else {
                if ai_out {
                    ai::print_err(&format!("invalid connection id '{raw_id}'"), None);
                } else {
                    eprintln!("error: invalid connection id '{raw_id}'");
                }
                return ExitCode::FAILURE;
            };
            match client.kill_session(conn_id) {
                Ok(killed) => {
                    if ai_out {
                        println!(
                            "@dinky cmd=admin sub=kill ok=true conn_id={conn_id} killed={killed}"
                        );
                    } else if json_out {
                        println!(
                            "{}",
                            serde_json::json!({
                                "ok": true,
                                "conn_id": conn_id,
                                "killed": killed,
                            })
                        );
                    } else if killed {
                        println!("marked session {conn_id} for termination");
                    } else {
                        println!("session {conn_id} not found");
                    }
                    if killed {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(e) => {
                    if ai_out {
                        ai::print_err(&format!("kill error: {e}"), None);
                    } else {
                        eprintln!("kill error: {e}");
                    }
                    ExitCode::FAILURE
                }
            }
        }
        other => {
            if ai_out {
                ai::print_err(&format!("unknown admin subcommand '{other}'"), Some(usage));
            } else {
                eprintln!("error: unknown admin subcommand '{other}'\n{usage}");
            }
            ExitCode::FAILURE
        }
    }
}

/// Pulls an online compacted `.dinky` backup from a running `DinkySqlServer` over `DNKY` v2
/// and atomically renames it into `dst_path`. Returns `(tables, entries, backup_bytes)`.
pub(crate) fn backup_remote_db(
    conn: &RemoteConnArgs,
    dst_path: &Path,
) -> Result<(usize, u64, u64), String> {
    if conn.database.is_none() {
        return Err("remote backup requires -D <database>".to_string());
    }
    if let Some(parent) = dst_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create destination directory: {e}"))?;
        }
    }

    let mut client = conn.connect()?;
    let mut tables = client
        .list_tables()
        .map_err(|e| format!("list_tables failed: {e}"))?;
    // `list_tables()` hides internal `_dinky_*` tables; include catalog & stats so SQL schema survives online backup.
    for internal in ["_dinky_catalog", "_dinky_stats"] {
        if !tables.iter().any(|t| t == internal) {
            if let Ok(rows) = client.scan_range(internal, &[], &[0xFFu8; 64]) {
                if !rows.is_empty() {
                    tables.push(internal.to_string());
                }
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

    let mut dst_cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
    dst_cfg.buffer_pool_mib = 16;
    let dst_db = Database::open(&tmp_path, dst_cfg)
        .map_err(|e| format!("failed to initialize temporary destination: {e}"))?;

    let hi = vec![0xFFu8; 16_384];
    let mut total_rows = 0u64;
    for tbl in &tables {
        if let Err(e) = dst_db.create_table(tbl) {
            drop(dst_db);
            let _ = fs::remove_file(&tmp_path);
            let _ = fs::remove_file(&tmp_wal_path);
            return Err(format!("failed creating table '{tbl}': {e}"));
        }
        let kvs = match client.scan_range(tbl, &[], &hi) {
            Ok(r) => r,
            Err(e) => {
                drop(dst_db);
                let _ = fs::remove_file(&tmp_path);
                let _ = fs::remove_file(&tmp_wal_path);
                return Err(format!("remote scan_range on '{tbl}' failed: {e}"));
            }
        };
        total_rows = total_rows.saturating_add(kvs.len() as u64);
        if !kvs.is_empty() {
            if let Err(e) = dst_db.bulk_insert_table(tbl, kvs) {
                drop(dst_db);
                let _ = fs::remove_file(&tmp_path);
                let _ = fs::remove_file(&tmp_wal_path);
                return Err(format!("failed bulk-writing table '{tbl}': {e}"));
            }
        }
    }

    if let Err(e) = dst_db.checkpoint() {
        drop(dst_db);
        let _ = fs::remove_file(&tmp_path);
        let _ = fs::remove_file(&tmp_wal_path);
        return Err(format!("failed checkpointing destination: {e}"));
    }
    drop(dst_db);
    let _ = fs::remove_file(&tmp_wal_path);

    let mut dst_wal_os = dst_path.as_os_str().to_os_string();
    dst_wal_os.push(".wal");
    let _ = fs::remove_file(PathBuf::from(dst_wal_os));

    fs::rename(&tmp_path, dst_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("atomic rename failed: {e}")
    })?;
    let bytes = fs::metadata(dst_path).map(|m| m.len()).unwrap_or(0);
    Ok((tables.len(), total_rows, bytes))
}

// ============================================================================
// 2. `dinky check` — Offline BLAKE3 page-frame, superblock, WAL & B+Tree audit
// ============================================================================

#[derive(Debug, Serialize)]
pub struct CheckReport {
    pub file: String,
    pub ok: bool,
    pub file_bytes: u64,
    pub page_size: u32,
    pub total_pages: u64,
    pub verified_pages: u64,
    pub zero_pages: u64,
    pub corrupt_pages: Vec<CorruptPage>,
    pub page_kinds: PageKindSummary,
    pub superblock_epoch: u64,
    pub superblock_isolation: String,
    pub merkle_root_hex: String,
    pub wal_exists: bool,
    pub wal_bytes: u64,
    pub wal_valid_frames: usize,
    pub wal_last_lsn: u64,
    pub wal_torn_tail_bytes: usize,
    pub tables_checked: usize,
    pub total_rows: u64,
    pub errors: Vec<String>,
    pub elapsed_ms: f64,
}

#[derive(Debug, Serialize)]
pub struct CorruptPage {
    pub page_id: u64,
    pub reason: String,
}

#[derive(Debug, Default, Serialize)]
pub struct PageKindSummary {
    pub superblock: u64,
    pub row_btree_leaf: u64,
    pub row_btree_inner: u64,
    pub pax_columnar: u64,
    pub blob_extent: u64,
    pub brin_summary: u64,
    pub free_list: u64,
}

pub fn run_check(args: &[String]) -> ExitCode {
    let usage = "usage: dinky check <path.dinky> [--json | --ai] [--quiet] [--top <N>]";
    let wants_ai = args.iter().any(|a| a == "--ai");
    let mut path_arg: Option<PathBuf> = None;
    let mut json_out = false;
    let mut ai_out = false;
    let mut quiet = false;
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
            "-q" | "--quiet" => {
                quiet = true;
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

    let report = check_database_file(&db_path);

    if ai_out {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "@dinky cmd=check file={} ok={} pages={} verified={} blank={} corrupt={} tables={} rows={} wal_kib={} wal_frames={} wal_torn_b={} errors={} ms={}",
            ai::sanitize_ai_path_scalar(&report.file, ai::DEFAULT_AI_PATH_CAP),
            report.ok,
            report.total_pages,
            report.verified_pages,
            report.zero_pages,
            report.corrupt_pages.len(),
            report.tables_checked,
            report.total_rows,
            ai::format_kib_1(report.wal_bytes),
            report.wal_valid_frames,
            report.wal_torn_tail_bytes,
            report.errors.len(),
            ai::format_f64_2(report.elapsed_ms),
        );
        if !report.corrupt_pages.is_empty() {
            let total = report.corrupt_pages.len();
            let shown = ai::effective_limit(top, total);
            let _ = writeln!(out, "#corrupt[{shown}/{total}]\tpage_id\treason");
            for cp in report.corrupt_pages.iter().take(shown) {
                let _ = writeln!(
                    out,
                    "{}\t{}",
                    cp.page_id,
                    ai::sanitize_ai_cell(&cp.reason, ai::DEFAULT_AI_CELL_CAP)
                );
            }
            ai::emit_omitted(&mut out, shown, total, &format!("--top {total}"));
        }
        if !report.errors.is_empty() {
            let total = report.errors.len();
            let shown = ai::effective_limit(top, total);
            let _ = writeln!(out, "#errors[{shown}/{total}]\terror");
            for err in report.errors.iter().take(shown) {
                let _ = writeln!(
                    out,
                    "{}",
                    ai::sanitize_ai_cell(err, ai::DEFAULT_AI_CELL_CAP)
                );
            }
            ai::emit_omitted(&mut out, shown, total, &format!("--top {total}"));
        }
        print!("{out}");
    } else if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else if !quiet || !report.ok {
        let verdict = if report.ok { "OK" } else { "CORRUPT" };
        println!("check:       {verdict} ({})", report.file);
        println!(
            "pages:       {} total ({} verified, {} blank/unwritten, {} corrupt, page_size={} B)",
            report.total_pages,
            report.verified_pages,
            report.zero_pages,
            report.corrupt_pages.len(),
            report.page_size
        );
        println!(
            "superblock:  epoch={} isolation={} merkle={}",
            report.superblock_epoch,
            report.superblock_isolation,
            &report.merkle_root_hex[..16.min(report.merkle_root_hex.len())]
        );
        println!(
            "wal:         exists={} bytes={} valid_frames={} last_lsn={} torn_tail_bytes={}",
            report.wal_exists,
            report.wal_bytes,
            report.wal_valid_frames,
            report.wal_last_lsn,
            report.wal_torn_tail_bytes
        );
        println!(
            "btree:       {} table(s), {} total KV entries ({:.2} ms)",
            report.tables_checked, report.total_rows, report.elapsed_ms
        );
        for cp in &report.corrupt_pages {
            eprintln!("  corrupt page #{}: {}", cp.page_id, cp.reason);
        }
        for err in &report.errors {
            eprintln!("  error: {err}");
        }
    }

    if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Runs full BLAKE3 page-frame, superblock, WAL, and read-only B+Tree verification on `db_path`.
pub fn check_database_file(db_path: &Path) -> CheckReport {
    let t0 = Instant::now();
    let mut report = CheckReport {
        file: db_path.display().to_string(),
        ok: false,
        file_bytes: 0,
        page_size: 0,
        total_pages: 0,
        verified_pages: 0,
        zero_pages: 0,
        corrupt_pages: Vec::new(),
        page_kinds: PageKindSummary::default(),
        superblock_epoch: 0,
        superblock_isolation: String::new(),
        merkle_root_hex: String::new(),
        wal_exists: false,
        wal_bytes: 0,
        wal_valid_frames: 0,
        wal_last_lsn: 0,
        wal_torn_tail_bytes: 0,
        tables_checked: 0,
        total_rows: 0,
        errors: Vec::new(),
        elapsed_ms: 0.0,
    };

    // 1. Open raw file and detect page size from superblock page 0 or 1.
    let mut file = match fs::File::open(db_path) {
        Ok(f) => f,
        Err(e) => {
            report.errors.push(format!("cannot open file: {e}"));
            report.elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            return report;
        }
    };
    let file_bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
    report.file_bytes = file_bytes;

    let mut head = vec![0u8; 32_768.min(file_bytes as usize)];
    if let Err(e) = file.read_exact(&mut head) {
        report
            .errors
            .push(format!("failed reading file header: {e}"));
        report.elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        return report;
    }

    let Some((page_size, best_sb)) = detect_superblock_from_head(&head) else {
        report.errors.push(
            "no valid BLAKE3-authenticated superblock found at page 0 or 1 (file may be encrypted, corrupt, or not a .dinky file)".to_string(),
        );
        report.elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        return report;
    };
    report.page_size = page_size;
    report.superblock_epoch = best_sb.epoch;
    report.superblock_isolation = format!("{:?}", best_sb.isolation);
    report.merkle_root_hex = encode_hex(&best_sb.merkle_root);

    let ps = page_size as u64;
    if file_bytes % ps != 0 {
        report.errors.push(format!(
            "file size {file_bytes} is not a multiple of page_size {ps}"
        ));
    }
    let total_pages = file_bytes / ps;
    report.total_pages = total_pages;

    // 2. Stream every page and validate its 128-bit BLAKE3 header tag and page_id binding.
    if let Ok(mut scan_file) = fs::File::open(db_path) {
        let mut buf = vec![0u8; page_size as usize];
        for page_id in 0..total_pages {
            if let Err(e) = scan_file.read_exact(&mut buf) {
                report.corrupt_pages.push(CorruptPage {
                    page_id,
                    reason: format!("short read: {e}"),
                });
                break;
            }
            if buf.iter().all(|&b| b == 0) {
                report.zero_pages += 1;
                continue;
            }
            match verify_page_frame(page_id, &buf) {
                Ok((_epoch, kind, _payload)) => {
                    report.verified_pages += 1;
                    match kind {
                        PageKind::Superblock => report.page_kinds.superblock += 1,
                        PageKind::RowBTreeLeaf => report.page_kinds.row_btree_leaf += 1,
                        PageKind::RowBTreeInner => report.page_kinds.row_btree_inner += 1,
                        PageKind::PaxColumnar => report.page_kinds.pax_columnar += 1,
                        PageKind::BlobExtent => report.page_kinds.blob_extent += 1,
                        PageKind::BrinSummary => report.page_kinds.brin_summary += 1,
                        PageKind::FreeList => report.page_kinds.free_list += 1,
                    }
                }
                Err(e) => {
                    report.corrupt_pages.push(CorruptPage {
                        page_id,
                        reason: e.to_string(),
                    });
                }
            }
        }
    }

    // 3. Inspect sibling WAL if present.
    let wal_path = sibling_wal_path(db_path);
    if wal_path.is_file() {
        report.wal_exists = true;
        match fs::read(&wal_path) {
            Ok(wal_bytes) => {
                report.wal_bytes = wal_bytes.len() as u64;
                let rec = recover_wal_bytes(&wal_bytes);
                report.wal_valid_frames = rec.batches.len();
                report.wal_last_lsn = rec.max_lsn;
                report.wal_torn_tail_bytes = rec.truncated_tail_bytes;
                if report.wal_torn_tail_bytes > 0 {
                    report.errors.push(format!(
                        "WAL has {} trailing torn/corrupt bytes after valid_end_offset={}",
                        report.wal_torn_tail_bytes, rec.valid_end_offset
                    ));
                }
            }
            Err(e) => report.errors.push(format!("failed reading WAL: {e}")),
        }
    }

    // 4. Open read-only and traverse every B+Tree table in an SI snapshot.
    let mut cfg = DinkyConfig::for_profile(NamedProfile::EdgeFlash);
    cfg.page_size_bytes = page_size as usize;
    match Database::open_read_only(db_path, cfg) {
        Ok(db) => {
            let tables = db.table_names();
            let hi = vec![0xFFu8; 16_384];
            let mut tx = db.begin_with(IsolationMode::Si);
            for tbl in &tables {
                match tx.scan_range(tbl, &[], &hi) {
                    Ok(rows) => {
                        report.tables_checked += 1;
                        report.total_rows += rows.len() as u64;
                    }
                    Err(e) => {
                        report
                            .errors
                            .push(format!("B+Tree scan failed on table '{tbl}': {e}"));
                    }
                }
            }
            tx.rollback();
        }
        Err(e) => {
            report
                .errors
                .push(format!("Database::open_read_only failed: {e}"));
        }
    }

    report.ok = report.corrupt_pages.is_empty() && report.errors.is_empty();
    report.elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    report
}

/// Detects the `.dinky` page size (4096 or 16384) and highest-epoch valid superblock from raw bytes.
pub fn detect_superblock_from_head(head: &[u8]) -> Option<(u32, Superblock)> {
    let mut best: Option<(u32, Superblock)> = None;
    for ps in [16_384usize, 4_096usize] {
        for slot in 0u64..2 {
            let start = (slot as usize) * ps;
            let end = start + ps;
            if head.len() < end {
                continue;
            }
            if let Ok((_ep, PageKind::Superblock, payload)) =
                verify_page_frame(slot, &head[start..end])
            {
                if let Ok(sb) = Superblock::decode_payload(payload) {
                    if sb.page_size == ps as u32 {
                        let replace = best.as_ref().is_none_or(|(_, cur)| sb.epoch > cur.epoch);
                        if replace {
                            best = Some((sb.page_size, sb));
                        }
                    }
                }
            }
        }
    }
    best
}

pub fn sibling_wal_path(db_path: &Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(".wal");
    PathBuf::from(os)
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_detects_clean_and_corrupted_dinky_file() {
        let dir = std::env::temp_dir().join(format!("dinky-check-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("sample.dinky");

        {
            let db =
                Database::open(&db_path, DinkyConfig::for_profile(NamedProfile::HtapFast)).unwrap();
            let qe = db.query_engine();
            qe.execute_sql("CREATE TABLE t (id INT PRIMARY KEY, v TEXT);")
                .unwrap();
            qe.execute_sql("INSERT INTO t VALUES (1, 'alpha'), (2, 'beta');")
                .unwrap();
            db.checkpoint().unwrap();
        }

        let clean = check_database_file(&db_path);
        assert!(clean.ok, "expected clean check, got {:?}", clean.errors);
        assert!(clean.verified_pages >= 3);
        assert!(clean.tables_checked >= 1);

        // Flip 1 byte in page 2 (non-superblock) and confirm BLAKE3 verification catches bitrot.
        let mut raw = fs::read(&db_path).unwrap();
        let flip_off = (clean.page_size as usize) * 2 + 64;
        if flip_off < raw.len() {
            raw[flip_off] ^= 0xFF;
            fs::write(&db_path, &raw).unwrap();
            let broken = check_database_file(&db_path);
            assert!(!broken.ok, "expected bitrot to fail check");
            assert!(
                broken.corrupt_pages.iter().any(|p| p.page_id == 2),
                "expected page 2 flagged corrupt: {:?}",
                broken.corrupt_pages
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
