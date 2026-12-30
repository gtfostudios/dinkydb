//! Cross-platform `dinky-client` CLI (`Linux`, `Windows`, `macOS`, `piped/CI`).
//!
//! Shares 100% of its SQL REPL, syntax highlighting, Tab completion, SIMD-sanitized
//! formatters, and TOML v1.1 profile config with `lemmein`'s DinkyDB browser tab via `dinky-shell`.

#![deny(unsafe_code)]

mod tty;

use std::env;
use std::io::{self, IsTerminal, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use dinky_shell::{
    default_history_path, load_history_file, parse_host_port, save_history_file, ClientConfig,
    ConnectTarget, OutputFormat, ShellBackend, ShellOptions, ShellSession, DEFAULT_RPC_PORT,
};
use dinkydb_server::DEFAULT_DINKY_RPC_SOCKET;

fn print_usage() {
    println!(
        "dinky-client {} (SIMD: {})\n\n\
Usage:\n  dinky-client [@profile] [OPTIONS]\n\n\
Connection:\n  \
  -h, --host <HOST[:PORT]>      Remote DNKY v2 host (default: 127.0.0.1)\n  \
  -P, --port <PORT>             Remote DNKY v2 RPC port (default: {DEFAULT_RPC_PORT})\n  \
  -S, --socket <PATH>           Local Unix-domain RPC socket (Unix/macOS)\n  \
  -D, --database <DB>           Database name to select on connect\n  \
  -p, --password <PW>           Server authentication password\n  \
      --password-file <PATH>    Read password from file (mode 0600 on Unix)\n  \
      --file <PATH.dinky>       Open a local .dinky file directly (embedded mode)\n  \
      --config <client.toml>    Explicit TOML v1.1 config file\n\n\
Execution & Formatting:\n  \
  -e, --execute <SQL>           Run SQL/meta command non-interactively and exit\n  \
  -f, --script <FILE.sql>       Run SQL script file non-interactively and exit\n  \
      --format <MODE>           box|ascii|expanded|csv|tsv|json|ndjson\n  \
      --no-color                Disable ANSI colors (also honors NO_COLOR)\n  \
      --no-timing               Hide per-query timing footer\n  \
  -V, --version                 Print version and detected CPU SIMD tier"
        ,
        env!("CARGO_PKG_VERSION"),
        dinkydb_hw::cpu_caps(),
    );
}

#[derive(Default)]
struct CliArgs {
    profile: Option<String>,
    config_path: Option<PathBuf>,
    host: Option<String>,
    port: Option<u16>,
    socket: Option<PathBuf>,
    local_file: Option<PathBuf>,
    database: Option<String>,
    password: Option<String>,
    password_file: Option<PathBuf>,
    execute: Option<String>,
    script: Option<PathBuf>,
    format: Option<OutputFormat>,
    no_color: bool,
    no_timing: bool,
    show_help: bool,
    show_version: bool,
}

fn parse_args() -> Result<CliArgs, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut out = CliArgs::default();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--help" => {
                out.show_help = true;
                return Ok(out);
            }
            "-V" | "--version" => {
                out.show_version = true;
                return Ok(out);
            }
            "-h" | "--host" => {
                let val = args.get(i + 1).ok_or("--host requires a value")?;
                let (h, p) = parse_host_port(val, 0);
                out.host = Some(h);
                if p > 0 {
                    out.port = Some(p);
                }
                i += 2;
            }
            "-P" | "--port" => {
                let val = args.get(i + 1).ok_or("--port requires a port number")?;
                out.port = Some(
                    val.parse::<u16>()
                        .map_err(|_| format!("invalid --port '{val}'"))?,
                );
                i += 2;
            }
            "-S" | "--socket" => {
                let val = args.get(i + 1).ok_or("--socket requires a path")?;
                out.socket = Some(PathBuf::from(val));
                i += 2;
            }
            "--file" => {
                let val = args.get(i + 1).ok_or("--file requires a .dinky path")?;
                out.local_file = Some(PathBuf::from(val));
                i += 2;
            }
            "-D" | "--database" | "--db" => {
                let val = args.get(i + 1).ok_or("--database requires a name")?;
                out.database = Some(val.clone());
                i += 2;
            }
            "-p" | "--password" => {
                let val = args.get(i + 1).ok_or("--password requires a value")?;
                out.password = Some(val.clone());
                i += 2;
            }
            "--password-file" => {
                let val = args.get(i + 1).ok_or("--password-file requires a path")?;
                out.password_file = Some(PathBuf::from(val));
                i += 2;
            }
            "--config" => {
                let val = args.get(i + 1).ok_or("--config requires a path")?;
                out.config_path = Some(PathBuf::from(val));
                i += 2;
            }
            "-e" | "--execute" => {
                let val = args.get(i + 1).ok_or("--execute requires SQL text")?;
                out.execute = Some(val.clone());
                i += 2;
            }
            "-f" | "--script" => {
                let val = args.get(i + 1).ok_or("--script requires a file path")?;
                out.script = Some(PathBuf::from(val));
                i += 2;
            }
            "--format" => {
                let val = args.get(i + 1).ok_or("--format requires a mode")?;
                out.format = Some(OutputFormat::parse(val).ok_or_else(|| {
                    format!(
                        "unknown --format '{val}' (expected box|ascii|expanded|csv|tsv|json|ndjson)"
                    )
                })?);
                i += 2;
            }
            "--no-color" => {
                out.no_color = true;
                i += 1;
            }
            "--no-timing" => {
                out.no_timing = true;
                i += 1;
            }
            s if s.starts_with('@') && s.len() > 1 => {
                out.profile = Some(s[1..].to_string());
                i += 1;
            }
            s if !s.starts_with('-') && s.ends_with(".dinky") && out.local_file.is_none() => {
                out.local_file = Some(PathBuf::from(s));
                i += 1;
            }
            s if !s.starts_with('-') && out.database.is_none() => {
                out.database = Some(s.to_string());
                i += 1;
            }
            other => return Err(format!("unknown option '{other}' (try --help)")),
        }
    }
    Ok(out)
}

fn main() -> ExitCode {
    let cli = match parse_args() {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::FAILURE;
        }
    };
    if cli.show_help {
        print_usage();
        return ExitCode::SUCCESS;
    }
    if cli.show_version {
        println!(
            "dinky-client {} (SIMD: {})",
            env!("CARGO_PKG_VERSION"),
            dinkydb_hw::cpu_caps()
        );
        return ExitCode::SUCCESS;
    }

    // 1. Load 4-tier TOML v1.1 config + apply optional named `@profile` + CLI overrides.
    let (cfg, _src) = match ClientConfig::load(cli.config_path.as_deref()) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("config error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let prof = if let Some(ref name) = cli.profile {
        match cfg.profiles.get(name) {
            Some(p) => Some(p.clone()),
            None => {
                eprintln!("error: unknown profile '@{name}' in client config");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    let host = cli
        .host
        .or_else(|| prof.as_ref().and_then(|p| p.host.clone()))
        .unwrap_or_else(|| cfg.host.clone());
    let port = cli
        .port
        .or_else(|| prof.as_ref().and_then(|p| p.port))
        .unwrap_or(cfg.port);
    let socket = cli
        .socket
        .or_else(|| prof.as_ref().and_then(|p| p.socket.clone()))
        .or_else(|| cfg.socket.clone());
    let local_file = cli
        .local_file
        .or_else(|| prof.as_ref().and_then(|p| p.file.clone()));
    let database = cli
        .database
        .or_else(|| prof.as_ref().and_then(|p| p.database.clone()))
        .or_else(|| cfg.database.clone());
    let pw_file = cli
        .password_file
        .or_else(|| prof.as_ref().and_then(|p| p.password_file.clone()))
        .or_else(|| cfg.password_file.clone());
    let password = match ClientConfig::resolve_password(cli.password.as_deref(), pw_file.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("auth config error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let connect_timeout = Duration::from_millis(cfg.connect_timeout_ms);
    let io_timeout = Some(Duration::from_millis(cfg.io_timeout_ms));

    // 2. Connect to local `.dinky` file, Unix RPC socket (with automatic loopback TCP fallback), or TCP.
    let backend = if let Some(path) = local_file {
        ShellBackend::connect(&ConnectTarget::LocalFile { path })
    } else if let Some(sock_path) = socket {
        ShellBackend::connect(&ConnectTarget::UnixSocket {
            path: sock_path,
            database,
            password,
            io_timeout,
        })
    } else {
        // On Unix loopback defaults, try local `/run/dinkydb/dinkydb-rpc.sock` first if present.
        #[cfg(unix)]
        let try_default_unix = host == "127.0.0.1"
            && port == DEFAULT_RPC_PORT
            && PathBuf::from(DEFAULT_DINKY_RPC_SOCKET).exists();
        #[cfg(not(unix))]
        let try_default_unix = false;

        if try_default_unix {
            ShellBackend::connect(&ConnectTarget::UnixSocket {
                path: PathBuf::from(DEFAULT_DINKY_RPC_SOCKET),
                database: database.clone(),
                password: password.clone(),
                io_timeout,
            })
            .or_else(|_| {
                ShellBackend::connect(&ConnectTarget::Tcp {
                    host: host.clone(),
                    port,
                    database,
                    password,
                    connect_timeout,
                    io_timeout,
                })
            })
        } else {
            ShellBackend::connect(&ConnectTarget::Tcp {
                host,
                port,
                database,
                password,
                connect_timeout,
                io_timeout,
            })
        }
    };

    let backend = match backend {
        Ok(b) => b,
        Err(e) => {
            eprintln!("connection failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let stdin_tty = io::stdin().is_terminal();
    let stdout_tty = io::stdout().is_terminal();
    let batch_mode = cli.execute.is_some() || cli.script.is_some() || !stdin_tty;

    let default_fmt = cli
        .format
        .or_else(|| {
            prof.as_ref()
                .and_then(|p| p.format.as_deref())
                .and_then(OutputFormat::parse)
        })
        .or_else(|| {
            if !stdout_tty && batch_mode {
                Some(OutputFormat::Tsv)
            } else {
                OutputFormat::parse(&cfg.format)
            }
        })
        .unwrap_or(OutputFormat::Box);

    let no_color_env = env::var_os("NO_COLOR").is_some();
    let use_color = cfg.color && !cli.no_color && !no_color_env && stdout_tty && !batch_mode;

    // 3. Batch / piped / `-e` / `-f` execution mode (clean machine-friendly stdout).
    if batch_mode {
        let mut shell = ShellSession::new(
            backend,
            ShellOptions {
                format: default_fmt,
                use_color,
                unicode_box: stdout_tty,
                show_timing: cfg.timing && !cli.no_timing && stdout_tty,
                term_cols: tty::query_terminal_size().map(|(c, _)| c).unwrap_or(120),
                term_rows: tty::query_terminal_size().map(|(_, r)| r).unwrap_or(40),
                allow_file_io: true,
                history_max_entries: 0,
            },
        );
        let script = if let Some(sql) = cli.execute {
            sql
        } else if let Some(path) = cli.script {
            match std::fs::read_to_string(&path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("failed to read script '{}': {e}", path.display());
                    return ExitCode::FAILURE;
                }
            }
        } else {
            let mut buf = String::new();
            if let Err(e) = io::stdin().read_to_string(&mut buf) {
                eprintln!("failed to read stdin: {e}");
                return ExitCode::FAILURE;
            }
            buf
        };

        return match shell.execute_batch(&script) {
            Ok(out) => {
                let _ = io::stdout().write_all(out.as_bytes());
                let _ = io::stdout().flush();
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        };
    }

    // 4. Interactive cross-platform raw TTY mode (Linux, Windows, macOS).
    let raw_guard = match tty::RawTerminalGuard::enter() {
        Ok(g) => g,
        Err(e) => {
            eprintln!("failed to initialize terminal raw mode: {e}");
            return ExitCode::FAILURE;
        }
    };
    let caps = raw_guard.caps();
    let effective_fmt = if !caps.supports_utf8 && default_fmt == OutputFormat::Box {
        OutputFormat::Ascii
    } else {
        default_fmt
    };
    let mut shell = ShellSession::new(
        backend,
        ShellOptions {
            format: effective_fmt,
            use_color: use_color && caps.supports_ansi,
            unicode_box: caps.supports_utf8,
            show_timing: cfg.timing && !cli.no_timing,
            term_cols: caps.cols,
            term_rows: caps.rows,
            allow_file_io: true,
            history_max_entries: cfg.history_max_entries,
        },
    );

    let history_path = default_history_path();
    if let Some(ref hp) = history_path {
        shell.seed_history(load_history_file(hp, cfg.history_max_entries));
    }

    let mut stdout = io::stdout();
    let banner = shell.banner();
    let _ = stdout.write_all(&banner);
    let _ = stdout.flush();

    let mut stdin = io::stdin();
    let mut buf = [0u8; 256];
    loop {
        if let Some((c, r)) = tty::query_terminal_size() {
            shell.resize(c, r);
        }
        match stdin.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let tick = shell.feed_input(&buf[..n]);
                if !tick.output.is_empty() {
                    let _ = stdout.write_all(&tick.output);
                    let _ = stdout.flush();
                }
                if tick.should_exit {
                    break;
                }
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    drop(raw_guard);
    if let Some(ref hp) = history_path {
        let _ = save_history_file(hp, shell.history(), cfg.history_max_entries);
    }
    ExitCode::SUCCESS
}
