//! Pure-Rust, `#![forbid(unsafe_code)]` HTTP/1.1 + RFC 6455 WebSocket desktop Web UI &
//! installable PWA server for `dinkydb`.
//!
//! Supports two operating modes:
//! - [`WebMode::Embedded`]: co-hosted inside `dinky serve --web`, locked to the local daemon's
//!   `DNKY` v2 endpoint (inheriting its Argon2id RBAC, `FrameBudget`, and `SessionTracker`).
//! - [`WebMode::Hub`]: standalone desktop client (`dinky web` / `dinky-web`), supporting multiple
//!   remote `DNKY` v2 servers, LAN mDNS/TCP discovery, local `.dinky` files, and persistent
//!   profiles/snippets/history in `<data-dir>/hub_state.dinky`.

#![forbid(unsafe_code)]

pub mod api;
pub mod assets;
pub mod auth;
pub mod backend;
pub mod ddl;
pub mod discover;
pub mod http;
pub mod import_export;
pub mod local_file;
pub mod remote;
pub mod sql_util;
pub mod state_db;
pub mod types;
pub mod ws;

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use dinkydb_server::{load_or_generate_tls, ServerTlsConfig};
use rustls::ServerConfig;

use crate::api::{handle_http_request, ApiAction, AppState, EmbeddedRpcTarget};
use crate::auth::{HostAllowlist, SessionStore};
use crate::http::{
    write_ws_upgrade_response, ConnReader, HttpParseError, HttpResponse, HttpStream,
};
use crate::state_db::HubStateDb;
use crate::ws::run_telemetry_ws;

/// Default loopback web UI bind address (`127.0.0.1:7480`).
pub const DEFAULT_WEB_LISTEN: &str = "127.0.0.1:7480";
/// Maximum concurrent HTTP/WS connections admitted by the bounded worker pool.
pub const MAX_WEB_CONNECTIONS: usize = 64;
const WORKER_STACK_BYTES: usize = 512 * 1024;
const KEEPALIVE_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// Operating mode of the web server.
#[derive(Debug, Clone)]
pub enum WebMode {
    /// Co-hosted inside `dinky serve --web`, locked to one local daemon endpoint.
    Embedded {
        rpc_socket: Option<PathBuf>,
        rpc_tcp: Option<SocketAddr>,
        rpc_tls_sha256: Option<String>,
        auth_enabled: bool,
    },
    /// Standalone multi-server & local-file desktop hub (`dinky web`).
    Hub,
}

/// Configuration for [`WebServer::start`].
pub struct WebServerConfig {
    pub listen_addr: SocketAddr,
    pub mode: WebMode,
    pub data_dir: PathBuf,
    /// Optional pre-loaded `rustls::ServerConfig` (e.g. reused from `DinkySqlServer::tls_server_config`).
    pub tls_server_config: Option<Arc<ServerConfig>>,
    /// Optional `ServerTlsConfig` loaded/generated in `data_dir` when `tls_server_config` is `None`.
    pub tls_config: Option<ServerTlsConfig>,
    pub max_connections: usize,
}

impl WebServerConfig {
    pub fn hub(listen_addr: SocketAddr, data_dir: PathBuf) -> Self {
        Self {
            listen_addr,
            mode: WebMode::Hub,
            data_dir,
            tls_server_config: None,
            tls_config: None,
            max_connections: MAX_WEB_CONNECTIONS,
        }
    }
}

/// Running background HTTP/1.1 + WebSocket server handle.
pub struct WebServer {
    local_addr: SocketAddr,
    tls: bool,
    tls_cert_sha256: Option<String>,
    shutdown_flag: Arc<AtomicBool>,
    accept_handle: Option<JoinHandle<()>>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
    stopped: bool,
}

impl WebServer {
    /// Binds the TCP listener (before any Landlock sandbox is applied) and starts the accept loop.
    pub fn start(cfg: WebServerConfig) -> Result<Self, String> {
        let (tls_cfg, tls_cert_sha256) = if let Some(existing) = cfg.tls_server_config {
            (Some(existing), None)
        } else if let Some(ref spec) = cfg.tls_config {
            std::fs::create_dir_all(&cfg.data_dir)
                .map_err(|e| format!("failed creating web data dir: {e}"))?;
            let id = load_or_generate_tls(spec, &cfg.data_dir)
                .map_err(|e| format!("failed loading web TLS identity: {e}"))?;
            (Some(id.server_config), Some(id.cert_sha256))
        } else {
            (None, None)
        };

        let tls_enabled = tls_cfg.is_some();
        let listener = TcpListener::bind(cfg.listen_addr)
            .map_err(|e| format!("failed binding web listener on {}: {e}", cfg.listen_addr))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("failed reading bound web listener address: {e}"))?;

        let (is_embedded, embedded_target, auth_enabled, state_db) = match cfg.mode {
            WebMode::Embedded {
                rpc_socket,
                rpc_tcp,
                rpc_tls_sha256,
                auth_enabled,
            } => {
                // Embedded mode keeps snippets & history in a private subdir so `DinkySqlServer::list_databases()`
                // (which scans `data_dir/*.dinky`) never surfaces `hub_state` as a user database.
                let db = HubStateDb::open(&cfg.data_dir.join(".dinky-web")).ok();
                (
                    true,
                    Some(EmbeddedRpcTarget {
                        rpc_socket,
                        rpc_tcp,
                        rpc_tls_sha256,
                    }),
                    auth_enabled,
                    db,
                )
            }
            WebMode::Hub => {
                let db = HubStateDb::open(&cfg.data_dir)?;
                (false, None, false, Some(db))
            }
        };

        let app_state = Arc::new(AppState {
            is_embedded,
            auth_enabled,
            tls: tls_enabled,
            embedded_target,
            host_allowlist: HostAllowlist::from_listen_addr(local_addr, tls_enabled),
            sessions: SessionStore::new(),
            state_db,
        });

        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let active_conns = Arc::new(AtomicUsize::new(0));
        let max_conns = cfg.max_connections.clamp(1, 256);
        let workers: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));

        let sd = Arc::clone(&shutdown_flag);
        let wk = Arc::clone(&workers);
        let ac = Arc::clone(&active_conns);
        let st = Arc::clone(&app_state);
        let accept_handle = thread::Builder::new()
            .name("dinky-web-accept".into())
            .stack_size(WORKER_STACK_BYTES)
            .spawn(move || {
                accept_loop(listener, tls_cfg, st, sd, ac, max_conns, wk);
            })
            .map_err(|e| format!("failed spawning web accept thread: {e}"))?;

        Ok(Self {
            local_addr,
            tls: tls_enabled,
            tls_cert_sha256,
            shutdown_flag,
            accept_handle: Some(accept_handle),
            workers,
            stopped: false,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn is_tls(&self) -> bool {
        self.tls
    }

    pub fn tls_cert_sha256(&self) -> Option<&str> {
        self.tls_cert_sha256.as_deref()
    }

    pub fn url(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        let host = if self.local_addr.ip().is_unspecified() {
            "127.0.0.1".to_string()
        } else if self.local_addr.is_ipv6() {
            format!("[{}]", self.local_addr.ip())
        } else {
            self.local_addr.ip().to_string()
        };
        format!("{scheme}://{host}:{}", self.local_addr.port())
    }

    /// Signals graceful shutdown and joins accept & worker threads.
    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        self.shutdown_flag.store(true, Ordering::Release);
        // Self-connect wakes the blocking TcpListener::accept immediately.
        let wake_ip = if self.local_addr.ip().is_unspecified() {
            if self.local_addr.is_ipv6() {
                std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
            } else {
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
            }
        } else {
            self.local_addr.ip()
        };
        let _ = TcpStream::connect(SocketAddr::new(wake_ip, self.local_addr.port()));

        if let Some(h) = self.accept_handle.take() {
            let _ = h.join();
        }
        if let Ok(mut list) = self.workers.lock() {
            for h in list.drain(..) {
                let _ = h.join();
            }
        }
    }
}

impl Drop for WebServer {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

struct ConnGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn accept_loop(
    listener: TcpListener,
    tls_cfg: Option<Arc<ServerConfig>>,
    state: Arc<AppState>,
    shutdown: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    max_conns: usize,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
) {
    for incoming in listener.incoming() {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let Ok(stream) = incoming else {
            continue;
        };
        let _ = stream.set_nodelay(true);

        // Enforce bounded connection admission cap.
        let cur = active_conns.fetch_add(1, Ordering::AcqRel);
        if cur >= max_conns {
            active_conns.fetch_sub(1, Ordering::AcqRel);
            let mut s = stream;
            let resp = HttpResponse::json_err(
                503,
                "internal_error",
                "web server connection limit reached",
                None,
            );
            let _ = resp.write_to(&mut s, false, false);
            continue;
        }

        // Reap finished worker handles opportunistically so the vector stays tiny.
        if let Ok(mut list) = workers.lock() {
            list.retain(|h| !h.is_finished());
        }

        let guard = ConnGuard {
            counter: Arc::clone(&active_conns),
        };
        let st = Arc::clone(&state);
        let sd = Arc::clone(&shutdown);
        let tls = tls_cfg.clone();

        if let Ok(handle) = thread::Builder::new()
            .name("dinky-web-worker".into())
            .stack_size(WORKER_STACK_BYTES)
            .spawn(move || {
                let _guard = guard;
                handle_connection(stream, tls, st, sd);
            })
        {
            if let Ok(mut list) = workers.lock() {
                list.push(handle);
            }
        }
    }
}

fn handle_connection(
    mut tcp: TcpStream,
    tls_cfg: Option<Arc<ServerConfig>>,
    state: Arc<AppState>,
    shutdown: Arc<AtomicBool>,
) {
    let _ = tcp.set_read_timeout(Some(KEEPALIVE_READ_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(30)));

    let http_stream = match tls_cfg {
        Some(cfg) => {
            let Ok(mut conn) = rustls::ServerConnection::new(cfg) else {
                return;
            };
            while conn.is_handshaking() {
                if shutdown.load(Ordering::Acquire) {
                    return;
                }
                match conn.complete_io(&mut tcp) {
                    Ok(_) => {}
                    Err(_) => return,
                }
            }
            HttpStream::Tls(Box::new(rustls::StreamOwned::new(conn, tcp)))
        }
        None => HttpStream::Plain(tcp),
    };

    let mut conn = ConnReader::new(http_stream);
    while !shutdown.load(Ordering::Acquire) {
        let req = match conn.read_http_request() {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(HttpParseError::HeaderTooLarge | HttpParseError::TooManyHeaders) => {
                let resp = HttpResponse::json_err(
                    431,
                    "invalid_params",
                    "request headers exceed safety limits",
                    None,
                );
                let _ = resp.write_to(&mut conn, false, false);
                break;
            }
            Err(HttpParseError::PayloadTooLarge { max }) => {
                let resp = HttpResponse::json_err(
                    413,
                    "invalid_params",
                    format!("request body exceeds {max} byte limit"),
                    None,
                );
                let _ = resp.write_to(&mut conn, false, false);
                break;
            }
            Err(HttpParseError::BadRequest(msg)) => {
                let resp = HttpResponse::json_err(400, "invalid_params", msg, None);
                let _ = resp.write_to(&mut conn, false, false);
                break;
            }
            Err(HttpParseError::UnexpectedEof | HttpParseError::Io(_)) => break,
        };

        let is_head = req.method == "HEAD";
        let wants_ka = req.wants_keep_alive() && !shutdown.load(Ordering::Acquire);

        match handle_http_request(&state, &req) {
            ApiAction::Response(resp) => {
                if resp.write_to(&mut conn, wants_ka, is_head).is_err() {
                    break;
                }
                if !wants_ka {
                    break;
                }
            }
            ApiAction::UpgradeWs {
                accept_key,
                backend,
            } => {
                if write_ws_upgrade_response(&mut conn, &accept_key).is_ok() {
                    run_telemetry_ws(&mut conn, backend, &shutdown);
                }
                break;
            }
        }
    }
    conn.shutdown_both();
}

/// Resolves the default hub data directory (`${XDG_DATA_HOME:-~/.local/share}/dinkydb-web` on Unix,
/// `%LOCALAPPDATA%\dinkydb-web` on Windows).
pub fn default_hub_data_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(dir) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(dir).join("dinkydb-web");
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
        let p = PathBuf::from(xdg);
        if !p.as_os_str().is_empty() {
            return p.join("dinkydb-web");
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("dinkydb-web");
    }
    std::env::temp_dir().join("dinkydb-web")
}

/// Opens `url` in the host's default desktop browser (best-effort, non-blocking).
pub fn open_browser_url(url: &str) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open").arg(url).spawn()?;
        return Ok(());
    }
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn()?;
        return Ok(());
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open").arg(url).spawn()?;
        Ok(())
    }
}
