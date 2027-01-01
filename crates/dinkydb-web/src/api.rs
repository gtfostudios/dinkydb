//! HTTP REST & WebSocket router implementing the complete `/api/v1/*` and `/ws/v1/*` contract.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Instant;

use dinkydb_client::{classify_sql_report, SqlSafetyClass, UserRole};
use dinkydb_core::Value;
use dinkydb_sec::{fill_entropy_bytes, random_token_b64url};
use serde::de::DeserializeOwned;
use serde_json::{json, Value as JsonValue};

use crate::assets::resolve_static_asset;
use crate::auth::{
    format_clear_session_cookie, format_session_cookie, parse_session_cookie, validate_origin,
    HostAllowlist, SessionState, SessionStore,
};
use crate::backend::{Backend, BackendSqlResult, CancelSlot, WebError};
use crate::ddl::build_ddl_preview;
use crate::discover::discover_lan_servers;
use crate::http::{percent_decode, HttpRequest, HttpResponse};
use crate::import_export::{export_data, import_data};
use crate::local_file::{LocalFileBackend, LOCAL_FILE_DB_NAME};
use crate::remote::{probe_remote, RemoteBackend, RemoteConnectSpec, RemoteTransport};
use crate::sql_util::{
    apply_select_limit_guard, bind_template_params, inspect_sql, json_to_value, quote_ident,
    rows_to_json, safety_class_str, validate_db_name, value_to_json,
};
use crate::state_db::HubStateDb;
use crate::types::{
    BootstrapDto, CapabilitiesDto, CellFetchRequest, CellValueDto, CloneDatabaseRequest,
    ConfirmRequest, ConnectRequest, CreateDatabaseRequest, CreateUserRequest, DdlApplyDto,
    DdlApplyRequest, DdlPreviewRequest, DeleteRowsRequest, DiscoverRequest, ExplainResultDto,
    GeneratePasswordRequest, GridColumnDto, HistoryItemDto, InsertRowRequest, LoginRequest,
    LoginResponse, MaintenanceRequest, OpenFileRequest, OverviewDto, PatchRowRequest, ProbeRequest,
    SafetyMode, SafetyModeRequest, SaveProfileRequest, SaveSnippetRequest, SavedProfileDto,
    SqlClassifyRequest, SqlExecuteRequest, SqlExecuteResultDto, TableDescribeDto, TableRowsDto,
    UpdateGrantsRequest, UpdatePasswordRequest,
};
use crate::ws::compute_ws_accept;

/// Local daemon RPC target used exclusively in `WebMode::Embedded`.
#[derive(Debug, Clone)]
pub struct EmbeddedRpcTarget {
    pub rpc_socket: Option<PathBuf>,
    pub rpc_tcp: Option<SocketAddr>,
    pub rpc_tls_sha256: Option<String>,
}

/// Shared application state accessed by every worker thread.
pub struct AppState {
    pub is_embedded: bool,
    pub auth_enabled: bool,
    pub tls: bool,
    pub embedded_target: Option<EmbeddedRpcTarget>,
    pub host_allowlist: HostAllowlist,
    pub sessions: SessionStore,
    pub state_db: Option<HubStateDb>,
}

/// Result of dispatching an incoming HTTP request.
pub enum ApiAction {
    Response(HttpResponse),
    UpgradeWs {
        accept_key: String,
        backend: Arc<dyn Backend>,
    },
}

/// Top-level HTTP/WS request dispatcher enforcing Host, Origin, session cookies, and CSRF.
pub fn handle_http_request(state: &AppState, req: &HttpRequest) -> ApiAction {
    // 1. Validate Host header on EVERY request (blocks DNS rebinding).
    let validated_host = match state.host_allowlist.validate(req.header("host")) {
        Ok(h) => h,
        Err(e) => return ApiAction::Response(err_response(e)),
    };

    let is_ws = req.path.starts_with("/ws/");
    // 2. Enforce Origin header on all mutating HTTP requests and WebSocket upgrades.
    if req.is_mutating() || is_ws {
        if let Err(e) = validate_origin(req.header("origin"), &validated_host, state.tls) {
            return ApiAction::Response(err_response(e));
        }
    }

    // 3. Dispatch WebSocket upgrades under `/ws/v1/...`.
    if is_ws {
        return handle_ws_upgrade(state, req);
    }

    // 4. Dispatch REST API under `/api/v1/...`.
    if req.path.starts_with("/api/") {
        return ApiAction::Response(handle_api_request(state, req));
    }

    // 5. Serve compile-time embedded PWA static assets (`GET` / `HEAD`).
    if req.method != "GET" && req.method != "HEAD" {
        return ApiAction::Response(HttpResponse::json_err(
            405,
            "invalid_params",
            "method not allowed",
            None,
        ));
    }
    if let Some(asset) = resolve_static_asset(
        &req.path,
        req.header("accept-encoding"),
        req.header("if-none-match"),
    ) {
        let mut resp = HttpResponse {
            status: if asset.not_modified { 304 } else { 200 },
            content_type: if asset.not_modified {
                String::new()
            } else {
                asset.content_type.to_string()
            },
            headers: vec![
                ("Cache-Control".to_string(), asset.cache_control.to_string()),
                ("ETag".to_string(), asset.etag),
                ("Vary".to_string(), "Accept-Encoding".to_string()),
            ],
            body: asset.body,
            chunked: false,
        };
        if let Some(enc) = asset.content_encoding {
            resp.headers
                .push(("Content-Encoding".to_string(), enc.to_string()));
        }
        if asset.sw_allowed {
            resp.headers
                .push(("Service-Worker-Allowed".to_string(), "/".to_string()));
        }
        return ApiAction::Response(resp);
    }

    ApiAction::Response(HttpResponse::json_err(
        404,
        "not_found",
        format!("resource '{}' not found", req.path),
        None,
    ))
}

fn handle_ws_upgrade(state: &AppState, req: &HttpRequest) -> ApiAction {
    if req.method != "GET" {
        return ApiAction::Response(HttpResponse::json_err(
            405,
            "invalid_params",
            "WebSocket requires GET",
            None,
        ));
    }
    let upgrade_ok = req
        .header("upgrade")
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let Some(ws_key) = req
        .header("sec-websocket-key")
        .filter(|k| !k.trim().is_empty())
    else {
        return ApiAction::Response(HttpResponse::json_err(
            426,
            "invalid_params",
            "missing Sec-WebSocket-Key header",
            None,
        ));
    };
    if !upgrade_ok {
        return ApiAction::Response(HttpResponse::json_err(
            426,
            "invalid_params",
            "Upgrade: websocket required",
            None,
        ));
    }

    let Some(sid) = parse_session_cookie(req.header("cookie")) else {
        return ApiAction::Response(err_response(WebError::Unauthorized(
            "missing dinky_sid session cookie".into(),
        )));
    };
    let Some(session) = state.sessions.get(&sid) else {
        return ApiAction::Response(err_response(WebError::Unauthorized(
            "expired or unknown session".into(),
        )));
    };

    let segs = path_segments(&req.path);
    // Expected: /ws/v1/c/{conn_id}/telemetry
    if segs.len() != 5
        || segs[0] != "ws"
        || segs[1] != "v1"
        || segs[2] != "c"
        || segs[4] != "telemetry"
    {
        return ApiAction::Response(err_response(WebError::NotFound(
            "unknown websocket route".into(),
        )));
    }
    let conn_id = &segs[3];
    let backend = match get_session_backend(&session, conn_id) {
        Ok(b) => b,
        Err(e) => return ApiAction::Response(err_response(e)),
    };

    ApiAction::UpgradeWs {
        accept_key: compute_ws_accept(ws_key),
        backend,
    }
}

fn handle_api_request(state: &AppState, req: &HttpRequest) -> HttpResponse {
    let segs = path_segments(&req.path);
    if segs.len() < 3 || segs[0] != "api" || segs[1] != "v1" {
        return err_response(WebError::NotFound("unknown API route".into()));
    }
    let method = req.method.as_str();

    // ------------------------------------------------------------------
    // 1. Bootstrap & Authentication
    // ------------------------------------------------------------------
    if segs.len() == 3 && segs[2] == "bootstrap" && method == "GET" {
        return handle_bootstrap(state, req);
    }

    if segs.len() == 4 && segs[2] == "auth" && segs[3] == "login" && method == "POST" {
        return handle_login(state, req);
    }

    // All remaining `/api/v1/*` routes require a valid session cookie.
    let Some(sid) = parse_session_cookie(req.header("cookie")) else {
        return err_response(WebError::Unauthorized(
            "session required; call GET /api/v1/bootstrap first".into(),
        ));
    };
    let Some(session) = state.sessions.get(&sid) else {
        return err_response(WebError::Unauthorized("invalid or expired session".into()));
    };

    // Every mutating route requires constant-time verified `X-Dinky-CSRF`.
    if req.is_mutating() {
        let csrf_res = session
            .read()
            .unwrap()
            .verify_csrf(req.header("x-dinky-csrf"));
        if let Err(e) = csrf_res {
            return err_response(e);
        }
    }

    if segs.len() == 4 && segs[2] == "auth" && segs[3] == "logout" && method == "POST" {
        state.sessions.remove(&sid);
        return HttpResponse::json_ok(200, json!({ "authenticated": false }))
            .with_header("Set-Cookie", format_clear_session_cookie(state.tls));
    }

    // Require authenticated session for everything beyond bootstrap/login/logout.
    if !session.read().unwrap().authenticated {
        return err_response(WebError::Unauthorized("authentication required".into()));
    }

    match dispatch_authenticated(state, &session, method, &segs[2..], req) {
        Ok(resp) => resp,
        Err(e) => err_response(e),
    }
}

fn handle_bootstrap(state: &AppState, req: &HttpRequest) -> HttpResponse {
    let existing = parse_session_cookie(req.header("cookie")).and_then(|s| state.sessions.get(&s));
    let (session, minted_cookie) = match existing {
        Some(sess) => (sess, None),
        None => {
            let auto_auth = !state.is_embedded || !state.auth_enabled;
            let sess = state.sessions.create(auto_auth, SafetyMode::Safe);
            if state.is_embedded && !state.auth_enabled {
                if let Ok(backend) = connect_embedded_backend(state, None, None) {
                    let auth = backend.summary().auth;
                    let mut g = sess.write().unwrap();
                    g.auth_info = Some(auth);
                    g.active_connection_id = Some("local".to_string());
                    g.connections.insert("local".to_string(), backend);
                }
            }
            let sid = sess.read().unwrap().sid.clone();
            (sess, Some(format_session_cookie(&sid, state.tls)))
        }
    };

    let g = session.read().unwrap();
    let active_backend = g
        .active_connection_id
        .as_deref()
        .and_then(|id| g.connections.get(id));
    let dto = BootstrapDto {
        mode: if state.is_embedded {
            "embedded".to_string()
        } else {
            "hub".to_string()
        },
        version: env!("CARGO_PKG_VERSION").to_string(),
        authenticated: g.authenticated,
        auth_enabled: state.auth_enabled,
        csrf_token: g.csrf_token.clone(),
        active_connection_id: g.active_connection_id.clone(),
        safety_mode: g.safety_mode,
        auth: g.auth_info.clone(),
        capabilities: CapabilitiesDto {
            multi_server: !state.is_embedded,
            local_files: !state.is_embedded,
            lan_discover: !state.is_embedded,
            users: active_backend.is_some_and(|b| b.supports_users()),
            processlist: active_backend.is_some_and(|b| b.supports_processlist()),
        },
    };
    let mut resp = HttpResponse::json_ok(200, dto);
    if let Some(cookie) = minted_cookie {
        resp = resp.with_header("Set-Cookie", cookie);
    }
    resp
}

fn handle_login(state: &AppState, req: &HttpRequest) -> HttpResponse {
    if !state.is_embedded {
        return err_response(WebError::Forbidden(
            "/auth/login is only used in embedded daemon mode; use /connections/connect in hub mode"
                .into(),
        ));
    }
    // Verify CSRF when a pre-login session cookie exists (minted by GET /bootstrap).
    // Defer removing the pre-login session until authentication succeeds so retries keep CSRF enforcement.
    let old_sid_to_remove = parse_session_cookie(req.header("cookie"));
    if let Some(ref old_sid) = old_sid_to_remove {
        if let Some(old_sess) = state.sessions.get(old_sid) {
            if let Err(e) = old_sess
                .read()
                .unwrap()
                .verify_csrf(req.header("x-dinky-csrf"))
            {
                return err_response(e);
            }
        }
    }

    let body: LoginRequest = match parse_json_body(req) {
        Ok(b) => b,
        Err(e) => return err_response(e),
    };

    let backend = match connect_embedded_backend(
        state,
        Some(body.username.as_str()),
        Some(body.password.as_str()),
    ) {
        Ok(b) => b,
        Err(e) => return err_response(e),
    };
    if let Some(old_sid) = old_sid_to_remove {
        state.sessions.remove(&old_sid);
    }
    let auth = backend.summary().auth;

    // Mint a fresh session ID + CSRF token on login to prevent session fixation.
    let sess = state.sessions.create(true, SafetyMode::Safe);
    let (sid, csrf_token) = {
        let mut g = sess.write().unwrap();
        g.auth_info = Some(auth.clone());
        g.active_connection_id = Some("local".to_string());
        g.connections.insert("local".to_string(), backend);
        (g.sid.clone(), g.csrf_token.clone())
    };

    HttpResponse::json_ok(
        200,
        LoginResponse {
            authenticated: true,
            csrf_token,
            auth,
            connection_id: "local".to_string(),
        },
    )
    .with_header("Set-Cookie", format_session_cookie(&sid, state.tls))
}

fn connect_embedded_backend(
    state: &AppState,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<Arc<dyn Backend>, WebError> {
    let target = state
        .embedded_target
        .as_ref()
        .ok_or_else(|| WebError::Internal("embedded RPC target is not configured".into()))?;
    let transport = if let Some(ref sock) = target.rpc_socket {
        RemoteTransport::Unix(sock.clone())
    } else if let Some(addr) = target.rpc_tcp {
        RemoteTransport::Tcp {
            host: addr.ip().to_string(),
            port: addr.port(),
            tls: target.rpc_tls_sha256.is_some(),
            pinned_sha256: target.rpc_tls_sha256.clone(),
            trust_on_first_use: false,
        }
    } else {
        return Err(WebError::Internal(
            "no local DNKY RPC endpoint available".into(),
        ));
    };

    let backend = RemoteBackend::connect(RemoteConnectSpec {
        id: "local".to_string(),
        name: "Local DinkyDB".to_string(),
        kind: "embedded".to_string(),
        transport,
        username: username.map(str::to_string),
        password: password.map(str::to_string),
        initial_db: None,
    })?;
    Ok(Arc::new(backend))
}

fn dispatch_authenticated(
    state: &AppState,
    session: &Arc<RwLock<SessionState>>,
    method: &str,
    path: &[String],
    req: &HttpRequest,
) -> Result<HttpResponse, WebError> {
    match (method, path) {
        // --------------------------------------------------------------
        // Session safety mode
        // --------------------------------------------------------------
        ("PUT", [a, b]) if a == "session" && b == "safety-mode" => {
            let body: SafetyModeRequest = parse_json_body(req)?;
            session.write().unwrap().safety_mode = body.safety_mode;
            Ok(HttpResponse::json_ok(
                200,
                json!({ "safety_mode": body.safety_mode }),
            ))
        }

        // --------------------------------------------------------------
        // Connections, Profiles, LAN Discovery & Local `.dinky` Files
        // --------------------------------------------------------------
        ("GET", [a]) if a == "connections" => {
            let connections: Vec<_> = session
                .read()
                .unwrap()
                .connections
                .values()
                .map(|b| b.summary())
                .collect();
            let profiles = if state.is_embedded {
                Vec::new()
            } else {
                state
                    .state_db
                    .as_ref()
                    .and_then(|db| db.list_profiles().ok())
                    .unwrap_or_default()
            };
            Ok(HttpResponse::json_ok(
                200,
                json!({ "connections": connections, "profiles": profiles }),
            ))
        }

        ("POST", [a, b]) if a == "connections" && b == "probe" => {
            require_hub_mode(state)?;
            let body: ProbeRequest = parse_json_body(req)?;
            let res = probe_remote(&body.host, body.port, body.tls, body.timeout_ms);
            Ok(HttpResponse::json_ok(200, res))
        }

        ("POST", [a, b]) if a == "connections" && b == "discover" => {
            require_hub_mode(state)?;
            let body: DiscoverRequest = if req.body.is_empty() {
                DiscoverRequest::default()
            } else {
                parse_json_body(req)?
            };
            let res = discover_lan_servers(body.port, body.mdns_window_ms, body.sweep_timeout_ms);
            Ok(HttpResponse::json_ok(200, res))
        }

        ("POST", [a, b]) if a == "connections" && b == "connect" => {
            require_hub_mode(state)?;
            let body: ConnectRequest = parse_json_body(req)?;
            let mut pinned = body.pinned_sha256.clone();
            if pinned.is_none() {
                if let (Some(pid), Some(db)) = (body.profile_id.as_deref(), state.state_db.as_ref())
                {
                    if let Ok(Some(prof)) = db.get_profile(pid) {
                        pinned = prof.pinned_sha256;
                    }
                }
            }
            let conn_id = format!("c_{}", random_token_b64url(9));
            let name = body
                .name
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("{}:{}", body.host, body.port));

            let backend = RemoteBackend::connect(RemoteConnectSpec {
                id: conn_id.clone(),
                name: name.clone(),
                kind: "remote".to_string(),
                transport: RemoteTransport::Tcp {
                    host: body.host.clone(),
                    port: body.port,
                    tls: body.tls,
                    pinned_sha256: pinned.clone(),
                    trust_on_first_use: body.trust_on_first_use,
                },
                username: body.username.clone(),
                password: body.password.clone(),
                initial_db: body.database.clone(),
            })?;
            let backend_arc: Arc<dyn Backend> = Arc::new(backend);
            let summary = backend_arc.summary();
            let server_status = backend_arc.server_status()?;
            let databases = backend_arc.list_databases()?;

            if body.save_profile {
                if let Some(ref db) = state.state_db {
                    let _ = db.save_profile(SavedProfileDto {
                        id: body.profile_id.unwrap_or_default(),
                        name,
                        kind: "remote".to_string(),
                        host: Some(body.host),
                        port: Some(body.port),
                        path: None,
                        username: body.username,
                        database: body.database,
                        tls: body.tls,
                        pinned_sha256: summary.tls_cert_sha256.clone().or(pinned),
                        read_only: false,
                    });
                }
            }

            {
                let mut g = session.write().unwrap();
                g.active_connection_id = Some(conn_id.clone());
                g.connections.insert(conn_id, backend_arc);
            }

            Ok(HttpResponse::json_ok(
                200,
                json!({
                    "connection": summary,
                    "server_status": server_status,
                    "databases": databases,
                }),
            ))
        }

        ("POST", [a, b]) if a == "connections" && b == "open-file" => {
            require_hub_mode(state)?;
            let body: OpenFileRequest = parse_json_body(req)?;
            let path = PathBuf::from(body.path.trim());
            let conn_id = format!("f_{}", random_token_b64url(9));
            let backend = LocalFileBackend::open(
                conn_id.clone(),
                body.name.clone(),
                path.clone(),
                body.read_only,
            )?;
            let backend_arc: Arc<dyn Backend> = Arc::new(backend);
            let summary = backend_arc.summary();

            if body.save_profile {
                if let Some(ref db) = state.state_db {
                    let _ = db.save_profile(SavedProfileDto {
                        id: String::new(),
                        name: summary.name.clone(),
                        kind: "local_file".to_string(),
                        host: None,
                        port: None,
                        path: Some(path.display().to_string()),
                        username: None,
                        database: Some(LOCAL_FILE_DB_NAME.to_string()),
                        tls: false,
                        pinned_sha256: None,
                        read_only: body.read_only,
                    });
                }
            }

            {
                let mut g = session.write().unwrap();
                g.active_connection_id = Some(conn_id.clone());
                g.connections.insert(conn_id, backend_arc);
            }

            Ok(HttpResponse::json_ok(
                200,
                json!({
                    "connection": summary,
                    "databases": [LOCAL_FILE_DB_NAME],
                }),
            ))
        }

        ("DELETE", [a, conn_id]) if a == "connections" => {
            require_hub_mode(state)?;
            let mut g = session.write().unwrap();
            let removed = g.connections.remove(conn_id).is_some();
            if g.active_connection_id.as_deref() == Some(conn_id.as_str()) {
                g.active_connection_id = g.connections.keys().next().cloned();
            }
            if !removed {
                return Err(WebError::NotConnected(format!(
                    "connection '{conn_id}' not found"
                )));
            }
            Ok(HttpResponse::json_ok(200, json!({ "disconnected": true })))
        }

        ("POST", [a]) if a == "profiles" => {
            require_hub_mode(state)?;
            let db = require_state_db(state)?;
            let body: SaveProfileRequest = parse_json_body(req)?;
            if body.name.trim().is_empty() {
                return Err(WebError::InvalidParams(
                    "profile name cannot be empty".into(),
                ));
            }
            let saved = db
                .save_profile(SavedProfileDto {
                    id: body.id.unwrap_or_default(),
                    name: body.name,
                    kind: body.kind,
                    host: body.host,
                    port: body.port,
                    path: body.path,
                    username: body.username,
                    database: body.database,
                    tls: body.tls,
                    pinned_sha256: body.pinned_sha256,
                    read_only: body.read_only,
                })
                .map_err(WebError::Internal)?;
            Ok(HttpResponse::json_ok(200, json!({ "profile": saved })))
        }

        ("DELETE", [a, profile_id]) if a == "profiles" => {
            require_hub_mode(state)?;
            let db = require_state_db(state)?;
            let existed = db.delete_profile(profile_id).map_err(WebError::Internal)?;
            if !existed {
                return Err(WebError::NotFound(format!(
                    "profile '{profile_id}' not found"
                )));
            }
            Ok(HttpResponse::json_ok(200, json!({ "deleted": profile_id })))
        }

        // --------------------------------------------------------------
        // Snippets, History & Utilities
        // --------------------------------------------------------------
        ("GET", [a]) if a == "snippets" => {
            let snippets = state
                .state_db
                .as_ref()
                .and_then(|db| db.list_snippets().ok())
                .unwrap_or_default();
            Ok(HttpResponse::json_ok(200, json!({ "snippets": snippets })))
        }

        ("POST", [a]) if a == "snippets" => {
            let db = require_state_db(state)?;
            let body: SaveSnippetRequest = parse_json_body(req)?;
            if body.title.trim().is_empty() || body.sql.trim().is_empty() {
                return Err(WebError::InvalidParams(
                    "snippet title and sql are required".into(),
                ));
            }
            let snippet = db
                .save_snippet(body.id, body.title, body.sql, body.database)
                .map_err(WebError::Internal)?;
            Ok(HttpResponse::json_ok(200, json!({ "snippet": snippet })))
        }

        ("DELETE", [a, id]) if a == "snippets" => {
            let db = require_state_db(state)?;
            let existed = db.delete_snippet(id).map_err(WebError::Internal)?;
            if !existed {
                return Err(WebError::NotFound(format!("snippet '{id}' not found")));
            }
            Ok(HttpResponse::json_ok(200, json!({ "deleted": id })))
        }

        ("GET", [a]) if a == "history" => {
            let limit = req
                .query_param("limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(100);
            let q = req.query_param("q");
            let items = state
                .state_db
                .as_ref()
                .and_then(|db| db.list_history(limit, q).ok())
                .unwrap_or_default();
            Ok(HttpResponse::json_ok(200, json!({ "items": items })))
        }

        ("DELETE", [a]) if a == "history" => {
            if let Some(ref db) = state.state_db {
                db.clear_history().map_err(WebError::Internal)?;
            }
            Ok(HttpResponse::json_ok(200, json!({ "cleared": true })))
        }

        ("POST", [a, b]) if a == "utils" && b == "generate-password" => {
            let body: GeneratePasswordRequest = if req.body.is_empty() {
                GeneratePasswordRequest::default()
            } else {
                parse_json_body(req)?
            };
            let len = body.length.unwrap_or(20).clamp(12, 64);
            let pw = generate_strong_password(len);
            Ok(HttpResponse::json_ok(200, json!({ "password": pw })))
        }

        // --------------------------------------------------------------
        // Connection-scoped routes: `/api/v1/c/{conn_id}/...`
        // --------------------------------------------------------------
        (_, [c, conn_id, rest @ ..]) if c == "c" => {
            dispatch_connection_route(state, session, method, conn_id, rest, req)
        }

        _ => Err(WebError::NotFound(format!(
            "unknown API route '{} {}'",
            method, req.path
        ))),
    }
}

fn dispatch_connection_route(
    state: &AppState,
    session: &Arc<RwLock<SessionState>>,
    method: &str,
    conn_id: &str,
    rest: &[String],
    req: &HttpRequest,
) -> Result<HttpResponse, WebError> {
    // Handle query cancellation before grabbing any backend mutex (unblocks active query socket!).
    if method == "POST" && rest.len() == 3 && rest[0] == "sql" && rest[1] == "cancel" {
        let query_id = &rest[2];
        let slot = session.read().unwrap().cancels.get(query_id).cloned();
        let cancelled = slot.is_some_and(|s| s.cancel());
        return Ok(HttpResponse::json_ok(
            200,
            json!({ "cancelled": cancelled }),
        ));
    }

    let backend = get_session_backend(session, conn_id)?;
    let safety_mode = session.read().unwrap().safety_mode;

    match (method, rest) {
        // --------------------------------------------------------------
        // 3. Databases
        // --------------------------------------------------------------
        ("GET", [a]) if a == "databases" => {
            let databases = backend.list_databases()?;
            let active_db = backend.summary().active_db;
            Ok(HttpResponse::json_ok(
                200,
                json!({ "databases": databases, "active_db": active_db }),
            ))
        }

        ("POST", [a]) if a == "databases" => {
            enforce_write_allowed(safety_mode, backend.is_read_only(), false, false)?;
            let body: CreateDatabaseRequest = parse_json_body(req)?;
            let valid = validate_db_name(&body.name).map_err(WebError::InvalidParams)?;
            backend.create_database(valid, body.if_not_exists)?;
            let databases = backend.list_databases()?;
            Ok(HttpResponse::json_ok(
                201,
                json!({ "name": valid, "databases": databases }),
            ))
        }

        ("POST", [a, db, b]) if a == "databases" && b == "clone" => {
            enforce_write_allowed(safety_mode, backend.is_read_only(), false, false)?;
            let body: CloneDatabaseRequest = parse_json_body(req)?;
            let target = validate_db_name(&body.target).map_err(WebError::InvalidParams)?;
            backend.clone_database(db, target)?;
            let databases = backend.list_databases()?;
            Ok(HttpResponse::json_ok(
                200,
                json!({ "source": db, "target": target, "databases": databases }),
            ))
        }

        ("DELETE", [a, db]) if a == "databases" => {
            let body: ConfirmRequest = if req.body.is_empty() {
                ConfirmRequest::default()
            } else {
                parse_json_body(req)?
            };
            if !body.confirmed {
                return Err(WebError::ConfirmRequired(
                    "dropping a database requires confirmed: true".into(),
                ));
            }
            enforce_write_allowed(safety_mode, backend.is_read_only(), true, body.confirmed)?;
            backend.drop_database(db)?;
            let databases = backend.list_databases()?;
            Ok(HttpResponse::json_ok(
                200,
                json!({ "dropped": db, "databases": databases }),
            ))
        }

        ("POST", [a, db, b]) if a == "databases" && b == "maintenance" => {
            enforce_write_allowed(safety_mode, backend.is_read_only(), false, false)?;
            let body: MaintenanceRequest = parse_json_body(req)?;
            let started = Instant::now();
            let detail = backend.maintenance(db, &body.action, body.table.as_deref())?;
            Ok(HttpResponse::json_ok(
                200,
                json!({
                    "ok": true,
                    "detail": detail,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                }),
            ))
        }

        // --------------------------------------------------------------
        // 8. Argon2id Users & Grants Matrix
        // --------------------------------------------------------------
        ("GET", [a]) if a == "users" => {
            let users = backend.list_users()?;
            Ok(HttpResponse::json_ok(200, json!({ "users": users })))
        }

        ("POST", [a]) if a == "users" => {
            enforce_write_allowed(safety_mode, backend.is_read_only(), false, false)?;
            let body: CreateUserRequest = parse_json_body(req)?;
            let role = UserRole::parse_str(&body.role).ok_or_else(|| {
                WebError::InvalidParams(format!(
                    "invalid role '{}' (expected admin|readwrite|readonly)",
                    body.role
                ))
            })?;
            let user =
                backend.create_user(&body.username, &body.password, role, &body.databases)?;
            Ok(HttpResponse::json_ok(201, json!({ "user": user })))
        }

        ("PUT", [a, username, b]) if a == "users" && b == "grants" => {
            enforce_write_allowed(safety_mode, backend.is_read_only(), false, false)?;
            let body: UpdateGrantsRequest = parse_json_body(req)?;
            let role = match body.role.as_deref() {
                Some(r) => Some(
                    UserRole::parse_str(r)
                        .ok_or_else(|| WebError::InvalidParams(format!("invalid role '{r}'")))?,
                ),
                None => None,
            };
            let user = backend.update_user_grants(username, role, &body.databases)?;
            Ok(HttpResponse::json_ok(200, json!({ "user": user })))
        }

        ("PUT", [a, username, b]) if a == "users" && b == "password" => {
            enforce_write_allowed(safety_mode, backend.is_read_only(), false, false)?;
            let body: UpdatePasswordRequest = parse_json_body(req)?;
            backend.set_user_password(username, &body.new_password)?;
            Ok(HttpResponse::json_ok(200, json!({ "updated": username })))
        }

        ("DELETE", [a, username]) if a == "users" => {
            let body: ConfirmRequest = if req.body.is_empty() {
                ConfirmRequest::default()
            } else {
                parse_json_body(req)?
            };
            if !body.confirmed {
                return Err(WebError::ConfirmRequired(
                    "dropping a user requires confirmed: true".into(),
                ));
            }
            enforce_write_allowed(safety_mode, backend.is_read_only(), true, body.confirmed)?;
            backend.drop_user(username)?;
            Ok(HttpResponse::json_ok(200, json!({ "dropped": username })))
        }

        // --------------------------------------------------------------
        // 9. Overview, Live PROCESSLIST & KILL
        // --------------------------------------------------------------
        ("GET", [a]) if a == "overview" => {
            let server_status = backend.server_status()?;
            let databases = backend.list_databases()?;
            let active_db = backend
                .summary()
                .active_db
                .or_else(|| databases.first().map(|d| d.name.clone()));
            let db_stats = match active_db.as_deref() {
                Some(db) => backend.db_stats(db).ok().flatten(),
                None => None,
            };
            let sessions = if backend.supports_processlist() {
                backend.list_sessions().unwrap_or_default()
            } else {
                Vec::new()
            };
            Ok(HttpResponse::json_ok(
                200,
                OverviewDto {
                    server_status,
                    active_db,
                    db_stats,
                    databases,
                    sessions,
                },
            ))
        }

        ("GET", [a]) if a == "sessions" => {
            let sessions = backend.list_sessions()?;
            Ok(HttpResponse::json_ok(200, json!({ "sessions": sessions })))
        }

        ("POST", [a, sid_str, b]) if a == "sessions" && b == "kill" => {
            let body: ConfirmRequest = if req.body.is_empty() {
                ConfirmRequest::default()
            } else {
                parse_json_body(req)?
            };
            enforce_write_allowed(safety_mode, backend.is_read_only(), true, body.confirmed)?;
            let target_id: u32 = sid_str
                .parse()
                .map_err(|_| WebError::InvalidParams(format!("invalid session_id '{sid_str}'")))?;
            let killed = backend.kill_session(target_id)?;
            Ok(HttpResponse::json_ok(200, json!({ "killed": killed })))
        }

        // --------------------------------------------------------------
        // Database-scoped routes: `/api/v1/c/{conn_id}/db/{db}/...`
        // --------------------------------------------------------------
        (_, [d, db, sub @ ..]) if d == "db" => {
            backend.set_active_db(db);
            dispatch_db_route(state, session, backend, safety_mode, method, db, sub, req)
        }

        _ => Err(WebError::NotFound(format!(
            "unknown connection route '{} {}'",
            method, req.path
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_db_route(
    state: &AppState,
    session: &Arc<RwLock<SessionState>>,
    backend: Arc<dyn Backend>,
    safety_mode: SafetyMode,
    method: &str,
    db: &str,
    sub: &[String],
    req: &HttpRequest,
) -> Result<HttpResponse, WebError> {
    match (method, sub) {
        // --------------------------------------------------------------
        // 4. Schema Tree, Describe & Visual DDL Designer
        // --------------------------------------------------------------
        ("GET", [a]) if a == "schema" => {
            let tree = backend.schema_tree(db)?;
            Ok(HttpResponse::json_ok(200, tree))
        }

        ("GET", [a, table, b]) if a == "tables" && b == "describe" => {
            let desc = backend.describe_table(db, table)?;
            Ok(HttpResponse::json_ok(200, desc))
        }

        ("POST", [a, b]) if a == "ddl" && b == "preview" => {
            let body: DdlPreviewRequest = parse_json_body(req)?;
            let preview = build_ddl_preview(&body.op, &body.table, &body.spec)
                .map_err(WebError::InvalidParams)?;
            Ok(HttpResponse::json_ok(200, preview))
        }

        ("POST", [a, b]) if a == "ddl" && b == "apply" => {
            let body: DdlApplyRequest = parse_json_body(req)?;
            let preview = build_ddl_preview(&body.op, &body.table, &body.spec)
                .map_err(WebError::InvalidParams)?;
            let is_destructive = preview.safety_class == "destructive";
            enforce_write_allowed(
                safety_mode,
                backend.is_read_only(),
                is_destructive,
                body.confirmed,
            )?;

            let started = Instant::now();
            for stmt in &preview.sql {
                backend.execute_sql(db, stmt, &[], None)?;
            }
            let describe = if body.op.eq_ignore_ascii_case("drop_table") {
                None
            } else {
                backend.describe_table(db, &body.table).ok()
            };
            Ok(HttpResponse::json_ok(
                200,
                DdlApplyDto {
                    applied_sql: preview.sql,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    describe,
                },
            ))
        }

        // --------------------------------------------------------------
        // 5. Paginated Data Grid, Inline Edit, Row CRUD & Full Cell Fetch
        // --------------------------------------------------------------
        ("GET", [a, table, b]) if a == "tables" && b == "rows" => {
            let dto = handle_grid_rows(backend.as_ref(), db, table, req)?;
            Ok(HttpResponse::json_ok(200, dto))
        }

        ("POST", [a, table, b]) if a == "tables" && b == "cell" => {
            let body: CellFetchRequest = parse_json_body(req)?;
            let dto = handle_grid_cell(backend.as_ref(), db, table, body)?;
            Ok(HttpResponse::json_ok(200, dto))
        }

        ("POST", [a, table, b]) if a == "tables" && b == "rows" => {
            enforce_write_allowed(safety_mode, backend.is_read_only(), false, false)?;
            let body: InsertRowRequest = parse_json_body(req)?;
            let (affected_rows, last_auto_id, elapsed_ms) =
                handle_grid_insert(backend.as_ref(), db, table, body)?;
            Ok(HttpResponse::json_ok(
                201,
                json!({
                    "affected_rows": affected_rows,
                    "last_auto_id": last_auto_id,
                    "elapsed_ms": elapsed_ms,
                }),
            ))
        }

        ("PATCH", [a, table, b]) if a == "tables" && b == "rows" => {
            let body: PatchRowRequest = parse_json_body(req)?;
            enforce_write_allowed(safety_mode, backend.is_read_only(), false, body.confirmed)?;
            let (affected_rows, elapsed_ms) = handle_grid_patch(backend.as_ref(), db, table, body)?;
            Ok(HttpResponse::json_ok(
                200,
                json!({ "affected_rows": affected_rows, "elapsed_ms": elapsed_ms }),
            ))
        }

        ("DELETE", [a, table, b]) if a == "tables" && b == "rows" => {
            let body: DeleteRowsRequest = parse_json_body(req)?;
            let is_destructive = body.pks.len() > 1;
            enforce_write_allowed(
                safety_mode,
                backend.is_read_only(),
                is_destructive,
                body.confirmed,
            )?;
            let (affected_rows, elapsed_ms) =
                handle_grid_delete(backend.as_ref(), db, table, body)?;
            Ok(HttpResponse::json_ok(
                200,
                json!({ "affected_rows": affected_rows, "elapsed_ms": elapsed_ms }),
            ))
        }

        // --------------------------------------------------------------
        // 6. SQL Classify, Execute & EXPLAIN
        // --------------------------------------------------------------
        ("POST", [a, b]) if a == "sql" && b == "classify" => {
            let body: SqlClassifyRequest = parse_json_body(req)?;
            Ok(HttpResponse::json_ok(200, inspect_sql(&body.sql)))
        }

        ("POST", [a, b]) if a == "sql" && b == "execute" => {
            let body: SqlExecuteRequest = parse_json_body(req)?;
            let dto = handle_sql_execute(state, session, backend, safety_mode, db, body)?;
            Ok(HttpResponse::json_ok(200, dto))
        }

        ("POST", [a, b]) if a == "sql" && b == "explain" => {
            let body: crate::types::SqlExplainRequest = parse_json_body(req)?;
            let (rewritten, params) =
                bind_template_params(&body.sql, &body.params).map_err(WebError::InvalidParams)?;
            let started = Instant::now();
            let lines = backend.explain_sql(db, &rewritten, &params)?;
            let plan_text = lines.join("\n");
            Ok(HttpResponse::json_ok(
                200,
                ExplainResultDto {
                    lines,
                    plan_text,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                },
            ))
        }

        // --------------------------------------------------------------
        // 7. Streaming CSV, JSON, NDJSON & SQL Export / Import
        // --------------------------------------------------------------
        ("GET", [a]) if a == "export" => {
            let format = req.query_param("format").unwrap_or("csv");
            let table = req.query_param("table");
            let sql = req.query_param("sql");
            if let Some(q) = sql {
                if classify_sql_report(q).class != SqlSafetyClass::ReadOnly {
                    return Err(WebError::SafetyBlocked(
                        "export sql must be a read-only query".into(),
                    ));
                }
            }
            let payload = export_data(backend.as_ref(), db, format, table, sql)?;
            Ok(HttpResponse {
                status: 200,
                content_type: payload.content_type.to_string(),
                headers: vec![
                    (
                        "Content-Disposition".to_string(),
                        format!("attachment; filename=\"{}\"", payload.filename),
                    ),
                    ("Cache-Control".to_string(), "no-store".to_string()),
                ],
                body: payload.body,
                chunked: true,
            })
        }

        ("POST", [a]) if a == "import" => {
            let format = req.query_param("format").unwrap_or("csv");
            let table = req.query_param("table");
            let has_header = req
                .query_param("has_header")
                .map(|v| !v.eq_ignore_ascii_case("false") && v != "0")
                .unwrap_or(true);
            let delimiter = req
                .query_param("delimiter")
                .and_then(|s| s.chars().next())
                .unwrap_or(',');
            let batch_size = req
                .query_param("batch_size")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(500);
            let confirmed = req
                .query_param("confirmed")
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
            let is_destructive = format.eq_ignore_ascii_case("sql");
            enforce_write_allowed(
                safety_mode,
                backend.is_read_only(),
                is_destructive,
                confirmed,
            )?;

            let result = import_data(
                backend.as_ref(),
                db,
                format,
                table,
                has_header,
                delimiter,
                batch_size,
                &req.body,
            )?;
            Ok(HttpResponse::json_ok(200, result))
        }

        _ => Err(WebError::NotFound(format!(
            "unknown database route '{} {}'",
            method, req.path
        ))),
    }
}

// ======================================================================
// Data Grid Helpers (strict schema-allowlisted identifiers + `?` params)
// ======================================================================

fn handle_grid_rows(
    backend: &dyn Backend,
    db: &str,
    table: &str,
    req: &HttpRequest,
) -> Result<TableRowsDto, WebError> {
    let started = Instant::now();
    let desc = backend.describe_table(db, table)?;
    let q_tbl = quote_ident(&desc.table).map_err(WebError::InvalidParams)?;

    let limit = req
        .query_param("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(50)
        .clamp(1, 1000);
    let offset = req
        .query_param("offset")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let max_cell_chars = req
        .query_param("max_cell_chars")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(256);

    // 1. Optional WHERE clause strictly allowlisted against `desc.columns`.
    let mut where_sql = String::new();
    let mut where_params: Vec<Value> = Vec::new();
    if let Some(fcol_raw) = req
        .query_param("filter_col")
        .filter(|s| !s.trim().is_empty())
    {
        let col = find_allowlisted_column(&desc, fcol_raw)?;
        let q_col = quote_ident(&col.name).map_err(WebError::InvalidParams)?;
        let fop = req
            .query_param("filter_op")
            .unwrap_or("contains")
            .trim()
            .to_ascii_lowercase();
        let fval = req.query_param("filter_val").unwrap_or("");
        match fop.as_str() {
            "is_null" => where_sql = format!(" WHERE {q_col} IS NULL"),
            "not_null" => where_sql = format!(" WHERE {q_col} IS NOT NULL"),
            "contains" => {
                where_sql = format!(" WHERE {q_col} LIKE ?");
                where_params.push(Value::Text(format!("%{fval}%")));
            }
            "eq" | "neq" | "gt" | "lt" | "gte" | "lte" => {
                let op_sql = match fop.as_str() {
                    "eq" => "=",
                    "neq" => "!=",
                    "gt" => ">",
                    "lt" => "<",
                    "gte" => ">=",
                    "lte" => "<=",
                    _ => unreachable!(),
                };
                let typed =
                    json_to_value(&JsonValue::String(fval.to_string()), Some(&col.data_type))
                        .unwrap_or_else(|_| Value::Text(fval.to_string()));
                where_sql = format!(" WHERE {q_col} {op_sql} ?");
                where_params.push(typed);
            }
            other => {
                return Err(WebError::InvalidParams(format!(
                    "unsupported filter_op '{other}'"
                )));
            }
        }
    }

    // 2. Optional ORDER BY strictly allowlisted against `desc.columns`.
    let order_sql =
        if let Some(scol_raw) = req.query_param("sort_col").filter(|s| !s.trim().is_empty()) {
            let col = find_allowlisted_column(&desc, scol_raw)?;
            let q_col = quote_ident(&col.name).map_err(WebError::InvalidParams)?;
            let dir = match req
                .query_param("sort_dir")
                .unwrap_or("ASC")
                .trim()
                .to_ascii_uppercase()
                .as_str()
            {
                "DESC" => "DESC",
                _ => "ASC",
            };
            format!(" ORDER BY {q_col} {dir}")
        } else {
            String::new()
        };

    // 3. Total matching row count.
    let count_sql = format!("SELECT COUNT(*) FROM {q_tbl}{where_sql}");
    let total_rows = match backend.execute_sql(db, &count_sql, &where_params, None)? {
        BackendSqlResult::Rows { rows, .. } => rows
            .first()
            .and_then(|r| r.first())
            .and_then(|v| match v {
                Value::Int(i) => u64::try_from(*i).ok(),
                _ => None,
            })
            .unwrap_or(0),
        _ => 0,
    };

    // 4. Paginated page query.
    let page_sql =
        format!("SELECT * FROM {q_tbl}{where_sql}{order_sql} LIMIT {limit} OFFSET {offset}");
    let raw_rows = match backend.execute_sql(db, &page_sql, &where_params, None)? {
        BackendSqlResult::Rows { rows, .. } => rows,
        _ => Vec::new(),
    };
    let (json_rows, truncated_cells) = rows_to_json(
        &raw_rows,
        if max_cell_chars == 0 {
            None
        } else {
            Some(max_cell_chars)
        },
    );

    let columns: Vec<GridColumnDto> = desc
        .columns
        .iter()
        .map(|c| GridColumnDto {
            name: c.name.clone(),
            data_type: c.data_type.clone(),
            primary_key: c.primary_key,
            nullable: c.nullable,
        })
        .collect();
    let primary_key_cols: Vec<String> = desc
        .columns
        .iter()
        .filter(|c| c.primary_key)
        .map(|c| c.name.clone())
        .collect();

    Ok(TableRowsDto {
        table: desc.table,
        columns,
        primary_key_cols,
        rows: json_rows,
        truncated_cells,
        total_rows,
        limit,
        offset,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

fn handle_grid_cell(
    backend: &dyn Backend,
    db: &str,
    table: &str,
    req: CellFetchRequest,
) -> Result<CellValueDto, WebError> {
    let desc = backend.describe_table(db, table)?;
    let target_col = find_allowlisted_column(&desc, &req.column)?;
    let (where_clause, params) = build_pk_where(&desc, &req.pk)?;
    let q_tbl = quote_ident(&desc.table).map_err(WebError::InvalidParams)?;
    let q_col = quote_ident(&target_col.name).map_err(WebError::InvalidParams)?;
    let sql = format!("SELECT {q_col} FROM {q_tbl} WHERE {where_clause} LIMIT 1");

    let val = match backend.execute_sql(db, &sql, &params, None)? {
        BackendSqlResult::Rows { rows, .. } => rows
            .into_iter()
            .next()
            .and_then(|mut r| r.pop())
            .ok_or_else(|| WebError::NotFound("row matching primary key not found".into()))?,
        _ => {
            return Err(WebError::NotFound(
                "row matching primary key not found".into(),
            ))
        }
    };

    let (jv, _) = value_to_json(&val, None);
    let length = match &val {
        Value::Text(s) => s.chars().count(),
        Value::Blob(b) => b.len(),
        Value::Null => 0,
        _ => jv.to_string().len(),
    };

    Ok(CellValueDto {
        value: jv,
        truncated: false,
        length,
        data_type: target_col.data_type.clone(),
    })
}

fn handle_grid_insert(
    backend: &dyn Backend,
    db: &str,
    table: &str,
    req: InsertRowRequest,
) -> Result<(u64, u64, u64), WebError> {
    let started = Instant::now();
    if req.values.is_empty() {
        return Err(WebError::InvalidParams(
            "insert requires at least one column value".into(),
        ));
    }
    let desc = backend.describe_table(db, table)?;
    let q_tbl = quote_ident(&desc.table).map_err(WebError::InvalidParams)?;
    let mut cols = Vec::with_capacity(req.values.len());
    let mut vals = Vec::with_capacity(req.values.len());
    for (k, v) in &req.values {
        let col = find_allowlisted_column(&desc, k)?;
        cols.push(quote_ident(&col.name).map_err(WebError::InvalidParams)?);
        vals.push(json_to_value(v, Some(&col.data_type)).map_err(WebError::InvalidParams)?);
    }
    let phs = vec!["?"; cols.len()].join(", ");
    let sql = format!("INSERT INTO {q_tbl} ({}) VALUES ({phs})", cols.join(", "));
    let (affected, last_id) = match backend.execute_sql(db, &sql, &vals, None)? {
        BackendSqlResult::Affected {
            affected_rows,
            last_auto_id,
            ..
        } => (affected_rows, last_auto_id),
        BackendSqlResult::Rows { rows, .. } => (rows.len() as u64, 0),
        BackendSqlResult::Explain { .. } => (0, 0),
    };
    Ok((affected, last_id, started.elapsed().as_millis() as u64))
}

fn handle_grid_patch(
    backend: &dyn Backend,
    db: &str,
    table: &str,
    req: PatchRowRequest,
) -> Result<(u64, u64), WebError> {
    let started = Instant::now();
    if req.updates.is_empty() {
        return Err(WebError::InvalidParams(
            "patch requires at least one column update".into(),
        ));
    }
    let desc = backend.describe_table(db, table)?;
    let q_tbl = quote_ident(&desc.table).map_err(WebError::InvalidParams)?;
    let mut set_parts = Vec::with_capacity(req.updates.len());
    let mut params = Vec::with_capacity(req.updates.len() + req.pk.len());
    for (k, v) in &req.updates {
        let col = find_allowlisted_column(&desc, k)?;
        let q_col = quote_ident(&col.name).map_err(WebError::InvalidParams)?;
        set_parts.push(format!("{q_col} = ?"));
        params.push(json_to_value(v, Some(&col.data_type)).map_err(WebError::InvalidParams)?);
    }
    let (where_clause, pk_params) = build_pk_where(&desc, &req.pk)?;
    params.extend(pk_params);

    let sql = format!(
        "UPDATE {q_tbl} SET {} WHERE {where_clause}",
        set_parts.join(", ")
    );
    let affected = match backend.execute_sql(db, &sql, &params, None)? {
        BackendSqlResult::Affected { affected_rows, .. } => affected_rows,
        _ => 0,
    };
    Ok((affected, started.elapsed().as_millis() as u64))
}

fn handle_grid_delete(
    backend: &dyn Backend,
    db: &str,
    table: &str,
    req: DeleteRowsRequest,
) -> Result<(u64, u64), WebError> {
    let started = Instant::now();
    if req.pks.is_empty() {
        return Err(WebError::InvalidParams(
            "delete requires at least one row primary key".into(),
        ));
    }
    let desc = backend.describe_table(db, table)?;
    let q_tbl = quote_ident(&desc.table).map_err(WebError::InvalidParams)?;
    let mut total_affected = 0u64;
    for pk in &req.pks {
        let (where_clause, params) = build_pk_where(&desc, pk)?;
        let sql = format!("DELETE FROM {q_tbl} WHERE {where_clause}");
        if let BackendSqlResult::Affected { affected_rows, .. } =
            backend.execute_sql(db, &sql, &params, None)?
        {
            total_affected = total_affected.saturating_add(affected_rows);
        }
    }
    Ok((total_affected, started.elapsed().as_millis() as u64))
}

fn find_allowlisted_column<'a>(
    desc: &'a TableDescribeDto,
    name: &str,
) -> Result<&'a crate::types::ColumnDescribeDto, WebError> {
    desc.columns
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(name.trim()))
        .ok_or_else(|| {
            WebError::InvalidParams(format!(
                "column '{}' is not in schema for table '{}'",
                name, desc.table
            ))
        })
}

fn build_pk_where(
    desc: &TableDescribeDto,
    pk: &BTreeMap<String, JsonValue>,
) -> Result<(String, Vec<Value>), WebError> {
    let pk_cols: Vec<_> = desc.columns.iter().filter(|c| c.primary_key).collect();
    if pk_cols.is_empty() {
        return Err(WebError::InvalidParams(format!(
            "table '{}' has no PRIMARY KEY; row-level update/delete/cell-fetch requires a primary key",
            desc.table
        )));
    }
    let mut clauses = Vec::with_capacity(pk_cols.len());
    let mut params = Vec::with_capacity(pk_cols.len());
    for col in pk_cols {
        let (_, raw_val) = pk
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&col.name))
            .ok_or_else(|| {
                WebError::InvalidParams(format!("missing primary key column '{}'", col.name))
            })?;
        let q_col = quote_ident(&col.name).map_err(WebError::InvalidParams)?;
        let val = json_to_value(raw_val, Some(&col.data_type)).map_err(WebError::InvalidParams)?;
        clauses.push(format!("{q_col} = ?"));
        params.push(val);
    }
    Ok((clauses.join(" AND "), params))
}

// ======================================================================
// SQL Execution with Guardrails, Cancellation & History
// ======================================================================

fn handle_sql_execute(
    state: &AppState,
    session: &Arc<RwLock<SessionState>>,
    backend: Arc<dyn Backend>,
    safety_mode: SafetyMode,
    db: &str,
    req: SqlExecuteRequest,
) -> Result<SqlExecuteResultDto, WebError> {
    let raw_sql = req.sql.trim();
    if raw_sql.is_empty() {
        return Err(WebError::InvalidParams("SQL cannot be empty".into()));
    }

    let report = classify_sql_report(raw_sql);
    let safety_str = safety_class_str(report.class).to_string();

    // Enforce 3-tier safety mode before executing.
    match report.class {
        SqlSafetyClass::ReadOnly => {}
        SqlSafetyClass::SafeWrite => {
            enforce_write_allowed(safety_mode, backend.is_read_only(), false, req.confirmed)?;
        }
        SqlSafetyClass::Destructive => {
            enforce_write_allowed(safety_mode, backend.is_read_only(), true, req.confirmed)?;
        }
    }

    let (bound_sql, params) =
        bind_template_params(raw_sql, &req.params).map_err(WebError::InvalidParams)?;
    let (effective_sql, limit_applied) = if req.apply_limit_guard {
        apply_select_limit_guard(&bound_sql, req.default_limit.unwrap_or(500))
    } else {
        (bound_sql, None)
    };

    let query_id = req
        .query_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("q_{}", random_token_b64url(9)));
    let cancel_slot = CancelSlot::new();
    session
        .write()
        .unwrap()
        .cancels
        .insert(query_id.clone(), cancel_slot.clone());

    let started = Instant::now();
    let exec_res = backend.execute_sql(db, &effective_sql, &params, Some(&cancel_slot));
    let elapsed_ms = started.elapsed().as_millis() as u64;
    session.write().unwrap().cancels.remove(&query_id);

    let conn_name = backend.summary().name;
    match exec_res {
        Ok(outcome) => {
            let max_cell = req.max_cell_chars.or(Some(256));
            let dto = match outcome {
                BackendSqlResult::Rows {
                    columns,
                    rows,
                    reconnected,
                } => {
                    let row_count = rows.len() as u64;
                    let (jrows, truncated_cells) = rows_to_json(&rows, max_cell);
                    record_history(
                        state, conn_name, db, raw_sql, elapsed_ms, row_count, true, None,
                    );
                    SqlExecuteResultDto {
                        query_id,
                        kind: "rows".to_string(),
                        columns,
                        rows: jrows,
                        truncated_cells,
                        affected_rows: 0,
                        last_auto_id: 0,
                        elapsed_ms,
                        safety_class: safety_str,
                        limit_applied,
                        reconnected,
                    }
                }
                BackendSqlResult::Affected {
                    affected_rows,
                    last_auto_id,
                    reconnected,
                } => {
                    record_history(
                        state,
                        conn_name,
                        db,
                        raw_sql,
                        elapsed_ms,
                        affected_rows,
                        true,
                        None,
                    );
                    SqlExecuteResultDto {
                        query_id,
                        kind: "affected".to_string(),
                        columns: Vec::new(),
                        rows: Vec::new(),
                        truncated_cells: Vec::new(),
                        affected_rows,
                        last_auto_id,
                        elapsed_ms,
                        safety_class: safety_str,
                        limit_applied,
                        reconnected,
                    }
                }
                BackendSqlResult::Explain { lines, reconnected } => {
                    let row_count = lines.len() as u64;
                    let rows = lines
                        .into_iter()
                        .map(|l| vec![JsonValue::String(l)])
                        .collect();
                    record_history(
                        state, conn_name, db, raw_sql, elapsed_ms, row_count, true, None,
                    );
                    SqlExecuteResultDto {
                        query_id,
                        kind: "explain".to_string(),
                        columns: vec!["Plan".to_string()],
                        rows,
                        truncated_cells: Vec::new(),
                        affected_rows: 0,
                        last_auto_id: 0,
                        elapsed_ms,
                        safety_class: safety_str,
                        limit_applied,
                        reconnected,
                    }
                }
            };
            Ok(dto)
        }
        Err(e) => {
            record_history(
                state,
                conn_name,
                db,
                raw_sql,
                elapsed_ms,
                0,
                false,
                Some(e.to_string()),
            );
            Err(e)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_history(
    state: &AppState,
    conn_name: String,
    db: &str,
    sql: &str,
    elapsed_ms: u64,
    rows_or_affected: u64,
    ok: bool,
    error: Option<String>,
) {
    if let Some(ref store) = state.state_db {
        let _ = store.append_history(HistoryItemDto {
            id: String::new(),
            conn_name,
            database: db.to_string(),
            sql: sql.to_string(),
            elapsed_ms,
            rows_or_affected,
            ok,
            error,
            ran_at: 0,
        });
    }
}

// ======================================================================
// Shared Guards & Helpers
// ======================================================================

fn enforce_write_allowed(
    safety_mode: SafetyMode,
    conn_read_only: bool,
    destructive: bool,
    confirmed: bool,
) -> Result<(), WebError> {
    if conn_read_only {
        return Err(WebError::SafetyBlocked(
            "connection is read-only; mutations are blocked".into(),
        ));
    }
    match safety_mode {
        SafetyMode::Readonly => Err(WebError::SafetyBlocked(
            "session is in Read-Only safety mode".into(),
        )),
        SafetyMode::Safe => {
            if destructive && !confirmed {
                Err(WebError::ConfirmRequired(
                    "destructive operation requires explicit confirmation (confirmed: true)".into(),
                ))
            } else {
                Ok(())
            }
        }
        SafetyMode::Unrestricted => Ok(()),
    }
}

fn require_hub_mode(state: &AppState) -> Result<(), WebError> {
    if state.is_embedded {
        Err(WebError::Forbidden(
            "this endpoint is disabled in embedded `dinky serve --web` mode".into(),
        ))
    } else {
        Ok(())
    }
}

fn require_state_db(state: &AppState) -> Result<&HubStateDb, WebError> {
    state
        .state_db
        .as_ref()
        .ok_or_else(|| WebError::Internal("hub state database is unavailable".into()))
}

fn get_session_backend(
    session: &Arc<RwLock<SessionState>>,
    conn_id: &str,
) -> Result<Arc<dyn Backend>, WebError> {
    let g = session.read().unwrap();
    g.connections
        .get(conn_id)
        .cloned()
        .ok_or_else(|| WebError::NotConnected(format!("connection '{conn_id}' is not connected")))
}

fn parse_json_body<T: DeserializeOwned>(req: &HttpRequest) -> Result<T, WebError> {
    serde_json::from_slice(&req.body)
        .map_err(|e| WebError::InvalidParams(format!("invalid JSON request body: {e}")))
}

fn path_segments(path: &str) -> Vec<String> {
    path.split('/')
        .filter(|s| !s.is_empty())
        .map(|s| percent_decode(s, false))
        .collect()
}

fn err_response(err: WebError) -> HttpResponse {
    let (status, code, details) = err.status_and_code();
    HttpResponse::json_err(status, code, err.to_string(), details)
}

fn generate_strong_password(len: usize) -> String {
    const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_+=";
    let mut rnd = vec![0u8; len];
    fill_entropy_bytes(&mut rnd);
    rnd.into_iter()
        .map(|b| CHARSET[usize::from(b) % CHARSET.len()] as char)
        .collect()
}
