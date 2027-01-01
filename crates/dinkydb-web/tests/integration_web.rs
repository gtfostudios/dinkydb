//! End-to-end integration test suite for `dinkydb-web` covering:
//! - Embedded daemon mode with Argon2id auth enabled AND open-trust mode
//! - Security guardrails: `dinky_sid` cookies, `X-Dinky-CSRF`, `Origin`, `Host` allowlist, CSP
//! - Hub-only route lockout (`403 forbidden`) in embedded mode
//! - Databases CRUD, clone, maintenance, schema tree, table describe, visual DDL preview/apply
//! - Paginated Data Grid (sort, typed filters, inline PATCH/POST/DELETE, full POST `/cell`)
//! - SQL classify, execute (`{{param}}`, safety modes, auto-LIMIT), explain
//! - CSV / JSON / NDJSON / SQL export & import round-trips
//! - Argon2id users, grants, passwords, password generator, and live `PROCESSLIST` sessions
//! - Real RFC 6455 WebSocket handshake (`subscribe` -> `telemetry`, `ping` -> `pong`)
//! - Hub mode (`WebMode::Hub`): remote server connect, local `.dinky` file open, `hub_state.dinky`
//!   persistence across restarts, and zero plaintext password storage on disk
//! - All 21 embedded static PWA assets (`200`, `ETag` + `304`, `gzip`/`br`, manifest, service worker)

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dinkydb::{Database, DinkyConfig, DurabilityMode, NamedProfile};
use dinkydb_server::{AuthStore, DinkySqlServer, SqlServerConfig, UserRole};
use dinkydb_web::ws::{compute_ws_accept, read_ws_frame, OP_CLOSE, OP_TEXT};
use dinkydb_web::{WebMode, WebServer, WebServerConfig, MAX_WEB_CONNECTIONS};
use serde_json::{json, Value as JsonValue};

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "dinkydb_web_it_{prefix}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug)]
struct TestHttpResp {
    status: u16,
    headers: BTreeMap<String, Vec<String>>,
    body: Vec<u8>,
}

impl TestHttpResp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .and_then(|v| v.first())
            .map(String::as_str)
    }

    fn set_cookies(&self) -> Vec<&str> {
        self.headers
            .get("set-cookie")
            .map(|v| v.iter().map(String::as_str).collect())
            .unwrap_or_default()
    }

    fn json(&self) -> JsonValue {
        serde_json::from_slice(&self.body).unwrap_or_else(|e| {
            panic!(
                "expected JSON body (status {}): {e}; raw={:?}",
                self.status,
                String::from_utf8_lossy(&self.body)
            )
        })
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

struct TestHttpClient {
    addr: SocketAddr,
    host_header: String,
    cookie: Option<String>,
    csrf_token: Option<String>,
}

impl TestHttpClient {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            host_header: format!("127.0.0.1:{}", addr.port()),
            cookie: None,
            csrf_token: None,
        }
    }

    fn send_raw(
        &mut self,
        method: &str,
        target: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
        update_cookie: bool,
    ) -> TestHttpResp {
        let mut stream = TcpStream::connect(self.addr).expect("connect web server");
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(15)))
            .unwrap();

        let has_host = extra_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("host"));
        let has_cookie = extra_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("cookie"));
        let has_csrf = extra_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("x-dinky-csrf"));
        let has_ct = extra_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"));

        let mut req = format!("{method} {target} HTTP/1.1\r\n");
        if !has_host {
            req.push_str(&format!("Host: {}\r\n", self.host_header));
        }
        if !has_cookie {
            if let Some(ref c) = self.cookie {
                req.push_str(&format!("Cookie: dinky_sid={c}\r\n"));
            }
        }
        let is_mut = !matches!(method, "GET" | "HEAD" | "OPTIONS");
        if is_mut && !has_csrf {
            if let Some(ref tok) = self.csrf_token {
                req.push_str(&format!("X-Dinky-CSRF: {tok}\r\n"));
            }
        }
        if !body.is_empty() && !has_ct {
            req.push_str("Content-Type: application/json\r\n");
        }
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        req.push_str("Connection: close\r\n\r\n");

        stream.write_all(req.as_bytes()).unwrap();
        if !body.is_empty() {
            stream.write_all(body).unwrap();
        }
        stream.flush().unwrap();

        let resp = read_http_response(stream, method == "HEAD");
        if update_cookie {
            for sc in resp.set_cookies() {
                if let Some(first) = sc.split(';').next() {
                    if let Some((k, v)) = first.trim().split_once('=') {
                        if k.trim() == "dinky_sid" {
                            if v.trim().is_empty() {
                                self.cookie = None;
                            } else {
                                self.cookie = Some(v.trim().to_string());
                            }
                        }
                    }
                }
            }
        }
        resp
    }

    fn get(&mut self, target: &str) -> TestHttpResp {
        self.send_raw("GET", target, &[], &[], true)
    }

    fn get_with_headers(&mut self, target: &str, headers: &[(&str, &str)]) -> TestHttpResp {
        self.send_raw("GET", target, headers, &[], true)
    }

    fn json_req(&mut self, method: &str, target: &str, payload: &JsonValue) -> TestHttpResp {
        let bytes = serde_json::to_vec(payload).unwrap();
        self.send_raw(method, target, &[], &bytes, true)
    }

    fn post_json(&mut self, target: &str, payload: &JsonValue) -> TestHttpResp {
        self.json_req("POST", target, payload)
    }

    fn put_json(&mut self, target: &str, payload: &JsonValue) -> TestHttpResp {
        self.json_req("PUT", target, payload)
    }

    fn patch_json(&mut self, target: &str, payload: &JsonValue) -> TestHttpResp {
        self.json_req("PATCH", target, payload)
    }

    fn delete_json(&mut self, target: &str, payload: &JsonValue) -> TestHttpResp {
        self.json_req("DELETE", target, payload)
    }

    fn bootstrap(&mut self) -> TestHttpResp {
        let resp = self.get("/api/v1/bootstrap");
        assert_eq!(resp.status, 200, "bootstrap failed: {}", resp.text());
        let j = resp.json();
        if let Some(tok) = j["data"]["csrf_token"].as_str() {
            self.csrf_token = Some(tok.to_string());
        }
        resp
    }
}

fn read_http_response(stream: TcpStream, is_head: bool) -> TestHttpResp {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).expect("read status");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("parse status u16");

    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).expect("read header line");
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers
                .entry(k.trim().to_ascii_lowercase())
                .or_default()
                .push(v.trim().to_string());
        }
    }

    let mut body = Vec::new();
    if !is_head && status != 304 && status != 204 {
        let is_chunked = headers
            .get("transfer-encoding")
            .and_then(|v| v.first())
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        if is_chunked {
            loop {
                let mut size_line = String::new();
                reader.read_line(&mut size_line).expect("read chunk size");
                let size_hex = size_line.trim().split(';').next().unwrap_or("");
                let sz = usize::from_str_radix(size_hex, 16).expect("parse chunk size");
                if sz == 0 {
                    let mut end_line = String::new();
                    let _ = reader.read_line(&mut end_line);
                    break;
                }
                let start = body.len();
                body.resize(start + sz, 0);
                reader.read_exact(&mut body[start..]).expect("read chunk");
                let mut crlf = [0u8; 2];
                reader.read_exact(&mut crlf).expect("read chunk crlf");
            }
        } else if let Some(cl) = headers
            .get("content-length")
            .and_then(|v| v.first())
            .and_then(|v| v.parse::<usize>().ok())
        {
            body.resize(cl, 0);
            if cl > 0 {
                reader.read_exact(&mut body).expect("read exact body");
            }
        } else {
            let _ = reader.read_to_end(&mut body);
        }
    }

    TestHttpResp {
        status,
        headers,
        body,
    }
}

fn write_masked_ws_frame<W: Write>(writer: &mut W, opcode: u8, payload: &[u8]) {
    let mask = [0x12u8, 0x34, 0x56, 0x78];
    let mut header = Vec::with_capacity(14);
    header.push(0x80 | (opcode & 0x0F));
    let len = payload.len();
    if len < 126 {
        header.push(0x80 | (len as u8));
    } else if len <= 0xFFFF {
        header.push(0x80 | 126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(0x80 | 127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }
    header.extend_from_slice(&mask);
    let mut masked = payload.to_vec();
    for (i, b) in masked.iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
    writer.write_all(&header).unwrap();
    writer.write_all(&masked).unwrap();
    writer.flush().unwrap();
}

fn start_test_sql_server(data_dir: &Path) -> DinkySqlServer {
    let mut cfg = SqlServerConfig::tcp(
        data_dir,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    );
    cfg.unix_socket = None;
    cfg.tcp_addr = None;
    cfg.rpc_unix_socket = None;
    cfg.rpc_tcp_addr = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    cfg.enable_legacy_sql_wire = false;
    cfg.total_buffer_pool_mib = 16;
    cfg.max_connections = 32;
    DinkySqlServer::start(cfg).expect("start test DinkySqlServer")
}

fn start_embedded_web(sql_srv: &DinkySqlServer, data_dir: &Path) -> WebServer {
    WebServer::start(WebServerConfig {
        listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        mode: WebMode::Embedded {
            rpc_socket: sql_srv.rpc_socket_path().map(Path::to_path_buf),
            rpc_tcp: sql_srv.rpc_tcp_addr(),
            rpc_tls_sha256: sql_srv.tls_cert_sha256().map(str::to_string),
            auth_enabled: sql_srv.auth_enabled(),
        },
        data_dir: data_dir.to_path_buf(),
        tls_server_config: None,
        tls_config: None,
        max_connections: MAX_WEB_CONNECTIONS,
    })
    .expect("start embedded WebServer")
}

fn assert_security_headers(resp: &TestHttpResp) {
    assert_eq!(resp.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(resp.header("x-frame-options"), Some("DENY"));
    assert_eq!(resp.header("referrer-policy"), Some("no-referrer"));
    let csp = resp
        .header("content-security-policy")
        .expect("CSP header present");
    assert!(csp.contains("default-src 'self'"), "unexpected CSP: {csp}");
    assert!(csp.contains("script-src 'self'"), "unexpected CSP: {csp}");
    assert!(
        csp.contains("frame-ancestors 'none'"),
        "unexpected CSP: {csp}"
    );
}

// ============================================================================
// 1. Embedded Mode with Argon2id Auth, Guardrails, Users/Grants & PROCESSLIST
// ============================================================================

#[test]
fn embedded_auth_security_guardrails_users_grants_and_sessions() {
    let dir = TempDir::new("emb_auth");
    // Seed an Argon2id admin account before starting DinkySqlServer.
    {
        let store = AuthStore::open(dir.path()).expect("open auth store");
        store
            .create_user(
                "rootadmin",
                "S3cur3-Admin-Pass!",
                UserRole::Admin,
                vec!["*".to_string()],
                false,
            )
            .expect("seed admin user");
    }

    let sql_srv = start_test_sql_server(dir.path());
    assert!(sql_srv.auth_enabled(), "auth_enabled must be true");
    let web_srv = start_embedded_web(&sql_srv, dir.path());
    let mut client = TestHttpClient::new(web_srv.local_addr());

    // 1. Bootstrap returns unauthenticated session with strict Set-Cookie & security headers.
    let boot = client.bootstrap();
    assert_security_headers(&boot);
    let sc = boot.set_cookies();
    assert!(
        sc.iter().any(|c| c.starts_with("dinky_sid=")
            && c.contains("HttpOnly")
            && c.contains("SameSite=Strict")
            && c.contains("Path=/")),
        "expected hardened dinky_sid Set-Cookie, got {sc:?}"
    );
    let bj = boot.json();
    assert_eq!(bj["ok"], true);
    assert_eq!(bj["data"]["mode"], "embedded");
    assert_eq!(bj["data"]["auth_enabled"], true);
    assert_eq!(bj["data"]["authenticated"], false);
    assert_eq!(bj["data"]["capabilities"]["multi_server"], false);
    assert_eq!(bj["data"]["capabilities"]["local_files"], false);
    assert_eq!(bj["data"]["capabilities"]["lan_discover"], false);
    let pre_login_sid = client.cookie.clone().expect("pre-login sid");
    let pre_login_csrf = client.csrf_token.clone().expect("pre-login csrf");

    // 2. Host allowlist blocks DNS rebinding.
    let bad_host = client.send_raw(
        "GET",
        "/api/v1/bootstrap",
        &[(
            "Host",
            &format!("evil.example:{}", web_srv.local_addr().port()),
        )],
        &[],
        false,
    );
    assert_eq!(bad_host.status, 403);
    assert_eq!(bad_host.json()["error"]["code"], "origin_denied");

    // 3. Origin check rejects cross-origin mutating requests.
    let bad_origin = client.send_raw(
        "POST",
        "/api/v1/auth/login",
        &[("Origin", "http://evil.example")],
        br#"{"username":"rootadmin","password":"S3cur3-Admin-Pass!"}"#,
        false,
    );
    assert_eq!(bad_origin.status, 403);
    assert_eq!(bad_origin.json()["error"]["code"], "origin_denied");

    // 4. CSRF check rejects missing or forged X-Dinky-CSRF token.
    let bad_csrf = client.send_raw(
        "POST",
        "/api/v1/auth/login",
        &[("X-Dinky-CSRF", "forged-token")],
        br#"{"username":"rootadmin","password":"S3cur3-Admin-Pass!"}"#,
        false,
    );
    assert_eq!(bad_csrf.status, 403);
    assert_eq!(bad_csrf.json()["error"]["code"], "csrf_invalid");

    // 5. Unauthenticated API call returns 401 unauthorized.
    let unauth = client.get("/api/v1/c/local/databases");
    assert_eq!(unauth.status, 401);
    assert_eq!(unauth.json()["error"]["code"], "unauthorized");

    // 6. Wrong password rejected while preserving pre-login session CSRF enforcement for retries.
    let bad_login = client.post_json(
        "/api/v1/auth/login",
        &json!({ "username": "rootadmin", "password": "wrong-password" }),
    );
    assert_eq!(bad_login.status, 401);
    let retry_bad_csrf = client.send_raw(
        "POST",
        "/api/v1/auth/login",
        &[("X-Dinky-CSRF", "forged-after-retry")],
        br#"{"username":"rootadmin","password":"S3cur3-Admin-Pass!"}"#,
        false,
    );
    assert_eq!(retry_bad_csrf.status, 403);
    assert_eq!(retry_bad_csrf.json()["error"]["code"], "csrf_invalid");

    // 7. Valid Argon2id login succeeds, rotates session cookie + CSRF token.
    let login = client.post_json(
        "/api/v1/auth/login",
        &json!({ "username": "rootadmin", "password": "S3cur3-Admin-Pass!" }),
    );
    assert_eq!(login.status, 200, "login failed: {}", login.text());
    assert_security_headers(&login);
    let lj = login.json();
    assert_eq!(lj["data"]["authenticated"], true);
    assert_eq!(lj["data"]["connection_id"], "local");
    assert_eq!(lj["data"]["auth"]["username"], "rootadmin");
    assert_eq!(lj["data"]["auth"]["role"], "admin");
    let new_csrf = lj["data"]["csrf_token"]
        .as_str()
        .expect("new csrf")
        .to_string();
    assert_ne!(new_csrf, pre_login_csrf);
    assert_ne!(client.cookie.as_deref(), Some(pre_login_sid.as_str()));
    client.csrf_token = Some(new_csrf);

    // 8. Authenticated mutating call without CSRF returns 403 csrf_invalid.
    let no_csrf = client.send_raw(
        "PUT",
        "/api/v1/session/safety-mode",
        &[("X-Dinky-CSRF", "")],
        br#"{"safety_mode":"readonly"}"#,
        false,
    );
    assert_eq!(no_csrf.status, 403);
    assert_eq!(no_csrf.json()["error"]["code"], "csrf_invalid");

    // 9. Hub-only routes return 403 forbidden in embedded mode.
    for (method, path, body) in [
        ("POST", "/api/v1/connections/discover", json!({})),
        (
            "POST",
            "/api/v1/connections/open-file",
            json!({ "path": "/tmp/nonexistent.dinky" }),
        ),
        (
            "POST",
            "/api/v1/profiles",
            json!({ "name": "x", "kind": "remote", "host": "127.0.0.1", "port": 3466 }),
        ),
    ] {
        let r = client.json_req(method, path, &body);
        assert_eq!(
            r.status,
            403,
            "expected 403 on {method} {path}, got {}: {}",
            r.status,
            r.text()
        );
        assert_eq!(r.json()["error"]["code"], "forbidden");
    }

    // 10. Password generator utility.
    let gen = client.post_json("/api/v1/utils/generate-password", &json!({ "length": 24 }));
    assert_eq!(gen.status, 200);
    let gen_pw = gen.json()["data"]["password"]
        .as_str()
        .expect("generated password")
        .to_string();
    assert_eq!(gen_pw.len(), 24);

    // 11. Argon2id Users & Grants Matrix CRUD.
    let users0 = client.get("/api/v1/c/local/users");
    assert_eq!(users0.status, 200, "list users: {}", users0.text());
    let u0_arr = users0.json()["data"]["users"].as_array().unwrap().clone();
    assert!(u0_arr.iter().any(|u| u["username"] == "rootadmin"));

    let create_u = client.post_json(
        "/api/v1/c/local/users",
        &json!({
            "username": "analyst",
            "password": gen_pw,
            "role": "readonly",
            "databases": ["analytics"]
        }),
    );
    assert_eq!(create_u.status, 201, "create user: {}", create_u.text());
    assert_eq!(create_u.json()["data"]["user"]["username"], "analyst");
    assert_eq!(create_u.json()["data"]["user"]["role"], "readonly");

    let grants = client.put_json(
        "/api/v1/c/local/users/analyst/grants",
        &json!({
            "role": "readwrite",
            "databases": ["analytics", "staging"]
        }),
    );
    assert_eq!(grants.status, 200, "update grants: {}", grants.text());
    assert_eq!(grants.json()["data"]["user"]["role"], "readwrite");

    let pw_upd = client.put_json(
        "/api/v1/c/local/users/analyst/password",
        &json!({ "new_password": "Rotated-User-Pass!99" }),
    );
    assert_eq!(pw_upd.status, 200, "update pw: {}", pw_upd.text());
    assert_eq!(pw_upd.json()["data"]["updated"], "analyst");

    // Dropping without confirmed: true must fail with confirm_required.
    let drop_unconf = client.delete_json("/api/v1/c/local/users/analyst", &json!({}));
    assert_eq!(drop_unconf.status, 409);
    assert_eq!(drop_unconf.json()["error"]["code"], "confirm_required");

    let drop_u = client.delete_json(
        "/api/v1/c/local/users/analyst",
        &json!({ "confirmed": true }),
    );
    assert_eq!(drop_u.status, 200, "drop user: {}", drop_u.text());
    assert_eq!(drop_u.json()["data"]["dropped"], "analyst");

    // 12. Overview & Live PROCESSLIST sessions.
    let sess = client.get("/api/v1/c/local/sessions");
    assert_eq!(sess.status, 200, "sessions: {}", sess.text());
    let sess_arr = sess.json()["data"]["sessions"].as_array().unwrap().clone();
    assert!(
        !sess_arr.is_empty(),
        "expected at least one active session in PROCESSLIST"
    );

    let ov = client.get("/api/v1/c/local/overview");
    assert_eq!(ov.status, 200, "overview: {}", ov.text());
    assert_eq!(ov.json()["data"]["server_status"]["auth_enabled"], true);

    // 13. Logout invalidates session cookie.
    let lo = client.post_json("/api/v1/auth/logout", &json!({}));
    assert_eq!(lo.status, 200);
    assert!(
        lo.set_cookies().iter().any(|c| c.contains("Max-Age=0")),
        "logout must clear cookie"
    );
    let after_lo = client.get("/api/v1/c/local/databases");
    assert_eq!(after_lo.status, 401);

    web_srv.shutdown();
    sql_srv.shutdown();
}

// ============================================================================
// 2. Embedded Open-Trust: DBs, DDL, Grid, Cell, SQL, Export/Import & WebSocket
// ============================================================================

#[test]
fn embedded_open_trust_full_workbench_and_websocket() {
    let dir = TempDir::new("emb_open");
    let sql_srv = start_test_sql_server(dir.path());
    assert!(!sql_srv.auth_enabled());
    let web_srv = start_embedded_web(&sql_srv, dir.path());
    let mut client = TestHttpClient::new(web_srv.local_addr());

    // 1. Open-trust bootstrap auto-authenticates and binds connection `local`.
    let boot = client.bootstrap();
    let bj = boot.json();
    assert_eq!(bj["data"]["authenticated"], true);
    assert_eq!(bj["data"]["auth_enabled"], false);
    assert_eq!(bj["data"]["active_connection_id"], "local");

    // 2. Databases CRUD, clone, maintenance, drop (and ensure embedded hub_state never leaks into DB list).
    let create_db = client.post_json(
        "/api/v1/c/local/databases",
        &json!({ "name": "studio", "if_not_exists": true }),
    );
    assert_eq!(create_db.status, 201, "create db: {}", create_db.text());
    let db_list = create_db.json()["data"]["databases"]
        .as_array()
        .unwrap()
        .clone();
    assert!(
        !db_list.iter().any(|d| d["name"] == "hub_state"),
        "embedded web state DB must not appear in user databases list: {db_list:?}"
    );

    let clone_db = client.post_json(
        "/api/v1/c/local/databases/studio/clone",
        &json!({ "target": "studio_clone" }),
    );
    assert_eq!(clone_db.status, 200, "clone db: {}", clone_db.text());

    for action in ["checkpoint", "vacuum", "analyze"] {
        let m = client.post_json(
            "/api/v1/c/local/databases/studio/maintenance",
            &json!({ "action": action }),
        );
        assert_eq!(m.status, 200, "maintenance {action} failed: {}", m.text());
        assert_eq!(m.json()["data"]["ok"], true);
    }

    let drop_clone = client.delete_json(
        "/api/v1/c/local/databases/studio_clone",
        &json!({ "confirmed": true }),
    );
    assert_eq!(drop_clone.status, 200, "drop clone: {}", drop_clone.text());

    // 3. Visual DDL preview + apply (create_table, alter_table, create_index, drop_index).
    let create_tbl_spec = json!({
        "op": "create_table",
        "table": "articles",
        "spec": {
            "if_not_exists": true,
            "columns": [
                { "name": "id", "data_type": "INT", "primary_key": true },
                { "name": "title", "data_type": "TEXT", "not_null": true },
                { "name": "body", "data_type": "TEXT", "nullable": true },
                { "name": "views", "data_type": "INT", "default_value": "0" }
            ]
        }
    });
    let prev = client.post_json("/api/v1/c/local/db/studio/ddl/preview", &create_tbl_spec);
    assert_eq!(prev.status, 200, "ddl preview: {}", prev.text());
    assert!(!prev.json()["data"]["sql"].as_array().unwrap().is_empty());

    let apply = client.post_json("/api/v1/c/local/db/studio/ddl/apply", &create_tbl_spec);
    assert_eq!(
        apply.status,
        200,
        "ddl apply create_table: {}",
        apply.text()
    );
    assert_eq!(apply.json()["data"]["describe"]["table"], "articles");

    // Alter table: add column `tag` (ALTER TABLE is classified destructive -> confirmed: true).
    let alter_spec = json!({
        "op": "alter_table",
        "table": "articles",
        "spec": {
            "actions": [
                {
                    "kind": "add_column",
                    "column": { "name": "tag", "data_type": "TEXT", "nullable": true }
                }
            ]
        },
        "confirmed": true
    });
    let alter_res = client.post_json("/api/v1/c/local/db/studio/ddl/apply", &alter_spec);
    assert_eq!(alter_res.status, 200, "ddl alter: {}", alter_res.text());

    // Create index + verify in describe + drop index.
    let idx_spec = json!({
        "op": "create_index",
        "table": "articles",
        "spec": {
            "name": "idx_articles_title",
            "columns": ["title"],
            "unique": false,
            "method": "btree",
            "if_not_exists": true
        }
    });
    let idx_res = client.post_json("/api/v1/c/local/db/studio/ddl/apply", &idx_spec);
    assert_eq!(idx_res.status, 200, "ddl create_index: {}", idx_res.text());

    // Also create a view, an audit table, and a trigger so schema tree covers all sections.
    for ddl_sql in [
        "CREATE VIEW popular_articles AS SELECT id, title, views FROM articles WHERE views >= 10",
        "CREATE TABLE article_audit (id INT PRIMARY KEY, note TEXT)",
        "CREATE TRIGGER trg_articles_ins AFTER INSERT ON articles FOR EACH ROW BEGIN INSERT INTO article_audit (id, note) VALUES (NEW.id, NEW.title); END",
    ] {
        let r = client.post_json(
            "/api/v1/c/local/db/studio/sql/execute",
            &json!({ "sql": ddl_sql }),
        );
        assert_eq!(r.status, 200, "DDL `{ddl_sql}` failed: {}", r.text());
    }

    let schema = client.get("/api/v1/c/local/db/studio/schema");
    assert_eq!(schema.status, 200, "schema tree: {}", schema.text());
    let sj = schema.json();
    assert!(sj["data"]["tables"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["name"] == "articles"));
    assert!(sj["data"]["views"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v["name"] == "popular_articles"));
    assert!(sj["data"]["indexes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["name"] == "idx_articles_title"));
    assert!(sj["data"]["triggers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["name"] == "trg_articles_ins"));

    let desc = client.get("/api/v1/c/local/db/studio/tables/articles/describe");
    assert_eq!(desc.status, 200, "describe: {}", desc.text());
    let cols = desc.json()["data"]["columns"].as_array().unwrap().clone();
    assert!(cols.iter().any(|c| c["name"] == "tag"));

    // Drop index via visual DDL (destructive -> requires confirmed: true in safe mode).
    let drop_idx = client.post_json(
        "/api/v1/c/local/db/studio/ddl/apply",
        &json!({
            "op": "drop_index",
            "table": "articles",
            "spec": { "name": "idx_articles_title", "if_exists": true },
            "confirmed": true
        }),
    );
    assert_eq!(drop_idx.status, 200, "drop_index: {}", drop_idx.text());

    // 4. Paginated Data Grid: POST /rows, GET /rows (sort, filters, truncation), POST /cell, PATCH, DELETE.
    let long_body = "DinkyDB high-performance embedded storage engine telemetry payload ".repeat(8);
    assert!(long_body.len() > 400);

    for row in [
        json!({ "id": 1, "title": "Alpha Release", "body": long_body, "views": 50, "tag": "release" }),
        json!({ "id": 2, "title": "Beta Benchmarks", "body": "short note", "views": 120, "tag": "bench" }),
        json!({ "id": 3, "title": "Gamma Draft", "body": null, "views": 5, "tag": null }),
    ] {
        let ins = client.post_json(
            "/api/v1/c/local/db/studio/tables/articles/rows",
            &json!({ "values": row }),
        );
        assert_eq!(ins.status, 201, "insert row: {}", ins.text());
    }

    // Sort DESC by views + verify truncation metadata on row id=1.
    let grid = client.get(
        "/api/v1/c/local/db/studio/tables/articles/rows?limit=2&offset=0&sort_col=views&sort_dir=DESC&max_cell_chars=256",
    );
    assert_eq!(grid.status, 200, "grid rows: {}", grid.text());
    let gj = grid.json();
    assert_eq!(gj["data"]["total_rows"], 3);
    let rows = gj["data"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0][0], 2); // views = 120
    assert_eq!(rows[1][0], 1); // views = 50
    let trunc = gj["data"]["truncated_cells"].as_array().unwrap();
    assert!(
        trunc
            .iter()
            .any(|t| t["row"] == 1 && t["col"] == 2 && t["full_len"].as_u64().unwrap() > 400),
        "expected truncated cell metadata for >256-char body, got {trunc:?}"
    );

    // Typed filter: contains + gt + is_null.
    let filt_contains = client.get(
        "/api/v1/c/local/db/studio/tables/articles/rows?filter_col=title&filter_op=contains&filter_val=Alpha",
    );
    assert_eq!(filt_contains.status, 200);
    assert_eq!(filt_contains.json()["data"]["total_rows"], 1);

    let filt_gt = client.get(
        "/api/v1/c/local/db/studio/tables/articles/rows?filter_col=views&filter_op=gt&filter_val=40",
    );
    assert_eq!(filt_gt.status, 200);
    assert_eq!(filt_gt.json()["data"]["total_rows"], 2);

    let filt_null = client
        .get("/api/v1/c/local/db/studio/tables/articles/rows?filter_col=tag&filter_op=is_null");
    assert_eq!(filt_null.status, 200);
    assert_eq!(filt_null.json()["data"]["total_rows"], 1);

    // Full cell fetch for >400-char body.
    let cell = client.post_json(
        "/api/v1/c/local/db/studio/tables/articles/cell",
        &json!({ "column": "body", "pk": { "id": 1 } }),
    );
    assert_eq!(cell.status, 200, "full cell: {}", cell.text());
    let cj = cell.json();
    assert_eq!(cj["data"]["truncated"], false);
    assert_eq!(cj["data"]["value"], long_body);
    assert_eq!(cj["data"]["length"], long_body.chars().count());

    // Inline PATCH /rows.
    let patch = client.patch_json(
        "/api/v1/c/local/db/studio/tables/articles/rows",
        &json!({ "pk": { "id": 2 }, "updates": { "views": 250 } }),
    );
    assert_eq!(patch.status, 200, "patch row: {}", patch.text());
    assert_eq!(patch.json()["data"]["affected_rows"], 1);

    // DELETE /rows.
    let del = client.delete_json(
        "/api/v1/c/local/db/studio/tables/articles/rows",
        &json!({ "pks": [{ "id": 3 }], "confirmed": true }),
    );
    assert_eq!(del.status, 200, "delete row: {}", del.text());
    assert_eq!(del.json()["data"]["affected_rows"], 1);

    // 5. SQL classify, execute ({{param}}, safety modes, auto-LIMIT), explain.
    let cls = client.post_json(
        "/api/v1/c/local/db/studio/sql/classify",
        &json!({ "sql": "SELECT id, title FROM articles WHERE views >= {{min_views}}" }),
    );
    assert_eq!(cls.status, 200);
    let clsj = cls.json();
    assert_eq!(clsj["data"]["safety_class"], "readonly");
    assert_eq!(clsj["data"]["is_select_without_limit"], true);
    assert_eq!(clsj["data"]["params"], json!(["min_views"]));

    // Readonly safety mode blocks writes.
    let set_ro = client.put_json(
        "/api/v1/session/safety-mode",
        &json!({ "safety_mode": "readonly" }),
    );
    assert_eq!(set_ro.status, 200);
    let ro_blk = client.post_json(
        "/api/v1/c/local/db/studio/sql/execute",
        &json!({ "sql": "INSERT INTO articles (id, title, views) VALUES (99, 'Blocked', 1)" }),
    );
    assert_eq!(ro_blk.status, 403);
    assert_eq!(ro_blk.json()["error"]["code"], "safety_blocked");

    // Back to safe mode: destructive DROP requires confirmed: true.
    let set_safe = client.put_json(
        "/api/v1/session/safety-mode",
        &json!({ "safety_mode": "safe" }),
    );
    assert_eq!(set_safe.status, 200);
    let dest_blk = client.post_json(
        "/api/v1/c/local/db/studio/sql/execute",
        &json!({ "sql": "DROP TABLE articles" }),
    );
    assert_eq!(dest_blk.status, 409);
    assert_eq!(dest_blk.json()["error"]["code"], "confirm_required");

    // Execute with {{param}} binding + SELECT auto-LIMIT guard.
    let exec_p = client.post_json(
        "/api/v1/c/local/db/studio/sql/execute",
        &json!({
            "sql": "SELECT id, title, views FROM articles WHERE views >= {{min_views}} ORDER BY id ASC",
            "params": { "min_views": 10 },
            "apply_limit_guard": true,
            "default_limit": 1
        }),
    );
    assert_eq!(exec_p.status, 200, "sql execute: {}", exec_p.text());
    let ej = exec_p.json();
    assert_eq!(ej["data"]["kind"], "rows");
    assert_eq!(ej["data"]["limit_applied"], 1);
    assert_eq!(ej["data"]["rows"].as_array().unwrap().len(), 1);
    assert_eq!(ej["data"]["rows"][0][0], 1);

    // EXPLAIN.
    let exp = client.post_json(
        "/api/v1/c/local/db/studio/sql/explain",
        &json!({ "sql": "SELECT * FROM articles WHERE id = {{id}}", "params": { "id": 1 } }),
    );
    assert_eq!(exp.status, 200, "explain: {}", exp.text());
    assert!(!exp.json()["data"]["lines"].as_array().unwrap().is_empty());

    // 6. Export + Import round-trip for CSV, JSON, NDJSON, and SQL.
    for (fmt, target_tbl) in [
        ("csv", "rt_csv"),
        ("json", "rt_json"),
        ("ndjson", "rt_ndjson"),
    ] {
        let exp_resp = client.get(&format!(
            "/api/v1/c/local/db/studio/export?format={fmt}&table=articles"
        ));
        assert_eq!(exp_resp.status, 200, "export {fmt}: {}", exp_resp.text());
        assert!(
            exp_resp
                .header("content-disposition")
                .is_some_and(|v| v.contains("attachment")),
            "expected Content-Disposition attachment for {fmt}"
        );
        let exported_bytes = exp_resp.body.clone();
        assert!(!exported_bytes.is_empty());

        let create_rt = client.post_json(
            "/api/v1/c/local/db/studio/sql/execute",
            &json!({
                "sql": format!(
                    "CREATE TABLE {target_tbl} (id INT PRIMARY KEY, title TEXT, body TEXT, views INT, tag TEXT)"
                )
            }),
        );
        assert_eq!(
            create_rt.status,
            200,
            "create {target_tbl}: {}",
            create_rt.text()
        );

        let imp_resp = client.send_raw(
            "POST",
            &format!(
                "/api/v1/c/local/db/studio/import?format={fmt}&table={target_tbl}&has_header=true"
            ),
            &[("Content-Type", "text/plain; charset=utf-8")],
            &exported_bytes,
            false,
        );
        assert_eq!(imp_resp.status, 200, "import {fmt}: {}", imp_resp.text());
        let ij = imp_resp.json();
        assert_eq!(ij["data"]["rows_imported"], 2, "import {fmt}: {ij}");
        assert!(ij["data"]["errors"].as_array().unwrap().is_empty());
    }

    // SQL export + import round-trip (re-target table name into `rt_sql`).
    let sql_exp = client.get("/api/v1/c/local/db/studio/export?format=sql&table=articles");
    assert_eq!(sql_exp.status, 200);
    let sql_script = sql_exp.text().replace("\"articles\"", "\"rt_sql\"");
    let create_rt_sql = client.post_json(
        "/api/v1/c/local/db/studio/sql/execute",
        &json!({
            "sql": "CREATE TABLE rt_sql (id INT PRIMARY KEY, title TEXT, body TEXT, views INT, tag TEXT)"
        }),
    );
    assert_eq!(create_rt_sql.status, 200);
    let imp_sql = client.send_raw(
        "POST",
        "/api/v1/c/local/db/studio/import?format=sql&confirmed=true",
        &[("Content-Type", "application/sql; charset=utf-8")],
        sql_script.as_bytes(),
        false,
    );
    assert_eq!(imp_sql.status, 200, "import sql: {}", imp_sql.text());
    assert_eq!(imp_sql.json()["data"]["rows_imported"], 2);

    // 7. Real RFC 6455 WebSocket handshake + subscribe -> telemetry + ping -> pong.
    let sid = client.cookie.clone().expect("session cookie");
    let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
    let mut ws = TcpStream::connect(web_srv.local_addr()).expect("ws tcp connect");
    ws.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    ws.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let host = format!("127.0.0.1:{}", web_srv.local_addr().port());
    let upgrade_req = format!(
        "GET /ws/v1/c/local/telemetry HTTP/1.1\r\n\
         Host: {host}\r\n\
         Origin: http://{host}\r\n\
         Cookie: dinky_sid={sid}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    ws.write_all(upgrade_req.as_bytes()).unwrap();
    ws.flush().unwrap();

    // Read 101 handshake response byte-by-byte until \r\n\r\n so no WS frame bytes are over-read.
    let mut hs_buf = Vec::new();
    let mut byte = [0u8; 1];
    while !hs_buf.ends_with(b"\r\n\r\n") {
        ws.read_exact(&mut byte).expect("read ws handshake");
        hs_buf.push(byte[0]);
    }
    let hs_text = String::from_utf8(hs_buf).unwrap();
    assert!(
        hs_text.starts_with("HTTP/1.1 101 "),
        "expected 101 handshake, got: {hs_text}"
    );
    let expected_accept = compute_ws_accept(ws_key);
    assert!(
        hs_text.contains(&format!("Sec-WebSocket-Accept: {expected_accept}")),
        "missing Sec-WebSocket-Accept in: {hs_text}"
    );

    // Send subscribe and verify telemetry frame.
    let sub_msg =
        br#"{"type":"subscribe","interval_ms":500,"db":"studio","include_sessions":true}"#;
    write_masked_ws_frame(&mut ws, OP_TEXT, sub_msg);
    let mut got_telemetry = false;
    for _ in 0..4 {
        let frame = read_ws_frame(&mut ws).expect("read telemetry ws frame");
        assert_eq!(frame.opcode, OP_TEXT);
        let msg: JsonValue = serde_json::from_slice(&frame.payload).unwrap();
        if msg["type"] == "telemetry" {
            assert!(msg["server_status"]["version"].is_string());
            assert!(msg["deltas"]["qps"].is_number());
            assert!(msg["sessions"].is_array());
            got_telemetry = true;
            break;
        }
    }
    assert!(got_telemetry, "expected telemetry frame over WebSocket");

    // Send ping and verify pong frame.
    write_masked_ws_frame(&mut ws, OP_TEXT, br#"{"type":"ping"}"#);
    let mut got_pong = false;
    for _ in 0..4 {
        let frame = read_ws_frame(&mut ws).expect("read pong ws frame");
        assert_eq!(frame.opcode, OP_TEXT);
        let msg: JsonValue = serde_json::from_slice(&frame.payload).unwrap();
        if msg["type"] == "pong" {
            assert!(msg["ts_ms"].as_u64().unwrap() > 0);
            got_pong = true;
            break;
        }
    }
    assert!(got_pong, "expected pong frame over WebSocket");

    write_masked_ws_frame(&mut ws, OP_CLOSE, &[]);
    drop(ws);

    web_srv.shutdown();
    sql_srv.shutdown();
}

// ============================================================================
// 3. Hub Mode: Remote Connect, Local `.dinky` Open, Persistence & Zero Plaintext
// ============================================================================

#[test]
fn hub_mode_remote_local_file_and_state_persistence() {
    let srv_dir = TempDir::new("hub_srv");
    let hub_dir = TempDir::new("hub_state");
    let secret_pw = "ULTRA_SECRET_HUB_PASS_998877!";

    // Seed Argon2id user on the remote DinkySqlServer.
    {
        let auth = AuthStore::open(srv_dir.path()).expect("open remote auth");
        auth.create_user(
            "hubadmin",
            secret_pw,
            UserRole::Admin,
            vec!["*".to_string()],
            false,
        )
        .expect("seed hubadmin");
    }
    let sql_srv = start_test_sql_server(srv_dir.path());
    let rpc_addr = sql_srv.rpc_tcp_addr().expect("remote rpc addr");

    // Create a standalone local `.dinky` database file with sample rows.
    let local_file = hub_dir.path().join("notebook.dinky");
    {
        let mut cfg = DinkyConfig::for_profile(NamedProfile::EdgeFlash);
        cfg.durability = DurabilityMode::CheckpointSync;
        let db = Database::open(&local_file, cfg).expect("open local dinky");
        let qe = db.query_engine();
        qe.execute_sql("CREATE TABLE notes (id INT PRIMARY KEY, body TEXT)")
            .expect("create notes");
        qe.execute_sql("INSERT INTO notes (id, body) VALUES (1, 'offline note')")
            .expect("insert note");
        db.checkpoint().expect("checkpoint local file");
    }

    // Boot Hub WebServer #1.
    let hub1 = WebServer::start(WebServerConfig::hub(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        hub_dir.path().to_path_buf(),
    ))
    .expect("start hub1");
    let mut client = TestHttpClient::new(hub1.local_addr());

    let boot = client.bootstrap();
    let bj = boot.json();
    assert_eq!(bj["data"]["mode"], "hub");
    assert_eq!(bj["data"]["authenticated"], true);
    assert_eq!(bj["data"]["capabilities"]["multi_server"], true);
    assert_eq!(bj["data"]["capabilities"]["local_files"], true);
    assert_eq!(bj["data"]["capabilities"]["lan_discover"], true);

    // Connect to live remote DinkySqlServer with save_profile: true.
    let conn_resp = client.post_json(
        "/api/v1/connections/connect",
        &json!({
            "name": "Lab Server",
            "host": "127.0.0.1",
            "port": rpc_addr.port(),
            "username": "hubadmin",
            "password": secret_pw,
            "tls": false,
            "save_profile": true
        }),
    );
    assert_eq!(conn_resp.status, 200, "hub connect: {}", conn_resp.text());
    let remote_id = conn_resp.json()["data"]["connection"]["id"]
        .as_str()
        .expect("remote conn id")
        .to_string();

    // Create a database and run a SQL query on the remote server so history records it.
    let mk_db = client.post_json(
        &format!("/api/v1/c/{remote_id}/databases"),
        &json!({ "name": "app", "if_not_exists": true }),
    );
    assert_eq!(mk_db.status, 201, "create remote db: {}", mk_db.text());
    let q_rem = client.post_json(
        &format!("/api/v1/c/{remote_id}/db/app/sql/execute"),
        &json!({ "sql": "SHOW DATABASES" }),
    );
    assert_eq!(q_rem.status, 200, "remote sql: {}", q_rem.text());

    // Open local `.dinky` file and query it.
    let open_resp = client.post_json(
        "/api/v1/connections/open-file",
        &json!({
            "path": local_file.display().to_string(),
            "read_only": false,
            "name": "Local Notebook",
            "save_profile": true
        }),
    );
    assert_eq!(open_resp.status, 200, "open-file: {}", open_resp.text());
    let file_id = open_resp.json()["data"]["connection"]["id"]
        .as_str()
        .expect("file conn id")
        .to_string();

    let rows = client.get(&format!(
        "/api/v1/c/{file_id}/db/main/tables/notes/rows?limit=10"
    ));
    assert_eq!(rows.status, 200, "local file rows: {}", rows.text());
    assert_eq!(rows.json()["data"]["total_rows"], 1);
    assert_eq!(rows.json()["data"]["rows"][0][1], "offline note");

    // Save a custom SQL snippet.
    let snip = client.post_json(
        "/api/v1/snippets",
        &json!({
            "title": "My Hub Query",
            "sql": "SELECT id, body FROM notes ORDER BY id",
            "database": "main"
        }),
    );
    assert_eq!(snip.status, 200, "save snippet: {}", snip.text());

    // Shutdown Hub #1 and restart Hub #2 against the same data_dir to verify persistence.
    hub1.shutdown();

    let hub2 = WebServer::start(WebServerConfig::hub(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        hub_dir.path().to_path_buf(),
    ))
    .expect("start hub2");
    let mut client2 = TestHttpClient::new(hub2.local_addr());
    client2.bootstrap();

    // Profiles persisted (both Lab Server and Local Notebook).
    let conns = client2.get("/api/v1/connections");
    assert_eq!(conns.status, 200);
    let profiles = conns.json()["data"]["profiles"].as_array().unwrap().clone();
    assert!(profiles.iter().any(|p| p["name"] == "Lab Server"));
    assert!(profiles.iter().any(|p| p["name"] == "Local Notebook"));

    // Snippets persisted (4 starters + custom snippet).
    let snips = client2.get("/api/v1/snippets");
    assert_eq!(snips.status, 200);
    let s_arr = snips.json()["data"]["snippets"].as_array().unwrap().clone();
    assert!(
        s_arr.len() >= 5,
        "expected >=5 snippets, got {}",
        s_arr.len()
    );
    assert!(s_arr.iter().any(|s| s["title"] == "My Hub Query"));

    // History persisted.
    let hist = client2.get("/api/v1/history?limit=20");
    assert_eq!(hist.status, 200);
    let h_arr = hist.json()["data"]["items"].as_array().unwrap().clone();
    assert!(h_arr.iter().any(|h| h["sql"] == "SHOW DATABASES"));

    hub2.shutdown();
    sql_srv.shutdown();

    // Verify zero plaintext passwords anywhere inside hub_state.dinky or its WAL!
    for entry in fs::read_dir(hub_dir.path()).expect("read hub_dir") {
        let path = entry.unwrap().path();
        if path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.starts_with("hub_state"))
        {
            let bytes = fs::read(&path).expect("read state file");
            assert!(
                !bytes
                    .windows(secret_pw.len())
                    .any(|w| w == secret_pw.as_bytes()),
                "SECURITY VIOLATION: plaintext password leaked in {}",
                path.display()
            );
        }
    }
}

// ============================================================================
// 4. All 21 Embedded Static PWA Assets, ETag/304, gzip/br, Manifest & SW
// ============================================================================

#[test]
fn embedded_static_assets_etag_compression_manifest_and_sw() {
    let dir = TempDir::new("assets");
    let hub = WebServer::start(WebServerConfig::hub(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        dir.path().to_path_buf(),
    ))
    .expect("start hub for assets");
    let mut client = TestHttpClient::new(hub.local_addr());

    let all_21_paths = [
        "/",
        "/manifest.webmanifest",
        "/sw.js",
        "/assets/styles/tokens.css",
        "/assets/styles/app.css",
        "/assets/icons/icon-192.svg",
        "/assets/icons/icon-512.svg",
        "/assets/icons/icon-maskable.svg",
        "/assets/fonts/google_sans_code.ttf",
        "/assets/fonts/google_sans_flex.ttf",
        "/assets/js/app.js",
        "/assets/js/api.js",
        "/assets/js/state.js",
        "/assets/js/sidebar.js",
        "/assets/js/grid.js",
        "/assets/js/sql_editor.js",
        "/assets/js/designer.js",
        "/assets/js/users.js",
        "/assets/js/monitor.js",
        "/assets/js/import_export.js",
        "/assets/js/modals.js",
    ];
    assert_eq!(all_21_paths.len(), 21);

    for path in all_21_paths {
        let r = client.get(path);
        assert_eq!(r.status, 200, "asset {path} returned {}", r.status);
        assert!(!r.body.is_empty(), "asset {path} body empty");
        assert_security_headers(&r);
        let etag = r
            .header("etag")
            .unwrap_or_else(|| panic!("asset {path} missing ETag"))
            .to_string();
        assert!(
            r.header("cache-control").is_some(),
            "asset {path} missing Cache-Control"
        );

        // Conditional GET -> 304 Not Modified.
        let r304 = client.get_with_headers(path, &[("If-None-Match", &etag)]);
        assert_eq!(r304.status, 304, "asset {path} expected 304 on ETag match");
        assert!(r304.body.is_empty(), "304 response must have empty body");
    }

    // Negotiated gzip & br compression on compressible assets.
    for path in ["/", "/assets/js/app.js", "/assets/styles/app.css"] {
        let raw = client.get(path);
        let gz = client.get_with_headers(path, &[("Accept-Encoding", "gzip")]);
        assert_eq!(gz.status, 200);
        assert_eq!(gz.header("content-encoding"), Some("gzip"));
        assert!(gz.body.len() < raw.body.len());

        let br = client.get_with_headers(path, &[("Accept-Encoding", "br")]);
        assert_eq!(br.status, 200);
        assert_eq!(br.header("content-encoding"), Some("br"));
        assert!(br.body.len() < raw.body.len());
    }

    // Valid PWA manifest.webmanifest.
    let mf = client.get("/manifest.webmanifest");
    assert_eq!(mf.status, 200);
    let mfj: JsonValue = serde_json::from_slice(&mf.body).expect("valid manifest JSON");
    assert_eq!(mfj["name"], "DinkyDB Studio");
    assert_eq!(mfj["display"], "standalone");
    assert_eq!(mfj["background_color"], "#000000");
    assert_eq!(mfj["theme_color"], "#09090B");
    assert_eq!(mfj["icons"].as_array().unwrap().len(), 3);

    // Valid Service Worker with Service-Worker-Allowed: / and strict /api/ bypass.
    let sw = client.get("/sw.js");
    assert_eq!(sw.status, 200);
    assert_eq!(sw.header("service-worker-allowed"), Some("/"));
    let sw_txt = sw.text();
    assert!(sw_txt.contains("/api/"), "sw.js must bypass /api/");
    assert!(sw_txt.contains("/ws/"), "sw.js must bypass /ws/");

    hub.shutdown();
}
