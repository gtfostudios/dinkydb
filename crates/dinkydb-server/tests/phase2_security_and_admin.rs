//! Phase 2 integration tests covering:
//! - Multi-user Argon2id authentication, roles (`admin`/`readwrite`/`readonly`), per-DB ACLs,
//!   password rotation, persistence across restart, backward-compatible `--password`, and SQL
//!   user management (`CREATE/ALTER/DROP USER`, `SET PASSWORD`, `GRANT`, `REVOKE`, `SHOW USERS`)
//! - TLS 1.3 `DNKY` v2 transport with self-signed persistence, PEM file loading, SHA-256 pinning,
//!   TOFU accept/reject callbacks, `ServerStatus` fingerprint reporting, and `DinkyCancelHandle`
//! - Opt-in `--lan-discover` mDNS responder (`_dinkydb._tcp.local.`) with TXT metadata
//! - SQL admin sugar (`SHOW CREATE TABLE`, `SHOW INDEX FROM`, `SHOW PROCESSLIST`, `KILL`)

use std::fs;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dinkydb_client::{classify_sql, ClientError, DinkyClient, SqlSafetyClass, TlsConfig, UserRole};
use dinkydb_server::{
    build_mdns_query, DinkySqlServer, ServerTlsConfig, SqlServerConfig, DINKY_MDNS_SERVICE_TYPE,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("dky-p2-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn rpc_tcp_config(dir: &TempDir) -> SqlServerConfig {
    let mut cfg = SqlServerConfig::tcp(dir.path(), SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.enable_legacy_sql_wire = false;
    cfg.tcp_addr = None;
    cfg.rpc_tcp_addr = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg
}

#[test]
fn multi_user_argon2id_rbac_grants_password_rotation_and_sql_persistence() {
    let dir = TempDir::new("rbac");
    let mut cfg = rpc_tcp_config(&dir);
    cfg.password = Some("bootstrap-root-pw".to_string());

    let srv = DinkySqlServer::start(cfg).expect("start server");
    let addr = srv.rpc_tcp_addr().unwrap();

    // 1. Backward-compatible raw `--password` still works before any users exist.
    let mut admin = DinkyClient::connect_tcp(addr).unwrap();
    admin.select_db("", Some("bootstrap-root-pw")).unwrap();
    admin.create_db("appdb", false).unwrap();
    admin.create_db("secretdb", false).unwrap();
    admin.select_db("appdb", None).unwrap();
    admin
        .exec_sql(
            "CREATE TABLE items (id INT PRIMARY KEY, name TEXT NOT NULL)",
            &[],
        )
        .unwrap();
    admin
        .exec_sql("INSERT INTO items (id, name) VALUES (1, 'alpha')", &[])
        .unwrap();

    // 2. Create users via typed RPC opcodes + verify Argon2id auth & role enforcement.
    admin
        .create_user("reader", "read-pw-1", UserRole::ReadOnly, &["appdb".into()])
        .unwrap();
    admin
        .create_user(
            "writer",
            "write-pw-1",
            UserRole::ReadWrite,
            &["appdb".into()],
        )
        .unwrap();

    let users = admin.list_users().unwrap();
    assert_eq!(users.len(), 2);

    // Bootstrap `--password` continues working seamlessly even after users exist.
    let mut bootstrap2 = DinkyClient::connect_tcp(addr).unwrap();
    bootstrap2
        .select_db("secretdb", Some("bootstrap-root-pw"))
        .unwrap();
    assert!(bootstrap2.list_users().is_ok());
    bootstrap2
        .exec_sql("CREATE TABLE secrets (id INT PRIMARY KEY, note TEXT)", &[])
        .unwrap();
    bootstrap2
        .exec_sql(
            "INSERT INTO secrets (id, note) VALUES (1, 'top-secret')",
            &[],
        )
        .unwrap();

    // Regression: re-authenticating on an existing admin session bound to `secretdb` as a
    // restricted user (`reader`, granted only `appdb`) must detach `secretdb` immediately.
    bootstrap2
        .authenticate("reader", "read-pw-1", None)
        .unwrap();
    assert!(
        bootstrap2.query_sql("SELECT * FROM secrets", &[]).is_err(),
        "re-authenticated restricted principal must not query prior admin DB"
    );
    assert!(bootstrap2.select_db("secretdb", None).is_err());

    // Same regression via `SelectDb` with empty `db_name` + `user:password` auth_token.
    bootstrap2
        .select_db("secretdb", Some("bootstrap-root-pw"))
        .unwrap();
    assert_eq!(
        bootstrap2
            .query_sql("SELECT note FROM secrets WHERE id = 1", &[])
            .unwrap()
            .rows[0]
            .get_string(0)
            .as_deref(),
        Some("top-secret")
    );
    bootstrap2.select_db("", Some("reader:read-pw-1")).unwrap();
    assert!(
        bootstrap2.query_sql("SELECT * FROM secrets", &[]).is_err(),
        "SelectDb re-auth with empty db_name must detach prior admin DB"
    );

    // Wrong password rejected.
    let mut bad = DinkyClient::connect_tcp(addr).unwrap();
    assert!(bad
        .authenticate("reader", "wrong-pw", Some("appdb"))
        .is_err());

    // Readonly user: can read appdb, blocked on writes, blocked on secretdb, blocked on admin ops.
    let mut ro = DinkyClient::connect_tcp(addr).unwrap();
    let info = ro
        .authenticate("reader", "read-pw-1", Some("appdb"))
        .unwrap();
    assert_eq!(info.role, UserRole::ReadOnly);
    assert_eq!(info.databases, vec!["appdb".to_string()]);
    let rows = ro
        .query_sql("SELECT name FROM items WHERE id = 1", &[])
        .unwrap();
    assert_eq!(rows.rows[0].get_string(0).as_deref(), Some("alpha"));

    assert!(ro
        .exec_sql("INSERT INTO items (id, name) VALUES (2, 'blocked')", &[])
        .is_err());
    assert!(ro.select_db("secretdb", None).is_err());
    assert!(ro.list_users().is_err());
    assert!(ro.create_db("hackdb", false).is_err());
    assert!(ro.list_sessions().is_err());
    assert!(ro.set_password(Some("writer"), "hijack").is_err());
    // ListDatabases only shows databases granted to `reader`.
    let ro_dbs: Vec<String> = ro
        .list_databases()
        .unwrap()
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert_eq!(ro_dbs, vec!["appdb".to_string()]);

    // Readonly user CAN rotate its own password.
    ro.set_password(None, "read-pw-2").unwrap();
    let mut ro_reauth = DinkyClient::connect_tcp(addr).unwrap();
    assert!(ro_reauth
        .authenticate("reader", "read-pw-1", Some("appdb"))
        .is_err());
    // Also test legacy `SelectDb` with `user:password` auth_token.
    ro_reauth
        .select_db("appdb", Some("reader:read-pw-2"))
        .unwrap();

    // ReadWrite user: can insert on appdb, blocked on secretdb and admin ops.
    let mut rw = DinkyClient::connect_tcp(addr).unwrap();
    rw.authenticate("writer", "write-pw-1", Some("appdb"))
        .unwrap();
    rw.exec_sql("INSERT INTO items (id, name) VALUES (2, 'beta')", &[])
        .unwrap();
    assert!(rw.select_db("secretdb", None).is_err());
    assert!(rw.drop_db("appdb", false).is_err());

    // Admin updates grants via RPC to add `secretdb` for `writer`.
    admin
        .update_user_grants("writer", None, &["appdb".into(), "secretdb".into()])
        .unwrap();
    let mut rw2 = DinkyClient::connect_tcp(addr).unwrap();
    rw2.authenticate("writer", "write-pw-1", Some("secretdb"))
        .unwrap();

    // 3. SQL user management (`CREATE USER`, `GRANT`, `REVOKE`, `ALTER USER`, `SET PASSWORD`, `SHOW USERS`, `DROP USER`).
    admin
        .exec_sql(
            "CREATE USER sqlops IDENTIFIED BY 'sql pw 1' ROLE readonly ON appdb",
            &[],
        )
        .unwrap();
    admin
        .exec_sql("GRANT READWRITE ON secretdb TO sqlops", &[])
        .unwrap();
    admin
        .exec_sql("ALTER USER sqlops IDENTIFIED BY 'sql pw 2'", &[])
        .unwrap();
    admin
        .exec_sql("SET PASSWORD FOR sqlops = 'sql pw 3'", &[])
        .unwrap();
    let show_users = admin.query_sql("SHOW USERS", &[]).unwrap();
    let names: Vec<String> = show_users
        .rows
        .iter()
        .filter_map(|r| r.get_string(0))
        .collect();
    assert!(names.contains(&"sqlops".to_string()));

    let mut sqlops = DinkyClient::connect_tcp(addr).unwrap();
    let sqlops_info = sqlops
        .authenticate("sqlops", "sql pw 3", Some("secretdb"))
        .unwrap();
    assert_eq!(sqlops_info.role, UserRole::ReadWrite);
    assert!(sqlops_info.databases.contains(&"appdb".to_string()));
    assert!(sqlops_info.databases.contains(&"secretdb".to_string()));

    admin
        .exec_sql("REVOKE ALL ON secretdb FROM sqlops", &[])
        .unwrap();
    let mut sqlops2 = DinkyClient::connect_tcp(addr).unwrap();
    assert!(sqlops2
        .authenticate("sqlops", "sql pw 3", Some("secretdb"))
        .is_err());

    admin.exec_sql("DROP USER reader", &[]).unwrap();
    admin.drop_user("writer", false).unwrap();

    // 4. Restart server WITHOUT `--password` and verify persisted `_dinky_users` still enforces Argon2id auth!
    drop(admin);
    drop(bootstrap2);
    drop(ro);
    drop(ro_reauth);
    drop(rw);
    drop(rw2);
    drop(sqlops);
    drop(sqlops2);
    srv.shutdown();

    let cfg2 = rpc_tcp_config(&dir); // password = None, but `_dinky_auth.dinky` persists `sqlops`!
    let srv2 = DinkySqlServer::start(cfg2).expect("restart server");
    let addr2 = srv2.rpc_tcp_addr().unwrap();

    let mut unauth = DinkyClient::connect_tcp(addr2).unwrap();
    assert!(unauth.list_databases().is_err());
    let st_err = unauth.server_status();
    assert!(st_err.is_err());

    let mut persisted = DinkyClient::connect_tcp(addr2).unwrap();
    persisted
        .authenticate("sqlops", "sql pw 3", Some("appdb"))
        .unwrap();
    let st = persisted.server_status().unwrap();
    assert!(st.auth_enabled);
    assert!(!st.tls_enabled);

    srv2.shutdown();
}

#[test]
fn tls13_self_signed_persistence_tofu_pinning_and_pem_reload() {
    let dir = TempDir::new("tls");
    let mut cfg = rpc_tcp_config(&dir);
    cfg.tls = Some(ServerTlsConfig::SelfSigned {
        extra_sans: vec!["dinky.lan".into()],
        persist_in_data_dir: true,
    });

    let srv = DinkySqlServer::start(cfg).expect("start tls server");
    let addr = srv.rpc_tcp_addr().unwrap();
    let fp = srv.tls_cert_sha256().expect("tls fingerprint").to_string();
    assert_eq!(fp.len(), 64);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key_mode = fs::metadata(dir.path().join("_dinky_tls_key.pem"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(key_mode, 0o600, "TLS private key must be created 0o600");
    }

    // 1. Pinned fingerprint match succeeds and exposes matching `peer_cert_sha256` & `ServerStatus`.
    let colon_fp = fp
        .as_bytes()
        .chunks(2)
        .map(|c| std::str::from_utf8(c).unwrap().to_ascii_uppercase())
        .collect::<Vec<_>>()
        .join(":");
    let mut client = DinkyClient::connect_tls(addr, TlsConfig::pinned(&colon_fp)).unwrap();
    assert_eq!(client.peer_cert_sha256(), Some(fp.as_str()));
    client.ping().unwrap();
    let st = client.server_status().unwrap();
    assert!(st.tls_enabled);
    assert_eq!(st.tls_cert_sha256.as_deref(), Some(fp.as_str()));

    // Verify DinkyCancelHandle unblocks a TLS client cleanly.
    let cancel = client.cancel_handle().unwrap();
    cancel.cancel();
    assert!(client.ping().is_err());

    // 2. Mismatched pinned fingerprint is rejected with `TlsFingerprintRejected`.
    let bad_fp = "0".repeat(64);
    let err = DinkyClient::connect_tls(addr, TlsConfig::pinned(&bad_fp))
        .err()
        .expect("must reject mismatched pin");
    assert!(
        matches!(
            err,
            ClientError::TlsFingerprintRejected {
                expected: Some(_),
                ref actual
            } if actual == &fp
        ),
        "unexpected error: {err:?}"
    );

    // 3. TOFU callback: accept case records exact fingerprint; reject case aborts handshake.
    let seen = Arc::new(Mutex::new(None::<String>));
    let seen_cb = Arc::clone(&seen);
    let mut tofu_ok = DinkyClient::connect_tls(
        addr,
        TlsConfig::tofu(move |digest| {
            *seen_cb.lock().unwrap() = Some(digest.to_string());
            Ok(())
        }),
    )
    .unwrap();
    assert_eq!(seen.lock().unwrap().as_deref(), Some(fp.as_str()));
    tofu_ok.ping().unwrap();

    let tofu_rej = DinkyClient::connect_tls(
        addr,
        TlsConfig::tofu(|_digest| Err("user declined unknown server".into())),
    )
    .err()
    .expect("must reject when TOFU callback returns Err");
    assert!(matches!(
        tofu_rej,
        ClientError::TlsFingerprintRejected { .. }
    ));

    drop(tofu_ok);
    srv.shutdown();

    // 4. Restart server with `persist_in_data_dir: true` -> exact same fingerprint (TOFU survives restart).
    let mut cfg2 = rpc_tcp_config(&dir);
    cfg2.tls = Some(ServerTlsConfig::SelfSigned {
        extra_sans: vec![],
        persist_in_data_dir: true,
    });
    let srv2 = DinkySqlServer::start(cfg2).expect("restart tls server");
    assert_eq!(srv2.tls_cert_sha256(), Some(fp.as_str()));
    let mut c2 =
        DinkyClient::connect_tls(srv2.rpc_tcp_addr().unwrap(), TlsConfig::pinned(&fp)).unwrap();
    c2.ping().unwrap();
    drop(c2);
    srv2.shutdown();

    // 5. Explicit `PemFiles` config loading the persisted PEM files directly.
    let mut cfg3 = rpc_tcp_config(&dir);
    cfg3.tls = Some(ServerTlsConfig::PemFiles {
        cert_path: dir.path().join("_dinky_tls_cert.pem"),
        key_path: dir.path().join("_dinky_tls_key.pem"),
    });
    let srv3 = DinkySqlServer::start(cfg3).expect("start pem tls server");
    assert_eq!(srv3.tls_cert_sha256(), Some(fp.as_str()));
    let mut c3 =
        DinkyClient::connect_tls(srv3.rpc_tcp_addr().unwrap(), TlsConfig::pinned(&fp)).unwrap();
    c3.ping().unwrap();
    srv3.shutdown();
}

#[test]
fn lan_discover_mdns_responder_opt_in_and_txt_records() {
    let dir = TempDir::new("mdns");

    // Default (`lan_discover: false`) must NOT bind an mDNS socket.
    let srv_off = DinkySqlServer::start(rpc_tcp_config(&dir)).unwrap();
    assert!(srv_off.mdns_local_addr().is_none());
    srv_off.shutdown();

    // Opt-in `lan_discover: true` + TLS + password advertises `tls=1`, `auth=1`, `fp=<16-hex>`.
    let mut cfg = rpc_tcp_config(&dir);
    cfg.password = Some("pw".into());
    cfg.tls = Some(ServerTlsConfig::SelfSigned {
        extra_sans: vec![],
        persist_in_data_dir: false,
    });
    cfg.lan_discover = true;
    cfg.mdns_bind_override = Some(SocketAddr::from(([127, 0, 0, 1], 0)));

    let srv = DinkySqlServer::start(cfg).expect("start mdns server");
    let mdns_addr = srv.mdns_local_addr().expect("mdns socket bound");
    let fp = srv.tls_cert_sha256().unwrap().to_string();
    let expected_fp_txt = format!("fp={}", &fp[..16]);

    let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
    probe
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let query = build_mdns_query(DINKY_MDNS_SERVICE_TYPE, 12 /* PTR */, true);
    probe.send_to(&query, mdns_addr).unwrap();

    let mut buf = [0u8; 2048];
    let (n, _) = probe.recv_from(&mut buf).unwrap();
    let body = String::from_utf8_lossy(&buf[..n]);
    assert!(body.contains("tls=1"), "missing tls=1 in mDNS TXT: {body}");
    assert!(
        body.contains("auth=1"),
        "missing auth=1 in mDNS TXT: {body}"
    );
    assert!(
        body.contains(&expected_fp_txt),
        "missing {expected_fp_txt} in mDNS TXT: {body}"
    );

    srv.shutdown();
}

#[test]
fn sql_admin_sugar_show_create_table_show_index_processlist_and_kill() {
    let dir = TempDir::new("sugar");
    let srv = DinkySqlServer::start(rpc_tcp_config(&dir)).unwrap();
    let addr = srv.rpc_tcp_addr().unwrap();

    let mut admin = DinkyClient::connect_tcp(addr).unwrap();
    admin.create_db("demo", false).unwrap();
    admin.select_db("demo", None).unwrap();
    admin
        .exec_sql(
            "CREATE TABLE accounts (id INT PRIMARY KEY, email TEXT UNIQUE NOT NULL, bio TEXT)",
            &[],
        )
        .unwrap();
    admin
        .exec_sql("CREATE INDEX idx_accounts_bio ON accounts (bio)", &[])
        .unwrap();

    // 1. SHOW CREATE TABLE
    let ct = admin.query_sql("SHOW CREATE TABLE accounts", &[]).unwrap();
    assert_eq!(ct.columns.as_slice(), &["Table", "Create Table"]);
    assert_eq!(ct.len(), 1);
    assert_eq!(ct.rows[0].get_string(0).as_deref(), Some("accounts"));
    let ddl = ct.rows[0].get_string(1).unwrap();
    assert!(ddl.to_ascii_uppercase().contains("CREATE TABLE"));
    assert!(ddl.contains("email"));

    // 2. SHOW INDEX FROM <table>
    let idx = admin.query_sql("SHOW INDEX FROM accounts", &[]).unwrap();
    assert_eq!(
        idx.columns.as_slice(),
        &[
            "Table",
            "Non_unique",
            "Key_name",
            "Seq_in_index",
            "Column_name",
            "Collation",
            "Cardinality",
            "Index_type"
        ]
    );
    let key_names: Vec<String> = idx.rows.iter().filter_map(|r| r.get_string(2)).collect();
    assert!(key_names.contains(&"PRIMARY".to_string()));
    assert!(key_names.iter().any(|k| k.contains("email")));
    assert!(key_names.contains(&"idx_accounts_bio".to_string()));

    // 3. SHOW PROCESSLIST + KILL <conn_id>
    let mut victim = DinkyClient::connect_tcp(addr).unwrap();
    victim.select_db("demo", None).unwrap();

    let pl = admin.query_sql("SHOW PROCESSLIST", &[]).unwrap();
    assert_eq!(
        pl.columns.as_slice(),
        &["Id", "User", "Host", "db", "Command", "Time", "State", "Info"]
    );
    assert!(pl.len() >= 2);
    let ids: Vec<i64> = pl.rows.iter().filter_map(|r| r.get_i64(0)).collect();
    let victim_id = *ids.iter().max().unwrap();

    // Killing own session must fail; killing victim succeeds.
    let self_id = *ids.iter().min().unwrap();
    assert!(admin.exec_sql(&format!("KILL {self_id}"), &[]).is_err());
    assert!(admin.exec_sql("KILL 999999", &[]).is_err());
    admin.exec_sql(&format!("KILL {victim_id}"), &[]).unwrap();

    // Give the server's 150ms socket read timeout a moment to notice `killed` and close victim.
    std::thread::sleep(Duration::from_millis(250));
    assert!(victim.ping().is_err());

    // Sanity check classify_sql on the new sugar statements too.
    assert_eq!(
        classify_sql("SHOW CREATE TABLE accounts"),
        SqlSafetyClass::ReadOnly
    );
    assert_eq!(
        classify_sql("SHOW INDEX FROM accounts"),
        SqlSafetyClass::ReadOnly
    );
    assert_eq!(classify_sql("SHOW PROCESSLIST"), SqlSafetyClass::ReadOnly);
    assert_eq!(classify_sql("KILL 42"), SqlSafetyClass::Destructive);

    srv.shutdown();
}
