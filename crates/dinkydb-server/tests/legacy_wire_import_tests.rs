#![cfg(feature = "legacy-wire-import")]
//! End-to-end integration tests for offline legacy wire SQL -> `.dinky` import:
//! - Pure-Rust read-only v10 wire -> `.dinky` lossless import (`import_from_legacy_wire`)
//!   covering empty/`unix_socket` auth, `mysql_native_password` auth, multi-batch MVCC streaming,
//!   type mapping (`INT`/`FLOAT`/`BOOL`/`TEXT`/`BLOB`/`TIMESTAMP`/`JSONB`), secondary indexes,
//!   nullable blobs, and exact per-table row count parity.
//! - Serving the imported `.dinky` file via `DinkySqlServer` and introspecting it with the real
//!   `/usr/bin/mariadb` CLI over `INFORMATION_SCHEMA.TABLES`, `INFORMATION_SCHEMA.COLUMNS`,
//!   `SHOW COLUMNS`, and `LAST_INSERT_ID()`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use dinkydb::{Database, DinkyConfig, ExecResult, NamedProfile, Value};
use dinkydb_server::{
    import_from_legacy_wire, DinkySqlServer, LegacyWireImportConfig, SqlServerConfig,
};

static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "dinkydb_wire_import_{prefix}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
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

struct TempMariaDb {
    _dir: TempDir,
    socket: PathBuf,
    child: Child,
}

impl TempMariaDb {
    fn start() -> Option<Self> {
        let install_bin = find_binary(&["mariadb-install-db", "mysql_install_db"])?;
        let daemon_bin = find_binary(&[
            "mariadbd",
            "/usr/sbin/mariadbd",
            "mysqld",
            "/usr/sbin/mysqld",
        ])?;
        let _client_bin = find_binary(&["mariadb", "mysql"])?;

        let dir = TempDir::new("mariadbd");
        let data_dir = dir.path().join("data");
        let socket = dir.path().join("mariadb.sock");
        let pid_file = dir.path().join("mariadb.pid");
        fs::create_dir_all(&data_dir).unwrap();

        let init_out = Command::new(&install_bin)
            .args([
                "--no-defaults",
                &format!("--datadir={}", data_dir.display()),
                "--auth-root-authentication-method=normal",
                "--skip-test-db",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("failed to execute mariadb-install-db");
        assert!(
            init_out.status.success(),
            "mariadb-install-db failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&init_out.stdout),
            String::from_utf8_lossy(&init_out.stderr)
        );

        let child = Command::new(&daemon_bin)
            .args([
                "--no-defaults",
                &format!("--datadir={}", data_dir.display()),
                &format!("--socket={}", socket.display()),
                &format!("--pid-file={}", pid_file.display()),
                &format!("--tmpdir={}", dir.path().display()),
                "--skip-networking",
                "--innodb-buffer-pool-size=16M",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("failed to spawn mariadbd");

        let mut instance = Self {
            _dir: dir,
            socket,
            child,
        };

        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if let Ok(Some(status)) = instance.child.try_wait() {
                panic!("mariadbd exited prematurely with status {status}");
            }
            if instance.socket.exists() && instance.run_sql_raw("SELECT 1").is_ok() {
                return Some(instance);
            }
            thread::sleep(Duration::from_millis(100));
        }
        panic!(
            "timed out waiting for mariadbd socket {}",
            instance.socket.display()
        );
    }

    fn run_sql_raw(&self, sql: &str) -> Result<String, String> {
        let client_bin = find_binary(&["mariadb", "mysql"]).unwrap();
        let out = Command::new(client_bin)
            .args([
                "--no-defaults",
                &format!("--socket={}", self.socket.display()),
                "--user=root",
                "--skip-ssl",
                "-N",
                "-B",
                "-e",
                sql,
            ])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).to_string());
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }
}

impl Drop for TempMariaDb {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn find_binary(candidates: &[&str]) -> Option<PathBuf> {
    for cand in candidates {
        let p = Path::new(cand);
        if p.is_absolute() && p.is_file() {
            return Some(p.to_path_buf());
        }
        if let Ok(out) = Command::new("which").arg(cand).output() {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !s.is_empty() {
                    return Some(PathBuf::from(s));
                }
            }
        }
    }
    None
}

fn run_mariadb_cli(socket: &Path, user: &str, password: &str, db: &str, sql: &str) -> String {
    let client_bin = find_binary(&["mariadb", "mysql"]).expect("mariadb CLI missing");
    let mut cmd = Command::new(client_bin);
    cmd.args([
        "--no-defaults",
        &format!("--socket={}", socket.display()),
        &format!("--user={user}"),
        "--skip-ssl",
        "-N",
        "-B",
    ]);
    if !password.is_empty() {
        cmd.arg(format!("--password={password}"));
    }
    if !db.is_empty() {
        cmd.arg(db);
    }
    cmd.args(["-e", sql]);

    let out = cmd.output().expect("failed to run mariadb CLI");
    assert!(
        out.status.success(),
        "mariadb CLI failed for SQL `{sql}`:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .trim_end_matches(&['\r', '\n'][..])
        .to_string()
}

#[test]
fn converts_real_mariadb_database_and_serves_information_schema() {
    let Some(mariadb) = TempMariaDb::start() else {
        eprintln!("skipping test: mariadbd / mariadb-install-db not installed");
        return;
    };

    // 1. Provision test database, a passworded `mysql_native_password` user, and 3 realistic tables.
    let setup_sql = r#"
        CREATE DATABASE demo_app;
        CREATE USER 'migrator'@'localhost' IDENTIFIED VIA mysql_native_password USING PASSWORD('pw_test_99');
        GRANT SELECT, SHOW VIEW ON demo_app.* TO 'migrator'@'localhost';
        FLUSH PRIVILEGES;

        USE demo_app;
        CREATE TABLE match_stats (
            id INT PRIMARY KEY AUTO_INCREMENT,
            season INT NOT NULL,
            round_num SMALLINT NOT NULL,
            team_code VARCHAR(16) NOT NULL,
            score INT NOT NULL,
            efficiency DOUBLE NOT NULL,
            is_home TINYINT(1) NOT NULL,
            INDEX idx_season_team (season, team_code)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

        CREATE TABLE articles (
            article_id BIGINT PRIMARY KEY AUTO_INCREMENT,
            title VARCHAR(200) NOT NULL,
            body LONGTEXT NOT NULL,
            attachment LONGBLOB NULL,
            UNIQUE KEY uq_title (title)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

        CREATE TABLE meta_kv (
            meta_key VARCHAR(64) PRIMARY KEY,
            payload JSON NOT NULL,
            updated_at DATETIME NOT NULL,
            note TEXT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    "#;
    mariadb.run_sql_raw(setup_sql).expect("setup DDL failed");

    // 2. Seed realistic rows across all 3 tables (60 + 12 + 8 = 80 rows).
    let mut seed_sql = String::from("USE demo_app;\n");
    for i in 1..=60 {
        let team = if i % 3 == 0 {
            "HAW"
        } else if i % 3 == 1 {
            "FRE"
        } else {
            "SYD"
        };
        let eff = 0.5 + (i as f64) * 0.0125;
        let is_home = i % 2;
        seed_sql.push_str(&format!(
            "INSERT INTO match_stats (season, round_num, team_code, score, efficiency, is_home) VALUES (2026, {}, '{team}', {}, {eff:.4}, {is_home});\n",
            (i % 24) + 1,
            60 + i
        ));
    }
    for i in 1..=12 {
        let title = format!("Report #{i}: Quarter Summary");
        let body = format!("Line 1 for article {i} with 'single quotes' and utf8 — caf\u{00e9}!");
        if i % 2 == 0 {
            // Includes leading NUL, 0xFF, and PNG signature bytes to test lossless BLOB transfer.
            seed_sql.push_str(&format!(
                "INSERT INTO articles (title, body, attachment) VALUES ('{title}', '{}', X'00FF89504E470D0A{:02X}');\n",
                body.replace('\'', "''"),
                i
            ));
        } else {
            seed_sql.push_str(&format!(
                "INSERT INTO articles (title, body, attachment) VALUES ('{title}', '{}', NULL);\n",
                body.replace('\'', "''")
            ));
        }
    }
    for i in 1..=8 {
        let note_sql = if i % 2 == 0 {
            format!("'note-{i}'")
        } else {
            "NULL".to_string()
        };
        seed_sql.push_str(&format!(
            "INSERT INTO meta_kv (meta_key, payload, updated_at, note) VALUES ('cfg_{i}', '{{\"idx\":{i},\"active\":true}}', '2026-01-0{i} 12:30:00', {note_sql});\n"
        ));
    }
    mariadb.run_sql_raw(&seed_sql).expect("seed INSERT failed");

    // 3. Convert using `mysql_native_password` auth over Unix socket with small batch size (17)
    //    to exercise multi-batch MVCC commits.
    let out_dir = TempDir::new("out");
    let dinky_path = out_dir.path().join("demo_app.dinky");
    let convert_cfg = LegacyWireImportConfig {
        socket: Some(mariadb.socket.clone()),
        tcp_addr: None,
        user: "migrator".to_string(),
        password: Some("pw_test_99".to_string()),
        database: "demo_app".to_string(),
        batch_size: 17,
    };
    let report = import_from_legacy_wire(
        &convert_cfg,
        &dinky_path,
        DinkyConfig::for_profile(NamedProfile::HtapFast),
    )
    .expect("import_from_legacy_wire (native password) failed");

    assert_eq!(report.database, "demo_app");
    assert_eq!(report.tables, 3);
    assert_eq!(report.total_rows, 80);
    assert!(report.dinky_bytes > 0);
    assert_eq!(
        report.table_counts,
        vec![
            ("articles".to_string(), 12),
            ("match_stats".to_string(), 60),
            ("meta_kv".to_string(), 8),
        ]
    );

    // 4. Verify blank/`unix_socket` root auth works identically into a second `.dinky` file.
    let dinky_root_path = out_dir.path().join("demo_app_root.dinky");
    let root_cfg = LegacyWireImportConfig {
        socket: Some(mariadb.socket.clone()),
        tcp_addr: None,
        user: "root".to_string(),
        password: None,
        database: "demo_app".to_string(),
        batch_size: 0,
    };
    let root_report = import_from_legacy_wire(
        &root_cfg,
        &dinky_root_path,
        DinkyConfig::for_profile(NamedProfile::HtapFast),
    )
    .expect("import_from_legacy_wire (unix_socket blank auth) failed");
    assert_eq!(root_report.total_rows, 80);

    // 5. Inspect converted `.dinky` directly to confirm exact type & value fidelity.
    {
        let db = Database::open(
            &dinky_path,
            DinkyConfig::for_profile(NamedProfile::HtapFast),
        )
        .expect("reopen converted dinky");
        let engine = db.query_engine();

        // Check `match_stats` sample row (int, float, bool).
        let ExecResult::Rows { rows, .. } = engine
            .execute_sql(
                "SELECT id, season, team_code, score, efficiency, is_home FROM match_stats WHERE id = 10",
            )
            .unwrap()
        else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][0], Value::Int(10));
        assert_eq!(rows[0][1], Value::Int(2026));
        assert_eq!(rows[0][2], Value::Text("FRE".to_string()));
        assert_eq!(rows[0][3], Value::Int(70));
        if let Value::Float(eff) = rows[0][4] {
            assert!((eff - 0.625).abs() < 1e-6, "unexpected efficiency {eff}");
        } else {
            panic!("expected Float efficiency, got {:?}", rows[0][4]);
        }
        assert_eq!(rows[0][5], Value::Bool(false));

        // Check `articles` nullable blob (even = exact bytes, odd = NULL) & UTF-8 text.
        let ExecResult::Rows { rows, .. } = engine
            .execute_sql("SELECT article_id, body, attachment FROM articles WHERE article_id = 2")
            .unwrap()
        else {
            panic!("expected rows");
        };
        assert_eq!(
            rows[0][1],
            Value::Text("Line 1 for article 2 with 'single quotes' and utf8 — caf\u{00e9}!".into())
        );
        assert_eq!(
            rows[0][2],
            Value::Blob(vec![0x00, 0xFF, 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x02])
        );

        let ExecResult::Rows { rows, .. } = engine
            .execute_sql("SELECT attachment FROM articles WHERE article_id = 3")
            .unwrap()
        else {
            panic!("expected rows");
        };
        assert_eq!(rows[0][0], Value::Null);

        // Check `meta_kv` JSON payload + timestamp (2026-01-01 12:30:00 UTC = 1_767_270_600).
        let ExecResult::Rows { rows, .. } = engine
            .execute_sql("SELECT payload, updated_at, note FROM meta_kv WHERE meta_key = 'cfg_1'")
            .unwrap()
        else {
            panic!("expected rows");
        };
        assert_eq!(
            rows[0][0],
            Value::Text("{\"idx\":1,\"active\":true}".to_string())
        );
        assert_eq!(rows[0][1], Value::Timestamp(1_767_270_600));
        assert_eq!(rows[0][2], Value::Null);
    }

    // 6. Serve the converted `.dinky` file via `DinkySqlServer` and verify real `mariadb` CLI
    //    queries including `INFORMATION_SCHEMA.TABLES`, `INFORMATION_SCHEMA.COLUMNS`,
    //    `SHOW COLUMNS`, and `LAST_INSERT_ID()` on both `id` and non-`id` PK columns.
    let dinky_sock = out_dir.path().join("dinky_sql.sock");
    let mut srv_cfg = SqlServerConfig::unix(out_dir.path(), &dinky_sock);
    srv_cfg.password = Some("srv_pw".to_string());
    let srv = DinkySqlServer::start(srv_cfg).expect("DinkySqlServer start failed");

    let count_out = run_mariadb_cli(
        &dinky_sock,
        "root",
        "srv_pw",
        "demo_app",
        "SELECT COUNT(*) FROM match_stats;",
    );
    assert_eq!(count_out, "60");

    let tables_out = run_mariadb_cli(
        &dinky_sock,
        "root",
        "srv_pw",
        "demo_app",
        "SELECT TABLE_NAME, ENGINE, TABLE_TYPE FROM INFORMATION_SCHEMA.TABLES WHERE table_schema = DATABASE() ORDER BY table_name;",
    );
    assert_eq!(
        tables_out,
        "articles\tdinkydb\tBASE TABLE\nmatch_stats\tdinkydb\tBASE TABLE\nmeta_kv\tdinkydb\tBASE TABLE"
    );

    let cols_out = run_mariadb_cli(
        &dinky_sock,
        "root",
        "srv_pw",
        "demo_app",
        "SELECT column_name, data_type, is_nullable, column_key, extra FROM information_schema.columns WHERE table_schema = 'demo_app' AND table_name = 'articles' ORDER BY ordinal_position;",
    );
    assert_eq!(
        cols_out,
        "article_id\tbigint\tNO\tPRI\tauto_increment\ntitle\ttext\tNO\t\t\nbody\ttext\tNO\t\t\nattachment\tblob\tYES\t\t"
    );

    let count_is = run_mariadb_cli(
        &dinky_sock,
        "root",
        "srv_pw",
        "demo_app",
        "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'demo_app' AND table_name LIKE 'meta%';",
    );
    assert_eq!(count_is, "1");

    let show_cols = run_mariadb_cli(
        &dinky_sock,
        "root",
        "srv_pw",
        "demo_app",
        "SHOW COLUMNS FROM meta_kv;",
    );
    assert!(show_cols.contains("meta_key\ttext\tNO\tPRI"));
    // MariaDB reports `JSON` columns as `longtext` in `SHOW COLUMNS`, while MySQL reports `json`.
    assert!(
        show_cols.contains("payload\tjson\tNO\t") || show_cols.contains("payload\ttext\tNO\t"),
        "unexpected SHOW COLUMNS output:\n{show_cols}"
    );
    assert!(show_cols.contains("updated_at\ttimestamp\tNO\t"));

    // Explicit insert on non-`id` integer PK (`article_id`) updates `LAST_INSERT_ID()`.
    let last_id_out = run_mariadb_cli(
        &dinky_sock,
        "root",
        "srv_pw",
        "demo_app",
        "INSERT INTO articles (article_id, title, body, attachment) VALUES (999, 'Extra', 'Body', NULL); SELECT LAST_INSERT_ID();",
    );
    assert_eq!(last_id_out, "999");

    // Subsequent `AUTO_INCREMENT` insert omitting `article_id` advances past migrated/explicit rows
    // and updates `LAST_INSERT_ID()`.
    let auto_id_out = run_mariadb_cli(
        &dinky_sock,
        "root",
        "srv_pw",
        "demo_app",
        "INSERT INTO articles (title, body, attachment) VALUES ('Auto', 'AutoBody', NULL); SELECT LAST_INSERT_ID();",
    );
    let auto_id: u64 = auto_id_out
        .parse()
        .expect("expected numeric AUTO_INCREMENT LAST_INSERT_ID()");
    assert!(
        auto_id > 12,
        "expected AUTO_INCREMENT id > 12 after migration, got {auto_id}"
    );

    srv.shutdown();
}

#[test]
fn converts_mariadb_vector_and_bit_columns_losslessly() {
    let Some(mariadb) = TempMariaDb::start() else {
        eprintln!("skipping test: mariadbd / mariadb-install-db not installed");
        return;
    };

    mariadb
        .run_sql_raw("CREATE DATABASE vec_app;")
        .expect("CREATE DATABASE vec_app failed");

    // Probe MariaDB 11.7+ VECTOR support so older MariaDB versions skip gracefully.
    let vector_ddl = r#"
        USE vec_app;
        CREATE TABLE semantic_docs (
            id BIGINT PRIMARY KEY AUTO_INCREMENT,
            title VARCHAR(128) NOT NULL,
            embedding VECTOR(4) NOT NULL,
            opt_embedding VECTOR(4) NULL,
            flags BIT(8) NOT NULL,
            VECTOR INDEX idx_embedding (embedding) M=8 DISTANCE=cosine
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    "#;
    if let Err(err) = mariadb.run_sql_raw(vector_ddl) {
        eprintln!("skipping VECTOR test: installed mariadbd lacks VECTOR support ({err})");
        return;
    }

    // Seed rows with negative floats (0xBD/0xBF high bytes invalid in UTF-8), nullable VECTOR,
    // and BIT(8) values with high bit set (0x80) and ASCII digit byte (0x31 = 49).
    let seed_sql = r#"
        USE vec_app;
        INSERT INTO semantic_docs (title, embedding, opt_embedding, flags) VALUES
            ('doc-1', VEC_FromText('[-0.074696, -0.053363, -0.019566, 0.991234]'), VEC_FromText('[1.0, 0.0, -1.0, 0.5]'), b'10000000'),
            ('doc-2', VEC_FromText('[0.25, -0.5, 0.75, -1.25]'), NULL, b'00110001');
    "#;
    mariadb
        .run_sql_raw(seed_sql)
        .expect("seed VECTOR rows failed");

    let out_dir = TempDir::new("vec_out");
    let dinky_path = out_dir.path().join("vec_app.dinky");
    let cfg = LegacyWireImportConfig {
        socket: Some(mariadb.socket.clone()),
        tcp_addr: None,
        user: "root".to_string(),
        password: None,
        database: "vec_app".to_string(),
        batch_size: 16,
    };
    let report = import_from_legacy_wire(
        &cfg,
        &dinky_path,
        DinkyConfig::for_profile(NamedProfile::HtapFast),
    )
    .expect("import_from_legacy_wire on VECTOR + BIT table failed");
    assert_eq!(report.tables, 1);
    assert_eq!(report.total_rows, 2);

    let db = Database::open(
        &dinky_path,
        DinkyConfig::for_profile(NamedProfile::HtapFast),
    )
    .expect("reopen vec_app.dinky");
    let engine = db.query_engine();

    let ExecResult::Rows { rows, .. } = engine
        .execute_sql(
            "SELECT id, title, embedding, opt_embedding, flags FROM semantic_docs ORDER BY id",
        )
        .expect("select migrated semantic_docs")
    else {
        panic!("expected rows");
    };
    assert_eq!(rows.len(), 2);

    // Row 1: verify exact little-endian f32 packed vector bytes + BIT(8) = 0x80 (128).
    let expected_v1: Vec<u8> = [-0.074696_f32, -0.053363_f32, -0.019566_f32, 0.991234_f32]
        .iter()
        .flat_map(|f| f.to_le_bytes())
        .collect();
    let expected_opt1: Vec<u8> = [1.0_f32, 0.0_f32, -1.0_f32, 0.5_f32]
        .iter()
        .flat_map(|f| f.to_le_bytes())
        .collect();
    assert_eq!(rows[0][1], Value::Text("doc-1".to_string()));
    assert_eq!(rows[0][2], Value::Blob(expected_v1));
    assert_eq!(rows[0][3], Value::Blob(expected_opt1));
    assert_eq!(rows[0][4], Value::Int(128));

    // Row 2: verify NULL VECTOR + BIT(8) = 0x31 (49, not ASCII '1').
    let expected_v2: Vec<u8> = [0.25_f32, -0.5_f32, 0.75_f32, -1.25_f32]
        .iter()
        .flat_map(|f| f.to_le_bytes())
        .collect();
    assert_eq!(rows[1][1], Value::Text("doc-2".to_string()));
    assert_eq!(rows[1][2], Value::Blob(expected_v2));
    assert_eq!(rows[1][3], Value::Null);
    assert_eq!(rows[1][4], Value::Int(49));
}
