use std::time::{SystemTime, UNIX_EPOCH};

use dinkydb::{AutoTuneConfig, AutoTuneMode, AutoTuneOverrides, Value};
use dinkydb_server::{DinkySqlServer, SqlServerConfig};
use dinkydb_wire_client::{ClientPolicy, EndpointSpec, MorselOutcome, WorkerSession};

fn tmp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("dinkydb_wire_hardening_{tag}_{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn wire_client_plan_cache_overflow_over_256_shapes_never_panics() {
    let dir = tmp_dir("plan_overflow");
    // Seed initial `default.dinky` so `SelectDb("default")` finds it on connect.
    {
        let db = dinkydb::Database::open(
            dir.join("default.dinky"),
            dinkydb::DinkyConfig::for_profile(dinkydb::NamedProfile::EdgeFlash),
        )
        .unwrap();
        db.checkpoint().unwrap();
    }
    let sock = dir.join("dinkydb.sock");
    let mut cfg = SqlServerConfig::unix(&dir, &sock);
    cfg.enable_legacy_sql_wire = false;
    cfg.auto_tune = AutoTuneConfig {
        mode: AutoTuneMode::Server,
        ..Default::default()
    };
    cfg.auto_tune_overrides = AutoTuneOverrides {
        max_open_dbs: Some(4),
        ..Default::default()
    };

    let srv = DinkySqlServer::start(cfg).expect("start autotuned server");
    let plan = srv.autotune_plan().expect("autotune plan populated");
    assert_eq!(plan.mode, AutoTuneMode::Server);
    assert!(plan.swizzled_node_cap >= 32);

    let endpoint = EndpointSpec::Unix {
        socket_path: sock.clone(),
        timeout_ms: 5000,
    };
    let mut policy = ClientPolicy {
        plan_cache_capacity: 32, // Small cap to rapidly trigger W-TinyLFU rejections
        ..Default::default()
    };
    policy.allowed_socket_dirs.push(dir.clone());

    let mut sess = WorkerSession::connect(endpoint, "default", policy).expect("connect");
    sess.query_morsel("CREATE TABLE kv (id INT PRIMARY KEY, val INT);", &[], &[])
        .unwrap();
    sess.query_morsel("INSERT INTO kv VALUES (1, 100);", &[], &[])
        .unwrap();

    // Heat 32 distinct hot shapes so all cache slots have frequency >= 5.
    for i in 0..32 {
        let sql = format!("SELECT val + {i} AS hot_col FROM kv WHERE id = ?");
        for _ in 0..5 {
            let v = sess
                .query_scalar(&sql, &[Value::Int(1)], &[])
                .expect("hot scalar");
            assert_eq!(v, Some(Value::Int(100 + i)));
        }
    }

    // Now fire 120 one-hit distinct SQL shapes (frequency = 1 < victim frequency 5):
    // W-TinyLFU rejects them; previously this panicked with `expect("plan just admitted")`!
    for i in 0..120 {
        let sql = format!("SELECT val + {i} AS cold_{i} FROM kv WHERE id = ?");
        let v = sess
            .query_scalar(&sql, &[Value::Int(1)], &[])
            .expect("cold rejected scalar must not panic");
        assert_eq!(v, Some(Value::Int(100 + i)));

        let sql_m = format!("SELECT id, val + {i} AS m_{i} FROM kv WHERE id = ?");
        match sess
            .query_morsel(&sql_m, &[Value::Int(1)], &[])
            .expect("cold rejected morsel must not panic")
        {
            MorselOutcome::Morsel(m) => assert_eq!(m.row_count, 1),
            other => panic!("unexpected morsel outcome: {other:?}"),
        }
    }

    // Exercise `max_open_dbs = 4` LRU eviction across 7 databases + `use_database` tx/stmt hygiene.
    for db_idx in 0..7 {
        let db_name = format!("tenant_{db_idx}");
        sess.query_morsel(
            &format!("CREATE DATABASE IF NOT EXISTS {db_name};"),
            &[],
            &[],
        )
        .unwrap();
        sess.use_database(&db_name).unwrap();
        sess.query_morsel(
            "CREATE TABLE IF NOT EXISTS items (id INT PRIMARY KEY, n INT);",
            &[],
            &[],
        )
        .unwrap();
        sess.query_morsel(
            "INSERT INTO items VALUES (?, ?);",
            &[Value::Int(1), Value::Int(db_idx)],
            &[],
        )
        .unwrap();
        // Open an uncommitted tx then switch DB: must cleanly roll back without corrupting next DB.
        sess.begin(false).unwrap();
        sess.query_morsel("INSERT INTO items VALUES (999, 999);", &[], &[])
            .unwrap();
    }

    // Revisit all 7 databases and confirm committed row exists and uncommitted row 999 was rolled back.
    for db_idx in 0..7 {
        let db_name = format!("tenant_{db_idx}");
        sess.use_database(&db_name).unwrap();
        let cnt = sess
            .query_scalar("SELECT COUNT(*) FROM items;", &[], &[])
            .unwrap();
        assert_eq!(cnt, Some(Value::Int(1)), "db {db_name} rollback check");
    }

    drop(sess);
    srv.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
