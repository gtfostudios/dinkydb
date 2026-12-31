use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use dinkydb::{
    AutoTuneConfig, AutoTuneMode, CoreError, Database, DinkyConfig, DurabilityMode, ExecResult,
    IoEngineMode, NamedProfile, Value,
};
use dinkydb_sim::{FaultConfig, SimStorageIo, SimWalIo};

fn tmp_db_path(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("dinkydb_hardening_{tag}_{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("test.dinky")
}

#[test]
fn toml_example_parses_strictly_with_autotune_and_profile_overrides() {
    let src = include_str!("../../../config/dinkydb.example.toml");
    let cfg = DinkyConfig::from_toml_str(src).expect("example TOML must parse strictly");
    assert_eq!(cfg.profile, NamedProfile::HtapFast);
    assert_eq!(cfg.buffer_pool_mib, 256); // overridden by [profiles.htap-fast]
    assert_eq!(cfg.page_size_bytes, 16_384);
    assert_eq!(cfg.io_engine, IoEngineMode::Auto);
    assert_eq!(cfg.conflict_retries, 4);
    assert_eq!(cfg.wal_max_mib, 64);
    assert_eq!(cfg.work_mem_bytes, Some(16 * 1024 * 1024));
    assert_eq!(cfg.auto_tune.mode, AutoTuneMode::Server);
    assert!(cfg.auto_tune.dynamic_stabilizer);
}

#[test]
fn advisory_file_lock_blocks_second_rw_writer_and_allows_read_only() {
    let path = tmp_db_path("flock");
    let mut cfg = DinkyConfig::for_profile(NamedProfile::EdgeFlash);
    cfg.io_engine = IoEngineMode::Posix;

    let db1 = Database::open(&path, cfg.clone()).expect("first RW open");
    db1.create_table("items").unwrap();
    db1.checkpoint().unwrap();

    // Second RW open on the same `.dinky` file must fail cleanly instead of silently corrupting.
    match Database::open(&path, cfg.clone()) {
        Ok(_) => panic!("second RW open must be rejected by advisory file lock"),
        Err(CoreError::Io(e)) => {
            assert!(
                e.to_string().contains("already locked") || e.to_string().contains("WouldBlock"),
                "unexpected lock error: {e}"
            );
        }
        Err(other) => panic!("expected IoError lock rejection, got {other:?}"),
    }

    // Read-only inspection open must still succeed while RW writer is active.
    let ro = Database::open_read_only(&path, cfg.clone()).expect("RO open while RW active");
    assert!(ro.table_names().iter().any(|t| t == "items"));
    drop(ro);
    drop(db1);

    // Reopening RW succeeds immediately after the first handle drops.
    let db2 = Database::open(&path, cfg).expect("RW reopen after close");
    assert!(db2.table_names().iter().any(|t| t == "items"));
}

#[test]
fn long_keys_over_1024_bytes_survive_scan_and_vacuum() {
    let path = tmp_db_path("long_keys");
    let mut cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
    cfg.io_engine = IoEngineMode::Posix;
    cfg.buffer_pool_mib = 16;

    let db = Database::open(&path, cfg).unwrap();
    let qe = db.query_engine();
    qe.execute_sql("CREATE TABLE docs (k TEXT PRIMARY KEY, v INT);")
        .unwrap();

    let long_key = "z".repeat(1400);
    qe.execute_sql_with_params(
        "INSERT INTO docs (k, v) VALUES (?, ?);",
        &[Value::Text(long_key.clone()), Value::Int(42)],
    )
    .unwrap();
    qe.execute_sql("INSERT INTO docs (k, v) VALUES ('short', 7);")
        .unwrap();

    // Full-table scan must include keys > 1024 bytes.
    match qe.execute_sql("SELECT COUNT(*) FROM docs;").unwrap() {
        ExecResult::Rows { rows, .. } => assert_eq!(rows[0][0], Value::Int(2)),
        other => panic!("unexpected result: {other:?}"),
    }

    // VACUUM must preserve keys > 1024 bytes (previously truncated at vec![0xFF; 1024]).
    qe.execute_sql("VACUUM;").unwrap();
    match qe.execute_sql("SELECT k, v FROM docs ORDER BY v;").unwrap() {
        ExecResult::Rows { rows, .. } => {
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0][0], Value::Text("short".into()));
            assert_eq!(rows[1][0], Value::Text(long_key));
            assert_eq!(rows[1][1], Value::Int(42));
        }
        other => panic!("unexpected result after vacuum: {other:?}"),
    }
}

#[test]
fn concurrent_sessions_bm25_updates_do_not_overwrite_each_other() {
    let path = tmp_db_path("bm25_shared");
    let mut cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
    cfg.io_engine = IoEngineMode::Posix;
    cfg.auto_tune = AutoTuneConfig {
        mode: AutoTuneMode::Embedded,
        ..Default::default()
    };

    let db = Database::open(&path, cfg).unwrap();
    let s1 = db.query_engine();
    s1.execute_sql("CREATE TABLE notes (id INT PRIMARY KEY, body TEXT);")
        .unwrap();
    s1.execute_sql("CREATE INDEX idx_notes_bm25 ON notes (body) USING bm25;")
        .unwrap();

    let s2 = db.query_engine();
    s1.execute_sql("INSERT INTO notes (id, body) VALUES (1, 'quantum entanglement physics');")
        .unwrap();
    s2.execute_sql("INSERT INTO notes (id, body) VALUES (2, 'rust embedded storage engine');")
        .unwrap();

    // Both sessions must see BOTH documents via the shared BM25 index (no deep-clone lost update).
    for (sess, query, expected_id) in [
        (&s1, "embedded storage", 2),
        (&s2, "quantum physics", 1),
        (&s1, "quantum physics", 1),
        (&s2, "embedded storage", 2),
    ] {
        let sql = format!(
            "SELECT id FROM notes WHERE bm25_match(body, '{query}') > 0 ORDER BY bm25_match(body, '{query}') DESC LIMIT 5;"
        );
        match sess.execute_sql(&sql).unwrap() {
            ExecResult::Rows { rows, .. } => {
                assert_eq!(rows.len(), 1, "query '{query}' missed indexed doc");
                assert_eq!(rows[0][0], Value::Int(expected_id));
            }
            other => panic!("unexpected bm25 result: {other:?}"),
        }
    }
}

#[test]
fn external_merge_sort_multipass_exceeds_32_runs_cleanly() {
    let path = tmp_db_path("multipass_sort");
    let mut cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
    cfg.io_engine = IoEngineMode::Posix;
    cfg.buffer_pool_mib = 16;

    let db = Database::open(&path, cfg).unwrap();
    let qe = db.query_engine();
    // Tiny work_mem forces >50 spill runs, exercising multi-pass K-way merge (MAX_MERGE_FANIN = 32).
    qe.set_work_mem_bytes(2048);
    qe.execute_sql("CREATE TABLE nums (id INT PRIMARY KEY, payload TEXT);")
        .unwrap();
    qe.execute_sql("BEGIN;").unwrap();
    for i in (0..1800i64).rev() {
        qe.execute_sql_with_params(
            "INSERT INTO nums (id, payload) VALUES (?, ?);",
            &[
                Value::Int(i),
                Value::Text(format!("row_payload_{i:06}_abcdefgh")),
            ],
        )
        .unwrap();
    }
    qe.execute_sql("COMMIT;").unwrap();

    match qe
        .execute_sql("SELECT id FROM nums ORDER BY payload ASC;")
        .unwrap()
    {
        ExecResult::Rows { rows, .. } => {
            assert_eq!(rows.len(), 1800);
            for (idx, row) in rows.iter().enumerate() {
                assert_eq!(row[0], Value::Int(idx as i64));
            }
        }
        other => panic!("unexpected sort result: {other:?}"),
    }
    let (sort_runs, _) = qe.spill_stats();
    assert!(
        sort_runs > 32,
        "expected >32 spill runs to trigger multi-pass merge, got {sort_runs}"
    );
}

#[test]
fn dst_group_commit_and_tiny_pool_eviction_thrashing() {
    // Tests DurabilityMode::GroupCommit under a tiny 4 MiB / 4 KiB-page pool with forced
    // eviction, checkpoints, and random power cuts across 16 deterministic seeds.
    for seed in 1u64..=16 {
        let faults = FaultConfig {
            bitrot_prob: 0.0,
            torn_write_prob: 0.35,
            misdirect_prob: 0.0,
        };
        let sim_io = Arc::new(SimStorageIo::new(seed, 4096, faults));
        let sim_wal = Arc::new(SimWalIo::new(seed ^ 0xA5A5_5A5A, 0.5));

        let mut cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
        cfg.page_size_bytes = 4096;
        cfg.buffer_pool_mib = 1; // tiny pool forcing heavy CLOCK evictions + dirty writebacks
        cfg.durability = DurabilityMode::GroupCommit;
        cfg.group_commit_window_us = 250;

        let mut db = Database::open_with_io(sim_io.clone(), sim_wal.clone(), cfg.clone()).unwrap();
        db.create_table("kv").unwrap();

        let mut oracle: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        for step in 0..120u64 {
            let key = format!("k{:04}", (step * 37 + seed) % 80).into_bytes();
            let val = vec![((step + seed) & 0xFF) as u8; 900]; // forces frequent page splits & evictions
            let mut tx = db.begin();
            if step % 9 == 0 {
                tx.delete("kv", &key).unwrap();
                tx.commit().unwrap();
                oracle.remove(&key);
            } else {
                tx.put("kv", &key, &val).unwrap();
                tx.commit().unwrap();
                oracle.insert(key, val);
            }
            if step % 25 == 0 {
                db.checkpoint().unwrap();
            }
            if step % 40 == 39 {
                // Simulate sudden power cut and reopen cleanly.
                drop(db);
                sim_io.simulate_power_cut();
                sim_wal.simulate_power_cut();
                db = Database::open_with_io(sim_io.clone(), sim_wal.clone(), cfg.clone()).unwrap();

                let mut ro = db.begin();
                let live: BTreeMap<Vec<u8>, Vec<u8>> =
                    ro.scan_all("kv").unwrap().into_iter().collect();
                ro.rollback();
                assert_eq!(live, oracle, "seed={seed} step={step} mismatch after crash");
            }
        }
    }
}
