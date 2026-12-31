//! MVCC isolation verification suite + Multi-Seed Deterministic Simulation Testing (DST)
//! crash-recovery proof for `dinkydb`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Barrier};
use std::thread;

use dinkydb::{
    encode_u64_key, Database, DinkyConfig, DurabilityMode, IsolationMode, NamedProfile, TxError,
};
use dinkydb_math::SplitMix64;
use dinkydb_sim::{FaultConfig, SimStorageIo, SimWalIo};

fn open_sim_db(
    seed: u64,
    isolation: IsolationMode,
    durability: DurabilityMode,
) -> (Database, Arc<SimStorageIo>, Arc<SimWalIo>) {
    let mut cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
    cfg.page_size_bytes = 4096;
    cfg.isolation = isolation;
    cfg.durability = durability;
    let sim_io = Arc::new(SimStorageIo::new(
        seed,
        cfg.page_size_bytes,
        FaultConfig {
            bitrot_prob: 0.0,
            torn_write_prob: 0.5,
            misdirect_prob: 0.0,
        },
    ));
    let sim_wal = Arc::new(SimWalIo::new(seed ^ 0x9e37_79b9, 0.75));
    let db = Database::open_with_io(sim_io.clone(), sim_wal.clone(), cfg).unwrap();
    (db, sim_io, sim_wal)
}

#[test]
fn isolation_blocks_dirty_read_and_non_repeatable_read() {
    let (db, _, _) = open_sim_db(1, IsolationMode::Si, DurabilityMode::StrictFsync);
    db.create_table("acct").unwrap();

    let mut init = db.begin();
    init.put("acct", b"k1", b"v1").unwrap();
    init.commit().unwrap();

    let mut t1 = db.begin();
    let mut t2 = db.begin();

    // T2 writes uncommitted value -> T1 MUST NOT see dirty write.
    t2.put("acct", b"k1", b"v2").unwrap();
    assert_eq!(t1.get("acct", b"k1").unwrap(), Some(b"v1".to_vec()));

    // T2 commits -> T1 pinned to earlier snapshot MUST STILL see v1 (no non-repeatable read).
    t2.commit().unwrap();
    assert_eq!(t1.get("acct", b"k1").unwrap(), Some(b"v1".to_vec()));
    t1.commit().unwrap();

    // New transaction T3 sees committed v2.
    let mut t3 = db.begin();
    assert_eq!(t3.get("acct", b"k1").unwrap(), Some(b"v2".to_vec()));
}

#[test]
fn isolation_blocks_lost_update_in_si_and_ssi() {
    for iso in [IsolationMode::Si, IsolationMode::Ssi] {
        let (db, _, _) = open_sim_db(2, iso, DurabilityMode::StrictFsync);
        db.create_table("acct").unwrap();
        let mut init = db.begin();
        init.put("acct", b"bal", b"100").unwrap();
        init.commit().unwrap();

        let mut t1 = db.begin_with(iso);
        let mut t2 = db.begin_with(iso);
        assert_eq!(t1.get("acct", b"bal").unwrap(), Some(b"100".to_vec()));
        assert_eq!(t2.get("acct", b"bal").unwrap(), Some(b"100".to_vec()));

        t1.put("acct", b"bal", b"110").unwrap();
        t2.put("acct", b"bal", b"120").unwrap();

        t1.commit().unwrap();
        let err = t2.commit().unwrap_err();
        assert!(
            matches!(err, TxError::WriteConflict { .. }),
            "expected WriteConflict under {iso:?}, got {err:?}"
        );
    }
}

#[test]
fn isolation_write_skew_allowed_in_si_and_prevented_in_ssi() {
    // Doctors on call: invariant requires at least 1 doctor on call.
    // 1. Under SI: disjoint writes to doc_a and doc_b BOTH commit (classic SI write skew).
    let (db_si, _, _) = open_sim_db(3, IsolationMode::Si, DurabilityMode::StrictFsync);
    db_si.create_table("doctors").unwrap();
    let mut init = db_si.begin();
    init.put("doctors", b"alice", b"on").unwrap();
    init.put("doctors", b"bob", b"on").unwrap();
    init.commit().unwrap();

    let mut t1 = db_si.begin_with(IsolationMode::Si);
    let mut t2 = db_si.begin_with(IsolationMode::Si);
    let _ = (
        t1.get("doctors", b"alice").unwrap(),
        t1.get("doctors", b"bob").unwrap(),
    );
    let _ = (
        t2.get("doctors", b"alice").unwrap(),
        t2.get("doctors", b"bob").unwrap(),
    );
    t1.put("doctors", b"alice", b"off").unwrap();
    t2.put("doctors", b"bob", b"off").unwrap();
    t1.commit().unwrap();
    t2.commit().unwrap(); // SI permits disjoint write skew.

    // 2. Under SSI: T2 MUST abort with SerializationFailure!
    let (db_ssi, _, _) = open_sim_db(4, IsolationMode::Ssi, DurabilityMode::StrictFsync);
    db_ssi.create_table("doctors").unwrap();
    let mut init = db_ssi.begin();
    init.put("doctors", b"alice", b"on").unwrap();
    init.put("doctors", b"bob", b"on").unwrap();
    init.commit().unwrap();

    let mut s1 = db_ssi.begin_with(IsolationMode::Ssi);
    let mut s2 = db_ssi.begin_with(IsolationMode::Ssi);
    let _ = (
        s1.get("doctors", b"alice").unwrap(),
        s1.get("doctors", b"bob").unwrap(),
    );
    let _ = (
        s2.get("doctors", b"alice").unwrap(),
        s2.get("doctors", b"bob").unwrap(),
    );
    s1.put("doctors", b"alice", b"off").unwrap();
    s2.put("doctors", b"bob", b"off").unwrap();
    s1.commit().unwrap();
    assert!(matches!(s2.commit(), Err(TxError::SerializationFailure)));
}

#[test]
fn isolation_ssi_blocks_phantom_range_skew() {
    let (db, _, _) = open_sim_db(5, IsolationMode::Ssi, DurabilityMode::StrictFsync);
    db.create_table("items").unwrap();
    let mut init = db.begin();
    init.put("items", &encode_u64_key(10), b"a").unwrap();
    init.commit().unwrap();

    let mut t1 = db.begin_with(IsolationMode::Ssi);
    let mut t2 = db.begin_with(IsolationMode::Ssi);

    // T1 scans [10..=20] and writes summary key 99.
    let rows = t1
        .scan_range("items", &encode_u64_key(10), &encode_u64_key(20))
        .unwrap();
    assert_eq!(rows.len(), 1);
    t1.put("items", &encode_u64_key(99), b"count=1").unwrap();

    // T2 inserts phantom key 15 into T1's scanned range and commits first.
    t2.put("items", &encode_u64_key(15), b"phantom").unwrap();
    t2.commit().unwrap();

    // T1 MUST fail SSI validation because key 15 intersected its scanned range!
    assert!(matches!(t1.commit(), Err(TxError::SerializationFailure)));
}

#[test]
fn concurrent_8_writers_group_commit_zero_lost_writes() {
    let (db, _, _) = open_sim_db(6, IsolationMode::Si, DurabilityMode::GroupCommit);
    db.create_table("events").unwrap();
    let db = Arc::new(db);

    let writers = 8usize;
    let per_writer = 60u64;
    let barrier = Arc::new(Barrier::new(writers));
    let mut handles = Vec::new();
    for w in 0..writers {
        let d = Arc::clone(&db);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for j in 0..per_writer {
                let id = (w as u64) * 1000 + j;
                d.run_tx(4, |tx| {
                    tx.put(
                        "events",
                        &encode_u64_key(id),
                        format!("w{w}-{j}").as_bytes(),
                    )
                })
                .unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let mut verify = db.begin();
    let all = verify
        .scan_range("events", &encode_u64_key(0), &encode_u64_key(u64::MAX))
        .unwrap();
    assert_eq!(all.len(), writers * per_writer as usize);
}

#[test]
fn dst_256_seeds_power_cut_and_torn_wal_matches_oracle() {
    let seed_count: u64 = std::env::var("DINKY_DST_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(256);

    for seed in 1..=seed_count {
        let mut rng = SplitMix64::new(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let (mut db, sim_io, sim_wal) =
            open_sim_db(seed, IsolationMode::Si, DurabilityMode::StrictFsync);
        db.create_table("kv").unwrap();

        let mut oracle: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let mut cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
        cfg.page_size_bytes = 4096;
        cfg.durability = DurabilityMode::StrictFsync;

        let ops_per_seed = 40usize;
        for step in 0..ops_per_seed {
            let action = rng.next_u64() % 10;
            if action == 0 && step > 0 {
                // Checkpoint to B+Trees + truncate WAL.
                db.checkpoint().unwrap();
            } else if action == 1 {
                // Simulate sudden power cut (plus optional unsynced torn WAL tail) & cold reopen!
                // Append an unsynced bogus partial tail to simulate power loss mid-write.
                let _ = dinkydb::WalIo::append(sim_wal.as_ref(), b"DWAL\x99\x00\x00\x00torn-tail");
                sim_io.simulate_power_cut();
                sim_wal.simulate_power_cut();

                // Reopen fresh engine from crashed disks and verify 100% oracle parity.
                db = Database::open_with_io(sim_io.clone(), sim_wal.clone(), cfg.clone()).unwrap();
                let mut rtx = db.begin();
                let recovered = rtx
                    .scan_range("kv", &encode_u64_key(0), &encode_u64_key(u64::MAX))
                    .unwrap();
                let rec_map: BTreeMap<Vec<u8>, Vec<u8>> = recovered.into_iter().collect();
                assert_eq!(rec_map, oracle, "DST mismatch on seed={seed}, step={step}!");
            } else {
                // Multi-key atomic transaction (puts, deletes, occasional >1024 B BlobExtent payload).
                let batch_len = 1 + (rng.next_u64() as usize % 3);
                let mut tx = db.begin();
                let mut staged: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
                for _ in 0..batch_len {
                    let k = encode_u64_key(rng.next_u64() % 64).to_vec();
                    if rng.next_u64() % 4 == 0 {
                        tx.delete("kv", &k).unwrap();
                        staged.push((k, None));
                    } else {
                        let vlen = if rng.next_u64() % 15 == 0 {
                            1600 // out-of-line BlobExtent
                        } else {
                            8 + (rng.next_u64() as usize % 48)
                        };
                        let fill = (rng.next_u64() & 0xFF) as u8;
                        let v = vec![fill; vlen];
                        tx.put("kv", &k, &v).unwrap();
                        staged.push((k, Some(v)));
                    }
                }
                if rng.next_u64() % 5 == 0 {
                    // Explicit rollback -> oracle unchanged!
                    tx.rollback();
                } else {
                    tx.commit().unwrap();
                    for (k, v_opt) in staged {
                        match v_opt {
                            Some(v) => {
                                oracle.insert(k, v);
                            }
                            None => {
                                oracle.remove(&k);
                            }
                        }
                    }
                }
            }
        }

        // Final forced crash + reopen verification for every seed.
        sim_io.simulate_power_cut();
        sim_wal.simulate_power_cut();
        let reopened = Database::open_with_io(sim_io, sim_wal, cfg).unwrap();
        let mut rtx = reopened.begin();
        let final_map: BTreeMap<Vec<u8>, Vec<u8>> = rtx
            .scan_range("kv", &encode_u64_key(0), &encode_u64_key(u64::MAX))
            .unwrap()
            .into_iter()
            .collect();
        assert_eq!(
            final_map, oracle,
            "final DST verification failed on seed={seed}"
        );
    }
}

#[test]
fn dst_sql_ddl_dml_vacuum_and_power_cuts() {
    use dinkydb::{ExecResult, Value};

    let seed_count: u64 = std::env::var("DINKY_DST_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(32);

    for seed in 1..=seed_count {
        let mut rng = SplitMix64::new(seed.wrapping_mul(0x517C_C1B7_2722_0A95));
        let (mut db, sim_io, sim_wal) = open_sim_db(
            seed + 10_000,
            IsolationMode::Si,
            DurabilityMode::StrictFsync,
        );
        let mut engine = db.query_engine();
        engine
            .execute_sql(
                "CREATE TABLE ledger (
                    id INT PRIMARY KEY,
                    code TEXT NOT NULL COLLATE NOCASE,
                    amt DECIMAL(18, 2) NOT NULL
                 );
                 CREATE INDEX idx_ledger_code ON ledger(code);",
            )
            .unwrap();
        db.checkpoint().unwrap();

        let mut oracle: BTreeMap<i64, (String, String)> = BTreeMap::new();
        let mut cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
        cfg.page_size_bytes = 4096;
        cfg.durability = DurabilityMode::StrictFsync;

        for step in 0..40usize {
            let op = rng.next_u64() % 12;
            match op {
                0 if step > 0 => {
                    db.checkpoint().unwrap();
                }
                1 => {
                    engine.execute_sql("VACUUM;").unwrap();
                }
                2 => {
                    let _ =
                        dinkydb::WalIo::append(sim_wal.as_ref(), b"DWAL\xAA\x55\x00\x00partial");
                    sim_io.simulate_power_cut();
                    sim_wal.simulate_power_cut();
                    db = Database::open_with_io(sim_io.clone(), sim_wal.clone(), cfg.clone())
                        .unwrap();
                    engine = db.query_engine();
                }
                3 => {
                    let id = (rng.next_u64() % 30) as i64;
                    engine.execute_sql("BEGIN; SAVEPOINT s1;").unwrap();
                    engine
                        .execute_sql(&format!(
                            "INSERT INTO ledger VALUES ({id}, 'TMP', 99.99) ON CONFLICT (id) DO UPDATE SET amt = 99.99;"
                        ))
                        .unwrap();
                    engine
                        .execute_sql("ROLLBACK TO SAVEPOINT s1; COMMIT;")
                        .unwrap();
                }
                4 | 5 => {
                    let id = (rng.next_u64() % 30) as i64;
                    engine
                        .execute_sql(&format!("DELETE FROM ledger WHERE id = {id};"))
                        .unwrap();
                    oracle.remove(&id);
                }
                _ => {
                    let id = (rng.next_u64() % 30) as i64;
                    let code_idx = rng.next_u64() % 5;
                    let code = if rng.next_u64() % 2 == 0 {
                        format!("c{code_idx}")
                    } else {
                        format!("C{code_idx}")
                    };
                    let cents = (rng.next_u64() % 10_000) as i64;
                    let amt = format!("{}.{:02}", cents / 100, cents % 100);
                    engine
                        .execute_sql(&format!(
                            "INSERT INTO ledger VALUES ({id}, '{code}', {amt})
                             ON CONFLICT (id) DO UPDATE SET code = '{code}', amt = {amt};"
                        ))
                        .unwrap();
                    oracle.insert(id, (code, amt));
                }
            }

            // Verify both table scan and secondary NOCASE index lookup stay in sync with oracle.
            let ExecResult::Rows { rows, .. } = engine
                .execute_sql("SELECT id, code, CAST(amt AS TEXT) FROM ledger ORDER BY id;")
                .unwrap()
            else {
                panic!("expected rows");
            };
            let got: BTreeMap<i64, (String, String)> = rows
                .into_iter()
                .map(|r| match (r[0].clone(), r[1].clone(), r[2].clone()) {
                    (Value::Int(id), Value::Text(c), Value::Text(a)) => (id, (c, a)),
                    other => panic!("unexpected row shape: {other:?}"),
                })
                .collect();
            assert_eq!(got, oracle, "SQL DST mismatch on seed={seed} step={step}");

            let exp_c2 = oracle
                .values()
                .filter(|(c, _)| c.eq_ignore_ascii_case("c2"))
                .count() as i64;
            let ExecResult::Rows { rows: idx_rows, .. } = engine
                .execute_sql("SELECT COUNT(*) FROM ledger WHERE code = 'c2';")
                .unwrap()
            else {
                panic!("expected rows");
            };
            assert_eq!(
                idx_rows,
                vec![vec![Value::Int(exp_c2)]],
                "SQL DST index mismatch on seed={seed} step={step}"
            );
        }
    }
}

#[test]
fn dst_bitrot_and_misdirect_detection() {
    use dinkydb::IoError;
    use dinkydb::StorageIo;

    // 1. Single latent bit flip on a synced page must fail BLAKE3 authentication.
    let (db, sim_io, sim_wal) = open_sim_db(77, IsolationMode::Si, DurabilityMode::StrictFsync);
    db.create_table("t").unwrap();
    db.run_tx(4, |tx| tx.put("t", b"k1", b"hello-world-blake3"))
        .unwrap();
    db.checkpoint().unwrap();

    // Flip 1 bit on page 0 (superblock) and verify open rejects corrupted checksum.
    assert!(sim_io.inject_bitflip(0));
    let mut cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
    cfg.page_size_bytes = 4096;
    cfg.durability = DurabilityMode::StrictFsync;
    assert!(Database::open_with_io(sim_io, sim_wal, cfg).is_err());

    // 2. Misdirected write (page A landed at slot B) must fail MisdirectedWrite check.
    let mis_io = Arc::new(SimStorageIo::new(
        99,
        4096,
        FaultConfig {
            bitrot_prob: 0.0,
            torn_write_prob: 0.0,
            misdirect_prob: 1.0,
        },
    ));
    let mut frame = vec![0u8; 4096];
    dinkydb_io::encode_page_frame(1, 1, dinkydb_io::PageKind::RowBTreeLeaf, b"abc", &mut frame)
        .unwrap();
    mis_io.write_page_raw(1, &frame).unwrap();
    // Misdirected write landed on page_id 2 carrying header page_id 1.
    let mut read_buf = vec![0u8; 4096];
    mis_io.read_page_raw(2, &mut read_buf).unwrap();
    let err = dinkydb_io::verify_page_frame(2, &read_buf).unwrap_err();
    assert!(matches!(
        err,
        IoError::MisdirectedWrite {
            page_id: 2,
            found: 1
        }
    ));
}
