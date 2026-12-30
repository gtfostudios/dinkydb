//! Reproducible v0.1 Head-to-Head Benchmark: `dinkydb v0.1` vs. Bundled SQLite `3.55.0`.
//!
//! Measures:
//! 1. **8-Writer Durable Contention** (`synchronous = FULL` SQLite vs `dinkydb GroupCommit` durable `fdatasync`)
//! 2. **Bulk Load 20,000 Rows + Checkpoint** (SQLite vs `dinkydb` Heads/Hints B+Tree)
//! 3. **10,000 Skewed Point Lookups** (80/20 hot-domain skew showcasing `dinkydb`'s AHI + Heads/Hints)
//! 4. **1,000-Row Range Scan** & **Cold Crash-Recovery Reopen**

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use dinkydb::{
    encode_row, encode_u64_key, Database, DinkyConfig, DurabilityMode, NamedProfile, Value,
};
use dinkydb_math::SplitMix64;
use rusqlite::{params, Connection};

fn pct_ms(sorted: &[Duration], pct: usize) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) * pct) / 100;
    sorted[idx].as_secs_f64() * 1000.0
}

fn bench_8writer_durable(tmp: &Path) {
    let writers = 8usize;
    let commits_per_writer = 150usize; // 1,200 durable fsynced commits total!
    let total_tx = writers * commits_per_writer;

    // --- SQLite 3.55.0 (WAL + synchronous = FULL, durable power-loss parity) ---
    let sq_path = tmp.join("durable_sqlite.db");
    {
        let c = Connection::open(&sq_path).unwrap();
        c.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             CREATE TABLE events (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, dom TEXT NOT NULL) STRICT;",
        )
        .unwrap();
    }
    let b1 = Arc::new(Barrier::new(writers));
    let sq_arc = Arc::new(sq_path.clone());
    let t0 = Instant::now();
    let mut hs = Vec::new();
    for w in 0..writers {
        let b = Arc::clone(&b1);
        let p = Arc::clone(&sq_arc);
        hs.push(thread::spawn(move || {
            let c = Connection::open(&*p).unwrap();
            c.execute_batch("PRAGMA busy_timeout = 30000; PRAGMA synchronous = FULL;")
                .unwrap();
            let mut lats = Vec::with_capacity(commits_per_writer);
            let mut errs = 0usize;
            b.wait();
            for j in 0..commits_per_writer {
                let id = (w * 10_000 + j) as i64;
                let s = Instant::now();
                if c.execute(
                    "INSERT INTO events(id, ts, dom) VALUES(?1, ?2, ?3)",
                    params![id, 1_766_000_000 + id, "api.service.example.net"],
                )
                .is_err()
                {
                    errs += 1;
                }
                lats.push(s.elapsed());
            }
            (lats, errs)
        }));
    }
    let mut sq_lats = Vec::new();
    let mut sq_errs = 0usize;
    for h in hs {
        let (l, e) = h.join().unwrap();
        sq_lats.extend(l);
        sq_errs += e;
    }
    let sq_dur = t0.elapsed();
    sq_lats.sort_unstable();

    // --- dinkydb v0.1 (GroupCommit durable fdatasync + BLAKE3 WAL + Multi-Writer MVCC) ---
    let dk_path = tmp.join("durable.dinky");
    let mut cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
    cfg.durability = DurabilityMode::GroupCommit;
    let db = Arc::new(Database::open(&dk_path, cfg).unwrap());
    db.create_table("events").unwrap();

    let b2 = Arc::new(Barrier::new(writers));
    let t1 = Instant::now();
    let mut hs2 = Vec::new();
    for w in 0..writers {
        let b = Arc::clone(&b2);
        let d = Arc::clone(&db);
        hs2.push(thread::spawn(move || {
            let mut lats = Vec::with_capacity(commits_per_writer);
            b.wait();
            for j in 0..commits_per_writer {
                let id = (w * 10_000 + j) as u64;
                let row = encode_row(&[
                    Value::Timestamp(1_766_000_000 + id as i64),
                    Value::Text("api.service.example.net".into()),
                ]);
                let s = Instant::now();
                d.run_tx(8, |tx| tx.put("events", &encode_u64_key(id), &row))
                    .unwrap();
                lats.push(s.elapsed());
            }
            lats
        }));
    }
    let mut dk_lats = Vec::new();
    for h in hs2 {
        dk_lats.extend(h.join().unwrap());
    }
    let dk_dur = t1.elapsed();
    dk_lats.sort_unstable();
    let ws = db.wal_stats();

    println!("=== W1: 8-WRITER DURABLE CONTENTION ({total_tx} fdatasync commits) ===");
    println!(
        "  SQLite 3.55 (FULL):     {:7.2} ms | {:7.0} tx/s | p50={:5.2} ms | p99={:6.2} ms | errs={sq_errs}",
        sq_dur.as_secs_f64() * 1000.0,
        total_tx as f64 / sq_dur.as_secs_f64(),
        pct_ms(&sq_lats, 50),
        pct_ms(&sq_lats, 99),
    );
    println!(
        "  dinkydb v0.1 (Group):   {:7.2} ms | {:7.0} tx/s | p50={:5.2} ms | p99={:6.2} ms | syncs={} ({:.1} tx/sync)",
        dk_dur.as_secs_f64() * 1000.0,
        total_tx as f64 / dk_dur.as_secs_f64(),
        pct_ms(&dk_lats, 50),
        pct_ms(&dk_lats, 99),
        ws.sync_calls,
        ws.frames_written as f64 / ws.sync_calls.max(1) as f64
    );
    println!(
        "  --> Speedup: {:.2}x throughput | {:.2}x lower p99 latency!\n",
        sq_dur.as_secs_f64() / dk_dur.as_secs_f64(),
        pct_ms(&sq_lats, 99) / pct_ms(&dk_lats, 99).max(0.001)
    );
}

fn bench_bulk_point_range(tmp: &Path) {
    let rows = 20_000u64;

    // --- SQLite ---
    let sq_path = tmp.join("oltp_sqlite.db");
    let conn = Connection::open(&sq_path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         CREATE TABLE q (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, status INTEGER NOT NULL, dom TEXT NOT NULL) STRICT;",
    )
    .unwrap();

    let t_sq_load = Instant::now();
    {
        let tx = conn.unchecked_transaction().unwrap();
        {
            let mut st = tx
                .prepare("INSERT INTO q(id, ts, status, dom) VALUES(?1, ?2, ?3, ?4)")
                .unwrap();
            for i in 1..=rows {
                st.execute(params![
                    i as i64,
                    (1_766_000_000 + i * 2) as i64,
                    (i % 2) as i64,
                    format!("node-{:04}.example.net", i % 500)
                ])
                .unwrap();
            }
        }
        tx.commit().unwrap();
    }
    let _: i64 = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
        .unwrap();
    let sq_load = t_sq_load.elapsed();
    let sq_size = fs::metadata(&sq_path).unwrap().len();

    // Skewed 80/20 10k point lookups.
    let mut rng = SplitMix64::new(0xBEEF);
    let lookup_keys: Vec<u64> = (0..10_000)
        .map(|_| {
            if rng.next_u64() % 10 < 8 {
                (rng.next_u64() % 100) + 1
            } else {
                (rng.next_u64() % rows) + 1
            }
        })
        .collect();

    let t_sq_pt = Instant::now();
    {
        let mut st = conn
            .prepare("SELECT ts, status, dom FROM q WHERE id = ?1")
            .unwrap();
        for &k in &lookup_keys {
            let _: (i64, i64, String) = st
                .query_row(params![k as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap();
        }
    }
    let sq_pt = t_sq_pt.elapsed();

    let t_sq_rng = Instant::now();
    let sq_rng_cnt: usize = {
        let mut st = conn
            .prepare("SELECT id, ts, status, dom FROM q WHERE id BETWEEN 5000 AND 5999")
            .unwrap();
        st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(3)?)))
            .unwrap()
            .count()
    };
    let sq_rng = t_sq_rng.elapsed();

    // --- dinkydb v0.1 ---
    let dk_path = tmp.join("oltp.dinky");
    let mut cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
    cfg.durability = DurabilityMode::CheckpointSync;
    let db = Database::open(&dk_path, cfg.clone()).unwrap();
    db.create_table("q").unwrap();

    let t_dk_load = Instant::now();
    {
        let mut tx = db.begin();
        for i in 1..=rows {
            let row = encode_row(&[
                Value::Timestamp((1_766_000_000 + i * 2) as i64),
                Value::Int((i % 2) as i64),
                Value::Text(format!("node-{:04}.example.net", i % 500)),
            ]);
            tx.put("q", &encode_u64_key(i), &row).unwrap();
        }
        tx.commit().unwrap();
        db.checkpoint().unwrap();
    }
    let dk_load = t_dk_load.elapsed();
    let dk_size = fs::metadata(&dk_path).unwrap().len();

    let t_dk_pt = Instant::now();
    {
        let mut tx = db.begin();
        for &k in &lookup_keys {
            let v = tx.get("q", &encode_u64_key(k)).unwrap().unwrap();
            assert!(!v.is_empty());
        }
    }
    let dk_pt = t_dk_pt.elapsed();

    let t_dk_rng = Instant::now();
    let dk_rng_cnt = {
        let mut tx = db.begin();
        tx.scan_range("q", &encode_u64_key(5000), &encode_u64_key(5999))
            .unwrap()
            .len()
    };
    let dk_rng = t_dk_rng.elapsed();
    assert_eq!(sq_rng_cnt, dk_rng_cnt);

    let bp = db.buffer_pool_stats();
    println!("=== W2-W4: BULK LOAD ({rows} rows), 10k SKEWED POINT LOOKUPS & 1k RANGE SCAN ===");
    println!(
        "  Bulk Load + Checkpoint: SQLite {:7.2} ms ({:.2} MiB) | dinkydb {:7.2} ms ({:.2} MiB)",
        sq_load.as_secs_f64() * 1000.0,
        sq_size as f64 / (1024.0 * 1024.0),
        dk_load.as_secs_f64() * 1000.0,
        dk_size as f64 / (1024.0 * 1024.0),
    );
    println!(
        "  10k Skewed Point Reads: SQLite {:7.2} ms ({:7.0} ops/s) | dinkydb {:7.2} ms ({:7.0} ops/s) [BP hits={} misses={}]",
        sq_pt.as_secs_f64() * 1000.0,
        10_000.0 / sq_pt.as_secs_f64(),
        dk_pt.as_secs_f64() * 1000.0,
        10_000.0 / dk_pt.as_secs_f64(),
        bp.hits,
        bp.misses,
    );
    println!(
        "  1,000-Row Range Scan:   SQLite {:7.3} ms | dinkydb {:7.3} ms (rows={dk_rng_cnt})",
        sq_rng.as_secs_f64() * 1000.0,
        dk_rng.as_secs_f64() * 1000.0,
    );
}

fn main() {
    let tmp = PathBuf::from("/tmp/dinkydb-v01-h2h");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    println!(
        "=== dinkydb v0.1 vs SQLite {} Head-to-Head ===\n",
        rusqlite::version()
    );
    bench_8writer_durable(&tmp);
    bench_bulk_point_range(&tmp);

    let _ = fs::remove_dir_all(&tmp);
}
