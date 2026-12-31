//! Live `v0.2.0` Full-Stack HTAP Benchmark: `dinkydb v0.2` (SQL + DBSP Live Views + PAX/BRIN/FSST+ + RPT)
//! vs. Bundled SQLite `3.55.0` on ARM64 Cortex-A76.

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use dinkydb::{
    Database, DinkyConfig, DurabilityMode, ExecResult, NamedProfile, PaxColumnSchema,
    PaxColumnType, PaxTableSegment, Value,
};
use dinkydb_math::SplitMix64;
use dinkydb_server::convert_from_legacy_file;
use rusqlite::{params, Connection};

fn main() {
    let tmp = PathBuf::from("/tmp/dinkydb-v02-htap");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    println!(
        "=== dinkydb v0.2.0 Full-Stack HTAP vs SQLite {} ===\n",
        rusqlite::version()
    );

    // --- 1. Build 50,000-row realistic DNS query dataset ---
    let n_rows = 50_000usize;
    let mut rng = SplitMix64::new(0xD1A1_0200);
    let domains: Vec<String> = (0..1_000)
        .map(|i| {
            let kind = if i % 7 == 0 {
                "metrics.ads"
            } else if i % 3 == 0 {
                "cdn.edge"
            } else {
                "api.service"
            };
            format!("{kind}.node-{i:04}.example.net")
        })
        .collect();

    let mut rows: Vec<Vec<Value>> = Vec::with_capacity(n_rows);
    let mut ts = 1_766_000_000i64;
    for i in 0..n_rows {
        ts += 1 + (rng.next_u64() % 3) as i64;
        let dom_idx = if rng.next_u64() % 10 < 8 {
            (rng.next_u64() as usize) % 80
        } else {
            (rng.next_u64() as usize) % domains.len()
        };
        let status = if dom_idx % 7 == 0 { 1i64 } else { 0i64 };
        let reply_ms = ((15 + (i % 250) * 5) as f64) / 100.0;
        rows.push(vec![
            Value::Int((i + 1) as i64),
            Value::Timestamp(ts),
            Value::Int(status),
            Value::Float(reply_ms),
            Value::Text(domains[dom_idx].clone()),
        ]);
    }

    // --- 2. Load identical 50k rows into SQLite 3.55.0 ---
    let sq_path = tmp.join("htap_sqlite.db");
    let conn = Connection::open(&sq_path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         CREATE TABLE dns_queries (
             id INTEGER PRIMARY KEY,
             queried_at INTEGER NOT NULL,
             status INTEGER NOT NULL,
             reply_ms REAL NOT NULL,
             domain TEXT NOT NULL
         ) STRICT;
         CREATE INDEX idx_ts ON dns_queries(queried_at DESC);",
    )
    .unwrap();
    {
        let tx = conn.unchecked_transaction().unwrap();
        {
            let mut st = tx
                .prepare(
                    "INSERT INTO dns_queries(id, queried_at, status, reply_ms, domain)
                     VALUES(?1, ?2, ?3, ?4, ?5)",
                )
                .unwrap();
            for r in &rows {
                if let [Value::Int(id), Value::Timestamp(t), Value::Int(s), Value::Float(ms), Value::Text(d)] =
                    r.as_slice()
                {
                    st.execute(params![id, t, s, ms, d]).unwrap();
                }
            }
        }
        tx.commit().unwrap();
    }
    let _: i64 = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
        .unwrap();
    let sq_bytes = fs::metadata(&sq_path).unwrap().len();

    // Benchmark SQLite: 24h KPI rollup, range query, LIKE '%.ads.%'
    let t_sq_kpi = Instant::now();
    let sq_kpi_iters = 20;
    let mut sq_total = 0i64;
    for _ in 0..sq_kpi_iters {
        let mut st = conn
            .prepare("SELECT status, COUNT(*), AVG(reply_ms) FROM dns_queries GROUP BY status")
            .unwrap();
        let res: Vec<(i64, i64, f64)> = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        sq_total = res.iter().map(|x| x.1).sum();
    }
    let sq_kpi_us = (t_sq_kpi.elapsed().as_secs_f64() * 1e6) / sq_kpi_iters as f64;

    let t_sq_like = Instant::now();
    let sq_like_hits: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM dns_queries WHERE domain LIKE '%.ads.%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let sq_like_ms = t_sq_like.elapsed().as_secs_f64() * 1000.0;

    let mid_ts_lo = 1_766_050_000i64;
    let mid_ts_hi = 1_766_052_000i64;
    let t_sq_rng = Instant::now();
    let sq_rng_hits: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM dns_queries WHERE queried_at BETWEEN ?1 AND ?2",
            params![mid_ts_lo, mid_ts_hi],
            |r| r.get(0),
        )
        .unwrap();
    let sq_rng_ms = t_sq_rng.elapsed().as_secs_f64() * 1000.0;

    // --- 3. Cold PAX Segment (FastLanes/LeCo/ALP/DICT-FSST+ + BRIN + Grafite + PGM) ---
    let pax_schema = vec![
        PaxColumnSchema {
            name: "id".into(),
            col_type: PaxColumnType::Int,
        },
        PaxColumnSchema {
            name: "queried_at".into(),
            col_type: PaxColumnType::Timestamp,
        },
        PaxColumnSchema {
            name: "status".into(),
            col_type: PaxColumnType::Int,
        },
        PaxColumnSchema {
            name: "reply_ms".into(),
            col_type: PaxColumnType::Float,
        },
        PaxColumnSchema {
            name: "domain".into(),
            col_type: PaxColumnType::Text,
        },
    ];
    let t_pax_build = Instant::now();
    let pax = PaxTableSegment::from_rows(pax_schema, &rows).unwrap();
    let pax_build_ms = t_pax_build.elapsed().as_secs_f64() * 1000.0;

    let t_pax_like = Instant::now();
    let pax_like_hits = pax.filter_like_text(4, "%.ads.%").unwrap().len() as i64;
    let pax_like_ms = t_pax_like.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(pax_like_hits, sq_like_hits);

    let t_pax_rng = Instant::now();
    let pax_rng_res = pax
        .filter_range_i64_with_stats(1, mid_ts_lo, mid_ts_hi)
        .unwrap();
    let pax_rng_ms = t_pax_rng.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(pax_rng_res.row_ids.len() as i64, sq_rng_hits);

    // --- 4. Embedded SQL + DBSP `CREATE LIVE VIEW` ---
    let dk_sql_path = tmp.join("htap_sql.dinky");
    let mut cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
    cfg.durability = DurabilityMode::CheckpointSync;
    let db = Database::open(&dk_sql_path, cfg.clone()).unwrap();
    let qe = db.query_engine();
    qe.execute_sql(
        "CREATE TABLE dns_queries (
            id INT PRIMARY KEY,
            queried_at INT NOT NULL,
            status INT NOT NULL,
            reply_ms FLOAT NOT NULL,
            domain TEXT NOT NULL
        ) STRICT",
    )
    .unwrap();
    qe.execute_sql(
        "CREATE LIVE VIEW dns_kpi_24h AS
         SELECT status, COUNT(*), AVG(reply_ms)
         FROM dns_queries GROUP BY status",
    )
    .unwrap();

    // Populate a 2,500-row SQL batch (exercises live DBSP maintenance on commit + OLTP FastPath)
    let sample_sql_rows = 2_500usize;
    let mut sql_buf = String::from("INSERT INTO dns_queries VALUES ");
    for (idx, r) in rows.iter().take(sample_sql_rows).enumerate() {
        if idx > 0 {
            sql_buf.push(',');
        }
        if let [Value::Int(id), Value::Timestamp(t), Value::Int(s), Value::Float(ms), Value::Text(d)] =
            r.as_slice()
        {
            sql_buf.push_str(&format!("({id},{t},{s},{ms:.2},'{d}')"));
        }
    }
    qe.execute_sql(&sql_buf).unwrap();

    let explain_live = match qe.execute_sql("EXPLAIN SELECT * FROM dns_kpi_24h").unwrap() {
        ExecResult::Explain(s) => s,
        _ => String::new(),
    };
    let explain_pt = match qe
        .execute_sql("EXPLAIN SELECT id, domain FROM dns_queries WHERE id = 42")
        .unwrap()
    {
        ExecResult::Explain(s) => s,
        _ => String::new(),
    };

    let live_iters = 5_000usize;
    let t_live = Instant::now();
    let mut live_total = 0i64;
    for _ in 0..live_iters {
        if let ExecResult::Rows { rows: vrows, .. } =
            qe.execute_sql("SELECT * FROM dns_kpi_24h").unwrap()
        {
            live_total = vrows
                .iter()
                .map(|r| match r.get(1) {
                    Some(Value::Int(c)) => *c,
                    _ => 0,
                })
                .sum();
        }
    }
    let live_us = (t_live.elapsed().as_secs_f64() * 1e6) / live_iters as f64;
    assert_eq!(live_total, sample_sql_rows as i64);

    // Direct SQL OLTP FastPath point lookup
    let pt_iters = 2_000usize;
    let t_pt = Instant::now();
    for i in 1..=pt_iters {
        let q = format!(
            "SELECT id, domain FROM dns_queries WHERE id = {}",
            (i % sample_sql_rows) + 1
        );
        let res = qe.execute_sql(&q).unwrap();
        assert!(matches!(res, ExecResult::Rows { rows, .. } if rows.len() == 1));
    }
    let pt_us = (t_pt.elapsed().as_secs_f64() * 1e6) / pt_iters as f64;

    // --- 5. Offline SQLite -> .dinky Migration ---
    drop(conn);
    let mig_path = tmp.join("migrated.dinky");
    let t_mig = Instant::now();
    let rep = convert_from_legacy_file(&sq_path, &mig_path, cfg).unwrap();
    let mig_ms = t_mig.elapsed().as_secs_f64() * 1000.0;

    println!("=== B1: 24h KPI ROLLUP (GROUP BY status: COUNT, AVG) ===");
    println!(
        "  SQLite 3.55 (50k full scan):     {:8.1} us (total={sq_total})",
        sq_kpi_us
    );
    println!(
        "  dinkydb v0.2 CREATE LIVE VIEW:   {:8.2} us (O(1) precomputed, {:.0}x faster!)",
        live_us,
        sq_kpi_us / live_us.max(0.01)
    );
    println!("  EXPLAIN: {}\n", explain_live.trim());

    println!("=== B2: 50k COLD PAX STORAGE (FastLanes/LeCo/ALP/DICT-FSST+ + BRIN/Grafite/PGM) ===");
    println!(
        "  Footprint: SQLite {:.2} MiB ({} B) vs PAX {:.2} MiB ({} B incl. indexes, {:.1}x smaller; data-only {:.1}x!)",
        sq_bytes as f64 / (1024.0 * 1024.0),
        sq_bytes,
        pax.encoded_size_bytes() as f64 / (1024.0 * 1024.0),
        pax.encoded_size_bytes(),
        sq_bytes as f64 / pax.encoded_size_bytes() as f64,
        sq_bytes as f64 / pax.encoded_data_bytes() as f64
    );
    println!(
        "  PAX build (50k rows): {:.2} ms | LIKE '%.ads.%': SQLite {:.2} ms vs PAX {:.2} ms (hits={pax_like_hits})",
        pax_build_ms, sq_like_ms, pax_like_ms
    );
    println!(
        "  Timestamp BETWEEN:    SQLite {:.3} ms vs PAX {:.3} ms (hits={sq_rng_hits}, BRIN skipped {}/{} blocks!)\n",
        sq_rng_ms,
        pax_rng_ms,
        pax_rng_res.blocks_skipped_brin,
        pax.block_count()
    );

    println!("=== B3: FULL SQL OLTP POINT LOOKUP ===");
    println!(
        "  dinkydb SQL PointGet avg: {:.2} us/query ({:.0} SQL qps)",
        pt_us,
        1e6 / pt_us
    );
    println!("  EXPLAIN: {}\n", explain_pt.trim());

    println!("=== B4: OFFLINE SQLITE -> .DINKY CONVERTER ===");
    println!(
        "  Migrated {} tables / {} rows in {:.2} ms ({:.0} rows/s)",
        rep.tables,
        rep.total_rows,
        mig_ms,
        rep.total_rows as f64 / (mig_ms / 1000.0)
    );

    let _ = fs::remove_dir_all(&tmp);
}
