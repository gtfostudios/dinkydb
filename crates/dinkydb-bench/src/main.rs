//! Phase 0 reproducible oracle baseline harness for `dinkydb`.
//!
//! Benchmarks bundled SQLite (WAL + STRICT + ESR indexes) on a realistic 100,000-row
//! DNS query log workload (`domains`, `clients`, `dns_queries`) alongside our central
//! vendored codec/math/sec primitives (`dinkydb-codec::columnar`, `dinkydb-math`, `dinkydb-sec`) on the identical dataset.

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use dinkydb_math::{
    BinaryFuse8, CountMinSketch, GrafiteFilter, HyperLogLog, Log2Histogram, MementoFilter,
    PgmIndex, RadixSpline, SplitMix64,
};
use dinkydb_sec::blake3_page_checksum;
use rusqlite::{params, Connection};
use dinkydb_codec::columnar::alp::AlpBlock;
use dinkydb_codec::columnar::fsst::DictFsstBlock;
use dinkydb_codec::columnar::leco::LeCoBlock;
use dinkydb_codec::columnar::AdaptiveIntBlock;

const ROWS: usize = 100_000;
const UNIQUE_DOMAINS: usize = 2_000;
const UNIQUE_CLIENTS: usize = 64;

fn read_proc_memory() -> (String, String, String) {
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mut rss = String::from("n/a");
    let mut hwm = String::from("n/a");
    for line in status.lines() {
        if let Some(v) = line.strip_prefix("VmRSS:") {
            rss = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("VmHWM:") {
            hwm = v.trim().to_string();
        }
    }
    let smaps = fs::read_to_string("/proc/self/smaps_rollup").unwrap_or_default();
    let mut pss = String::from("n/a");
    for line in smaps.lines() {
        if let Some(v) = line.strip_prefix("Pss:") {
            pss = v.trim().to_string();
            break;
        }
    }
    (rss, hwm, pss)
}

fn main() {
    let tmp_dir = PathBuf::from("/tmp/dinkydb-phase0-bench");
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).expect("create temp dir");
    let db_path = tmp_dir.join("oracle.sqlite");

    // 1. Generate deterministic 100k-row DNS query dataset (Zipf-like domain skew + monotonic timestamps).
    let mut rng = SplitMix64::new(0xD1A1_2026);
    let domains: Vec<String> = (0..UNIQUE_DOMAINS)
        .map(|i| {
            let prefix = if i % 7 == 0 {
                "metrics.ads"
            } else if i % 3 == 0 {
                "cdn.edge"
            } else {
                "api.service"
            };
            format!("{prefix}.node-{i:04}.example.net")
        })
        .collect();
    let clients: Vec<String> = (0..UNIQUE_CLIENTS)
        .map(|i| format!("10.20.{}.{}", i / 16, (i % 16) + 1))
        .collect();

    let mut timestamps = Vec::with_capacity(ROWS);
    let mut domain_ids = Vec::with_capacity(ROWS);
    let mut client_ids = Vec::with_capacity(ROWS);
    let mut statuses = Vec::with_capacity(ROWS);
    let mut latencies_ms = Vec::with_capacity(ROWS);
    let mut row_domains: Vec<&str> = Vec::with_capacity(ROWS);

    let mut ts = 1_766_000_000u64;
    for i in 0..ROWS {
        ts += 1 + (rng.next_u64() % 3);
        // 80/20 hot-domain skew.
        let dom_idx = if rng.next_u64() % 10 < 8 {
            (rng.next_u64() as usize) % 100
        } else {
            (rng.next_u64() as usize) % UNIQUE_DOMAINS
        };
        let cli_idx = (rng.next_u64() as usize) % UNIQUE_CLIENTS;
        let status = if dom_idx % 7 == 0 { 1u64 } else { 0u64 }; // 1 = blocked
        let lat_ms = ((15 + (i % 250) * 5) as f64) / 100.0; // exact decimal ms

        timestamps.push(ts);
        domain_ids.push((dom_idx + 1) as u64);
        client_ids.push((cli_idx + 1) as u64);
        statuses.push(status);
        latencies_ms.push(lat_ms);
        row_domains.push(domains[dom_idx].as_str());
    }

    println!(
        "=== PHASE 0 BASELINE: SQLite {} ({} rows) ===",
        rusqlite::version(),
        ROWS
    );

    // 2. Setup SQLite WAL + STRICT + ESR indexes (matching bunyip-dns schema).
    let conn = Connection::open(&db_path).expect("open sqlite");
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;
         CREATE TABLE domains (id INTEGER PRIMARY KEY, domain TEXT NOT NULL UNIQUE) STRICT;
         CREATE TABLE clients (id INTEGER PRIMARY KEY, ip TEXT NOT NULL UNIQUE) STRICT;
         CREATE TABLE dns_queries (
             id INTEGER PRIMARY KEY,
             queried_at INTEGER NOT NULL,
             status INTEGER NOT NULL,
             reply_ms REAL NOT NULL,
             domain_id INTEGER NOT NULL REFERENCES domains(id),
             client_id INTEGER NOT NULL REFERENCES clients(id)
         ) STRICT;
         CREATE INDEX idx_q_ts ON dns_queries(queried_at DESC);
         CREATE INDEX idx_q_dom_ts ON dns_queries(domain_id, queried_at DESC);
         CREATE INDEX idx_q_cli_ts ON dns_queries(client_id, queried_at DESC);",
    )
    .expect("schema");

    // 3. Bulk load 100k rows.
    let t0 = Instant::now();
    {
        let tx = conn.unchecked_transaction().unwrap();
        {
            let mut s_dom = tx
                .prepare("INSERT INTO domains(id, domain) VALUES(?1, ?2)")
                .unwrap();
            for (i, d) in domains.iter().enumerate() {
                s_dom.execute(params![(i + 1) as i64, d]).unwrap();
            }
            let mut s_cli = tx
                .prepare("INSERT INTO clients(id, ip) VALUES(?1, ?2)")
                .unwrap();
            for (i, c) in clients.iter().enumerate() {
                s_cli.execute(params![(i + 1) as i64, c]).unwrap();
            }
            let mut s_q = tx
                .prepare(
                    "INSERT INTO dns_queries(queried_at, status, reply_ms, domain_id, client_id)
                     VALUES(?1, ?2, ?3, ?4, ?5)",
                )
                .unwrap();
            for i in 0..ROWS {
                s_q.execute(params![
                    timestamps[i] as i64,
                    statuses[i] as i64,
                    latencies_ms[i],
                    domain_ids[i] as i64,
                    client_ids[i] as i64,
                ])
                .unwrap();
            }
        }
        tx.commit().unwrap();
    }
    let bulk_dur = t0.elapsed();
    let _: i64 = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
        .unwrap();
    let db_bytes = fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
    println!(
        "sqlite_bulk_load_100k: {:.2} ms ({:.0} rows/s) | disk_size: {:.2} MiB ({} B)",
        bulk_dur.as_secs_f64() * 1000.0,
        ROWS as f64 / bulk_dur.as_secs_f64(),
        db_bytes as f64 / (1024.0 * 1024.0),
        db_bytes
    );

    // 4. Point lookups (10k random PK lookups).
    let t_pt = Instant::now();
    let mut pt_hist = Log2Histogram::new();
    {
        let mut stmt = conn
            .prepare("SELECT queried_at, status, domain_id FROM dns_queries WHERE id = ?1")
            .unwrap();
        for i in 0..10_000u64 {
            let id = ((i * 7919) % ROWS as u64) + 1;
            let s = Instant::now();
            let _: (i64, i64, i64) = stmt
                .query_row(params![id as i64], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .unwrap();
            pt_hist.record(s.elapsed().as_nanos() as u64);
        }
    }
    let pt_dur = t_pt.elapsed();
    println!(
        "sqlite_point_lookup_10k: {:.2} ms ({:.0} ops/s) | p50={} ns p99={} ns",
        pt_dur.as_secs_f64() * 1000.0,
        10_000.0 / pt_dur.as_secs_f64(),
        pt_hist.percentile_upper(50.0),
        pt_hist.percentile_upper(99.0),
    );

    // 5. Analytical 24h KPI rollup + LIKE '%ads%' scan.
    let t_kpi = Instant::now();
    let (total, blocked, avg_ms): (i64, i64, f64) = conn
        .query_row(
            "SELECT COUNT(*), SUM(CASE WHEN status=1 THEN 1 ELSE 0 END), AVG(reply_ms)
             FROM dns_queries WHERE queried_at >= ?1",
            params![timestamps[0] as i64],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    let kpi_dur = t_kpi.elapsed();
    println!(
        "sqlite_kpi_rollup_100k: {:.2} ms (total={total}, blocked={blocked}, avg={avg_ms:.2} ms)",
        kpi_dur.as_secs_f64() * 1000.0
    );

    let t_like = Instant::now();
    let like_hits: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM dns_queries q JOIN domains d ON q.domain_id = d.id
             WHERE d.domain LIKE '%.ads.%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let like_dur = t_like.elapsed();
    println!(
        "sqlite_like_join_100k: {:.2} ms (hits={like_hits})",
        like_dur.as_secs_f64() * 1000.0
    );

    // 6. Concurrent 8-writer contention test (200 small commits per thread = 1,600 commits total).
    drop(conn);
    let writers = 8usize;
    let commits_per_writer = 200usize;
    let barrier = Arc::new(Barrier::new(writers));
    let db_path_arc = Arc::new(db_path.clone());
    let t_cw = Instant::now();
    let mut handles = Vec::new();
    for w in 0..writers {
        let b = Arc::clone(&barrier);
        let p = Arc::clone(&db_path_arc);
        handles.push(thread::spawn(move || {
            let c = Connection::open(&*p).unwrap();
            c.execute_batch("PRAGMA busy_timeout = 10000; PRAGMA synchronous = NORMAL;")
                .unwrap();
            let mut lats = Vec::with_capacity(commits_per_writer);
            let mut busy_errs = 0usize;
            b.wait();
            for j in 0..commits_per_writer {
                let s = Instant::now();
                let res = c.execute(
                    "INSERT INTO dns_queries(queried_at, status, reply_ms, domain_id, client_id)
                     VALUES(?1, 0, 1.25, 1, 1)",
                    params![(1_770_000_000 + w * 10_000 + j) as i64],
                );
                if res.is_err() {
                    busy_errs += 1;
                }
                lats.push(s.elapsed());
            }
            (lats, busy_errs)
        }));
    }
    let mut all_lats: Vec<Duration> = Vec::new();
    let mut total_busy = 0usize;
    for h in handles {
        let (l, b) = h.join().unwrap();
        all_lats.extend(l);
        total_busy += b;
    }
    let cw_dur = t_cw.elapsed();
    all_lats.sort_unstable();
    let p50 = all_lats[all_lats.len() / 2].as_secs_f64() * 1000.0;
    let p99 = all_lats[(all_lats.len() * 99) / 100].as_secs_f64() * 1000.0;
    println!(
        "sqlite_8writer_1600tx: {:.2} ms ({:.0} tx/s) | p50={:.2} ms p99={:.2} ms busy_errs={total_busy}",
        cw_dur.as_secs_f64() * 1000.0,
        (writers * commits_per_writer) as f64 / cw_dur.as_secs_f64(),
        p50,
        p99
    );

    // 7. Central GTFO primitives on the EXACT SAME 100k dataset!
    println!("\n=== CENTRAL GTFO PRIMITIVES ON IDENTICAL 100k DATASET ===");
    let raw_int_bytes = ROWS * 8;

    let t_leco = Instant::now();
    let ts_leco = LeCoBlock::encode(&timestamps);
    let leco_enc = t_leco.elapsed();
    let t_leco_dec = Instant::now();
    let ts_dec = ts_leco.decode_all();
    let leco_dec = t_leco_dec.elapsed();
    assert_eq!(ts_dec.len(), ROWS);
    println!(
        "sqwsh::LeCo(timestamps 100k): {} B ({:.1}x vs raw {} B) | enc={:.2} ms dec={:.2} ms ({:.2} GB/s)",
        ts_leco.size_bytes(),
        raw_int_bytes as f64 / ts_leco.size_bytes() as f64,
        raw_int_bytes,
        leco_enc.as_secs_f64() * 1000.0,
        leco_dec.as_secs_f64() * 1000.0,
        (raw_int_bytes as f64 / 1e9) / leco_dec.as_secs_f64()
    );

    let dom_blk = AdaptiveIntBlock::encode(&domain_ids);
    let cli_blk = AdaptiveIntBlock::encode(&client_ids);
    let st_blk = AdaptiveIntBlock::encode(&statuses);
    let alp_blk = AlpBlock::encode(&latencies_ms);
    let dom_refs: Vec<&[u8]> = row_domains.iter().map(|s| s.as_bytes()).collect();
    let raw_str_bytes: usize = dom_refs.iter().map(|s| s.len()).sum();
    let t_fsst = Instant::now();
    let dict_fsst = DictFsstBlock::encode(&dom_refs);
    let fsst_enc = t_fsst.elapsed();
    let t_fsst_like = Instant::now();
    let fsst_hits = dict_fsst.filter_like(b"%.ads.%");
    let fsst_like_dur = t_fsst_like.elapsed();
    assert_eq!(fsst_hits.len() as i64, like_hits);

    let total_col_bytes = ts_leco.size_bytes()
        + dom_blk.size_bytes()
        + cli_blk.size_bytes()
        + st_blk.size_bytes()
        + alp_blk.size_bytes()
        + dict_fsst.size_bytes();
    println!(
        "sqwsh::ALP(reply_ms 100k):    {} B ({:.1}x vs raw {} B)",
        alp_blk.size_bytes(),
        raw_int_bytes as f64 / alp_blk.size_bytes() as f64,
        raw_int_bytes
    );
    println!(
        "sqwsh::DICT-FSST+(domains):   {} B ({:.1}x vs raw {} B) | enc={:.2} ms | LIKE '%.ads.%'={:.3} ms ({} hits)",
        dict_fsst.size_bytes(),
        raw_str_bytes as f64 / dict_fsst.size_bytes() as f64,
        raw_str_bytes,
        fsst_enc.as_secs_f64() * 1000.0,
        fsst_like_dur.as_secs_f64() * 1000.0,
        fsst_hits.len()
    );
    println!(
        "sqwsh_total_columnar_100k:    {:.2} MiB ({} B) vs SQLite {:.2} MiB ({:.1}x smaller on disk!)",
        total_col_bytes as f64 / (1024.0 * 1024.0),
        total_col_bytes,
        db_bytes as f64 / (1024.0 * 1024.0),
        db_bytes as f64 / total_col_bytes as f64
    );

    // Filters, learned index, sketches & BLAKE3 page checksum throughput.
    let rs = RadixSpline::build(&timestamps, 16, 10).unwrap();
    let pgm = PgmIndex::build(&timestamps, 16).unwrap();
    let bf = BinaryFuse8::from_u64_keys(&timestamps).unwrap();
    let gf = GrafiteFilter::build(&timestamps, 16).unwrap();
    let mut mf = MementoFilter::new(10, 16).unwrap();
    for &t in timestamps.iter().take(2000) {
        mf.insert(t);
    }
    let mut hll = HyperLogLog::default_4k();
    let mut cms = CountMinSketch::from_error_bounds(0.01, 0.01).unwrap();
    for &d in &dom_refs {
        hll.insert_bytes(d);
        cms.add_bytes_conservative(d, 1);
    }
    println!(
        "gtfo-math cold indexes:       RadixSpline={} B ({} knots) | PGM={} B ({} segs) | BinaryFuse8={} B | Grafite={} B",
        rs.size_bytes(),
        rs.spline_len(),
        pgm.size_bytes(),
        pgm.total_segments(),
        bf.size_bytes(),
        gf.size_bytes()
    );
    println!(
        "gtfo-math sketches:           HLL est={:.0} (actual={}) | Memento len={} | CMS hot_dom0={}",
        hll.estimate(),
        UNIQUE_DOMAINS,
        mf.len(),
        cms.estimate_bytes(domains[0].as_bytes())
    );

    let page = vec![0x42u8; 16_384];
    let t_b3 = Instant::now();
    let mut acc = 0u8;
    for i in 0..4096u64 {
        acc ^= blake3_page_checksum(i, 1, &page)[0];
    }
    let b3_dur = t_b3.elapsed();
    let mb_hashed = (4096.0 * 16_384.0) / 1e6;
    println!(
        "gtfo-sec::BLAKE3 16KiB pages: {:.2} MB/s ({:.2} us/page, chk={acc})",
        mb_hashed / b3_dur.as_secs_f64(),
        (b3_dur.as_secs_f64() * 1e6) / 4096.0
    );

    let (rss, hwm, pss) = read_proc_memory();
    println!("proc_memory:                  VmRSS={rss} | VmHWM={hwm} | Pss={pss}");

    let _ = fs::remove_dir_all(&tmp_dir);
}
