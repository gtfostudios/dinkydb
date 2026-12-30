//! Isolated 3-Way RAM, CPU, Latency & Disk Benchmark:
//! `dinkydb 0.3.1` vs. `SQLite 3.55.0` (WAL) vs. `MariaDB/MySQL` (InnoDB over Unix socket).
//!
//! Each engine runs in its own isolated OS process so Linux `/proc/<pid>/status` (`VmRSS`,
//! `VmHWM`, `Threads`), `/proc/<pid>/smaps_rollup` (`Pss`, `Pss_Anon`, `SwapPss`), and
//! `/proc/<pid>/task/*/schedstat` (exact nanosecond CPU execution time) are completely
//! uncontaminated across engines.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use dinkydb::{
    encode_row, encode_u64_key, AggSpec, Database, DinkyConfig, DurabilityMode, ExecResult,
    LiveViewDef, LiveViewEngine, NamedProfile, PaxColumnSchema, PaxColumnType, PaxTableSegment,
    Value,
};
use dinkydb_math::SplitMix64;
use rusqlite::{params, Connection};

const ROWS: usize = 100_000;
const UNIQUE_DOMAINS: usize = 2_000;
const UNIQUE_CLIENTS: usize = 64;
const POINT_LOOKUPS: usize = 10_000;
const WRITERS: usize = 8;
const COMMITS_PER_WRITER: usize = 100; // 800 durable commits across 8 writers

// ---------------------------------------------------------------------------
// Linux /proc RAM & Exact Nanosecond CPU Accounting (#![forbid(unsafe_code)])
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct ProcMem {
    vm_rss_kib: u64,
    vm_hwm_kib: u64,
    pss_kib: u64,
    pss_anon_kib: u64,
    swap_pss_kib: u64,
    threads: u64,
}

impl ProcMem {
    fn read(pid: Option<u32>) -> Self {
        let base = match pid {
            Some(p) => format!("/proc/{p}"),
            None => "/proc/self".to_string(),
        };
        let mut out = Self::default();
        if let Ok(status) = fs::read_to_string(format!("{base}/status")) {
            for line in status.lines() {
                if let Some(v) = line.strip_prefix("VmRSS:") {
                    out.vm_rss_kib = parse_kib(v);
                } else if let Some(v) = line.strip_prefix("VmHWM:") {
                    out.vm_hwm_kib = parse_kib(v);
                } else if let Some(v) = line.strip_prefix("Threads:") {
                    out.threads = v.trim().parse().unwrap_or(0);
                }
            }
        }
        if let Ok(smaps) = fs::read_to_string(format!("{base}/smaps_rollup")) {
            for line in smaps.lines() {
                if let Some(v) = line.strip_prefix("Pss:") {
                    out.pss_kib = parse_kib(v);
                } else if let Some(v) = line.strip_prefix("Pss_Anon:") {
                    out.pss_anon_kib = parse_kib(v);
                } else if let Some(v) = line.strip_prefix("SwapPss:") {
                    out.swap_pss_kib = parse_kib(v);
                }
            }
        }
        out
    }

    fn fmt_line(&self, label: &str) -> String {
        format!(
            "  RAM [{label:<12}]: VmRSS={:6.2} MiB | Peak(VmHWM)={:6.2} MiB | PSS={:6.2} MiB (Anon={:6.2} MiB, Swap={:4.2} MiB) | Threads={}",
            self.vm_rss_kib as f64 / 1024.0,
            self.vm_hwm_kib as f64 / 1024.0,
            self.pss_kib as f64 / 1024.0,
            self.pss_anon_kib as f64 / 1024.0,
            self.swap_pss_kib as f64 / 1024.0,
            self.threads
        )
    }
}

fn parse_kib(s: &str) -> u64 {
    s.split_whitespace()
        .next()
        .and_then(|tok| tok.parse::<u64>().ok())
        .unwrap_or(0)
}

/// Exact nanosecond CPU runtime of the calling thread (`/proc/thread-self/schedstat`).
fn thread_cpu_ns() -> u64 {
    fs::read_to_string("/proc/thread-self/schedstat")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<u64>().ok())
        .unwrap_or(0)
}

/// Exact nanosecond CPU runtime summed across all live threads of `pid` (or self).
fn process_live_cpu_ns(pid: Option<u32>) -> u64 {
    let task_dir = match pid {
        Some(p) => format!("/proc/{p}/task"),
        None => "/proc/self/task".to_string(),
    };
    let Ok(entries) = fs::read_dir(task_dir) else {
        return 0;
    };
    let mut sum = 0u64;
    for entry in entries.flatten() {
        let p = entry.path().join("schedstat");
        if let Ok(s) = fs::read_to_string(p) {
            if let Some(ns) = s
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
            {
                sum = sum.saturating_add(ns);
            }
        }
    }
    sum
}

/// Fallback process CPU (user + sys) in milliseconds from `/proc/<pid>/stat` (includes exited threads).
fn process_stat_cpu_ms(pid: Option<u32>) -> f64 {
    let path = match pid {
        Some(p) => format!("/proc/{p}/stat"),
        None => "/proc/self/stat".to_string(),
    };
    let Ok(s) = fs::read_to_string(path) else {
        return 0.0;
    };
    let Some(idx) = s.rfind(')') else {
        return 0.0;
    };
    let fields: Vec<&str> = s[idx + 1..].split_whitespace().collect();
    // After `comm)`: field 0 is state (field 3), so utime (14) is index 11, stime (15) is index 12.
    let utime: u64 = fields.get(11).and_then(|v| v.parse().ok()).unwrap_or(0);
    let stime: u64 = fields.get(12).and_then(|v| v.parse().ok()).unwrap_or(0);
    // Linux ARM64 USER_HZ = 100 (10 ms per tick).
    (utime + stime) as f64 * 10.0
}

fn dir_size_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                total += dir_size_bytes(&p);
            } else if let Ok(m) = p.metadata() {
                total += m.len();
            }
        }
    }
    total
}

// ---------------------------------------------------------------------------
// Deterministic 100,000-Row DNS Telemetry Dataset (Shared Across All 3 Engines)
// ---------------------------------------------------------------------------

struct Dataset {
    domains: Vec<String>,
    clients: Vec<String>,
    timestamps: Vec<i64>,
    domain_ids: Vec<i64>,
    client_ids: Vec<i64>,
    statuses: Vec<i64>,
    latencies_ms: Vec<f64>,
    lookup_keys: Vec<u64>,
    range_lo: i64,
    range_hi: i64,
}

impl Dataset {
    fn generate() -> Self {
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

        let mut ts = 1_766_000_000i64;
        for i in 0..ROWS {
            ts += 1 + (rng.next_u64() % 3) as i64;
            let dom_idx = if rng.next_u64() % 10 < 8 {
                (rng.next_u64() as usize) % 100
            } else {
                (rng.next_u64() as usize) % UNIQUE_DOMAINS
            };
            let cli_idx = (rng.next_u64() as usize) % UNIQUE_CLIENTS;
            let status = if dom_idx % 7 == 0 { 1i64 } else { 0i64 };
            let lat_ms = ((15 + (i % 250) * 5) as f64) / 100.0;

            timestamps.push(ts);
            domain_ids.push((dom_idx + 1) as i64);
            client_ids.push((cli_idx + 1) as i64);
            statuses.push(status);
            latencies_ms.push(lat_ms);
        }

        // Skewed 80/20 hot lookup keys in 1..=ROWS.
        let mut qrng = SplitMix64::new(0xBEEF_2026);
        let lookup_keys: Vec<u64> = (0..POINT_LOOKUPS)
            .map(|_| {
                if qrng.next_u64() % 10 < 8 {
                    (qrng.next_u64() % 500) + 1
                } else {
                    (qrng.next_u64() % ROWS as u64) + 1
                }
            })
            .collect();

        let range_lo = timestamps[ROWS / 2];
        let range_hi = timestamps[ROWS / 2 + 1_000];

        Self {
            domains,
            clients,
            timestamps,
            domain_ids,
            client_ids,
            statuses,
            latencies_ms,
            lookup_keys,
            range_lo,
            range_hi,
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal Pure-Rust MySQL/MariaDB v10 Unix-Socket Client (COM_QUERY + Binary Prep)
// ---------------------------------------------------------------------------

struct MysqlUnixConn {
    stream: UnixStream,
}

impl MysqlUnixConn {
    fn connect(socket_path: &Path) -> Result<Self, String> {
        let stream = UnixStream::connect(socket_path)
            .map_err(|e| format!("connect {}: {e}", socket_path.display()))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .map_err(|e| e.to_string())?;
        stream
            .set_write_timeout(Some(Duration::from_secs(60)))
            .map_err(|e| e.to_string())?;

        let mut conn = Self { stream };
        // 1. Read Initial Handshake Packet (protocol v10).
        let (pkt, seq) = conn.read_packet()?;
        if pkt.is_empty() || pkt[0] == 0xFF {
            return Err(format!("handshake error: {pkt:?}"));
        }

        // 2. Send HandshakeResponse41 (CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION, empty auth).
        let caps: u32 = 0x0000_0200 | 0x0000_8000;
        let max_pkt: u32 = 16 * 1024 * 1024;
        let mut resp = Vec::with_capacity(64);
        resp.extend_from_slice(&caps.to_le_bytes());
        resp.extend_from_slice(&max_pkt.to_le_bytes());
        resp.push(45); // utf8mb4_general_ci
        resp.extend_from_slice(&[0u8; 23]);
        resp.extend_from_slice(b"root\0");
        resp.push(0); // empty auth response
        conn.write_packet(&resp, seq.wrapping_add(1))?;

        // 3. Read auth reply (OK = 0x00, or AuthSwitchRequest = 0xFE).
        let (reply, rseq) = conn.read_packet()?;
        if reply.is_empty() {
            return Err("empty auth reply".into());
        }
        match reply[0] {
            0x00 => Ok(conn),
            0xFE => {
                conn.write_packet(&[], rseq.wrapping_add(1))?;
                let (reply2, _) = conn.read_packet()?;
                if reply2.first() == Some(&0x00) {
                    Ok(conn)
                } else {
                    Err(format!(
                        "auth switch failed: {}",
                        String::from_utf8_lossy(&reply2)
                    ))
                }
            }
            0xFF => Err(format!(
                "mysql auth error: {}",
                String::from_utf8_lossy(&reply[3.min(reply.len())..])
            )),
            other => Err(format!("unexpected auth reply tag 0x{other:02x}")),
        }
    }

    fn read_packet(&mut self) -> Result<(Vec<u8>, u8), String> {
        let mut hdr = [0u8; 4];
        self.stream
            .read_exact(&mut hdr)
            .map_err(|e| format!("read header: {e}"))?;
        let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
        let seq = hdr[3];
        let mut payload = vec![0u8; len];
        if len > 0 {
            self.stream
                .read_exact(&mut payload)
                .map_err(|e| format!("read payload({len}): {e}"))?;
        }
        Ok((payload, seq))
    }

    fn write_packet(&mut self, payload: &[u8], seq: u8) -> Result<(), String> {
        let len = payload.len();
        assert!(len < 0xFF_FFFF, "single packet limit exceeded");
        let hdr = [
            (len & 0xFF) as u8,
            ((len >> 8) & 0xFF) as u8,
            ((len >> 16) & 0xFF) as u8,
            seq,
        ];
        self.stream
            .write_all(&hdr)
            .map_err(|e| format!("write hdr: {e}"))?;
        self.stream
            .write_all(payload)
            .map_err(|e| format!("write payload: {e}"))?;
        Ok(())
    }

    fn exec(&mut self, sql: &str) -> Result<Vec<Vec<String>>, String> {
        let mut pkt = Vec::with_capacity(1 + sql.len());
        pkt.push(0x03); // COM_QUERY
        pkt.extend_from_slice(sql.as_bytes());
        self.write_packet(&pkt, 0)?;

        let (first, _) = self.read_packet()?;
        if first.is_empty() {
            return Err("empty query reply".into());
        }
        if first[0] == 0x00 {
            return Ok(Vec::new());
        }
        if first[0] == 0xFF {
            let msg = if first.len() > 9 {
                String::from_utf8_lossy(&first[9..]).into_owned()
            } else {
                format!("{first:?}")
            };
            return Err(format!(
                "mysql ERR on `{}`: {msg}",
                &sql[..sql.len().min(80)]
            ));
        }

        let (col_count, _) = read_lenenc_int(&first)?;
        for _ in 0..col_count {
            let _ = self.read_packet()?;
        }
        let (eof1, _) = self.read_packet()?;
        if !(eof1.first() == Some(&0xFE) && eof1.len() < 9) {
            return Err("expected EOF after columns".into());
        }

        let mut rows = Vec::new();
        loop {
            let (rpkt, _) = self.read_packet()?;
            if rpkt.first() == Some(&0xFE) && rpkt.len() < 9 {
                break;
            }
            if rpkt.first() == Some(&0xFF) {
                return Err(format!(
                    "mysql row ERR: {}",
                    String::from_utf8_lossy(&rpkt[3.min(rpkt.len())..])
                ));
            }
            let mut cols = Vec::with_capacity(col_count as usize);
            let mut pos = 0usize;
            for _ in 0..col_count {
                if pos >= rpkt.len() {
                    cols.push(String::new());
                    continue;
                }
                if rpkt[pos] == 0xFB {
                    pos += 1;
                    cols.push(String::new());
                } else {
                    let (slen, adv) = read_lenenc_int(&rpkt[pos..])?;
                    pos += adv;
                    let end = (pos + slen as usize).min(rpkt.len());
                    cols.push(String::from_utf8_lossy(&rpkt[pos..end]).into_owned());
                    pos = end;
                }
            }
            rows.push(cols);
        }
        Ok(rows)
    }

    fn prepare(&mut self, sql: &str) -> Result<u32, String> {
        let mut pkt = Vec::with_capacity(1 + sql.len());
        pkt.push(0x16); // COM_STMT_PREPARE
        pkt.extend_from_slice(sql.as_bytes());
        self.write_packet(&pkt, 0)?;

        let (ok, _) = self.read_packet()?;
        if ok.first() != Some(&0x00) || ok.len() < 12 {
            return Err(format!(
                "prepare ERR: {}",
                String::from_utf8_lossy(&ok[3.min(ok.len())..])
            ));
        }
        let stmt_id = u32::from_le_bytes([ok[1], ok[2], ok[3], ok[4]]);
        let num_cols = u16::from_le_bytes([ok[5], ok[6]]);
        let num_params = u16::from_le_bytes([ok[7], ok[8]]);
        if num_params > 0 {
            for _ in 0..num_params {
                let _ = self.read_packet()?;
            }
            let _ = self.read_packet()?; // EOF
        }
        if num_cols > 0 {
            for _ in 0..num_cols {
                let _ = self.read_packet()?;
            }
            let _ = self.read_packet()?; // EOF
        }
        Ok(stmt_id)
    }

    fn exec_prepared_i64(&mut self, stmt_id: u32, param: i64) -> Result<usize, String> {
        let mut pkt = Vec::with_capacity(24);
        pkt.push(0x17); // COM_STMT_EXECUTE
        pkt.extend_from_slice(&stmt_id.to_le_bytes());
        pkt.push(0x00); // flags: CURSOR_TYPE_NO_CURSOR
        pkt.extend_from_slice(&1u32.to_le_bytes()); // iteration_count = 1
        pkt.push(0x00); // null_bitmap (1 param -> 1 byte)
        pkt.push(0x01); // new_params_bound_flag = 1
        pkt.push(0x08); // MYSQL_TYPE_LONGLONG
        pkt.push(0x00); // signed
        pkt.extend_from_slice(&param.to_le_bytes());
        self.write_packet(&pkt, 0)?;

        let (first, _) = self.read_packet()?;
        if first.first() == Some(&0x00) {
            return Ok(0);
        }
        if first.first() == Some(&0xFF) {
            return Err(format!(
                "exec_prepared ERR: {}",
                String::from_utf8_lossy(&first[3.min(first.len())..])
            ));
        }
        let (col_count, _) = read_lenenc_int(&first)?;
        for _ in 0..col_count {
            let _ = self.read_packet()?;
        }
        let _ = self.read_packet()?; // EOF after columns
        let mut count = 0usize;
        loop {
            let (rpkt, _) = self.read_packet()?;
            if rpkt.first() == Some(&0xFE) && rpkt.len() < 9 {
                break;
            }
            if rpkt.first() == Some(&0xFF) {
                return Err("binary row ERR".into());
            }
            count += 1;
        }
        Ok(count)
    }
}

fn read_lenenc_int(b: &[u8]) -> Result<(u64, usize), String> {
    if b.is_empty() {
        return Err("truncated lenenc int".into());
    }
    match b[0] {
        v @ 0..=0xFA => Ok((v as u64, 1)),
        0xFC if b.len() >= 3 => Ok((u16::from_le_bytes([b[1], b[2]]) as u64, 3)),
        0xFD if b.len() >= 4 => Ok((
            (b[1] as u64) | ((b[2] as u64) << 8) | ((b[3] as u64) << 16),
            4,
        )),
        0xFE if b.len() >= 9 => Ok((
            u64::from_le_bytes([b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8]]),
            9,
        )),
        other => Err(format!("invalid lenenc prefix 0x{other:02x}")),
    }
}

// ---------------------------------------------------------------------------
// Engine 1: Isolated `dinkydb 0.3.1` Process
// ---------------------------------------------------------------------------

fn run_dinkydb(dir: &Path) {
    let ds = Dataset::generate();
    let engine_dir = dir.join("dinkydb");
    let _ = fs::remove_dir_all(&engine_dir);
    fs::create_dir_all(&engine_dir).unwrap();

    let db_path = engine_dir.join("bench.dinky");
    let mut cfg = DinkyConfig::for_profile(NamedProfile::EdgeFlash);
    cfg.buffer_pool_mib = 16; // Apples-to-apples 16 MiB cache budget (matches MariaDB 16M pool)
    cfg.durability = DurabilityMode::CheckpointSync;

    let db = Database::open(&db_path, cfg.clone()).unwrap();
    db.create_table("dns_queries").unwrap();
    let mem_idle = ProcMem::read(None);

    // W1a: Bulk load 100k hot OLTP rows via 92%-packed bottom-up B+Tree bulk loader.
    let c0 = thread_cpu_ns();
    let t0 = Instant::now();
    {
        let mut kvs = Vec::with_capacity(ROWS);
        for i in 0..ROWS {
            let id = (i + 1) as u64;
            let dom = &ds.domains[(ds.domain_ids[i] - 1) as usize];
            let cli = &ds.clients[(ds.client_ids[i] - 1) as usize];
            let val = encode_row(&[
                Value::Timestamp(ds.timestamps[i]),
                Value::Int(ds.statuses[i]),
                Value::Float(ds.latencies_ms[i]),
                Value::Text(dom.clone()),
                Value::Text(cli.clone()),
            ]);
            kvs.push((encode_u64_key(id).to_vec(), val));
        }
        db.bulk_insert_table("dns_queries", kvs).unwrap();
        db.checkpoint().unwrap();
    }
    let w1_oltp_wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let w1_oltp_cpu_ms = (thread_cpu_ns().saturating_sub(c0)) as f64 / 1e6;
    let hot_disk_bytes = dir_size_bytes(&engine_dir);

    // W1b: Stream 100k rows into 4,096-row Cold PAX segments (LeCo/ALP/DICT-FSST+ + BRIN/Grafite/PGM)
    // and feed streaming O(Δ) batches into the DBSP LiveView (bounded RAM, zero 100k temp Vec).
    let c1 = thread_cpu_ns();
    let t1 = Instant::now();
    let pax_schema = vec![
        PaxColumnSchema::new("id", PaxColumnType::Int),
        PaxColumnSchema::new("queried_at", PaxColumnType::Timestamp),
        PaxColumnSchema::new("status", PaxColumnType::Int),
        PaxColumnSchema::new("reply_ms", PaxColumnType::Float),
        PaxColumnSchema::new("domain", PaxColumnType::Text),
        PaxColumnSchema::new("client_ip", PaxColumnType::Text),
    ];
    let mut live_engine = LiveViewEngine::new();
    live_engine
        .register_view(
            LiveViewDef {
                name: "kpi_24h".into(),
                source_table: "dns_queries".into(),
                filter: None,
                group_by_cols: vec![0],
                aggs: vec![
                    ("cnt".into(), AggSpec::CountAll),
                    ("avg_ms".into(), AggSpec::AvgFloat(1)),
                ],
            },
            &[],
        )
        .unwrap();
    let mut pax_segments: Vec<PaxTableSegment> = Vec::with_capacity(ROWS / 4096 + 1);
    let mut chunk_rows: Vec<Vec<Value>> = Vec::with_capacity(4096);
    let mut chunk_deltas: Vec<Vec<Value>> = Vec::with_capacity(4096);
    for chunk_start in (0..ROWS).step_by(4096) {
        chunk_rows.clear();
        chunk_deltas.clear();
        let end = (chunk_start + 4096).min(ROWS);
        for i in chunk_start..end {
            let dom = &ds.domains[(ds.domain_ids[i] - 1) as usize];
            let cli = &ds.clients[(ds.client_ids[i] - 1) as usize];
            chunk_rows.push(vec![
                Value::Int((i + 1) as i64),
                Value::Timestamp(ds.timestamps[i]),
                Value::Int(ds.statuses[i]),
                Value::Float(ds.latencies_ms[i]),
                Value::Text(dom.clone()),
                Value::Text(cli.clone()),
            ]);
            chunk_deltas.push(vec![
                Value::Int(ds.statuses[i]),
                Value::Float(ds.latencies_ms[i]),
            ]);
        }
        pax_segments.push(PaxTableSegment::from_rows(pax_schema.clone(), &chunk_rows).unwrap());
        live_engine
            .apply_delta("dns_queries", &chunk_deltas, &[])
            .unwrap();
    }
    drop(chunk_rows);
    drop(chunk_deltas);
    let w1_pax_wall_ms = t1.elapsed().as_secs_f64() * 1000.0;
    let w1_pax_cpu_ms = (thread_cpu_ns().saturating_sub(c1)) as f64 / 1e6;

    let mem_post_load = ProcMem::read(None);
    let pax_disk_bytes: u64 = pax_segments
        .iter()
        .map(|s| s.encoded_size_bytes() as u64)
        .sum();

    // W2a: 10,000 Skewed Point Lookups (80/20 hot skew, embedded B+Tree AHI).
    let c2 = thread_cpu_ns();
    let t2 = Instant::now();
    {
        let mut tx = db.begin();
        for &k in &ds.lookup_keys {
            let v = tx.get("dns_queries", &encode_u64_key(k)).unwrap().unwrap();
            assert!(!v.is_empty());
        }
    }
    let w2_kv_wall_ms = t2.elapsed().as_secs_f64() * 1000.0;
    let w2_kv_cpu_ms = (thread_cpu_ns().saturating_sub(c2)) as f64 / 1e6;

    // W2b: 2,000 Full SQL Point Lookups (unprepared SQL lex+parse+OLTP FastPath).
    let sql_path = engine_dir.join("sql_pt.dinky");
    let sql_db = Database::open(&sql_path, cfg.clone()).unwrap();
    let qe = sql_db.query_engine();
    qe.execute_sql(
        "CREATE TABLE q_pt (id INT PRIMARY KEY, ts INT NOT NULL, st INT NOT NULL, dom TEXT NOT NULL) STRICT",
    )
    .unwrap();
    let mut ins = String::from("INSERT INTO q_pt VALUES ");
    for i in 0..2_000usize {
        if i > 0 {
            ins.push(',');
        }
        let dom = &ds.domains[(ds.domain_ids[i] - 1) as usize];
        ins.push_str(&format!(
            "({},{},{},'{dom}')",
            i + 1,
            ds.timestamps[i],
            ds.statuses[i]
        ));
    }
    qe.execute_sql(&ins).unwrap();
    let c2s = thread_cpu_ns();
    let t2s = Instant::now();
    for &lk in ds.lookup_keys.iter().take(2_000) {
        let key = (lk % 2_000) + 1;
        let q = format!("SELECT id, dom FROM q_pt WHERE id = {key}");
        let res = qe.execute_sql(&q).unwrap();
        assert!(matches!(res, ExecResult::Rows { rows, .. } if rows.len() == 1));
    }
    let w2_sql_wall_ms = t2s.elapsed().as_secs_f64() * 1000.0;
    let w2_sql_cpu_ms = (thread_cpu_ns().saturating_sub(c2s)) as f64 / 1e6;
    drop(sql_db);

    // W3: 24h KPI Rollup via DBSP LiveView (O(1) read, 10,000 iterations).
    let w3_iters = 10_000usize;
    let c3 = thread_cpu_ns();
    let t3 = Instant::now();
    let mut kpi_total = 0i64;
    for _ in 0..w3_iters {
        let rows = live_engine.query_view("kpi_24h").unwrap();
        kpi_total = rows
            .iter()
            .map(|(_, aggs)| match aggs.first() {
                Some(Value::Int(c)) => *c,
                _ => 0,
            })
            .sum();
    }
    let w3_wall_us = (t3.elapsed().as_secs_f64() * 1e6) / w3_iters as f64;
    let w3_cpu_us = ((thread_cpu_ns().saturating_sub(c3)) as f64 / 1e3) / w3_iters as f64;
    assert_eq!(kpi_total, ROWS as i64);

    // W4: Wildcard Analytics `domain LIKE '%.ads.%'` via PAX DICT-FSST+ (100 iterations).
    let w4_iters = 100usize;
    let c4 = thread_cpu_ns();
    let t4 = Instant::now();
    let mut like_hits = 0usize;
    for _ in 0..w4_iters {
        like_hits = pax_segments
            .iter()
            .map(|seg| seg.filter_like_text(4, "%.ads.%").unwrap().len())
            .sum();
    }
    let w4_wall_ms = (t4.elapsed().as_secs_f64() * 1000.0) / w4_iters as f64;
    let w4_cpu_ms = ((thread_cpu_ns().saturating_sub(c4)) as f64 / 1e6) / w4_iters as f64;

    // W5: Timestamp Range Scan (`BETWEEN range_lo AND range_hi`, PAX BRIN + LeCo, 1,000 iters).
    let w5_iters = 1_000usize;
    let c5 = thread_cpu_ns();
    let t5 = Instant::now();
    let mut rng_hits = 0usize;
    for _ in 0..w5_iters {
        rng_hits = pax_segments
            .iter()
            .map(|seg| {
                seg.filter_range_i64(1, ds.range_lo, ds.range_hi)
                    .unwrap()
                    .len()
            })
            .sum();
    }
    let w5_wall_us = (t5.elapsed().as_secs_f64() * 1e6) / w5_iters as f64;
    let w5_cpu_us = ((thread_cpu_ns().saturating_sub(c5)) as f64 / 1e3) / w5_iters as f64;

    // Drop primary hot/cold instances before opening W6 durable writer test to isolate RAM.
    drop(pax_segments);
    drop(live_engine);
    drop(db);

    // W6: 8-Writer Durable Concurrent Transactions (800 fdatasync commits, GroupCommit).
    let w6_path = engine_dir.join("w6_durable.dinky");
    let mut w6_cfg = DinkyConfig::for_profile(NamedProfile::EdgeFlash);
    w6_cfg.buffer_pool_mib = 16;
    w6_cfg.durability = DurabilityMode::GroupCommit;
    let w6_db = Arc::new(Database::open(&w6_path, w6_cfg).unwrap());
    w6_db.create_table("events").unwrap();
    let barrier = Arc::new(Barrier::new(WRITERS));
    let c6_main = thread_cpu_ns();
    let t6 = Instant::now();
    let mut handles = Vec::with_capacity(WRITERS);
    for w in 0..WRITERS {
        let b = Arc::clone(&barrier);
        let d = Arc::clone(&w6_db);
        handles.push(thread::spawn(move || {
            let tc0 = thread_cpu_ns();
            b.wait();
            for j in 0..COMMITS_PER_WRITER {
                let id = (w * 10_000 + j + 1) as u64;
                let row = encode_row(&[
                    Value::Timestamp(1_766_000_000 + id as i64),
                    Value::Text("api.service.example.net".into()),
                ]);
                d.run_tx(8, |tx| tx.put("events", &encode_u64_key(id), &row))
                    .unwrap();
            }
            thread_cpu_ns().saturating_sub(tc0)
        }));
    }
    let mut worker_cpu_ns = 0u64;
    for h in handles {
        worker_cpu_ns += h.join().unwrap();
    }
    let w6_wall_ms = t6.elapsed().as_secs_f64() * 1000.0;
    let w6_cpu_ms = (worker_cpu_ns + thread_cpu_ns().saturating_sub(c6_main)) as f64 / 1e6;
    let ws = w6_db.wal_stats();
    let total_tx = WRITERS * COMMITS_PER_WRITER;

    let mem_end = ProcMem::read(None);
    let total_stat_cpu_ms = process_stat_cpu_ms(None);

    println!("=== ENGINE: dinkydb 0.3.1 (Isolated ARM64 Process, #![forbid(unsafe_code)]) ===");
    println!("{}", mem_idle.fmt_line("idle_open"));
    println!("{}", mem_post_load.fmt_line("post_load"));
    println!("{}", mem_end.fmt_line("end_of_run"));
    println!(
        "  DISK: hot_oltp={:.2} MiB ({} B) | cold_pax={:.2} MiB ({} B)",
        hot_disk_bytes as f64 / (1024.0 * 1024.0),
        hot_disk_bytes,
        pax_disk_bytes as f64 / (1024.0 * 1024.0),
        pax_disk_bytes
    );
    println!(
        "  W1a Bulk Load (100k Hot B+Tree):     wall={:7.2} ms | cpu={:7.2} ms ({:.0} rows/s)",
        w1_oltp_wall_ms,
        w1_oltp_cpu_ms,
        ROWS as f64 / (w1_oltp_wall_ms / 1000.0)
    );
    println!(
        "  W1b Cold PAX + DBSP Seed (100k):     wall={:7.2} ms | cpu={:7.2} ms (combined={:.2} ms wall / {:.2} ms cpu)",
        w1_pax_wall_ms,
        w1_pax_cpu_ms,
        w1_oltp_wall_ms + w1_pax_wall_ms,
        w1_oltp_cpu_ms + w1_pax_cpu_ms
    );
    println!(
        "  W2a 10k Point Reads (KV/AHI):        wall={:7.2} ms | cpu={:7.2} ms ({:.0} ops/s)",
        w2_kv_wall_ms,
        w2_kv_cpu_ms,
        POINT_LOOKUPS as f64 / (w2_kv_wall_ms / 1000.0)
    );
    println!(
        "  W2b  2k Point Reads (Full SQL):      wall={:7.2} ms | cpu={:7.2} ms ({:.2} us/q, {:.0} qps)",
        w2_sql_wall_ms,
        w2_sql_cpu_ms,
        (w2_sql_wall_ms * 1000.0) / 2_000.0,
        2_000.0 / (w2_sql_wall_ms / 1000.0)
    );
    println!(
        "  W3  24h KPI Rollup (DBSP LiveView):  wall={:7.3} us | cpu={:7.3} us (rows={kpi_total})",
        w3_wall_us, w3_cpu_us
    );
    println!(
        "  W4  LIKE '%.ads.%' (PAX FSST+):      wall={:7.3} ms | cpu={:7.3} ms (hits={like_hits})",
        w4_wall_ms, w4_cpu_ms
    );
    println!(
        "  W5  Timestamp BETWEEN (PAX BRIN):    wall={:7.2} us | cpu={:7.2} us (hits={rng_hits})",
        w5_wall_us, w5_cpu_us
    );
    println!(
        "  W6  8-Writer Durable ({total_tx} tx):       wall={:7.2} ms | cpu={:7.2} ms ({:.0} tx/s, syncs={})",
        w6_wall_ms,
        w6_cpu_ms,
        total_tx as f64 / (w6_wall_ms / 1000.0),
        ws.sync_calls
    );
    println!("  TOTAL PROCESS CPU (/proc/stat):      {total_stat_cpu_ms:.1} ms\n");
}

// ---------------------------------------------------------------------------
// Engine 2: Isolated `SQLite 3.55.0` (WAL + STRICT + 3 Composite ESR Indexes)
// ---------------------------------------------------------------------------

fn run_sqlite(dir: &Path) {
    let ds = Dataset::generate();
    let engine_dir = dir.join("sqlite");
    let _ = fs::remove_dir_all(&engine_dir);
    fs::create_dir_all(&engine_dir).unwrap();

    let db_path = engine_dir.join("bench.sqlite");
    let conn = Connection::open(&db_path).unwrap();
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
    .unwrap();
    let mem_idle = ProcMem::read(None);

    // W1: Bulk load 100k rows + 3 indexes + WAL truncate checkpoint.
    let c1 = thread_cpu_ns();
    let t1 = Instant::now();
    {
        let tx = conn.unchecked_transaction().unwrap();
        {
            let mut s_dom = tx
                .prepare("INSERT INTO domains(id, domain) VALUES(?1, ?2)")
                .unwrap();
            for (i, d) in ds.domains.iter().enumerate() {
                s_dom.execute(params![(i + 1) as i64, d]).unwrap();
            }
            let mut s_cli = tx
                .prepare("INSERT INTO clients(id, ip) VALUES(?1, ?2)")
                .unwrap();
            for (i, c) in ds.clients.iter().enumerate() {
                s_cli.execute(params![(i + 1) as i64, c]).unwrap();
            }
            let mut s_q = tx
                .prepare(
                    "INSERT INTO dns_queries(id, queried_at, status, reply_ms, domain_id, client_id)
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
                )
                .unwrap();
            for i in 0..ROWS {
                s_q.execute(params![
                    (i + 1) as i64,
                    ds.timestamps[i],
                    ds.statuses[i],
                    ds.latencies_ms[i],
                    ds.domain_ids[i],
                    ds.client_ids[i],
                ])
                .unwrap();
            }
        }
        tx.commit().unwrap();
    }
    let _: i64 = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
        .unwrap();
    let w1_wall_ms = t1.elapsed().as_secs_f64() * 1000.0;
    let w1_cpu_ms = (thread_cpu_ns().saturating_sub(c1)) as f64 / 1e6;
    let disk_bytes = dir_size_bytes(&engine_dir);
    let mem_post_load = ProcMem::read(None);

    // W2: 10,000 Skewed Point Lookups (prepared C API).
    let c2 = thread_cpu_ns();
    let t2 = Instant::now();
    {
        let mut st = conn
            .prepare(
                "SELECT queried_at, status, reply_ms, domain_id FROM dns_queries WHERE id = ?1",
            )
            .unwrap();
        for &k in &ds.lookup_keys {
            let _: (i64, i64, f64, i64) = st
                .query_row(params![k as i64], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })
                .unwrap();
        }
    }
    let w2_wall_ms = t2.elapsed().as_secs_f64() * 1000.0;
    let w2_cpu_ms = (thread_cpu_ns().saturating_sub(c2)) as f64 / 1e6;

    // W3: 24h KPI Rollup (`GROUP BY status`, 10 iterations).
    let w3_iters = 10usize;
    let c3 = thread_cpu_ns();
    let t3 = Instant::now();
    let mut kpi_total = 0i64;
    for _ in 0..w3_iters {
        let mut st = conn
            .prepare("SELECT status, COUNT(*), AVG(reply_ms) FROM dns_queries GROUP BY status")
            .unwrap();
        let rows: Vec<(i64, i64, f64)> = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        kpi_total = rows.iter().map(|r| r.1).sum();
    }
    let w3_wall_us = (t3.elapsed().as_secs_f64() * 1e6) / w3_iters as f64;
    let w3_cpu_us = ((thread_cpu_ns().saturating_sub(c3)) as f64 / 1e3) / w3_iters as f64;
    assert_eq!(kpi_total, ROWS as i64);

    // W4: Wildcard Analytics `domain LIKE '%.ads.%'` (10 iterations).
    let w4_iters = 10usize;
    let c4 = thread_cpu_ns();
    let t4 = Instant::now();
    let mut like_hits = 0i64;
    for _ in 0..w4_iters {
        like_hits = conn
            .query_row(
                "SELECT COUNT(*) FROM dns_queries q JOIN domains d ON d.id = q.domain_id WHERE d.domain LIKE '%.ads.%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
    }
    let w4_wall_ms = (t4.elapsed().as_secs_f64() * 1000.0) / w4_iters as f64;
    let w4_cpu_ms = ((thread_cpu_ns().saturating_sub(c4)) as f64 / 1e6) / w4_iters as f64;

    // W5: Timestamp Range Scan (`BETWEEN`, 100 iterations).
    let w5_iters = 100usize;
    let c5 = thread_cpu_ns();
    let t5 = Instant::now();
    let mut rng_hits = 0i64;
    {
        let mut st = conn
            .prepare("SELECT COUNT(*) FROM dns_queries WHERE queried_at BETWEEN ?1 AND ?2")
            .unwrap();
        for _ in 0..w5_iters {
            rng_hits = st
                .query_row(params![ds.range_lo, ds.range_hi], |r| r.get(0))
                .unwrap();
        }
    }
    let w5_wall_us = (t5.elapsed().as_secs_f64() * 1e6) / w5_iters as f64;
    let w5_cpu_us = ((thread_cpu_ns().saturating_sub(c5)) as f64 / 1e3) / w5_iters as f64;

    // W6: 8-Writer Durable Concurrent Transactions (`synchronous = FULL`, 800 commits).
    let w6_path = engine_dir.join("w6_durable.sqlite");
    {
        let c = Connection::open(&w6_path).unwrap();
        c.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             CREATE TABLE events (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, dom TEXT NOT NULL) STRICT;",
        )
        .unwrap();
    }
    let barrier = Arc::new(Barrier::new(WRITERS));
    let w6_arc = Arc::new(w6_path);
    let c6_main = thread_cpu_ns();
    let t6 = Instant::now();
    let mut handles = Vec::with_capacity(WRITERS);
    for w in 0..WRITERS {
        let b = Arc::clone(&barrier);
        let p = Arc::clone(&w6_arc);
        handles.push(thread::spawn(move || {
            let tc0 = thread_cpu_ns();
            let c = Connection::open(&*p).unwrap();
            c.execute_batch("PRAGMA busy_timeout = 30000; PRAGMA synchronous = FULL;")
                .unwrap();
            b.wait();
            for j in 0..COMMITS_PER_WRITER {
                let id = (w * 10_000 + j + 1) as i64;
                c.execute(
                    "INSERT INTO events(id, ts, dom) VALUES(?1, ?2, ?3)",
                    params![id, 1_766_000_000 + id, "api.service.example.net"],
                )
                .unwrap();
            }
            thread_cpu_ns().saturating_sub(tc0)
        }));
    }
    let mut worker_cpu_ns = 0u64;
    for h in handles {
        worker_cpu_ns += h.join().unwrap();
    }
    let w6_wall_ms = t6.elapsed().as_secs_f64() * 1000.0;
    let w6_cpu_ms = (worker_cpu_ns + thread_cpu_ns().saturating_sub(c6_main)) as f64 / 1e6;
    let total_tx = WRITERS * COMMITS_PER_WRITER;

    let mem_end = ProcMem::read(None);
    let total_stat_cpu_ms = process_stat_cpu_ms(None);

    println!(
        "=== ENGINE: SQLite {} (Isolated ARM64 Process, WAL + STRICT + 3 Indexes) ===",
        rusqlite::version()
    );
    println!("{}", mem_idle.fmt_line("idle_open"));
    println!("{}", mem_post_load.fmt_line("post_load"));
    println!("{}", mem_end.fmt_line("end_of_run"));
    println!(
        "  DISK: sqlite_total={:.2} MiB ({} B)",
        disk_bytes as f64 / (1024.0 * 1024.0),
        disk_bytes
    );
    println!(
        "  W1  Bulk Load (100k + 3 Indexes):    wall={:7.2} ms | cpu={:7.2} ms ({:.0} rows/s)",
        w1_wall_ms,
        w1_cpu_ms,
        ROWS as f64 / (w1_wall_ms / 1000.0)
    );
    println!(
        "  W2  10k Point Reads (Prepared):      wall={:7.2} ms | cpu={:7.2} ms ({:.0} ops/s)",
        w2_wall_ms,
        w2_cpu_ms,
        POINT_LOOKUPS as f64 / (w2_wall_ms / 1000.0)
    );
    println!(
        "  W3  24h KPI Rollup (Full Scan):      wall={:7.1} us | cpu={:7.1} us (rows={kpi_total})",
        w3_wall_us, w3_cpu_us
    );
    println!(
        "  W4  LIKE '%.ads.%' (Join+Index):     wall={:7.3} ms | cpu={:7.3} ms (hits={like_hits})",
        w4_wall_ms, w4_cpu_ms
    );
    println!(
        "  W5  Timestamp BETWEEN (B-Tree):      wall={:7.2} us | cpu={:7.2} us (hits={rng_hits})",
        w5_wall_us, w5_cpu_us
    );
    println!(
        "  W6  8-Writer Durable ({total_tx} tx):       wall={:7.2} ms | cpu={:7.2} ms ({:.0} tx/s)",
        w6_wall_ms,
        w6_cpu_ms,
        total_tx as f64 / (w6_wall_ms / 1000.0)
    );
    println!("  TOTAL PROCESS CPU (/proc/stat):      {total_stat_cpu_ms:.1} ms\n");
}

// ---------------------------------------------------------------------------
// Engine 3: Isolated `MariaDB / MySQL` (InnoDB, Local Unix Socket)
// ---------------------------------------------------------------------------

fn run_mariadb(socket_path: &Path, server_pid: u32, data_dir: &Path) {
    let ds = Dataset::generate();
    let mut conn = MysqlUnixConn::connect(socket_path).expect("connect mariadb");

    let version_rows = conn.exec("SELECT VERSION()").unwrap();
    let version = version_rows
        .first()
        .and_then(|r| r.first())
        .cloned()
        .unwrap_or_else(|| "MariaDB".into());

    conn.exec("CREATE DATABASE IF NOT EXISTS bench_db").unwrap();
    conn.exec("USE bench_db").unwrap();
    conn.exec(
        "CREATE TABLE domains (
            id BIGINT PRIMARY KEY,
            domain VARCHAR(255) NOT NULL UNIQUE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
    )
    .unwrap();
    conn.exec(
        "CREATE TABLE clients (
            id BIGINT PRIMARY KEY,
            ip VARCHAR(64) NOT NULL UNIQUE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
    )
    .unwrap();
    conn.exec(
        "CREATE TABLE dns_queries (
            id BIGINT PRIMARY KEY,
            queried_at BIGINT NOT NULL,
            status TINYINT NOT NULL,
            reply_ms DOUBLE NOT NULL,
            domain_id BIGINT NOT NULL,
            client_id BIGINT NOT NULL,
            KEY idx_q_ts (queried_at),
            KEY idx_q_dom_ts (domain_id, queried_at),
            KEY idx_q_cli_ts (client_id, queried_at),
            CONSTRAINT fk_dom FOREIGN KEY (domain_id) REFERENCES domains(id),
            CONSTRAINT fk_cli FOREIGN KEY (client_id) REFERENCES clients(id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
    )
    .unwrap();

    let srv_idle = ProcMem::read(Some(server_pid));
    let cli_idle = ProcMem::read(None);

    // W1: Bulk load 100k rows via 1,000-row batched multi-VALUES inside one InnoDB transaction.
    let sc1 = process_live_cpu_ns(Some(server_pid));
    let cc1 = thread_cpu_ns();
    let t1 = Instant::now();
    conn.exec("SET autocommit = 0").unwrap();
    conn.exec("START TRANSACTION").unwrap();
    // Insert domains in chunks of 500.
    for chunk_start in (0..ds.domains.len()).step_by(500) {
        let mut q = String::from("INSERT INTO domains(id, domain) VALUES ");
        let end = (chunk_start + 500).min(ds.domains.len());
        for (offset, dom) in ds.domains[chunk_start..end].iter().enumerate() {
            if offset > 0 {
                q.push(',');
            }
            q.push_str(&format!("({},'{dom}')", chunk_start + offset + 1));
        }
        conn.exec(&q).unwrap();
    }
    // Insert clients.
    {
        let mut q = String::from("INSERT INTO clients(id, ip) VALUES ");
        for (i, c) in ds.clients.iter().enumerate() {
            if i > 0 {
                q.push(',');
            }
            q.push_str(&format!("({},'{c}')", i + 1));
        }
        conn.exec(&q).unwrap();
    }
    // Insert 100k dns_queries in 1,000-row batched multi-VALUES statements.
    for chunk_start in (0..ROWS).step_by(1_000) {
        let mut q = String::with_capacity(64 * 1024);
        q.push_str(
            "INSERT INTO dns_queries(id, queried_at, status, reply_ms, domain_id, client_id) VALUES ",
        );
        let end = (chunk_start + 1_000).min(ROWS);
        for i in chunk_start..end {
            if i > chunk_start {
                q.push(',');
            }
            q.push_str(&format!(
                "({},{},{},{:.2},{},{})",
                i + 1,
                ds.timestamps[i],
                ds.statuses[i],
                ds.latencies_ms[i],
                ds.domain_ids[i],
                ds.client_ids[i]
            ));
        }
        conn.exec(&q).unwrap();
    }
    conn.exec("COMMIT").unwrap();
    conn.exec("SET autocommit = 1").unwrap();
    let w1_wall_ms = t1.elapsed().as_secs_f64() * 1000.0;
    let w1_srv_cpu_ms = (process_live_cpu_ns(Some(server_pid)).saturating_sub(sc1)) as f64 / 1e6;
    let w1_cli_cpu_ms = (thread_cpu_ns().saturating_sub(cc1)) as f64 / 1e6;

    let bench_db_bytes = dir_size_bytes(&data_dir.join("bench_db"));
    let total_data_bytes = dir_size_bytes(data_dir);
    let srv_post_load = ProcMem::read(Some(server_pid));
    let cli_post_load = ProcMem::read(None);

    // W2: 10,000 Skewed Point Lookups using native binary `COM_STMT_PREPARE` + `COM_STMT_EXECUTE`.
    let stmt_id = conn
        .prepare("SELECT queried_at, status, reply_ms, domain_id FROM dns_queries WHERE id = ?")
        .unwrap();
    let sc2 = process_live_cpu_ns(Some(server_pid));
    let cc2 = thread_cpu_ns();
    let t2 = Instant::now();
    for &k in &ds.lookup_keys {
        let rows = conn.exec_prepared_i64(stmt_id, k as i64).unwrap();
        assert_eq!(rows, 1);
    }
    let w2_wall_ms = t2.elapsed().as_secs_f64() * 1000.0;
    let w2_srv_cpu_ms = (process_live_cpu_ns(Some(server_pid)).saturating_sub(sc2)) as f64 / 1e6;
    let w2_cli_cpu_ms = (thread_cpu_ns().saturating_sub(cc2)) as f64 / 1e6;

    // W3: 24h KPI Rollup (`GROUP BY status`, 10 iterations).
    let w3_iters = 10usize;
    let sc3 = process_live_cpu_ns(Some(server_pid));
    let cc3 = thread_cpu_ns();
    let t3 = Instant::now();
    let mut kpi_total = 0i64;
    for _ in 0..w3_iters {
        let res = conn
            .exec("SELECT status, COUNT(*), AVG(reply_ms) FROM dns_queries GROUP BY status")
            .unwrap();
        kpi_total = res
            .iter()
            .map(|r| r.get(1).and_then(|v| v.parse::<i64>().ok()).unwrap_or(0))
            .sum();
    }
    let w3_wall_us = (t3.elapsed().as_secs_f64() * 1e6) / w3_iters as f64;
    let w3_srv_cpu_us = ((process_live_cpu_ns(Some(server_pid)).saturating_sub(sc3)) as f64 / 1e3)
        / w3_iters as f64;
    let w3_cli_cpu_us = ((thread_cpu_ns().saturating_sub(cc3)) as f64 / 1e3) / w3_iters as f64;
    assert_eq!(kpi_total, ROWS as i64);

    // W4: Wildcard Analytics `domain LIKE '%.ads.%'` (10 iterations).
    let w4_iters = 10usize;
    let sc4 = process_live_cpu_ns(Some(server_pid));
    let cc4 = thread_cpu_ns();
    let t4 = Instant::now();
    let mut like_hits = 0i64;
    for _ in 0..w4_iters {
        let res = conn
            .exec(
                "SELECT COUNT(*) FROM dns_queries q JOIN domains d ON d.id = q.domain_id WHERE d.domain LIKE '%.ads.%'",
            )
            .unwrap();
        like_hits = res[0][0].parse::<i64>().unwrap();
    }
    let w4_wall_ms = (t4.elapsed().as_secs_f64() * 1000.0) / w4_iters as f64;
    let w4_srv_cpu_ms = ((process_live_cpu_ns(Some(server_pid)).saturating_sub(sc4)) as f64 / 1e6)
        / w4_iters as f64;
    let w4_cli_cpu_ms = ((thread_cpu_ns().saturating_sub(cc4)) as f64 / 1e6) / w4_iters as f64;

    // W5: Timestamp Range Scan (`BETWEEN`, 100 iterations).
    let w5_iters = 100usize;
    let rng_sql = format!(
        "SELECT COUNT(*) FROM dns_queries WHERE queried_at BETWEEN {} AND {}",
        ds.range_lo, ds.range_hi
    );
    let sc5 = process_live_cpu_ns(Some(server_pid));
    let cc5 = thread_cpu_ns();
    let t5 = Instant::now();
    let mut rng_hits = 0i64;
    for _ in 0..w5_iters {
        let res = conn.exec(&rng_sql).unwrap();
        rng_hits = res[0][0].parse::<i64>().unwrap();
    }
    let w5_wall_us = (t5.elapsed().as_secs_f64() * 1e6) / w5_iters as f64;
    let w5_srv_cpu_us = ((process_live_cpu_ns(Some(server_pid)).saturating_sub(sc5)) as f64 / 1e3)
        / w5_iters as f64;
    let w5_cli_cpu_us = ((thread_cpu_ns().saturating_sub(cc5)) as f64 / 1e3) / w5_iters as f64;

    // W6: 8-Writer Durable Concurrent Transactions (`innodb_flush_log_at_trx_commit = 1`, 800 commits).
    conn.exec("SET GLOBAL innodb_flush_log_at_trx_commit = 1")
        .unwrap();
    conn.exec(
        "CREATE TABLE events (id BIGINT PRIMARY KEY, ts BIGINT NOT NULL, dom VARCHAR(128) NOT NULL) ENGINE=InnoDB",
    )
    .unwrap();
    let barrier = Arc::new(Barrier::new(WRITERS));
    let sock_arc = Arc::new(socket_path.to_path_buf());
    let sc6 = process_live_cpu_ns(Some(server_pid));
    let cc6_main = thread_cpu_ns();
    let t6 = Instant::now();
    let mut handles = Vec::with_capacity(WRITERS);
    for w in 0..WRITERS {
        let b = Arc::clone(&barrier);
        let sp = Arc::clone(&sock_arc);
        handles.push(thread::spawn(move || {
            let tc0 = thread_cpu_ns();
            let mut c = MysqlUnixConn::connect(&sp).unwrap();
            c.exec("USE bench_db").unwrap();
            b.wait();
            for j in 0..COMMITS_PER_WRITER {
                let id = (w * 10_000 + j + 1) as i64;
                let q = format!(
                    "INSERT INTO events(id, ts, dom) VALUES({id},{},'api.service.example.net')",
                    1_766_000_000 + id
                );
                c.exec(&q).unwrap();
            }
            thread_cpu_ns().saturating_sub(tc0)
        }));
    }
    let mut worker_cpu_ns = 0u64;
    for h in handles {
        worker_cpu_ns += h.join().unwrap();
    }
    let w6_wall_ms = t6.elapsed().as_secs_f64() * 1000.0;
    let w6_srv_cpu_ms = (process_live_cpu_ns(Some(server_pid)).saturating_sub(sc6)) as f64 / 1e6;
    let w6_cli_cpu_ms = (worker_cpu_ns + thread_cpu_ns().saturating_sub(cc6_main)) as f64 / 1e6;
    let total_tx = WRITERS * COMMITS_PER_WRITER;

    let srv_end = ProcMem::read(Some(server_pid));
    let cli_end = ProcMem::read(None);
    let srv_stat_cpu_ms = process_stat_cpu_ms(Some(server_pid));
    let cli_stat_cpu_ms = process_stat_cpu_ms(None);

    println!(
        "=== ENGINE: MariaDB/MySQL ({version}, 16 MiB InnoDB Buffer Pool, Local Unix Socket) ==="
    );
    println!("{}", srv_idle.fmt_line("srv_idle"));
    println!("{}", srv_post_load.fmt_line("srv_load"));
    println!("{}", srv_end.fmt_line("srv_end"));
    println!("{}", cli_end.fmt_line("client_end"));
    println!(
        "  RAM [COMBINED    ]: Server+Client VmRSS={:6.2} MiB | Peak(VmHWM)={:6.2} MiB | PSS={:6.2} MiB | Threads={}",
        (srv_end.vm_rss_kib + cli_end.vm_rss_kib) as f64 / 1024.0,
        (srv_end.vm_hwm_kib + cli_end.vm_hwm_kib) as f64 / 1024.0,
        (srv_end.pss_kib + cli_end.pss_kib) as f64 / 1024.0,
        srv_end.threads + cli_end.threads
    );
    let _ = cli_idle;
    let _ = cli_post_load;
    println!(
        "  DISK: tables_ibd={:.2} MiB ({} B) | full_datadir={:.2} MiB ({} B)",
        bench_db_bytes as f64 / (1024.0 * 1024.0),
        bench_db_bytes,
        total_data_bytes as f64 / (1024.0 * 1024.0),
        total_data_bytes
    );
    println!(
        "  W1  Bulk Load (100k + 3 Indexes):    wall={:7.2} ms | cpu={:7.2} ms (srv={:.2} + cli={:.2}) ({:.0} rows/s)",
        w1_wall_ms,
        w1_srv_cpu_ms + w1_cli_cpu_ms,
        w1_srv_cpu_ms,
        w1_cli_cpu_ms,
        ROWS as f64 / (w1_wall_ms / 1000.0)
    );
    println!(
        "  W2  10k Point Reads (Binary Prep):   wall={:7.2} ms | cpu={:7.2} ms (srv={:.2} + cli={:.2}) ({:.0} ops/s)",
        w2_wall_ms,
        w2_srv_cpu_ms + w2_cli_cpu_ms,
        w2_srv_cpu_ms,
        w2_cli_cpu_ms,
        POINT_LOOKUPS as f64 / (w2_wall_ms / 1000.0)
    );
    println!(
        "  W3  24h KPI Rollup (InnoDB Scan):    wall={:7.1} us | cpu={:7.1} us (srv={:.1} + cli={:.1}) (rows={kpi_total})",
        w3_wall_us,
        w3_srv_cpu_us + w3_cli_cpu_us,
        w3_srv_cpu_us,
        w3_cli_cpu_us
    );
    println!(
        "  W4  LIKE '%.ads.%' (Join+Index):     wall={:7.3} ms | cpu={:7.3} ms (srv={:.3} + cli={:.3}) (hits={like_hits})",
        w4_wall_ms,
        w4_srv_cpu_ms + w4_cli_cpu_ms,
        w4_srv_cpu_ms,
        w4_cli_cpu_ms
    );
    println!(
        "  W5  Timestamp BETWEEN (InnoDB):      wall={:7.2} us | cpu={:7.2} us (srv={:.2} + cli={:.2}) (hits={rng_hits})",
        w5_wall_us,
        w5_srv_cpu_us + w5_cli_cpu_us,
        w5_srv_cpu_us,
        w5_cli_cpu_us
    );
    println!(
        "  W6  8-Writer Durable ({total_tx} tx):       wall={:7.2} ms | cpu={:7.2} ms (srv={:.2} + cli={:.2}) ({:.0} tx/s)",
        w6_wall_ms,
        w6_srv_cpu_ms + w6_cli_cpu_ms,
        w6_srv_cpu_ms,
        w6_cli_cpu_ms,
        total_tx as f64 / (w6_wall_ms / 1000.0)
    );
    println!(
        "  TOTAL COMBINED CPU (/proc/stat):     {:.1} ms (srv={:.1} + cli={:.1})\n",
        srv_stat_cpu_ms + cli_stat_cpu_ms,
        srv_stat_cpu_ms,
        cli_stat_cpu_ms
    );
}

// ---------------------------------------------------------------------------
// Orchestrator: Isolated Child Processes + Private Temporary MariaDB Instance
// ---------------------------------------------------------------------------

struct MariaGuard {
    child: Child,
}

impl Drop for MariaGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn run_all(dir: &Path) {
    let exe = env::current_exe().expect("current_exe");
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir).unwrap();

    println!("=========================================================================");
    println!("  3-Way Isolated RAM, CPU, Latency & Disk Benchmark ({ROWS} rows, ARM64)");
    println!(
        "  Engines: dinkydb 0.3.1 | SQLite {} | MariaDB/MySQL InnoDB",
        rusqlite::version()
    );
    println!("=========================================================================\n");

    // 1. Run isolated `dinkydb` child process + clean cold-reopen steady-state RAM probe.
    let st1 = Command::new(&exe)
        .args(["--mode", "dinkydb", "--dir", dir.to_str().unwrap()])
        .status()
        .expect("spawn dinkydb child");
    assert!(st1.success(), "dinkydb bench failed");

    let st1r = Command::new(&exe)
        .args(["--mode", "dinkydb-reopen", "--dir", dir.to_str().unwrap()])
        .status()
        .expect("spawn dinkydb-reopen child");
    assert!(st1r.success(), "dinkydb-reopen probe failed");

    // 2. Run isolated `sqlite` child process + clean cold-reopen steady-state RAM probe.
    let st2 = Command::new(&exe)
        .args(["--mode", "sqlite", "--dir", dir.to_str().unwrap()])
        .status()
        .expect("spawn sqlite child");
    assert!(st2.success(), "sqlite bench failed");

    let st2r = Command::new(&exe)
        .args(["--mode", "sqlite-reopen", "--dir", dir.to_str().unwrap()])
        .status()
        .expect("spawn sqlite-reopen child");
    assert!(st2r.success(), "sqlite-reopen probe failed");

    // 3. Spin up private isolated MariaDB instance (16 MiB buffer pool, zero interference).
    let mdir = dir.join("mariadb");
    let data_dir = mdir.join("data");
    let sock_path = mdir.join("mysql.sock");
    let pid_path = mdir.join("mysql.pid");
    let err_log = mdir.join("err.log");
    fs::create_dir_all(&data_dir).unwrap();

    let init_ok = Command::new("mariadb-install-db")
        .args([
            "--no-defaults",
            &format!("--datadir={}", data_dir.display()),
            "--auth-root-authentication-method=normal",
            "--skip-test-db",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    match init_ok {
        Ok(st) if st.success() => {
            let child = Command::new("mariadbd")
                .args([
                    "--no-defaults",
                    &format!("--datadir={}", data_dir.display()),
                    &format!("--socket={}", sock_path.display()),
                    &format!("--pid-file={}", pid_path.display()),
                    "--skip-networking",
                    "--innodb-buffer-pool-size=16M",
                    "--innodb-log-file-size=16M",
                    "--innodb-flush-log-at-trx-commit=2",
                    "--performance-schema=OFF",
                    &format!("--log-error={}", err_log.display()),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn isolated mariadbd");
            let mpid = child.id();
            let guard = MariaGuard { child };

            let mut ready = false;
            for _ in 0..100 {
                if sock_path.exists() {
                    ready = true;
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
            assert!(
                ready,
                "isolated mariadbd socket did not appear; err log: {}",
                fs::read_to_string(&err_log).unwrap_or_default()
            );

            let st3 = Command::new(&exe)
                .args([
                    "--mode",
                    "mariadb",
                    "--dir",
                    data_dir.to_str().unwrap(),
                    "--socket",
                    sock_path.to_str().unwrap(),
                    "--server-pid",
                    &mpid.to_string(),
                ])
                .status()
                .expect("spawn mariadb bench child");
            drop(guard);
            assert!(st3.success(), "mariadb bench failed");
        }
        _ => {
            eprintln!("WARN: mariadb-install-db / mariadbd not available; skipping MariaDB/MySQL");
        }
    }

    let _ = fs::remove_dir_all(dir);
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut mode = String::from("all");
    let mut dir = PathBuf::from("/tmp/dinkydb-ram-cpu-bench");
    let mut socket = PathBuf::new();
    let mut server_pid = 0u32;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" if i + 1 < args.len() => {
                mode = args[i + 1].clone();
                i += 2;
            }
            "--dir" if i + 1 < args.len() => {
                dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--socket" if i + 1 < args.len() => {
                socket = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--server-pid" if i + 1 < args.len() => {
                server_pid = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            _ => i += 1,
        }
    }

    match mode.as_str() {
        "dinkydb" => run_dinkydb(&dir),
        "dinkydb-reopen" => run_dinkydb_reopen(&dir),
        "sqlite" => run_sqlite(&dir),
        "sqlite-reopen" => run_sqlite_reopen(&dir),
        "mariadb" => run_mariadb(&socket, server_pid, &dir),
        _ => run_all(&dir),
    }
}

fn run_dinkydb_reopen(dir: &Path) {
    let db_path = dir.join("dinkydb").join("bench.dinky");
    let mut cfg = DinkyConfig::for_profile(NamedProfile::EdgeFlash);
    cfg.buffer_pool_mib = 16;
    cfg.durability = DurabilityMode::CheckpointSync;
    let db = Database::open(&db_path, cfg).unwrap();
    let mem_open = ProcMem::read(None);
    let mut rng = SplitMix64::new(0xBEEF_2026);
    let mut tx = db.begin();
    for _ in 0..POINT_LOOKUPS {
        let k = if rng.next_u64() % 10 < 8 {
            (rng.next_u64() % 500) + 1
        } else {
            (rng.next_u64() % ROWS as u64) + 1
        };
        let v = tx.get("dns_queries", &encode_u64_key(k)).unwrap().unwrap();
        assert!(!v.is_empty());
    }
    let mem_after = ProcMem::read(None);
    println!("  [dinkydb COLD-REOPEN 100k DB — Zero Ingest Scratch]");
    println!("{}", mem_open.fmt_line("reopen_only"));
    println!("{}\n", mem_after.fmt_line("reopen_10k_q"));
}

fn run_sqlite_reopen(dir: &Path) {
    let db_path = dir.join("sqlite").join("bench.sqlite");
    let conn = Connection::open(&db_path).unwrap();
    let mem_open = ProcMem::read(None);
    let mut rng = SplitMix64::new(0xBEEF_2026);
    let mut st = conn
        .prepare("SELECT queried_at, status, reply_ms, domain_id FROM dns_queries WHERE id = ?1")
        .unwrap();
    for _ in 0..POINT_LOOKUPS {
        let k = if rng.next_u64() % 10 < 8 {
            (rng.next_u64() % 500) + 1
        } else {
            (rng.next_u64() % ROWS as u64) + 1
        };
        let _: (i64, i64, f64, i64) = st
            .query_row(params![k as i64], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .unwrap();
    }
    let mem_after = ProcMem::read(None);
    println!("  [SQLite COLD-REOPEN 100k DB — Zero Ingest Scratch]");
    println!("{}", mem_open.fmt_line("reopen_only"));
    println!("{}\n", mem_after.fmt_line("reopen_10k_q"));
}
