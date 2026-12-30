//! Honest Multi-DB 32-Client Fleet Daemon Benchmark (`dinkydb 0.4.0`).
//!
//! Ownership: seeds 9 `.dinky` databases on disk with 410 user tables, 182 secondary indexes,
//! and 100,000 rows (including 2.5 KiB out-of-line `BlobExtent` payloads), spawns `dinky serve`
//! (`--buffer-pool-mib 64 --max-connections 64`) as an isolated child OS process, drives 32
//! concurrent Unix-socket client threads through simultaneous handshake, prepared mixed OLTP
//! (`SELECT`/`INSERT`/`UPDATE`), full-table scans, and `INFORMATION_SCHEMA.TABLES` introspection,
//! and hard-asserts `/proc/<server_pid>` `VmHWM < 96 MiB` and 32-client handshake `< 50 ms`.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{BufReader, BufWriter, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use dinkydb::{Database, DinkyConfig, DurabilityMode, NamedProfile, Value};
use dinkydb_math::SplitMix64;

const PRIMARY_DB: &str = "fleet_primary";
const PRIMARY_TABLES: usize = 250;
const PRIMARY_INDEXES: usize = 150;
const PRIMARY_HOT_TABLES: usize = 10;
const SECONDARY_DBS: usize = 8;
const SECONDARY_TABLES_PER_DB: usize = 20;
const SECONDARY_INDEXES_PER_DB: usize = 4;
const CLIENT_THREADS: usize = 32;
const OLTP_OPS_PER_CLIENT: usize = 150;
const BLOB_PAYLOAD_BYTES: usize = 2560; // > 2 KiB triggers out-of-line BlobExtent storage

const MAX_ALLOWED_SERVER_HWM_MIB: f64 = 96.0;
const MAX_ALLOWED_HANDSHAKE_MS: f64 = 50.0;

// ---------------------------------------------------------------------------
// Linux /proc RAM & Exact Nanosecond CPU Accounting
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct ProcMetrics {
    vm_rss_kib: u64,
    vm_hwm_kib: u64,
    pss_kib: u64,
    pss_anon_kib: u64,
    threads: u64,
    cpu_ns: u64,
}

impl ProcMetrics {
    fn sample(pid: u32) -> Self {
        let base = format!("/proc/{pid}");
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
                }
            }
        }
        if let Ok(entries) = fs::read_dir(format!("{base}/task")) {
            for entry in entries.flatten() {
                if let Ok(s) = fs::read_to_string(entry.path().join("schedstat")) {
                    if let Some(ns) = s
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse::<u64>().ok())
                    {
                        out.cpu_ns = out.cpu_ns.saturating_add(ns);
                    }
                }
            }
        }
        out
    }

    fn hwm_mib(&self) -> f64 {
        self.vm_hwm_kib as f64 / 1024.0
    }

    fn rss_mib(&self) -> f64 {
        self.vm_rss_kib as f64 / 1024.0
    }

    fn pss_mib(&self) -> f64 {
        self.pss_kib as f64 / 1024.0
    }

    fn pss_anon_mib(&self) -> f64 {
        self.pss_anon_kib as f64 / 1024.0
    }

    fn print_row(&self, phase: &str) {
        println!(
            "  [{phase:<22}] VmRSS={:6.2} MiB | VmHWM={:6.2} MiB | PSS={:6.2} MiB (Anon={:6.2} MiB) | Threads={:2} | CPU={:7.2} ms",
            self.rss_mib(),
            self.hwm_mib(),
            self.pss_mib(),
            self.pss_anon_mib(),
            self.threads,
            self.cpu_ns as f64 / 1_000_000.0
        );
    }
}

fn parse_kib(s: &str) -> u64 {
    s.split_whitespace()
        .next()
        .and_then(|tok| tok.parse::<u64>().ok())
        .unwrap_or(0)
}

fn dir_size_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for ent in entries.flatten() {
            let p = ent.path();
            if p.is_dir() {
                total = total.saturating_add(dir_size_bytes(&p));
            } else if let Ok(m) = p.metadata() {
                total = total.saturating_add(m.len());
            }
        }
    }
    total
}

// ---------------------------------------------------------------------------
// RAII Temporary Directory & Isolated Child Daemon Guard
// ---------------------------------------------------------------------------

struct BenchGuard {
    root_dir: PathBuf,
    child: Option<Child>,
}

impl BenchGuard {
    fn new(root_dir: PathBuf) -> Self {
        let _ = fs::remove_dir_all(&root_dir);
        fs::create_dir_all(&root_dir).expect("create temp benchmark directory");
        Self {
            root_dir,
            child: None,
        }
    }

    fn attach_child(&mut self, child: Child) -> u32 {
        let pid = child.id();
        self.child = Some(child);
        pid
    }

    fn stop_child(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for BenchGuard {
    fn drop(&mut self) {
        self.stop_child();
        let _ = fs::remove_dir_all(&self.root_dir);
    }
}

// ---------------------------------------------------------------------------
// Minimal Clean-Room Wire SQL Client (Unix Socket, Text + Binary Prepared)
// ---------------------------------------------------------------------------

const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
const CLIENT_CONNECT_WITH_DB: u32 = 0x0000_0008;
const CLIENT_TRANSACTIONS: u32 = 0x0000_2000;
const CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
const CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;

const WIRE_TYPE_LONGLONG: u8 = 0x08;
const WIRE_TYPE_VAR_STRING: u8 = 0xFD;

enum WireParam<'a> {
    Int(i64),
    Text(&'a str),
}

struct WireClient {
    reader: BufReader<UnixStream>,
    writer: BufWriter<UnixStream>,
}

impl WireClient {
    fn connect(sock_path: &Path, db_name: &str) -> Self {
        let stream = UnixStream::connect(sock_path).expect("connect unix socket");
        let writer_stream = stream.try_clone().expect("clone unix stream");
        let mut client = Self {
            reader: BufReader::new(stream),
            writer: BufWriter::new(writer_stream),
        };
        client.handshake(db_name);
        client
    }

    fn handshake(&mut self, db_name: &str) {
        let (seq, greet) = self.read_pkt();
        assert_eq!(seq, 0);
        if greet.first() == Some(&0xFF) {
            let code = u16::from_le_bytes([greet[1], greet[2]]);
            let msg = String::from_utf8_lossy(&greet[9..]);
            panic!("server handshake rejected ({code}): {msg}");
        }
        assert_eq!(greet[0], 10, "expected v10 wire handshake");

        let caps = CLIENT_PROTOCOL_41
            | CLIENT_CONNECT_WITH_DB
            | CLIENT_TRANSACTIONS
            | CLIENT_SECURE_CONNECTION
            | CLIENT_PLUGIN_AUTH;
        let mut resp = Vec::with_capacity(96);
        resp.extend_from_slice(&caps.to_le_bytes());
        resp.extend_from_slice(&16_777_216u32.to_le_bytes());
        resp.push(45); // utf8mb4
        resp.extend_from_slice(&[0u8; 23]);
        resp.extend_from_slice(b"bench\0");
        resp.push(0); // empty auth response
        resp.extend_from_slice(db_name.as_bytes());
        resp.push(0);
        resp.extend_from_slice(b"mysql_native_password\0");
        self.write_pkt(1, &resp);

        let (_, ok) = self.read_pkt();
        if ok.first() == Some(&0xFF) {
            let code = u16::from_le_bytes([ok[1], ok[2]]);
            let msg = String::from_utf8_lossy(&ok[9..]);
            panic!("auth failed for db '{db_name}' ({code}): {msg}");
        }
        assert_eq!(ok[0], 0x00, "expected OK after handshake");
    }

    fn query_row_count(&mut self, sql: &str) -> usize {
        let mut pkt = Vec::with_capacity(1 + sql.len());
        pkt.push(0x03); // COM_QUERY
        pkt.extend_from_slice(sql.as_bytes());
        self.write_pkt(0, &pkt);

        let (_, first) = self.read_pkt();
        if first[0] == 0xFF {
            let code = u16::from_le_bytes([first[1], first[2]]);
            let msg = String::from_utf8_lossy(&first[9..]);
            panic!("COM_QUERY error ({code}) on `{sql}`: {msg}");
        }
        if first[0] == 0x00 {
            return 0;
        }
        let (num_cols, _) = read_lenenc(&first);
        for _ in 0..num_cols {
            let _ = self.read_pkt();
        }
        let (_, eof1) = self.read_pkt();
        assert_eq!(eof1[0], 0xFE);
        let mut rows = 0usize;
        loop {
            let (_, rpkt) = self.read_pkt();
            if rpkt[0] == 0xFE && rpkt.len() < 9 {
                break;
            }
            rows += 1;
        }
        rows
    }

    fn prepare(&mut self, sql: &str) -> u32 {
        let mut pkt = Vec::with_capacity(1 + sql.len());
        pkt.push(0x16); // COM_STMT_PREPARE
        pkt.extend_from_slice(sql.as_bytes());
        self.write_pkt(0, &pkt);

        let (_, rep) = self.read_pkt();
        if rep[0] == 0xFF {
            let code = u16::from_le_bytes([rep[1], rep[2]]);
            let msg = String::from_utf8_lossy(&rep[9..]);
            panic!("COM_STMT_PREPARE error ({code}) on `{sql}`: {msg}");
        }
        assert_eq!(rep[0], 0x00);
        let stmt_id = u32::from_le_bytes(rep[1..5].try_into().unwrap());
        let num_cols = u16::from_le_bytes(rep[5..7].try_into().unwrap());
        let num_params = u16::from_le_bytes(rep[7..9].try_into().unwrap());
        if num_params > 0 {
            for _ in 0..num_params {
                let _ = self.read_pkt();
            }
            let (_, eof) = self.read_pkt();
            assert_eq!(eof[0], 0xFE);
        }
        if num_cols > 0 {
            for _ in 0..num_cols {
                let _ = self.read_pkt();
            }
            let (_, eof) = self.read_pkt();
            assert_eq!(eof[0], 0xFE);
        }
        stmt_id
    }

    /// Executes a prepared statement and drains the resultset, returning `(rows_returned, payload_bytes)`.
    fn execute(&mut self, stmt_id: u32, params: &[WireParam<'_>]) -> (usize, usize) {
        let mut pkt = Vec::with_capacity(64);
        pkt.push(0x17); // COM_STMT_EXECUTE
        pkt.extend_from_slice(&stmt_id.to_le_bytes());
        pkt.push(0x00); // flags
        pkt.extend_from_slice(&1u32.to_le_bytes()); // iteration_count
        if !params.is_empty() {
            let bm_len = params.len().div_ceil(8);
            pkt.resize(pkt.len() + bm_len, 0u8);
            pkt.push(1); // new_params_bind_flag
            for p in params {
                match p {
                    WireParam::Int(_) => pkt.push(WIRE_TYPE_LONGLONG),
                    WireParam::Text(_) => pkt.push(WIRE_TYPE_VAR_STRING),
                }
                pkt.push(0x00);
            }
            for p in params {
                match p {
                    WireParam::Int(v) => pkt.extend_from_slice(&v.to_le_bytes()),
                    WireParam::Text(s) => write_lenenc_bytes(&mut pkt, s.as_bytes()),
                }
            }
        }
        self.write_pkt(0, &pkt);

        let (_, first) = self.read_pkt();
        if first[0] == 0xFF {
            let code = u16::from_le_bytes([first[1], first[2]]);
            let msg = String::from_utf8_lossy(&first[9..]);
            panic!("COM_STMT_EXECUTE error ({code}): {msg}");
        }
        if first[0] == 0x00 {
            return (0, 0);
        }
        let (num_cols, _) = read_lenenc(&first);
        for _ in 0..num_cols {
            let _ = self.read_pkt();
        }
        let (_, eof1) = self.read_pkt();
        assert_eq!(eof1[0], 0xFE);

        let mut rows = 0usize;
        let mut bytes = 0usize;
        loop {
            let (_, rpkt) = self.read_pkt();
            if rpkt[0] == 0xFE && rpkt.len() < 9 {
                break;
            }
            rows += 1;
            bytes += rpkt.len();
        }
        (rows, bytes)
    }

    fn quit(mut self) {
        let _ = self.try_write_pkt(0, &[0x01]);
    }

    fn read_pkt(&mut self) -> (u8, Vec<u8>) {
        let mut combined = Vec::new();
        let last_seq = loop {
            let mut hdr = [0u8; 4];
            self.reader.read_exact(&mut hdr).expect("read wire header");
            let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
            let prev = combined.len();
            combined.resize(prev + len, 0u8);
            self.reader
                .read_exact(&mut combined[prev..prev + len])
                .expect("read wire payload");
            if len < 0x00FF_FFFF {
                break hdr[3];
            }
        };
        (last_seq, combined)
    }

    fn write_pkt(&mut self, seq: u8, payload: &[u8]) {
        self.try_write_pkt(seq, payload).expect("write wire packet");
    }

    fn try_write_pkt(&mut self, seq: u8, payload: &[u8]) -> std::io::Result<()> {
        let len = payload.len();
        let hdr = [
            (len & 0xFF) as u8,
            ((len >> 8) & 0xFF) as u8,
            ((len >> 16) & 0xFF) as u8,
            seq,
        ];
        self.writer.write_all(&hdr)?;
        self.writer.write_all(payload)?;
        self.writer.flush()
    }
}

fn read_lenenc(buf: &[u8]) -> (u64, usize) {
    match buf[0] {
        0..=250 => (buf[0] as u64, 1),
        0xFC => (u16::from_le_bytes([buf[1], buf[2]]) as u64, 3),
        0xFD => (
            (buf[1] as u64) | ((buf[2] as u64) << 8) | ((buf[3] as u64) << 16),
            4,
        ),
        0xFE => (u64::from_le_bytes(buf[1..9].try_into().unwrap()), 9),
        other => panic!("unexpected lenenc byte 0x{other:02X}"),
    }
}

fn write_lenenc_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = bytes.len();
    if len < 251 {
        out.push(len as u8);
    } else if len < 65_536 {
        out.push(0xFC);
        out.extend_from_slice(&(len as u16).to_le_bytes());
    } else {
        out.push(0xFD);
        out.push((len & 0xFF) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push(((len >> 16) & 0xFF) as u8);
    }
    out.extend_from_slice(bytes);
}

// ---------------------------------------------------------------------------
// Fleet Dataset Seeding (9 Databases, 410 Tables, 182 Indexes, 100,000 Rows)
// ---------------------------------------------------------------------------

fn seed_fleet_databases(data_dir: &Path) -> (usize, usize, usize) {
    let mut cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
    cfg.durability = DurabilityMode::CheckpointSync;
    cfg.buffer_pool_mib = 32;

    let mut total_tables = 0usize;
    let mut total_indexes = 0usize;
    let mut total_rows = 0usize;

    // 1. Seed primary database (`fleet_primary.dinky`):
    //    250 tables + 150 secondary indexes + 50,000 rows (including 2,000 rows with 2.5 KiB BlobExtent payloads).
    {
        let primary_path = data_dir.join(format!("{PRIMARY_DB}.dinky"));
        let db = Database::open(&primary_path, cfg.clone()).expect("open primary db");
        let eng = db.query_engine();

        let mut ddl = String::from("BEGIN;\n");
        for t in 0..PRIMARY_TABLES {
            if t < PRIMARY_HOT_TABLES {
                ddl.push_str(&format!(
                    "CREATE TABLE tbl_{t:03} (id INT PRIMARY KEY AUTO_INCREMENT, tenant INT NOT NULL, score INT NOT NULL, label TEXT NOT NULL, payload BLOB) STRICT;\n"
                ));
            } else {
                ddl.push_str(&format!(
                    "CREATE TABLE tbl_{t:03} (id INT PRIMARY KEY AUTO_INCREMENT, tenant INT NOT NULL, title TEXT NOT NULL) STRICT;\n"
                ));
            }
            total_tables += 1;
        }
        // Create secondary indexes on cold schema tables up front; hot table indexes are created after bulk load.
        for idx in PRIMARY_HOT_TABLES..PRIMARY_INDEXES {
            ddl.push_str(&format!(
                "CREATE INDEX idx_primary_{idx:03} ON tbl_{idx:03} (tenant);\n"
            ));
            total_indexes += 1;
        }
        ddl.push_str("COMMIT;");
        eng.execute_sql(&ddl).expect("create primary DDL");

        // Populate 50,000 rows across the 10 hot tables:
        // - tbl_000..tbl_004: 8,000 rows each (40,000 rows)
        // - tbl_005..tbl_008: 2,000 rows each (8,000 rows)
        // - tbl_009:          2,000 rows with 2,560-byte out-of-line BlobExtent payloads
        let big_blob = vec![0xA7u8; BLOB_PAYLOAD_BYTES];
        for t in 0..PRIMARY_HOT_TABLES {
            let rows_for_table: usize = if t < 5 { 8_000 } else { 2_000 };
            let is_blob_table = t == 9;
            insert_hot_rows(
                &eng,
                &format!("tbl_{t:03}"),
                rows_for_table,
                is_blob_table,
                &big_blob,
            );
            total_rows += rows_for_table;
        }

        let mut hot_idx_sql = String::from("BEGIN;\n");
        for t in 0..PRIMARY_HOT_TABLES {
            hot_idx_sql.push_str(&format!(
                "CREATE INDEX idx_primary_{t:03} ON tbl_{t:03} (tenant, score);\n"
            ));
            total_indexes += 1;
        }
        hot_idx_sql.push_str("COMMIT;");
        eng.execute_sql(&hot_idx_sql)
            .expect("create hot primary secondary indexes");
        drop(eng);
        db.checkpoint().expect("checkpoint primary db");
    }

    // 2. Seed 8 secondary databases (`fleet_svc_01.dinky` .. `fleet_svc_08.dinky`):
    //    20 tables + 4 secondary indexes each, 6,250 rows per DB = 50,000 rows across the 8 secondary DBs.
    let empty_blob: Vec<u8> = Vec::new();
    for s in 1..=SECONDARY_DBS {
        let db_path = data_dir.join(format!("fleet_svc_{s:02}.dinky"));
        let db = Database::open(&db_path, cfg.clone()).expect("open secondary db");
        let eng = db.query_engine();

        let mut ddl = String::from("BEGIN;\n");
        for t in 0..SECONDARY_TABLES_PER_DB {
            ddl.push_str(&format!(
                "CREATE TABLE svc_tbl_{t:02} (id INT PRIMARY KEY AUTO_INCREMENT, tenant INT NOT NULL, score INT NOT NULL, label TEXT NOT NULL, payload BLOB) STRICT;\n"
            ));
            total_tables += 1;
        }
        ddl.push_str("COMMIT;");
        eng.execute_sql(&ddl).expect("create secondary DDL");

        // 5 populated tables x 1,250 rows = 6,250 rows per secondary DB (8 x 6,250 = 50,000 rows).
        for t in 0..5 {
            insert_hot_rows(&eng, &format!("svc_tbl_{t:02}"), 1_250, false, &empty_blob);
            total_rows += 1_250;
        }

        let mut idx_sql = String::from("BEGIN;\n");
        for t in 0..SECONDARY_INDEXES_PER_DB {
            idx_sql.push_str(&format!(
                "CREATE INDEX idx_svc_{s:02}_{t:02} ON svc_tbl_{t:02} (tenant);\n"
            ));
            total_indexes += 1;
        }
        idx_sql.push_str("COMMIT;");
        eng.execute_sql(&idx_sql)
            .expect("create secondary db indexes");
        drop(eng);
        db.checkpoint().expect("checkpoint secondary db");
    }

    (total_tables, total_indexes, total_rows)
}

fn insert_hot_rows(
    eng: &dinkydb::QueryEngine,
    table: &str,
    row_count: usize,
    with_blob_extent: bool,
    blob_bytes: &[u8],
) {
    const BATCH: usize = 250;
    let placeholders = (0..BATCH)
        .map(|_| "(?, ?, ?, ?, ?)")
        .collect::<Vec<_>>()
        .join(", ");
    let batch_sql =
        format!("INSERT INTO {table} (id, tenant, score, label, payload) VALUES {placeholders}");

    eng.execute_sql("BEGIN").expect("BEGIN seed batch");
    let mut next_id = 1i64;
    let mut remaining = row_count;
    let mut params = Vec::with_capacity(BATCH * 5);

    while remaining >= BATCH {
        params.clear();
        for _ in 0..BATCH {
            let id = next_id;
            next_id += 1;
            params.push(Value::Int(id));
            params.push(Value::Int(id % 64));
            params.push(Value::Int((id * 17) % 10_000));
            params.push(Value::Text(format!("item-{table}-{id}")));
            if with_blob_extent {
                params.push(Value::Blob(blob_bytes.to_vec()));
            } else {
                params.push(Value::Null);
            }
        }
        eng.execute_sql_with_params(&batch_sql, &params)
            .expect("INSERT seed batch");
        remaining -= BATCH;
    }

    if remaining > 0 {
        let tail_ph = (0..remaining)
            .map(|_| "(?, ?, ?, ?, ?)")
            .collect::<Vec<_>>()
            .join(", ");
        let tail_sql =
            format!("INSERT INTO {table} (id, tenant, score, label, payload) VALUES {tail_ph}");
        params.clear();
        for _ in 0..remaining {
            let id = next_id;
            next_id += 1;
            params.push(Value::Int(id));
            params.push(Value::Int(id % 64));
            params.push(Value::Int((id * 17) % 10_000));
            params.push(Value::Text(format!("item-{table}-{id}")));
            if with_blob_extent {
                params.push(Value::Blob(blob_bytes.to_vec()));
            } else {
                params.push(Value::Null);
            }
        }
        eng.execute_sql_with_params(&tail_sql, &params)
            .expect("INSERT tail seed batch");
    }

    eng.execute_sql("COMMIT").expect("COMMIT seed batch");
}

fn locate_dinky_binary() -> PathBuf {
    let args: Vec<String> = env::args().collect();
    for i in 1..args.len() {
        if args[i] == "--dinky-bin" {
            if let Some(p) = args.get(i + 1) {
                return PathBuf::from(p);
            }
        }
    }
    if let Ok(env_bin) = env::var("DINKY_BIN") {
        let p = PathBuf::from(env_bin);
        if p.is_file() {
            return p;
        }
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("dinky");
            if sibling.is_file() {
                return sibling;
            }
        }
    }
    panic!("could not locate sibling `dinky` binary; build `-p dinky-cli` or pass `--dinky-bin <PATH>`");
}

fn percentile_us(sorted_us: &[u64], pct: f64) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let idx = (((sorted_us.len() - 1) as f64) * pct).round() as usize;
    sorted_us[idx.min(sorted_us.len() - 1)] as f64 / 1000.0
}

fn db_for_worker(worker_idx: usize) -> String {
    // 24 of 32 threads hit the 250-table primary database; 8 threads hit the 8 secondary databases.
    if worker_idx < 24 {
        PRIMARY_DB.to_string()
    } else {
        format!("fleet_svc_{:02}", (worker_idx - 24) + 1)
    }
}

fn main() {
    let dinky_bin = locate_dinky_binary();
    let root_dir = env::temp_dir().join(format!("dinkydb_fleet_bench_{}", std::process::id()));
    let mut guard = BenchGuard::new(root_dir.clone());
    let data_dir = root_dir.join("data");
    let sock_path = root_dir.join("dinky_fleet.sock");
    fs::create_dir_all(&data_dir).expect("create data_dir");

    println!("==========================================================================");
    println!("  dinkydb 0.4.0 — Honest Multi-DB 32-Client Fleet Daemon Benchmark");
    println!("  Server Binary: {}", dinky_bin.display());
    println!("  Daemon Caps:   --buffer-pool-mib 64 --max-connections 64 (Isolated PID)");
    println!("==========================================================================");

    // 1. Seed 9 databases (410 tables, 182 secondary indexes, 100,000 rows + 2.5 KiB BlobExtents).
    let seed_start = Instant::now();
    let (tables, indexes, rows) = seed_fleet_databases(&data_dir);
    let seed_secs = seed_start.elapsed().as_secs_f64();
    let disk_mib = dir_size_bytes(&data_dir) as f64 / (1024.0 * 1024.0);
    println!(
        "  Seeded 9 .dinky DBs: {tables} tables, {indexes} secondary indexes, {rows} rows ({disk_mib:.2} MiB on disk in {seed_secs:.2}s)"
    );
    assert!(
        tables + indexes >= 400,
        "expected >= 400 total tables & secondary indexes"
    );

    // 2. Spawn `dinky serve` as an isolated child OS process and wait for Unix socket bind.
    let child = Command::new(&dinky_bin)
        .args([
            "serve",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--socket",
            sock_path.to_str().unwrap(),
            "--buffer-pool-mib",
            "64",
            "--max-connections",
            "64",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn `dinky serve` child process");
    let server_pid = guard.attach_child(child);

    let bind_deadline = Instant::now() + Duration::from_secs(10);
    while !sock_path.exists() {
        assert!(
            Instant::now() < bind_deadline,
            "timed out waiting for dinky serve socket {}",
            sock_path.display()
        );
        thread::sleep(Duration::from_millis(2));
    }

    let mem_boot = ProcMetrics::sample(server_pid);
    mem_boot.print_row("0. Daemon Boot (Cold)");

    // 3. Phase 1: Cold 32-Client Simultaneous Handshake Storm across all 9 DBs.
    let hs_barrier = Arc::new(Barrier::new(CLIENT_THREADS + 1));
    let mut hs_handles = Vec::with_capacity(CLIENT_THREADS);
    for worker_id in 0..CLIENT_THREADS {
        let sock = sock_path.clone();
        let sb = Arc::clone(&hs_barrier);
        hs_handles.push(thread::spawn(move || {
            let db_name = db_for_worker(worker_id);
            sb.wait();
            let hs_t0 = Instant::now();
            let client = WireClient::connect(&sock, &db_name);
            let cold_hs_us = hs_t0.elapsed().as_micros() as u64;
            (worker_id, client, cold_hs_us)
        }));
    }
    hs_barrier.wait();
    let cold_storm_t0 = Instant::now();
    let mut connected_clients = Vec::with_capacity(CLIENT_THREADS);
    let mut cold_hs_samples = Vec::with_capacity(CLIENT_THREADS);
    for h in hs_handles {
        let (wid, client, hs_us) = h.join().expect("join cold handshake worker");
        connected_clients.push((wid, client));
        cold_hs_samples.push(hs_us);
    }
    let cold_storm_wall_ms = cold_storm_t0.elapsed().as_secs_f64() * 1000.0;
    let mem_after_hs = ProcMetrics::sample(server_pid);
    mem_after_hs.print_row("1. 32-Conn Handshake");

    // 4. Phase 2: 32-Client Mixed Prepared OLTP (`SELECT` + `BlobExtent SELECT` + `INSERT` + `UPDATE`).
    let oltp_barrier = Arc::new(Barrier::new(CLIENT_THREADS + 1));
    let mut oltp_handles = Vec::with_capacity(CLIENT_THREADS);
    for (worker_id, mut client) in connected_clients {
        let ob = Arc::clone(&oltp_barrier);
        oltp_handles.push(thread::spawn(move || {
            let is_primary = worker_id < 24;
            let tbl = if is_primary {
                format!("tbl_{:03}", worker_id % 9)
            } else {
                format!("svc_tbl_{:02}", worker_id % 5)
            };
            let max_seeded_id: i64 = if is_primary {
                if (worker_id % 9) < 5 {
                    8_000
                } else {
                    2_000
                }
            } else {
                1_250
            };

            let sel_stmt = client.prepare(&format!(
                "SELECT id, tenant, score, label FROM {tbl} WHERE id = ?"
            ));
            let blob_stmt = if is_primary {
                Some(client.prepare("SELECT id, payload FROM tbl_009 WHERE id = ?"))
            } else {
                None
            };
            let upd_stmt = client.prepare(&format!("UPDATE {tbl} SET score = ? WHERE id = ?"));
            let ins_stmt = client.prepare(&format!(
                "INSERT INTO {tbl} (id, tenant, score, label, payload) VALUES (?, ?, ?, ?, NULL)"
            ));

            ob.wait();
            let mut rng = SplitMix64::new(0xD14C_0400_u64 ^ (worker_id as u64 * 0x9E37_79B9));
            let mut oltp_lat_us = Vec::with_capacity(OLTP_OPS_PER_CLIENT);
            let mut blob_bytes_read = 0usize;

            for op_idx in 0..OLTP_OPS_PER_CLIENT {
                let t0 = Instant::now();
                let target_id = ((rng.next_u64() % (max_seeded_id as u64)) + 1) as i64;
                match op_idx % 10 {
                    0..=5 => {
                        let (r, _) = client.execute(sel_stmt, &[WireParam::Int(target_id)]);
                        assert_eq!(r, 1);
                    }
                    6 if blob_stmt.is_some() => {
                        let bid = ((rng.next_u64() % 2_000) + 1) as i64;
                        let (r, b) = client.execute(blob_stmt.unwrap(), &[WireParam::Int(bid)]);
                        assert_eq!(r, 1);
                        assert!(b >= BLOB_PAYLOAD_BYTES, "expected >2 KiB BlobExtent row");
                        blob_bytes_read += b;
                    }
                    7..=8 => {
                        let new_score = (rng.next_u64() % 50_000) as i64;
                        let owned_id = (((target_id as usize) / CLIENT_THREADS) * CLIENT_THREADS
                            + worker_id
                            + 1)
                        .min(max_seeded_id as usize) as i64;
                        let _ = client.execute(
                            upd_stmt,
                            &[WireParam::Int(new_score), WireParam::Int(owned_id)],
                        );
                    }
                    _ => {
                        let ins_id = 1_000_000 + (worker_id as i64) * 10_000 + (op_idx as i64);
                        let label = format!("live-{worker_id}-{op_idx}");
                        let _ = client.execute(
                            ins_stmt,
                            &[
                                WireParam::Int(ins_id),
                                WireParam::Int((worker_id % 64) as i64),
                                WireParam::Int(42),
                                WireParam::Text(&label),
                            ],
                        );
                    }
                }
                oltp_lat_us.push(t0.elapsed().as_micros() as u64);
            }
            (worker_id, client, oltp_lat_us, blob_bytes_read)
        }));
    }
    oltp_barrier.wait();
    let oltp_t0 = Instant::now();
    let mut oltp_clients = Vec::with_capacity(CLIENT_THREADS);
    let mut all_oltp_us = Vec::with_capacity(CLIENT_THREADS * OLTP_OPS_PER_CLIENT);
    let mut total_blob_bytes = 0usize;
    for h in oltp_handles {
        let (wid, client, oltp_us, blob_b) = h.join().expect("join OLTP worker");
        oltp_clients.push((wid, client));
        all_oltp_us.extend(oltp_us);
        total_blob_bytes += blob_b;
    }
    let oltp_wall_secs = oltp_t0.elapsed().as_secs_f64();
    let mem_after_oltp = ProcMetrics::sample(server_pid);
    mem_after_oltp.print_row("2. Mixed Prepared OLTP");

    // 5. Phase 3: 32-Client Full-Table Scans + `INFORMATION_SCHEMA.TABLES` under 32 active sessions.
    let scan_barrier = Arc::new(Barrier::new(CLIENT_THREADS + 1));
    let mut scan_handles = Vec::with_capacity(CLIENT_THREADS);
    for (worker_id, mut client) in oltp_clients {
        let sb = Arc::clone(&scan_barrier);
        scan_handles.push(thread::spawn(move || {
            let is_primary = worker_id < 24;
            let tbl = if is_primary {
                format!("tbl_{:03}", worker_id % 9)
            } else {
                format!("svc_tbl_{:02}", worker_id % 5)
            };
            sb.wait();
            let scan_t0 = Instant::now();
            let scanned_rows = if is_primary && worker_id % 4 == 0 {
                client.query_row_count("SELECT id, score FROM tbl_009 WHERE score >= 0")
            } else {
                client.query_row_count(&format!("SELECT id, score FROM {tbl} WHERE score >= -1"))
            };
            assert!(scanned_rows >= 1_250);

            let info_rows = client.query_row_count(
                "SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = DATABASE()",
            );
            let expected_tables = if is_primary {
                PRIMARY_TABLES
            } else {
                SECONDARY_TABLES_PER_DB
            };
            assert_eq!(info_rows, expected_tables);
            let scan_info_us = scan_t0.elapsed().as_micros() as u64;
            (client, scan_info_us)
        }));
    }
    scan_barrier.wait();
    let scan_t0 = Instant::now();
    let mut live_clients = Vec::with_capacity(CLIENT_THREADS);
    let mut scan_samples = Vec::with_capacity(CLIENT_THREADS);
    for h in scan_handles {
        let (c, sc_us) = h.join().expect("join scan worker");
        live_clients.push(c);
        scan_samples.push(sc_us);
    }
    let scan_wall_ms = scan_t0.elapsed().as_secs_f64() * 1000.0;
    let mem_after_scan = ProcMetrics::sample(server_pid);
    mem_after_scan.print_row("3. Scans + InfoSchema");
    for c in live_clients {
        c.quit();
    }

    // Phase 4: Warm 32-Client Simultaneous Handshake Storm (all 9 DBs already open in daemon).
    let warm_start = Arc::new(Barrier::new(CLIENT_THREADS + 1));
    let warm_done = Arc::new(Barrier::new(CLIENT_THREADS + 1));
    let mut warm_handles = Vec::with_capacity(CLIENT_THREADS);
    for worker_id in 0..CLIENT_THREADS {
        let sock = sock_path.clone();
        let sb = Arc::clone(&warm_start);
        let db = Arc::clone(&warm_done);
        warm_handles.push(thread::spawn(move || {
            let db_name = db_for_worker(worker_id);
            sb.wait();
            let t0 = Instant::now();
            let c = WireClient::connect(&sock, &db_name);
            let elapsed_us = t0.elapsed().as_micros() as u64;
            db.wait();
            c.quit();
            elapsed_us
        }));
    }
    warm_start.wait();
    let warm_t0 = Instant::now();
    warm_done.wait();
    let warm_storm_wall_ms = warm_t0.elapsed().as_secs_f64() * 1000.0;
    let mut warm_hs_samples: Vec<u64> = warm_handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect();

    let mem_final = ProcMetrics::sample(server_pid);
    mem_final.print_row("4. Warm 32-Conn Idle");

    cold_hs_samples.sort_unstable();
    warm_hs_samples.sort_unstable();
    all_oltp_us.sort_unstable();
    scan_samples.sort_unstable();

    let total_oltp_ops = CLIENT_THREADS * OLTP_OPS_PER_CLIENT;
    let oltp_qps = (total_oltp_ops as f64) / oltp_wall_secs.max(1e-6);
    let peak_hwm_mib = mem_final.hwm_mib();

    println!("--------------------------------------------------------------------------");
    println!(
        "  Cold 32-Client Handshake:  wall={cold_storm_wall_ms:6.2} ms | p50={:6.2} ms | p99={:6.2} ms",
        percentile_us(&cold_hs_samples, 0.50),
        percentile_us(&cold_hs_samples, 0.99)
    );
    println!(
        "  Warm 32-Client Handshake:  wall={warm_storm_wall_ms:6.2} ms | p50={:6.2} ms | p99={:6.2} ms",
        percentile_us(&warm_hs_samples, 0.50),
        percentile_us(&warm_hs_samples, 0.99)
    );
    println!(
        "  Mixed Prepared OLTP (32T): {oltp_qps:8.0} ops/s ({total_oltp_ops} ops in {:.2} ms | p50={:.3} ms | p99={:.3} ms | BlobExtent read={:.2} MiB)",
        oltp_wall_secs * 1000.0,
        percentile_us(&all_oltp_us, 0.50),
        percentile_us(&all_oltp_us, 0.99),
        total_blob_bytes as f64 / (1024.0 * 1024.0)
    );
    println!(
        "  32x Full Scan + InfoSchema: wall={scan_wall_ms:6.2} ms | p50={:6.2} ms | p99={:6.2} ms",
        percentile_us(&scan_samples, 0.50),
        percentile_us(&scan_samples, 0.99)
    );
    println!(
        "  Server Peak VmHWM:         {peak_hwm_mib:6.2} MiB (Hard Gate: < {MAX_ALLOWED_SERVER_HWM_MIB:.1} MiB) | Steady VmRSS: {:6.2} MiB",
        mem_final.rss_mib()
    );
    println!("==========================================================================");

    guard.stop_child();

    assert!(
        peak_hwm_mib < MAX_ALLOWED_SERVER_HWM_MIB,
        "OOM GATE FAILED: server VmHWM {peak_hwm_mib:.2} MiB >= {MAX_ALLOWED_SERVER_HWM_MIB:.1} MiB ceiling"
    );
    assert!(
        warm_storm_wall_ms < MAX_ALLOWED_HANDSHAKE_MS,
        "HANDSHAKE GATE FAILED: warm 32-client concurrent handshake {warm_storm_wall_ms:.2} ms >= {MAX_ALLOWED_HANDSHAKE_MS:.1} ms"
    );
    assert!(
        cold_storm_wall_ms < MAX_ALLOWED_HANDSHAKE_MS,
        "COLD HANDSHAKE GATE FAILED: cold 32-client concurrent handshake {cold_storm_wall_ms:.2} ms >= {MAX_ALLOWED_HANDSHAKE_MS:.1} ms"
    );
}
