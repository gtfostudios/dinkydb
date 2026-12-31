use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;

use dinkydb::{encode_u64_key, Database, DinkyConfig, NamedProfile};
use dinkydb_server::{
    read_frame, ClientError, DinkyClient, DinkyServer, Opcode, Response, FRAME_HEADER_LEN,
    FRAME_MAGIC, MAX_FRAME_BYTES,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("dky-srv-{label}-{}-{id}", std::process::id()));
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

fn open_test_db(dir: &TempDir) -> Arc<Database> {
    let db_path = dir.path().join("test.dinky");
    Arc::new(Database::open(db_path, DinkyConfig::for_profile(NamedProfile::HtapFast)).unwrap())
}

#[test]
fn protocol_rejects_oversized_bad_magic_and_corrupt_blake3_frames() {
    // Oversized frame rejected before allocating buffer.
    let mut header = [0u8; FRAME_HEADER_LEN];
    header[0..4].copy_from_slice(FRAME_MAGIC);
    header[4..8].copy_from_slice(&((MAX_FRAME_BYTES as u32) + 1).to_le_bytes());
    header[8] = Opcode::Ping as u8;
    let err = read_frame(&mut &header[..]).unwrap_err();
    assert!(matches!(err, ClientError::FrameTooLarge { .. }));

    // Bad magic rejected.
    let mut bad_magic = header;
    bad_magic[0..4].copy_from_slice(b"NOPE");
    bad_magic[4..8].copy_from_slice(&0u32.to_le_bytes());
    let err = read_frame(&mut &bad_magic[..]).unwrap_err();
    assert!(matches!(err, ClientError::BadMagic));

    // Unknown opcode rejected.
    let mut bad_op = [0u8; FRAME_HEADER_LEN];
    bad_op[0..4].copy_from_slice(FRAME_MAGIC);
    bad_op[8] = 200;
    let err = read_frame(&mut &bad_op[..]).unwrap_err();
    assert!(matches!(err, ClientError::InvalidOpcode(200)));

    // Corrupted BLAKE3 tag rejected.
    let mut buf = Vec::new();
    dinkydb_server::write_frame(&mut buf, Opcode::Put, 0, b"payload-integrity-check").unwrap();
    buf[12] ^= 0x5A; // flip one tag byte
    let err = read_frame(&mut &buf[..]).unwrap_err();
    assert!(matches!(err, ClientError::ChecksumMismatch));
}

#[test]
fn four_concurrent_clients_rpc_checkpoint_and_socket_permissions() {
    let dir = TempDir::new("multi");
    let sock = dir.path().join("rpc.sock");
    let db = open_test_db(&dir);
    let server = DinkyServer::bind(&sock, db).expect("bind server");

    // Verify owner-only 0o600 socket permissions.
    let mode = fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "socket must be 0o600");

    // Setup table via initial client.
    let mut admin = DinkyClient::connect(&sock).expect("connect admin");
    admin.ping().unwrap();
    admin.create_table("events").unwrap();
    assert_eq!(admin.list_tables().unwrap(), vec!["events".to_string()]);

    // 4 concurrent client threads sharing the same Unix-socket server.
    const CLIENTS: u64 = 4;
    const ROWS_PER_CLIENT: u64 = 50;
    let mut handles = Vec::new();
    for tid in 0..CLIENTS {
        let sock_clone = sock.clone();
        handles.push(thread::spawn(move || {
            let mut client = DinkyClient::connect(&sock_clone).expect("connect worker");
            client.ping().unwrap();

            let base = tid * 1_000;
            for i in 0..ROWS_PER_CLIENT {
                let k = encode_u64_key(base + i);
                let v = format!("client-{tid}-row-{i}").into_bytes();
                client.put("events", &k, &v).unwrap();
            }

            // Read back all inserted keys.
            for i in 0..ROWS_PER_CLIENT {
                let k = encode_u64_key(base + i);
                let expected = format!("client-{tid}-row-{i}").into_bytes();
                assert_eq!(client.get("events", &k).unwrap(), Some(expected));
            }

            // Delete every 5th key and confirm absence.
            for i in (0..ROWS_PER_CLIENT).step_by(5) {
                let k = encode_u64_key(base + i);
                client.delete("events", &k).unwrap();
                assert_eq!(client.get("events", &k).unwrap(), None);
            }

            // Verify scan_range count matches remaining rows for this client's disjoint key range.
            let lo = encode_u64_key(base);
            let hi = encode_u64_key(base + ROWS_PER_CLIENT - 1);
            let scanned = client.scan_range("events", &lo, &hi).unwrap();
            assert_eq!(
                scanned.len(),
                (ROWS_PER_CLIENT - ROWS_PER_CLIENT / 5) as usize
            );
        }));
    }

    for h in handles {
        h.join().expect("client thread panicked");
    }

    let checkpointed = admin.checkpoint().unwrap();
    assert!(checkpointed > 0 || admin.stats().unwrap().epoch >= 2);
    let stats = admin.stats().unwrap();
    assert_eq!(stats.table_count, 1);
    assert!(stats.wal_frames_written >= CLIENTS * ROWS_PER_CLIENT);

    // Shutdown cleanly joins workers and removes socket file.
    server.shutdown();
    assert!(!sock.exists(), "socket file must be removed on shutdown");
}

#[test]
fn server_rejects_oversized_and_corrupted_frames_over_socket() {
    let dir = TempDir::new("dos");
    let sock = dir.path().join("dos.sock");
    let db = open_test_db(&dir);
    let server = DinkyServer::bind(&sock, db).expect("bind server");

    // 1. Oversized frame DoS attempt: declare 16 MiB + 1 bytes without sending payload.
    {
        let mut stream = UnixStream::connect(&sock).unwrap();
        let mut header = [0u8; FRAME_HEADER_LEN];
        header[0..4].copy_from_slice(FRAME_MAGIC);
        header[4..8].copy_from_slice(&((MAX_FRAME_BYTES as u32) + 1).to_le_bytes());
        header[8] = Opcode::Put as u8;
        stream.write_all(&header).unwrap();
        stream.flush().unwrap();

        let (op, _flags, payload) = read_frame(&mut stream).unwrap();
        let resp = Response::decode(op, &payload).unwrap();
        match resp {
            Response::Err(msg) => assert!(msg.contains("exceeds limit"), "unexpected msg: {msg}"),
            other => panic!("expected Err response, got {other:?}"),
        }

        // Server must close connection immediately after rejecting the bad frame.
        let mut tail = [0u8; 1];
        assert_eq!(stream.read(&mut tail).unwrap(), 0);
    }

    // 2. Corrupted BLAKE3 payload tag attempt.
    {
        let mut stream = UnixStream::connect(&sock).unwrap();
        let mut frame = Vec::new();
        dinkydb_server::write_frame(&mut frame, Opcode::CreateTable, 0, b"\x04\x00\x00\x00test")
            .unwrap();
        let payload_start = FRAME_HEADER_LEN;
        frame[payload_start + 4] ^= 0xFF; // corrupt byte in table name
        stream.write_all(&frame).unwrap();
        stream.flush().unwrap();

        let (op, _flags, payload) = read_frame(&mut stream).unwrap();
        let resp = Response::decode(op, &payload).unwrap();
        match resp {
            Response::Err(msg) => assert!(msg.contains("checksum"), "unexpected msg: {msg}"),
            other => panic!("expected Err response, got {other:?}"),
        }

        let mut tail = [0u8; 1];
        assert_eq!(stream.read(&mut tail).unwrap(), 0);
    }

    // 3. Server remains healthy for legitimate clients afterward.
    let mut healthy = DinkyClient::connect(&sock).unwrap();
    healthy.ping().unwrap();
    assert!(healthy.list_tables().unwrap().is_empty());

    server.shutdown();
}

#[test]
fn dnky_v2_multi_db_sql_prepared_pool_and_telemetry() {
    use dinkydb_server::{
        dinky_params, DinkyPool, DinkySqlServer, SqlResponse, SqlServerConfig, Value,
    };

    let dir = TempDir::new("dnky-v2-sql");
    let data_dir = dir.path().join("data");
    let sql_sock = dir.path().join("dinkydb.sock");

    let mut cfg = SqlServerConfig::unix(&data_dir, &sql_sock);
    cfg.password = Some("s3cret-token".to_string());
    let srv = DinkySqlServer::start(cfg).expect("start DinkySqlServer");
    let rpc_sock = srv
        .rpc_socket_path()
        .expect("sibling rpc socket")
        .to_path_buf();
    assert!(rpc_sock.ends_with("dinkydb-rpc.sock"));

    // 1. Unauthenticated or bad-password requests must be rejected.
    {
        let mut unauth = DinkyClient::connect(&rpc_sock).unwrap();
        unauth.ping().unwrap();
        assert!(unauth.list_databases().is_err());
        assert!(unauth.select_db("default", Some("wrong-pw")).is_err());
    }

    // 2. Authenticate, create a multi-DB schema, and exercise DinkyPool + prepared statements.
    {
        let mut bootstrap = DinkyClient::connect_db(&rpc_sock, "", Some("s3cret-token")).unwrap();
        bootstrap
            .exec_sql("CREATE DATABASE IF NOT EXISTS fleet_ops", dinky_params![])
            .unwrap();
    }

    let pool = DinkyPool::with_socket(
        &rpc_sock,
        Some("fleet_ops".to_string()),
        Some("s3cret-token".to_string()),
    );
    pool.exec_sql(
        "CREATE TABLE tasks (id BIGINT PRIMARY KEY AUTO_INCREMENT, slug VARCHAR(64) NOT NULL, attempts INT NOT NULL DEFAULT 0, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)",
        dinky_params![],
    )
    .unwrap();

    // Prepared statement batch insert across 4 concurrent threads sharing DinkyPool.
    let mut workers = Vec::new();
    for tid in 0..4u32 {
        let p = pool.clone();
        workers.push(thread::spawn(move || {
            let mut conn = p.get_conn().unwrap();
            let (stmt_id, num_params) = conn
                .prepare_sql("INSERT INTO tasks (slug, attempts) VALUES (?, ?)")
                .unwrap();
            assert_eq!(num_params, 2);
            for seq in 0..10u32 {
                let slug = format!("w{tid}-task-{seq}");
                let res = conn
                    .exec_prepared(stmt_id, dinky_params![slug, (tid + seq) as i64])
                    .unwrap();
                assert!(matches!(
                    res,
                    SqlResponse::Affected {
                        affected_rows: 1,
                        ..
                    }
                ));
            }
            conn.close_stmt(stmt_id).unwrap();
        }));
    }
    for w in workers {
        w.join().unwrap();
    }

    let count_row = pool
        .query_first(
            "SELECT COUNT(*), MAX(attempts) FROM tasks WHERE slug LIKE ?",
            dinky_params!["w%-task-%"],
        )
        .unwrap()
        .unwrap();
    assert_eq!(count_row.get_i64(0), Some(40));
    assert_eq!(count_row.get_i64(1), Some(12));

    let sample = pool
        .query_first(
            "SELECT id, slug, attempts, updated_at FROM tasks ORDER BY id ASC LIMIT 1",
            dinky_params![],
        )
        .unwrap()
        .unwrap();
    assert!(sample.get_i64(0).unwrap() >= 1);
    assert!(!sample.col_string("slug").unwrap().is_empty());
    assert!(sample.col_timestamp_secs("updated_at").unwrap() > 1_700_000_000);
    assert!(matches!(sample.val(0), Some(Value::Int(_))));

    // 3. Verify native `ListDatabases` and `ServerStatus` telemetry opcodes.
    let dbs = pool.list_databases().unwrap();
    assert!(dbs
        .iter()
        .any(|d| d.name == "fleet_ops" && d.is_open && d.table_count == 1));
    let status = pool.server_status().unwrap();
    assert_eq!(status.buffer_pool_mib, 64);
    assert!(status.total_queries >= 44);
    assert!(status.open_databases >= 1);

    srv.shutdown();
    assert!(
        !rpc_sock.exists(),
        "rpc socket must be unlinked on shutdown"
    );
}
