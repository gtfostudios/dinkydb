//! End-to-end integration tests for `dinkydb-server`'s clean-room wire SQL server:
//! - Multi-DB `CREATE DATABASE`/`USE`/`SHOW DATABASES`/`SHOW TABLES`, path-traversal rejection,
//!   auth challenge-response, full CRUD, transactions (`BEGIN`/`ROLLBACK`/`COMMIT`/`SAVEPOINT`),
//!   `LAST_INSERT_ID()`, `SHOW GLOBAL STATUS`, `SHOW VARIABLES`, `max_connections` `1040` rejection,
//!   lazy `INFORMATION_SCHEMA` target-DB filtering, and background auto-checkpointing.
//! - Binary `COM_STMT_PREPARE` + `COM_STMT_EXECUTE` + `COM_STMT_RESET` + `COM_STMT_CLOSE`
//!   across `Int`, `Float`, `Text`, `Null`, `Blob`, and SQL-injection payloads.
//! - Multi-client concurrent sessions (4 concurrent threads + live DDL visibility).
//! - Real `/usr/bin/mariadb` CLI and real `/usr/bin/php` `PDO` E2E tests.

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use dinkydb::{Database, DinkyConfig, NamedProfile};
use dinkydb_server::{
    compute_native_password_token, DinkySqlServer, SqlServerConfig, DINKY_WIRE_HANDSHAKE_VERSION,
};

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "dinkydb_wire_sql_test_{prefix}_{}_{}",
            std::process::id(),
            id
        ));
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

// ======================================================================
// Minimal Clean-Room v10 Test Wire Client
// ======================================================================

const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
const CLIENT_CONNECT_WITH_DB: u32 = 0x0000_0008;
const CLIENT_TRANSACTIONS: u32 = 0x0000_2000;
const CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
const CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;

const WIRE_TYPE_TINY: u8 = 0x01;
const WIRE_TYPE_SHORT: u8 = 0x02;
const WIRE_TYPE_LONG: u8 = 0x03;
const WIRE_TYPE_FLOAT: u8 = 0x04;
const WIRE_TYPE_DOUBLE: u8 = 0x05;
const WIRE_TYPE_NULL: u8 = 0x06;
const WIRE_TYPE_LONGLONG: u8 = 0x08;
const WIRE_TYPE_BLOB: u8 = 0xFC;
const WIRE_TYPE_VAR_STRING: u8 = 0xFD;

#[derive(Debug)]
struct TestWireClient<S: Read + Write> {
    stream: S,
    server_version: String,
}

#[derive(Debug, Clone, PartialEq)]
enum WireReply {
    Ok {
        affected_rows: u64,
        last_insert_id: u64,
    },
    Err {
        code: u16,
        message: String,
    },
    TextRows {
        columns: Vec<String>,
        rows: Vec<Vec<Option<String>>>,
    },
}

#[derive(Debug, Clone, PartialEq)]
enum BinParam {
    Null,
    Tiny(i8),
    Short(i16),
    Long(i32),
    LongLong(i64),
    Float(f32),
    Double(f64),
    Text(String),
    Blob(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq)]
enum BinVal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl TestWireClient<UnixStream> {
    fn connect_unix(
        sock: &Path,
        user: &str,
        password: Option<&str>,
        db: Option<&str>,
    ) -> Result<Self, (u16, String)> {
        let stream = UnixStream::connect(sock).unwrap();
        Self::handshake(stream, user, password, db)
    }
}

impl TestWireClient<TcpStream> {
    fn connect_tcp(
        addr: SocketAddr,
        user: &str,
        password: Option<&str>,
        db: Option<&str>,
    ) -> Result<Self, (u16, String)> {
        let stream = TcpStream::connect(addr).unwrap();
        Self::handshake(stream, user, password, db)
    }
}

type StmtRows = (Vec<String>, Vec<Vec<BinVal>>);
type StmtExecReply = Result<Result<StmtRows, (u64, u64)>, (u16, String)>;

impl<S: Read + Write> TestWireClient<S> {
    fn handshake(
        mut stream: S,
        user: &str,
        password: Option<&str>,
        db: Option<&str>,
    ) -> Result<Self, (u16, String)> {
        // 1. Read HandshakeV10 or pre-handshake ERR (seq 0).
        let (seq, greet) = read_pkt(&mut stream);
        assert_eq!(seq, 0);
        if greet[0] == 0xFF {
            let code = u16::from_le_bytes([greet[1], greet[2]]);
            let msg = String::from_utf8_lossy(&greet[9..]).into_owned();
            return Err((code, msg));
        }
        assert_eq!(greet[0], 10);
        let ver_end = greet[1..].iter().position(|&b| b == 0).unwrap() + 1;
        let server_version = String::from_utf8(greet[1..ver_end].to_vec()).unwrap();
        let mut pos = ver_end + 1 + 4; // skip NUL + conn_id
        let mut scramble = [0u8; 20];
        scramble[..8].copy_from_slice(&greet[pos..pos + 8]);
        pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10; // filler + cap_lo + charset + status + cap_hi + len + reserved
        scramble[8..20].copy_from_slice(&greet[pos..pos + 12]);

        // 2. Build HandshakeResponse41 (seq 1).
        let mut caps = CLIENT_PROTOCOL_41
            | CLIENT_TRANSACTIONS
            | CLIENT_SECURE_CONNECTION
            | CLIENT_PLUGIN_AUTH;
        if db.is_some() {
            caps |= CLIENT_CONNECT_WITH_DB;
        }
        let mut resp = Vec::new();
        resp.extend_from_slice(&caps.to_le_bytes());
        resp.extend_from_slice(&16_777_216u32.to_le_bytes());
        resp.push(45); // utf8mb4
        resp.extend_from_slice(&[0u8; 23]);
        resp.extend_from_slice(user.as_bytes());
        resp.push(0);
        match password {
            Some(pw) if !pw.is_empty() => {
                let tok = compute_native_password_token(pw, &scramble);
                resp.push(20);
                resp.extend_from_slice(&tok);
            }
            _ => resp.push(0),
        }
        if let Some(d) = db {
            resp.extend_from_slice(d.as_bytes());
            resp.push(0);
        }
        resp.extend_from_slice(b"mysql_native_password\0");
        write_pkt(&mut stream, 1, &resp);

        // 3. Read auth result (seq 2).
        let (_seq2, auth_pkt) = read_pkt(&mut stream);
        if auth_pkt[0] == 0xFF {
            let code = u16::from_le_bytes([auth_pkt[1], auth_pkt[2]]);
            let msg = String::from_utf8_lossy(&auth_pkt[9..]).into_owned();
            return Err((code, msg));
        }
        assert_eq!(auth_pkt[0], 0x00, "expected OK after handshake");
        Ok(Self {
            stream,
            server_version,
        })
    }

    fn ping(&mut self) -> WireReply {
        write_pkt(&mut self.stream, 0, &[0x0E]);
        self.read_simple_reply()
    }

    fn init_db(&mut self, db: &str) -> WireReply {
        let mut payload = Vec::with_capacity(1 + db.len());
        payload.push(0x02);
        payload.extend_from_slice(db.as_bytes());
        write_pkt(&mut self.stream, 0, &payload);
        self.read_simple_reply()
    }

    fn query(&mut self, sql: &str) -> WireReply {
        let mut payload = Vec::with_capacity(1 + sql.len());
        payload.push(0x03);
        payload.extend_from_slice(sql.as_bytes());
        write_pkt(&mut self.stream, 0, &payload);
        self.read_text_query_reply()
    }

    fn stmt_prepare(&mut self, sql: &str) -> Result<(u32, u16, u16), (u16, String)> {
        let mut payload = Vec::with_capacity(1 + sql.len());
        payload.push(0x16);
        payload.extend_from_slice(sql.as_bytes());
        write_pkt(&mut self.stream, 0, &payload);

        let (_seq, pkt) = read_pkt(&mut self.stream);
        if pkt[0] == 0xFF {
            let code = u16::from_le_bytes([pkt[1], pkt[2]]);
            let msg = String::from_utf8_lossy(&pkt[9..]).into_owned();
            return Err((code, msg));
        }
        assert_eq!(pkt[0], 0x00);
        let stmt_id = u32::from_le_bytes(pkt[1..5].try_into().unwrap());
        let num_cols = u16::from_le_bytes(pkt[5..7].try_into().unwrap());
        let num_params = u16::from_le_bytes(pkt[7..9].try_into().unwrap());

        if num_params > 0 {
            for _ in 0..num_params {
                let _ = read_pkt(&mut self.stream);
            }
            let (_, eof) = read_pkt(&mut self.stream);
            assert_eq!(eof[0], 0xFE);
        }
        if num_cols > 0 {
            for _ in 0..num_cols {
                let _ = read_pkt(&mut self.stream);
            }
            let (_, eof) = read_pkt(&mut self.stream);
            assert_eq!(eof[0], 0xFE);
        }
        Ok((stmt_id, num_cols, num_params))
    }

    fn stmt_execute(&mut self, stmt_id: u32, params: &[BinParam]) -> StmtExecReply {
        let mut payload = Vec::with_capacity(32);
        payload.push(0x17);
        payload.extend_from_slice(&stmt_id.to_le_bytes());
        payload.push(0x00); // flags
        payload.extend_from_slice(&1u32.to_le_bytes()); // iteration_count

        if !params.is_empty() {
            let bm_len = params.len().div_ceil(8);
            let bm_start = payload.len();
            payload.resize(bm_start + bm_len, 0u8);
            for (i, p) in params.iter().enumerate() {
                if matches!(p, BinParam::Null) {
                    payload[bm_start + (i / 8)] |= 1u8 << (i % 8);
                }
            }
            payload.push(1); // new_params_bind_flag
            for p in params {
                let ftype = match p {
                    BinParam::Null => WIRE_TYPE_NULL,
                    BinParam::Tiny(_) => WIRE_TYPE_TINY,
                    BinParam::Short(_) => WIRE_TYPE_SHORT,
                    BinParam::Long(_) => WIRE_TYPE_LONG,
                    BinParam::LongLong(_) => WIRE_TYPE_LONGLONG,
                    BinParam::Float(_) => WIRE_TYPE_FLOAT,
                    BinParam::Double(_) => WIRE_TYPE_DOUBLE,
                    BinParam::Text(_) => WIRE_TYPE_VAR_STRING,
                    BinParam::Blob(_) => WIRE_TYPE_BLOB,
                };
                payload.push(ftype);
                payload.push(0x00);
            }
            for p in params {
                match p {
                    BinParam::Null => {}
                    BinParam::Tiny(v) => payload.push(*v as u8),
                    BinParam::Short(v) => payload.extend_from_slice(&v.to_le_bytes()),
                    BinParam::Long(v) => payload.extend_from_slice(&v.to_le_bytes()),
                    BinParam::LongLong(v) => payload.extend_from_slice(&v.to_le_bytes()),
                    BinParam::Float(v) => payload.extend_from_slice(&v.to_le_bytes()),
                    BinParam::Double(v) => payload.extend_from_slice(&v.to_le_bytes()),
                    BinParam::Text(s) => write_lenenc_bytes(&mut payload, s.as_bytes()),
                    BinParam::Blob(b) => write_lenenc_bytes(&mut payload, b),
                }
            }
        }
        write_pkt(&mut self.stream, 0, &payload);

        let (_, first) = read_pkt(&mut self.stream);
        if first[0] == 0xFF {
            let code = u16::from_le_bytes([first[1], first[2]]);
            let msg = String::from_utf8_lossy(&first[9..]).into_owned();
            return Err((code, msg));
        }
        if first[0] == 0x00 {
            let (aff, off1) = read_lenenc(&first[1..]);
            let (lid, _) = read_lenenc(&first[1 + off1..]);
            return Ok(Err((aff, lid)));
        }

        let (num_cols, _) = read_lenenc(&first);
        let mut columns = Vec::with_capacity(num_cols as usize);
        let mut col_types = Vec::with_capacity(num_cols as usize);
        for _ in 0..num_cols {
            let (_, col_pkt) = read_pkt(&mut self.stream);
            let (name, ftype) = parse_col_def_name_and_type(&col_pkt);
            columns.push(name);
            col_types.push(ftype);
        }
        let (_, eof1) = read_pkt(&mut self.stream);
        assert_eq!(eof1[0], 0xFE);

        let mut rows = Vec::new();
        let bm_len = (columns.len() + 7 + 2) / 8;
        loop {
            let (_, rpkt) = read_pkt(&mut self.stream);
            if rpkt[0] == 0xFE && rpkt.len() < 9 {
                break;
            }
            assert_eq!(rpkt[0], 0x00, "binary row must start with 0x00");
            let bitmap = &rpkt[1..1 + bm_len];
            let mut pos = 1 + bm_len;
            let mut row = Vec::with_capacity(columns.len());
            for (ci, &ftype) in col_types.iter().enumerate() {
                let bit = ci + 2;
                if ((bitmap[bit / 8] >> (bit % 8)) & 1) != 0 {
                    row.push(BinVal::Null);
                    continue;
                }
                match ftype {
                    WIRE_TYPE_LONGLONG => {
                        let v = i64::from_le_bytes(rpkt[pos..pos + 8].try_into().unwrap());
                        pos += 8;
                        row.push(BinVal::Int(v));
                    }
                    WIRE_TYPE_DOUBLE => {
                        let v = f64::from_le_bytes(rpkt[pos..pos + 8].try_into().unwrap());
                        pos += 8;
                        row.push(BinVal::Float(v));
                    }
                    WIRE_TYPE_TINY => {
                        let v = rpkt[pos] != 0;
                        pos += 1;
                        row.push(BinVal::Bool(v));
                    }
                    WIRE_TYPE_BLOB => {
                        let (len, hdr) = read_lenenc(&rpkt[pos..]);
                        pos += hdr;
                        row.push(BinVal::Blob(rpkt[pos..pos + len as usize].to_vec()));
                        pos += len as usize;
                    }
                    _ => {
                        let (len, hdr) = read_lenenc(&rpkt[pos..]);
                        pos += hdr;
                        let s = String::from_utf8(rpkt[pos..pos + len as usize].to_vec()).unwrap();
                        pos += len as usize;
                        row.push(BinVal::Text(s));
                    }
                }
            }
            rows.push(row);
        }

        Ok(Ok((columns, rows)))
    }

    fn stmt_reset(&mut self, stmt_id: u32) -> WireReply {
        let mut payload = [0u8; 5];
        payload[0] = 0x1A;
        payload[1..5].copy_from_slice(&stmt_id.to_le_bytes());
        write_pkt(&mut self.stream, 0, &payload);
        self.read_simple_reply()
    }

    fn stmt_close(&mut self, stmt_id: u32) {
        let mut payload = [0u8; 5];
        payload[0] = 0x19;
        payload[1..5].copy_from_slice(&stmt_id.to_le_bytes());
        write_pkt(&mut self.stream, 0, &payload);
    }

    fn quit(mut self) {
        write_pkt(&mut self.stream, 0, &[0x01]);
    }

    fn read_simple_reply(&mut self) -> WireReply {
        let (_, pkt) = read_pkt(&mut self.stream);
        if pkt[0] == 0xFF {
            let code = u16::from_le_bytes([pkt[1], pkt[2]]);
            let msg = String::from_utf8_lossy(&pkt[9..]).into_owned();
            return WireReply::Err { code, message: msg };
        }
        assert_eq!(pkt[0], 0x00);
        let (aff, off1) = read_lenenc(&pkt[1..]);
        let (lid, _) = read_lenenc(&pkt[1 + off1..]);
        WireReply::Ok {
            affected_rows: aff,
            last_insert_id: lid,
        }
    }

    fn read_text_query_reply(&mut self) -> WireReply {
        let (_, first) = read_pkt(&mut self.stream);
        if first[0] == 0xFF {
            let code = u16::from_le_bytes([first[1], first[2]]);
            let msg = String::from_utf8_lossy(&first[9..]).into_owned();
            return WireReply::Err { code, message: msg };
        }
        if first[0] == 0x00 {
            let (aff, off1) = read_lenenc(&first[1..]);
            let (lid, _) = read_lenenc(&first[1 + off1..]);
            return WireReply::Ok {
                affected_rows: aff,
                last_insert_id: lid,
            };
        }

        let (num_cols, _) = read_lenenc(&first);
        let mut columns = Vec::with_capacity(num_cols as usize);
        for _ in 0..num_cols {
            let (_, col_pkt) = read_pkt(&mut self.stream);
            let (name, _) = parse_col_def_name_and_type(&col_pkt);
            columns.push(name);
        }
        let (_, eof1) = read_pkt(&mut self.stream);
        assert_eq!(eof1[0], 0xFE);

        let mut rows = Vec::new();
        loop {
            let (_, rpkt) = read_pkt(&mut self.stream);
            if rpkt[0] == 0xFE && rpkt.len() < 9 {
                break;
            }
            let mut pos = 0usize;
            let mut row = Vec::with_capacity(columns.len());
            for _ in 0..columns.len() {
                if rpkt[pos] == 0xFB {
                    pos += 1;
                    row.push(None);
                } else {
                    let (len, hdr) = read_lenenc(&rpkt[pos..]);
                    pos += hdr;
                    let s = String::from_utf8_lossy(&rpkt[pos..pos + len as usize]).into_owned();
                    pos += len as usize;
                    row.push(Some(s));
                }
            }
            rows.push(row);
        }
        WireReply::TextRows { columns, rows }
    }
}

fn read_pkt<R: Read>(r: &mut R) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr).unwrap();
    let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).unwrap();
    (hdr[3], buf)
}

fn write_pkt<W: Write>(w: &mut W, seq: u8, payload: &[u8]) {
    let len = payload.len();
    let hdr = [
        (len & 0xFF) as u8,
        ((len >> 8) & 0xFF) as u8,
        ((len >> 16) & 0xFF) as u8,
        seq,
    ];
    w.write_all(&hdr).unwrap();
    w.write_all(payload).unwrap();
    w.flush().unwrap();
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
        other => panic!("unexpected lenenc prefix 0x{other:02X}"),
    }
}

fn write_lenenc_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = bytes.len() as u64;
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

fn parse_col_def_name_and_type(pkt: &[u8]) -> (String, u8) {
    let mut pos = 0usize;
    let mut name = String::new();
    for field_idx in 0..6 {
        let (len, hdr) = read_lenenc(&pkt[pos..]);
        pos += hdr;
        if field_idx == 4 {
            name = String::from_utf8(pkt[pos..pos + len as usize].to_vec()).unwrap();
        }
        pos += len as usize;
    }
    // Skip 0x0C (1) + charset (2) + col_len (4) -> field_type byte.
    let ftype = pkt[pos + 1 + 2 + 4];
    (name, ftype)
}

// ======================================================================
// Integration Tests
// ======================================================================

#[test]
fn wire_sql_multi_db_crud_transactions_auth_and_last_insert_id() {
    let dir = TempDir::new("multi_db");
    let sock = dir.path().join("dinky.sock");
    let data_dir = dir.path().join("data");

    let mut cfg = SqlServerConfig::unix(&data_dir, &sock);
    cfg.tcp_addr = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    cfg.password = Some("s3cr3t-test-pw".to_string());
    cfg.db_config = DinkyConfig::for_profile(NamedProfile::EphemeralCache);
    let srv = DinkySqlServer::start(cfg).unwrap();
    let tcp_addr = srv.tcp_addr().unwrap();

    // Verify Unix socket mode is strictly `0o660`.
    let mode = fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o660, "expected 0660 permissions on Unix socket");

    // 1. Auth rejection on wrong or missing password.
    let bad_pw = TestWireClient::connect_unix(&sock, "root", Some("wrong"), None);
    assert!(matches!(bad_pw, Err((1045, _))));
    let empty_pw = TestWireClient::connect_tcp(tcp_addr, "root", None, None);
    assert!(matches!(empty_pw, Err((1045, _))));

    // 2. Successful auth via challenge-response scramble over Unix socket.
    let mut c = TestWireClient::connect_unix(&sock, "root", Some("s3cr3t-test-pw"), None).unwrap();
    assert_eq!(c.server_version, DINKY_WIRE_HANDSHAKE_VERSION);
    assert!(matches!(c.ping(), WireReply::Ok { .. }));

    // 3. Handshake probes & session setup.
    assert!(matches!(c.query("SET NAMES utf8mb4"), WireReply::Ok { .. }));
    assert!(matches!(
        c.query("SET SESSION autocommit = 1"),
        WireReply::Ok { .. }
    ));
    assert_eq!(
        c.query("SELECT VERSION()"),
        WireReply::TextRows {
            columns: vec!["VERSION()".into()],
            rows: vec![vec![Some(DINKY_WIRE_HANDSHAKE_VERSION.into())]],
        }
    );
    assert!(matches!(
        c.query("SELECT @@version_comment LIMIT 1"),
        WireReply::TextRows { rows, .. } if rows.len() == 1
    ));
    assert_eq!(
        c.query("SELECT DATABASE()"),
        WireReply::TextRows {
            columns: vec!["DATABASE()".into()],
            rows: vec![vec![None]],
        }
    );

    // 4. Path-traversal & invalid DB identifier rejection.
    assert!(matches!(
        c.query("CREATE DATABASE `../escape`"),
        WireReply::Err { code: 1102, .. }
    ));
    assert!(matches!(
        c.query("CREATE DATABASE `bad.name`"),
        WireReply::Err { code: 1102, .. }
    ));
    assert!(matches!(
        c.init_db("../etc"),
        WireReply::Err { code: 1102, .. }
    ));
    assert!(matches!(
        c.init_db("does_not_exist"),
        WireReply::Err { code: 1049, .. }
    ));

    // 5. Multi-DB creation, listing, isolation, and COM_INIT_DB switching.
    assert!(matches!(
        c.query("CREATE DATABASE app_alpha"),
        WireReply::Ok {
            affected_rows: 1,
            ..
        }
    ));
    assert!(matches!(
        c.query("CREATE DATABASE IF NOT EXISTS app_alpha"),
        WireReply::Ok { .. }
    ));
    assert!(matches!(
        c.query("CREATE DATABASE app_beta"),
        WireReply::Ok {
            affected_rows: 1,
            ..
        }
    ));
    assert_eq!(
        c.query("SHOW DATABASES"),
        WireReply::TextRows {
            columns: vec!["Database".into()],
            rows: vec![
                vec![Some("app_alpha".into())],
                vec![Some("app_beta".into())],
            ],
        }
    );

    assert!(matches!(c.query("USE app_alpha"), WireReply::Ok { .. }));
    assert_eq!(
        c.query("SELECT DATABASE()"),
        WireReply::TextRows {
            columns: vec!["DATABASE()".into()],
            rows: vec![vec![Some("app_alpha".into())]],
        }
    );

    assert!(matches!(
        c.query("CREATE TABLE items (id INT PRIMARY KEY, name TEXT NOT NULL) STRICT"),
        WireReply::Ok { .. }
    ));
    assert!(matches!(
        c.query("CREATE INDEX idx_items_name ON items (name)"),
        WireReply::Ok { .. }
    ));
    assert!(matches!(
        c.query("CREATE TABLE audit_seq (msg TEXT NOT NULL) STRICT"),
        WireReply::Ok { .. }
    ));

    // SHOW TABLES must hide internal `_dinky_catalog` and `_dinky_idx_*`.
    assert_eq!(
        c.query("SHOW TABLES"),
        WireReply::TextRows {
            columns: vec!["Tables_in_app_alpha".into()],
            rows: vec![vec![Some("audit_seq".into())], vec![Some("items".into())],],
        }
    );

    // 6. CRUD + LAST_INSERT_ID() on both explicit PK and PK-less synthetic rowid tables.
    assert_eq!(
        c.query("INSERT INTO items VALUES (10, 'hammer')"),
        WireReply::Ok {
            affected_rows: 1,
            last_insert_id: 10,
        }
    );
    assert_eq!(
        c.query("SELECT LAST_INSERT_ID()"),
        WireReply::TextRows {
            columns: vec!["LAST_INSERT_ID()".into()],
            rows: vec![vec![Some("10".into())]],
        }
    );
    assert_eq!(
        c.query("INSERT INTO audit_seq VALUES ('boot')"),
        WireReply::Ok {
            affected_rows: 1,
            last_insert_id: 1,
        }
    );
    assert_eq!(
        c.query("INSERT INTO audit_seq VALUES ('ready')"),
        WireReply::Ok {
            affected_rows: 1,
            last_insert_id: 2,
        }
    );
    assert_eq!(
        c.query("SELECT LAST_INSERT_ID()"),
        WireReply::TextRows {
            columns: vec!["LAST_INSERT_ID()".into()],
            rows: vec![vec![Some("2".into())]],
        }
    );

    // 7. Stateful transactions: BEGIN / SAVEPOINT / ROLLBACK / COMMIT.
    assert!(matches!(c.query("BEGIN"), WireReply::Ok { .. }));
    assert!(matches!(
        c.query("INSERT INTO items VALUES (20, 'wrench')"),
        WireReply::Ok { .. }
    ));
    assert!(matches!(c.query("ROLLBACK"), WireReply::Ok { .. }));
    assert_eq!(
        c.query("SELECT id, name FROM items ORDER BY id"),
        WireReply::TextRows {
            columns: vec!["id".into(), "name".into()],
            rows: vec![vec![Some("10".into()), Some("hammer".into())]],
        }
    );

    assert!(matches!(c.query("START TRANSACTION"), WireReply::Ok { .. }));
    assert!(matches!(
        c.query("INSERT INTO items VALUES (30, 'pliers')"),
        WireReply::Ok { .. }
    ));
    assert!(matches!(c.query("SAVEPOINT sp1"), WireReply::Ok { .. }));
    assert!(matches!(
        c.query("INSERT INTO items VALUES (40, 'discarded')"),
        WireReply::Ok { .. }
    ));
    assert!(matches!(
        c.query("ROLLBACK TO SAVEPOINT sp1"),
        WireReply::Ok { .. }
    ));
    assert!(matches!(c.query("COMMIT"), WireReply::Ok { .. }));

    assert_eq!(
        c.query("SELECT id, name FROM items ORDER BY id"),
        WireReply::TextRows {
            columns: vec!["id".into(), "name".into()],
            rows: vec![
                vec![Some("10".into()), Some("hammer".into())],
                vec![Some("30".into()), Some("pliers".into())],
            ],
        }
    );

    // 8. Switch DB via COM_INIT_DB and confirm isolation.
    assert!(matches!(c.init_db("app_beta"), WireReply::Ok { .. }));
    assert_eq!(
        c.query("SHOW TABLES"),
        WireReply::TextRows {
            columns: vec!["Tables_in_app_beta".into()],
            rows: vec![],
        }
    );
    assert!(matches!(
        c.query("SELECT * FROM items"),
        WireReply::Err { code: 1146, .. }
    ));

    c.quit();
    srv.shutdown();
    assert!(!sock.exists(), "socket file must be unlinked on shutdown");
}

#[test]
fn wire_sql_binary_prepared_statements_and_sql_injection_safety() {
    let dir = TempDir::new("prepared_bin");
    let mut cfg = SqlServerConfig::tcp(
        dir.path().join("data"),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    );
    cfg.db_config = DinkyConfig::for_profile(NamedProfile::EphemeralCache);
    let srv = DinkySqlServer::start(cfg).unwrap();
    let addr = srv.tcp_addr().unwrap();

    let mut c = TestWireClient::connect_tcp(addr, "root", None, None).unwrap();
    assert!(matches!(
        c.query("CREATE DATABASE ps_db"),
        WireReply::Ok { .. }
    ));
    assert!(matches!(c.query("USE ps_db"), WireReply::Ok { .. }));
    assert!(matches!(
        c.query(
            "CREATE TABLE secrets (
                id INT PRIMARY KEY,
                score FLOAT,
                note TEXT,
                payload BLOB
            ) STRICT"
        ),
        WireReply::Ok { .. }
    ));

    // 1. Prepare parameterized INSERT with 4 placeholders.
    let (ins_id, ins_cols, ins_params) = c
        .stmt_prepare("INSERT INTO secrets (id, score, note, payload) VALUES (?, ?, ?, ?)")
        .unwrap();
    assert_eq!(ins_cols, 0);
    assert_eq!(ins_params, 4);

    // Execute across Int, Float, Text, Blob, Null, and hostile SQL-injection payload!
    let injection = "'; DROP TABLE secrets; --";
    let blob_data = vec![0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0xFF];

    assert_eq!(
        c.stmt_execute(
            ins_id,
            &[
                BinParam::Long(1),
                BinParam::Double(98.5),
                BinParam::Text(injection.to_string()),
                BinParam::Blob(blob_data.clone()),
            ]
        )
        .unwrap(),
        Err((1, 1))
    );
    assert_eq!(
        c.stmt_execute(
            ins_id,
            &[
                BinParam::Tiny(2),
                BinParam::Null,
                BinParam::Null,
                BinParam::Null,
            ]
        )
        .unwrap(),
        Err((1, 2))
    );
    assert_eq!(
        c.stmt_execute(
            ins_id,
            &[
                BinParam::Short(3),
                BinParam::Float(12.25),
                BinParam::Text("clean row".to_string()),
                BinParam::Blob(vec![1, 2, 3]),
            ]
        )
        .unwrap(),
        Err((1, 3))
    );

    assert!(matches!(c.stmt_reset(ins_id), WireReply::Ok { .. }));
    c.stmt_close(ins_id);

    // 2. Prepare SELECT with binary row decoding across NULLs, Int, Float, Text, Blob.
    let (sel_id, sel_cols, sel_params) = c
        .stmt_prepare("SELECT id, score, note, payload FROM secrets WHERE id >= ? ORDER BY id")
        .unwrap();
    assert_eq!(sel_cols, 4);
    assert_eq!(sel_params, 1);

    let (cols, rows) = c
        .stmt_execute(sel_id, &[BinParam::LongLong(1)])
        .unwrap()
        .unwrap();
    assert_eq!(cols, vec!["id", "score", "note", "payload"]);
    assert_eq!(rows.len(), 3);
    assert_eq!(
        rows[0],
        vec![
            BinVal::Int(1),
            BinVal::Float(98.5),
            BinVal::Text(injection.to_string()),
            BinVal::Blob(blob_data),
        ]
    );
    assert_eq!(
        rows[1],
        vec![BinVal::Int(2), BinVal::Null, BinVal::Null, BinVal::Null]
    );
    assert_eq!(
        rows[2],
        vec![
            BinVal::Int(3),
            BinVal::Float(12.25),
            BinVal::Text("clean row".to_string()),
            BinVal::Blob(vec![1, 2, 3]),
        ]
    );

    // 3. Query by exact SQL-injection literal parameter — table must still be intact!
    let (inj_sel_id, _, _) = c
        .stmt_prepare("SELECT id, note FROM secrets WHERE note = ?")
        .unwrap();
    let (_, inj_rows) = c
        .stmt_execute(inj_sel_id, &[BinParam::Text(injection.to_string())])
        .unwrap()
        .unwrap();
    assert_eq!(
        inj_rows,
        vec![vec![BinVal::Int(1), BinVal::Text(injection.to_string())]]
    );

    // 4. Regression check: mixed literal + positional `?` in non-zero column position updates
    //    `LAST_INSERT_ID()` from the positional param index (0), not column index (1).
    let (mixed_id, _, mixed_params) = c
        .stmt_prepare("INSERT INTO secrets (note, id) VALUES ('mixed_literal', ?)")
        .unwrap();
    assert_eq!(mixed_params, 1);
    assert_eq!(
        c.stmt_execute(mixed_id, &[BinParam::LongLong(777)])
            .unwrap(),
        Err((1, 777))
    );
    assert_eq!(
        c.query("SELECT LAST_INSERT_ID()"),
        WireReply::TextRows {
            columns: vec!["LAST_INSERT_ID()".into()],
            rows: vec![vec![Some("777".into())]],
        }
    );

    // 5. Regression check: malformed `0xFE` `u64::MAX` lenenc binary param returns ERR (no panic),
    //    and out-of-range `COM_STMT_SEND_LONG_DATA` param_id is ignored safely.
    let mut bad_long = Vec::new();
    bad_long.push(0x18); // COM_STMT_SEND_LONG_DATA
    bad_long.extend_from_slice(&inj_sel_id.to_le_bytes());
    bad_long.extend_from_slice(&999u16.to_le_bytes()); // out of bounds param_id
    bad_long.extend_from_slice(b"junk");
    write_pkt(&mut c.stream, 0, &bad_long);

    let mut overflow_exec = Vec::new();
    overflow_exec.push(0x17); // COM_STMT_EXECUTE
    overflow_exec.extend_from_slice(&inj_sel_id.to_le_bytes());
    overflow_exec.push(0x00); // flags
    overflow_exec.extend_from_slice(&1u32.to_le_bytes()); // iteration_count
    overflow_exec.push(0x00); // null bitmap
    overflow_exec.push(0x01); // new_params_bind_flag
    overflow_exec.push(WIRE_TYPE_VAR_STRING);
    overflow_exec.push(0x00);
    overflow_exec.push(0xFE); // 8-byte lenenc int = u64::MAX (wrapping overflow attempt!)
    overflow_exec.extend_from_slice(&u64::MAX.to_le_bytes());
    write_pkt(&mut c.stream, 0, &overflow_exec);
    let (_, overflow_reply) = read_pkt(&mut c.stream);
    assert_eq!(
        overflow_reply[0], 0xFF,
        "overflowing lenenc binary param must return wire ERR packet cleanly"
    );

    // Verify connection & server remain healthy after hostile packet.
    assert!(matches!(c.ping(), WireReply::Ok { .. }));

    c.stmt_close(mixed_id);
    c.stmt_close(sel_id);
    c.stmt_close(inj_sel_id);
    c.quit();
    srv.shutdown();
}

#[test]
fn wire_sql_four_concurrent_clients_inserts_selects_and_ddl_visibility() {
    let dir = TempDir::new("concurrent_4");
    let sock = dir.path().join("concurrent.sock");
    let cfg = SqlServerConfig::unix(dir.path().join("data"), &sock);
    let srv = DinkySqlServer::start(cfg).unwrap();

    // Seed DB & table from setup client, plus hold an idle watcher session open to verify
    // peer DDL visibility without reconnecting.
    let mut watcher = {
        let mut init = TestWireClient::connect_unix(&sock, "root", None, None).unwrap();
        assert!(matches!(
            init.query("CREATE DATABASE team"),
            WireReply::Ok { .. }
        ));
        assert!(matches!(init.query("USE team"), WireReply::Ok { .. }));
        assert!(matches!(
            init.query("CREATE TABLE events (id INT PRIMARY KEY, worker INT NOT NULL) STRICT"),
            WireReply::Ok { .. }
        ));
        init
    };

    // Spawn 4 concurrent clients connected simultaneously to `team`.
    let mut handles = Vec::new();
    for worker_id in 0..4i64 {
        let sock_clone = sock.clone();
        handles.push(thread::spawn(move || {
            let mut c =
                TestWireClient::connect_unix(&sock_clone, "root", None, Some("team")).unwrap();
            let (ins_id, _, _) = c
                .stmt_prepare("INSERT INTO events (id, worker) VALUES (?, ?)")
                .unwrap();
            for n in 0..15i64 {
                let row_id = worker_id * 100 + n + 1;
                let res = c
                    .stmt_execute(
                        ins_id,
                        &[BinParam::LongLong(row_id), BinParam::LongLong(worker_id)],
                    )
                    .unwrap();
                assert!(matches!(res, Err((1, _))));
            }
            // Test isolated rollback on worker 0 without affecting other workers.
            if worker_id == 0 {
                assert!(matches!(c.query("BEGIN"), WireReply::Ok { .. }));
                assert!(matches!(
                    c.query("INSERT INTO events VALUES (9999, 0)"),
                    WireReply::Ok { .. }
                ));
                assert!(matches!(c.query("ROLLBACK"), WireReply::Ok { .. }));
            }
            // Verify own worker's rows are visible immediately.
            let reply = c.query(&format!(
                "SELECT COUNT(*) AS cnt FROM events WHERE worker = {worker_id}"
            ));
            assert_eq!(
                reply,
                WireReply::TextRows {
                    columns: vec!["cnt".into()],
                    rows: vec![vec![Some("15".into())]],
                }
            );
            c.stmt_close(ins_id);
            c.quit();
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    let mut verify = TestWireClient::connect_unix(&sock, "root", None, Some("team")).unwrap();
    assert_eq!(
        verify.query("SELECT COUNT(*) AS total FROM events"),
        WireReply::TextRows {
            columns: vec!["total".into()],
            rows: vec![vec![Some("60".into())]],
        }
    );
    // Commit DDL on `verify` and confirm pre-existing `watcher` session observes the new table immediately!
    assert!(matches!(
        verify.query("CREATE TABLE live_peer_ddl (k INT PRIMARY KEY, v TEXT NOT NULL) STRICT"),
        WireReply::Ok { .. }
    ));
    assert!(matches!(
        verify.query("INSERT INTO live_peer_ddl VALUES (1, 'visible')"),
        WireReply::Ok { .. }
    ));
    assert_eq!(
        watcher.query("SELECT v FROM live_peer_ddl WHERE k = 1"),
        WireReply::TextRows {
            columns: vec!["v".into()],
            rows: vec![vec![Some("visible".into())]],
        }
    );

    watcher.quit();
    verify.quit();
    srv.shutdown();
}

#[test]
fn wire_sql_max_connections_status_variables_and_background_checkpoint() {
    let dir = TempDir::new("limits_ckpt");
    let sock = dir.path().join("limits.sock");
    let data_dir = dir.path().join("data");

    let mut cfg = SqlServerConfig::unix(&data_dir, &sock);
    cfg.max_connections = 2;
    cfg.total_buffer_pool_mib = 8;
    cfg.checkpoint_wal_bytes = 4096;
    cfg.checkpoint_interval = Duration::from_millis(150);
    let srv = DinkySqlServer::start(cfg).unwrap();

    let mut c1 = TestWireClient::connect_unix(&sock, "root", None, None).unwrap();
    let mut c2 = TestWireClient::connect_unix(&sock, "root", None, None).unwrap();

    // 3rd simultaneous connection must receive wire error 1040 ("Too many connections") cleanly.
    let c3 = TestWireClient::connect_unix(&sock, "root", None, None);
    assert!(
        matches!(c3, Err((1040, ref msg)) if msg.contains("Too many connections")),
        "expected 1040 Too many connections, got {c3:?}"
    );

    // Verify SHOW GLOBAL STATUS & SHOW VARIABLES report live server metrics.
    let WireReply::TextRows {
        rows: status_rows, ..
    } = c1.query("SHOW GLOBAL STATUS")
    else {
        panic!("expected status rows");
    };
    assert!(status_rows
        .iter()
        .any(|r| r[0].as_deref() == Some("Threads_connected") && r[1].as_deref() == Some("2")));
    assert!(status_rows.iter().any(|r| {
        r[0].as_deref() == Some("Connection_errors_max_connections") && r[1].as_deref() == Some("1")
    }));
    assert!(status_rows
        .iter()
        .any(|r| r[0].as_deref() == Some("Buffer_pool_pages_total")));

    let WireReply::TextRows { rows: var_rows, .. } =
        c2.query("SHOW VARIABLES LIKE 'max_connections'")
    else {
        panic!("expected variable rows");
    };
    assert_eq!(
        var_rows,
        vec![vec![Some("max_connections".into()), Some("2".into())]]
    );

    // Disconnect c2 -> slot frees via RAII ConnectionGuard, allowing a new connection.
    c2.quit();
    let deadline = Instant::now() + Duration::from_secs(2);
    let c4 = loop {
        match TestWireClient::connect_unix(&sock, "root", None, None) {
            Ok(conn) => break conn,
            Err((1040, _)) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(other) => panic!("expected slot release after c2 quit, got {other:?}"),
        }
    };

    // Create two databases: keep `idle_db` closed on disk while writing to `hot_db`, then verify:
    // 1) `INFORMATION_SCHEMA.TABLES WHERE table_schema = 'hot_db'` does NOT open `idle_db`,
    // 2) background auto-checkpoint worker flushes `hot_db` and increments `Checkpoints_completed`.
    {
        let idle_path = data_dir.join("idle_db.dinky");
        let idle =
            Database::open(&idle_path, DinkyConfig::for_profile(NamedProfile::HtapFast)).unwrap();
        idle.query_engine()
            .execute_sql("CREATE TABLE cold_tbl (id INT PRIMARY KEY) STRICT")
            .unwrap();
        idle.checkpoint().unwrap();
    }

    assert!(matches!(
        c1.query("CREATE DATABASE hot_db"),
        WireReply::Ok { .. }
    ));
    assert!(matches!(c1.query("USE hot_db"), WireReply::Ok { .. }));
    assert!(matches!(
        c1.query("CREATE TABLE logs (id INT PRIMARY KEY, body TEXT NOT NULL) STRICT"),
        WireReply::Ok { .. }
    ));
    for i in 1..=20 {
        assert!(matches!(
            c1.query(&format!(
                "INSERT INTO logs VALUES ({i}, '{}')",
                "x".repeat(256)
            )),
            WireReply::Ok { .. }
        ));
    }

    let WireReply::TextRows { rows: is_rows, .. } =
        c1.query("SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE table_schema = 'hot_db'")
    else {
        panic!("expected INFORMATION_SCHEMA rows");
    };
    assert_eq!(is_rows, vec![vec![Some("logs".into())]]);

    // `Open_databases` must still be 1 (`hot_db` only; `idle_db` remained unopened!).
    let WireReply::TextRows {
        rows: open_db_rows, ..
    } = c1.query("SHOW GLOBAL STATUS LIKE 'Open_databases'")
    else {
        panic!("expected Open_databases status");
    };
    assert_eq!(
        open_db_rows,
        vec![vec![Some("Open_databases".into()), Some("1".into())]]
    );

    // Wait briefly for the background auto-checkpoint worker to flush `hot_db` and truncate WAL.
    let ck_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let WireReply::TextRows { rows, .. } =
            c1.query("SHOW GLOBAL STATUS LIKE 'Checkpoints_completed'")
        else {
            panic!("expected Checkpoints_completed");
        };
        let done: u64 = rows[0][1].as_deref().unwrap_or("0").parse().unwrap_or(0);
        if done >= 1 {
            break;
        }
        assert!(
            Instant::now() < ck_deadline,
            "timed out waiting for background auto-checkpoint"
        );
        thread::sleep(Duration::from_millis(40));
    }

    c4.quit();
    c1.quit();
    srv.shutdown();
}

#[test]
fn wire_sql_real_mariadb_cli_e2e() {
    if !Path::new("/usr/bin/mariadb").exists() {
        return;
    }

    let dir = TempDir::new("mariadb_cli");
    let sock = dir.path().join("mariadb.sock");
    let mut cfg = SqlServerConfig::unix(dir.path().join("data"), &sock);
    cfg.password = Some("cli-pass-42".to_string());
    cfg.db_config = DinkyConfig::for_profile(NamedProfile::EphemeralCache);
    let srv = DinkySqlServer::start(cfg).unwrap();

    let sql = "
        CREATE DATABASE cli_demo;
        USE cli_demo;
        CREATE TABLE parts (id INT PRIMARY KEY, label TEXT NOT NULL, qty INT NOT NULL) STRICT;
        CREATE INDEX idx_parts_qty ON parts (qty);
        INSERT INTO parts VALUES (1, 'bolt', 10), (2, 'nut', 25), (3, 'washer', 50);
        SELECT id, label, qty FROM parts WHERE qty BETWEEN 10 AND 30 ORDER BY id;
        SELECT VERSION();
        SHOW TABLES;
    ";

    let out = Command::new("/usr/bin/mariadb")
        .arg(format!("--socket={}", sock.display()))
        .arg("--skip-ssl")
        .arg("--user=root")
        .arg("--password=cli-pass-42")
        .arg("-N")
        .arg("-B")
        .arg("-e")
        .arg(sql)
        .output()
        .expect("spawn /usr/bin/mariadb");

    assert!(
        out.status.success(),
        "mariadb CLI failed (status={}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines,
        vec![
            "1\tbolt\t10",
            "2\tnut\t25",
            DINKY_WIRE_HANDSHAKE_VERSION,
            "parts",
        ]
    );

    srv.shutdown();
}

#[test]
fn wire_sql_real_php_pdo_native_prepared_e2e() {
    if !Path::new("/usr/bin/php").exists() {
        return;
    }
    let has_pdo_mysql = Command::new("/usr/bin/php")
        .args(["-m"])
        .output()
        .is_ok_and(|o| {
            o.status.success()
                && String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .any(|l| l.eq_ignore_ascii_case("pdo_mysql"))
        });
    if !has_pdo_mysql {
        return;
    }

    let dir = TempDir::new("php_pdo");
    let sock = dir.path().join("pdo.sock");
    let mut cfg = SqlServerConfig::unix(dir.path().join("data"), &sock);
    cfg.password = Some("pdo-pass-99".to_string());
    cfg.db_config = DinkyConfig::for_profile(NamedProfile::EphemeralCache);
    let srv = DinkySqlServer::start(cfg).unwrap();

    let php_script = r#"
$sock = $argv[1];
$pdo = new PDO(
    "mysql:unix_socket=" . $sock . ";charset=utf8mb4",
    "root",
    "pdo-pass-99",
    [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_EMULATE_PREPARES => false,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]
);
$pdo->exec("CREATE DATABASE pdo_demo");
$pdo->exec("USE pdo_demo");
$pdo->exec("CREATE TABLE notes (id INT PRIMARY KEY, body TEXT, weight FLOAT) STRICT");

$stmt = $pdo->prepare("INSERT INTO notes (id, body, weight) VALUES (?, ?, ?)");
$inj = "'; DROP TABLE notes; --";
$stmt->execute([1, $inj, 1.5]);
$lid = $pdo->lastInsertId();
$stmt->execute([2, null, 2.25]);

$pdo->beginTransaction();
$stmt->execute([3, "rolled_back", 9.0]);
$pdo->rollBack();

$pdo->beginTransaction();
$stmt->execute([4, "committed", 4.75]);
$pdo->commit();

$sel = $pdo->prepare("SELECT id, body, weight FROM notes WHERE id >= ? ORDER BY id");
$sel->execute([1]);
$rows = $sel->fetchAll();

echo json_encode([
    "lid" => $lid,
    "count" => count($rows),
    "r0" => $rows[0],
    "r1" => $rows[1],
    "r2" => $rows[2],
]);
"#;

    let out = Command::new("/usr/bin/php")
        .arg("-r")
        .arg(php_script)
        .arg("--")
        .arg(sock.as_os_str())
        .output()
        .expect("spawn /usr/bin/php");

    assert!(
        out.status.success(),
        "PHP PDO failed (status={}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(r#""lid":"1""#)
            && stdout.contains(r#""count":3"#)
            && stdout.contains("'; DROP TABLE notes; --")
            && stdout.contains(r#""body":null"#)
            && stdout.contains(r#""body":"committed""#)
            && !stdout.contains("rolled_back"),
        "unexpected PHP PDO JSON output: {stdout}"
    );

    srv.shutdown();
}

#[test]
fn php_pdo_emulated_prepares_text_coercion_and_timestamp_wire_format() {
    let has_pdo_mysql = Command::new("/usr/bin/php")
        .args(["-m"])
        .output()
        .is_ok_and(|o| {
            o.status.success()
                && String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .any(|l| l.eq_ignore_ascii_case("pdo_mysql"))
        });
    if !has_pdo_mysql {
        return;
    }

    let dir = TempDir::new("php_pdo_emulated");
    let sock = dir.path().join("pdo_emu.sock");
    let mut cfg = SqlServerConfig::unix(dir.path().join("data"), &sock);
    cfg.password = Some("pdo-emu-99".to_string());
    cfg.db_config = DinkyConfig::for_profile(NamedProfile::EphemeralCache);
    let srv = DinkySqlServer::start(cfg).unwrap();

    // Default PDO::ATTR_EMULATE_PREPARES = true sends bound ints/timestamps as quoted SQL strings.
    let php_script = r#"
$sock = $argv[1];
$pdo = new PDO(
    "mysql:unix_socket=" . $sock . ";charset=utf8mb4",
    "root",
    "pdo-emu-99",
    [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]
);
$pdo->exec("CREATE DATABASE emu_db");
$pdo->exec("USE emu_db");
$pdo->exec("CREATE TABLE api_tokens (
    token_id INT PRIMARY KEY AUTO_INCREMENT,
    user_id INT NOT NULL,
    active INT NOT NULL,
    amount DECIMAL(10, 2) NOT NULL,
    note TEXT,
    expires_at TIMESTAMP,
    last_used_at TIMESTAMP
)");
$pdo->exec("CREATE INDEX idx_tokens_user_exp ON api_tokens (user_id, expires_at)");

$trickyJson = json_encode(["headline" => "Hamish's Desk | AFL & Weather", "path" => "C:\\radio\\clips"]);
$ins = $pdo->prepare("INSERT INTO api_tokens (user_id, active, amount, note, expires_at, last_used_at) VALUES (:uid, :act, :amt, :note, :exp, :used)");
$ins->execute([
    ":uid" => 42,
    ":act" => 1,
    ":amt" => "19.95",
    ":note" => $trickyJson,
    ":exp" => "2030-06-15 12:30:00",
    ":used" => "2026-12-29 07:00:00",
]);

$upd = $pdo->prepare("UPDATE api_tokens SET active = active + :delta, last_used_at = :now WHERE token_id = :id");
$upd->execute([":delta" => 0, ":now" => "2026-12-29 07:15:00", ":id" => 1]);

$sel = $pdo->prepare("SELECT token_id, user_id, active, amount, note, last_used_at,
    TIMESTAMPDIFF(SECOND, '2026-12-29 07:00:00', last_used_at) AS diff_sec,
    DATE_FORMAT(last_used_at, '%Y-%m-01') AS month_floor,
    DATE_SUB('2026-08-01', INTERVAL 1 MONTH) AS prev_month,
    FIELD(active, 0, 1, 2) AS fld,
    GREATEST(10, '42', 5) AS grt,
    FIND_IN_SET('ops', 'chat,ops,admin') AS fis,
    SUBSTRING_INDEX('a.b.c', '.', 2) AS sidx,
    MD5('dinkydb') AS md5_hex,
    CRC32('123456789') AS crc_val
  FROM api_tokens WHERE user_id = :uid AND expires_at > :cut AND active");
$sel->execute([":uid" => 42, ":cut" => "2026-12-29 00:00:00"]);
$row = $sel->fetch();
$parsedTs = strtotime((string)$row["last_used_at"]);

echo json_encode([
    "row" => $row,
    "note_exact" => ($row["note"] === $trickyJson),
    "parsed_ok" => ($parsedTs !== false && $parsedTs > 1700000000),
]);
"#;

    let out = Command::new("/usr/bin/php")
        .arg("-r")
        .arg(php_script)
        .arg("--")
        .arg(sock.as_os_str())
        .output()
        .expect("spawn /usr/bin/php");

    assert!(
        out.status.success(),
        "PHP PDO emulated prepares failed (status={}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(r#""last_used_at":"2026-12-29 07:15:00""#)
            && stdout.contains(r#""note_exact":true"#)
            && stdout.contains(r#""diff_sec":900"#)
            && stdout.contains(r#""month_floor":"2026-12-01""#)
            && stdout.contains(r#""prev_month":"2026-07-01""#)
            && stdout.contains(r#""fld":2"#)
            && stdout.contains(r#""fis":2"#)
            && stdout.contains(r#""sidx":"a.b""#)
            && stdout.contains(r#""crc_val":3421780262"#)
            && stdout.contains(r#""parsed_ok":true"#)
            && stdout.contains(r#""amount":"19.95""#),
        "unexpected PHP PDO emulated JSON output: {stdout}"
    );

    srv.shutdown();
}
