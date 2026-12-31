//! Typed synchronous `DNKY` v2 RPC & SQL client + connection pool for `dinkydb`.
//!
//! Ownership: provides [`DinkyClient`] (single connection over `AF_UNIX`, plain TCP, or TLS 1.3
//! with TOFU SHA-256 certificate pinning), [`DinkyCancelHandle`] (cross-thread immediate socket
//! abort), [`DinkyPool`] (bounded auto-reconnecting idle pool), [`SqlRow`] / [`SqlRows`] typed
//! result extractors, and [`ToDinkyParam`] / [`crate::dinky_params!`] zero-interpolation binding.

use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpStream};
use std::ops::{Deref, DerefMut};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dinkydb_core::{decimal_floor_parts, decimal_to_f64, format_decimal, Value};

use crate::protocol::{
    read_frame, write_frame, AuthSessionInfo, DatabaseInfo, FleetServerStatus, KvPair, Opcode,
    Request, Response, ServerStats, SessionInfo, SqlResponse, UserInfo, UserRole, FRAME_FLAGS_NONE,
};
use crate::time_util::{format_unix_utc, parse_timestamp_value_secs};
#[cfg(feature = "tls")]
use crate::tls::{build_tls_client_config, TlsConfig};
use crate::ClientError;

/// Default wire-SQL Unix socket path served by `dinky serve`.
pub const DEFAULT_DINKY_UNIX_SOCKET: &str = "/run/dinkydb/dinkydb.sock";
/// Default native `DNKY` v2 binary RPC Unix socket path served by `dinky serve`.
pub const DEFAULT_DINKY_RPC_SOCKET: &str = "/run/dinkydb/dinkydb-rpc.sock";
/// Default loopback TCP port for native `DNKY` v2 binary RPC (`127.0.0.1:3466`).
pub const DEFAULT_DINKY_RPC_PORT: u16 = 3466;

const DEFAULT_POOL_MAX_IDLE: usize = 16;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

enum ClientStream {
    #[cfg(unix)]
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl ClientStream {
    fn try_clone(&self) -> io::Result<Self> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.try_clone().map(Self::Unix),
            Self::Tcp(s) => s.try_clone().map(Self::Tcp),
        }
    }

    fn set_timeouts(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => {
                s.set_read_timeout(timeout)?;
                s.set_write_timeout(timeout)
            }
            Self::Tcp(s) => {
                s.set_read_timeout(timeout)?;
                s.set_write_timeout(timeout)
            }
        }
    }

    fn shutdown_both(&self) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.shutdown(Shutdown::Both),
            Self::Tcp(s) => s.shutdown(Shutdown::Both),
        }
    }
}

impl Read for ClientStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.read(buf),
            Self::Tcp(s) => s.read(buf),
        }
    }
}

impl Write for ClientStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.write(buf),
            Self::Tcp(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.flush(),
            Self::Tcp(s) => s.flush(),
        }
    }
}

enum ClientTransport {
    Plain {
        reader: BufReader<ClientStream>,
        writer: BufWriter<ClientStream>,
    },
    #[cfg(feature = "tls")]
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl ClientTransport {
    fn write_rpc(&mut self, op: Opcode, payload: &[u8]) -> Result<(), ClientError> {
        match self {
            Self::Plain { writer, .. } => write_frame(writer, op, FRAME_FLAGS_NONE, payload),
            #[cfg(feature = "tls")]
            Self::Tls(stream) => write_frame(stream, op, FRAME_FLAGS_NONE, payload),
        }
    }

    fn read_rpc(&mut self) -> Result<(Opcode, u8, Vec<u8>), ClientError> {
        match self {
            Self::Plain { reader, .. } => read_frame(reader),
            #[cfg(feature = "tls")]
            Self::Tls(stream) => read_frame(stream),
        }
    }
}

/// Thread-safe handle that immediately unblocks an in-flight synchronous [`DinkyClient`] call
/// by shutting down the underlying TCP, TLS-over-TCP, or Unix-domain socket from another thread.
pub struct DinkyCancelHandle {
    stream: ClientStream,
}

impl DinkyCancelHandle {
    /// Immediately interrupts any blocked read/write on the paired [`DinkyClient`].
    pub fn cancel(&self) {
        let _ = self.stream.shutdown_both();
    }
}

/// Summary of a non-row SQL mutation (`INSERT`, `UPDATE`, `DELETE`, DDL).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SqlExecOutcome {
    pub affected_rows: u64,
    pub last_auto_id: u64,
}

/// One typed row returned by [`DinkyClient::query_sql`] or [`DinkyClient::exec_prepared`].
#[derive(Debug, Clone, PartialEq)]
pub struct SqlRow {
    columns: Arc<Vec<String>>,
    values: Vec<Value>,
}

impl SqlRow {
    pub fn new(columns: Arc<Vec<String>>, values: Vec<Value>) -> Self {
        Self { columns, values }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    #[inline]
    pub fn columns(&self) -> &[String] {
        &self.columns
    }

    #[inline]
    pub fn values(&self) -> &[Value] {
        &self.values
    }

    #[inline]
    pub fn into_values(self) -> Vec<Value> {
        self.values
    }

    #[inline]
    pub fn val(&self, idx: usize) -> Option<&Value> {
        self.values.get(idx)
    }

    pub fn col_index(&self, name: &str) -> Option<usize> {
        self.columns
            .iter()
            .position(|c| c.eq_ignore_ascii_case(name))
    }

    pub fn val_by_name(&self, name: &str) -> Option<&Value> {
        self.col_index(name).and_then(|idx| self.values.get(idx))
    }

    pub fn is_null(&self, idx: usize) -> bool {
        matches!(self.values.get(idx), None | Some(Value::Null))
    }

    pub fn get_i64(&self, idx: usize) -> Option<i64> {
        value_as_i64(self.values.get(idx)?)
    }

    pub fn get_i64_or(&self, idx: usize, default: i64) -> i64 {
        self.get_i64(idx).unwrap_or(default)
    }

    pub fn col_i64(&self, name: &str) -> Option<i64> {
        self.col_index(name).and_then(|idx| self.get_i64(idx))
    }

    pub fn get_u64(&self, idx: usize) -> Option<u64> {
        let v = self.get_i64(idx)?;
        u64::try_from(v).ok()
    }

    pub fn get_u64_or(&self, idx: usize, default: u64) -> u64 {
        self.get_u64(idx).unwrap_or(default)
    }

    pub fn col_u64(&self, name: &str) -> Option<u64> {
        self.col_index(name).and_then(|idx| self.get_u64(idx))
    }

    pub fn get_f64(&self, idx: usize) -> Option<f64> {
        value_as_f64(self.values.get(idx)?)
    }

    pub fn get_f64_or(&self, idx: usize, default: f64) -> f64 {
        self.get_f64(idx).unwrap_or(default)
    }

    pub fn col_f64(&self, name: &str) -> Option<f64> {
        self.col_index(name).and_then(|idx| self.get_f64(idx))
    }

    pub fn get_bool(&self, idx: usize) -> Option<bool> {
        value_as_bool(self.values.get(idx)?)
    }

    pub fn get_bool_or(&self, idx: usize, default: bool) -> bool {
        self.get_bool(idx).unwrap_or(default)
    }

    pub fn col_bool(&self, name: &str) -> Option<bool> {
        self.col_index(name).and_then(|idx| self.get_bool(idx))
    }

    pub fn get_string(&self, idx: usize) -> Option<String> {
        value_as_string(self.values.get(idx)?)
    }

    pub fn get_string_or_empty(&self, idx: usize) -> String {
        self.get_string(idx).unwrap_or_default()
    }

    pub fn col_string(&self, name: &str) -> Option<String> {
        self.col_index(name).and_then(|idx| self.get_string(idx))
    }

    pub fn get_bytes(&self, idx: usize) -> Option<Vec<u8>> {
        value_as_bytes(self.values.get(idx)?)
    }

    pub fn col_bytes(&self, name: &str) -> Option<Vec<u8>> {
        self.col_index(name).and_then(|idx| self.get_bytes(idx))
    }

    pub fn get_timestamp_secs(&self, idx: usize) -> Option<i64> {
        value_as_timestamp_secs(self.values.get(idx)?)
    }

    pub fn col_timestamp_secs(&self, name: &str) -> Option<i64> {
        self.col_index(name)
            .and_then(|idx| self.get_timestamp_secs(idx))
    }
}

/// Typed resultset returned by [`DinkyClient::query_sql`].
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SqlRows {
    pub columns: Arc<Vec<String>>,
    pub rows: Vec<SqlRow>,
}

impl SqlRows {
    pub fn from_raw(columns: Vec<String>, raw_rows: Vec<Vec<Value>>) -> Self {
        let cols = Arc::new(columns);
        let rows = raw_rows
            .into_iter()
            .map(|vals| SqlRow::new(Arc::clone(&cols), vals))
            .collect();
        Self {
            columns: cols,
            rows,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn into_first(self) -> Option<SqlRow> {
        self.rows.into_iter().next()
    }
}

impl IntoIterator for SqlRows {
    type Item = SqlRow;
    type IntoIter = std::vec::IntoIter<SqlRow>;

    fn into_iter(self) -> Self::IntoIter {
        self.rows.into_iter()
    }
}

fn value_as_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Null => None,
        Value::Int(i) => Some(*i),
        Value::Bool(b) => Some(i64::from(*b)),
        Value::Timestamp(ts) => Some(*ts),
        Value::Float(f) => Some(*f as i64),
        Value::Decimal(m, s) => {
            let (q, _) = decimal_floor_parts(*m, *s);
            i64::try_from(q).ok()
        }
        Value::Text(s) => s
            .trim()
            .parse::<i64>()
            .ok()
            .or_else(|| parse_timestamp_value_secs(s)),
        Value::Blob(b) => std::str::from_utf8(b).ok()?.trim().parse::<i64>().ok(),
        Value::Uuid(_) | Value::Ip(_) => None,
    }
}

fn value_as_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Null => None,
        Value::Float(f) => Some(*f),
        Value::Int(i) => Some(*i as f64),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        Value::Decimal(m, s) => Some(decimal_to_f64(*m, *s)),
        Value::Timestamp(ts) => Some(*ts as f64),
        Value::Text(s) => s.trim().parse::<f64>().ok(),
        Value::Blob(b) => std::str::from_utf8(b).ok()?.trim().parse::<f64>().ok(),
        Value::Uuid(_) | Value::Ip(_) => None,
    }
}

fn value_as_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Null => None,
        Value::Bool(b) => Some(*b),
        Value::Int(i) => Some(*i != 0),
        Value::Float(f) => Some(*f != 0.0),
        Value::Decimal(m, _) => Some(*m != 0),
        Value::Text(s) => match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" | "" => Some(false),
            other => other.parse::<i64>().ok().map(|n| n != 0),
        },
        _ => None,
    }
}

fn value_as_string(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::Text(s) => Some(s.clone()),
        Value::Int(i) => Some(i.to_string()),
        Value::Bool(b) => Some(if *b { "1".into() } else { "0".into() }),
        Value::Float(f) => Some(f.to_string()),
        Value::Decimal(m, s) => Some(format_decimal(*m, *s)),
        Value::Timestamp(ts) => Some(format_unix_utc(*ts, true)),
        Value::Blob(b) => Some(String::from_utf8_lossy(b).into_owned()),
        Value::Uuid(u) => Some(format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
        )),
        Value::Ip(ip) => Some(ip.to_string()),
    }
}

fn value_as_bytes(v: &Value) -> Option<Vec<u8>> {
    match v {
        Value::Null => None,
        Value::Blob(b) => Some(b.clone()),
        Value::Text(s) => Some(s.as_bytes().to_vec()),
        other => value_as_string(other).map(String::into_bytes),
    }
}

fn value_as_timestamp_secs(v: &Value) -> Option<i64> {
    match v {
        Value::Null => None,
        Value::Timestamp(ts) | Value::Int(ts) => Some(*ts),
        Value::Text(s) => parse_timestamp_value_secs(s).or_else(|| s.trim().parse::<i64>().ok()),
        _ => None,
    }
}

/// Zero-interpolation parameter conversion into [`dinkydb_core::Value`].
pub trait ToDinkyParam {
    fn to_dinky_param(&self) -> Value;
}

impl ToDinkyParam for Value {
    fn to_dinky_param(&self) -> Value {
        self.clone()
    }
}

impl ToDinkyParam for bool {
    fn to_dinky_param(&self) -> Value {
        Value::Bool(*self)
    }
}

macro_rules! impl_signed_param {
    ($($t:ty),+ $(,)?) => {
        $(
            impl ToDinkyParam for $t {
                fn to_dinky_param(&self) -> Value {
                    Value::Int(*self as i64)
                }
            }
        )+
    };
}
impl_signed_param!(i8, i16, i32, i64, isize);

macro_rules! impl_unsigned_param {
    ($($t:ty),+ $(,)?) => {
        $(
            impl ToDinkyParam for $t {
                fn to_dinky_param(&self) -> Value {
                    match i64::try_from(*self) {
                        Ok(v) => Value::Int(v),
                        Err(_) => Value::Decimal(*self as i128, 0),
                    }
                }
            }
        )+
    };
}
impl_unsigned_param!(u8, u16, u32, u64, usize);

impl ToDinkyParam for f32 {
    fn to_dinky_param(&self) -> Value {
        Value::Float(f64::from(*self))
    }
}

impl ToDinkyParam for f64 {
    fn to_dinky_param(&self) -> Value {
        Value::Float(*self)
    }
}

impl ToDinkyParam for str {
    fn to_dinky_param(&self) -> Value {
        Value::Text(self.to_string())
    }
}

impl ToDinkyParam for String {
    fn to_dinky_param(&self) -> Value {
        Value::Text(self.clone())
    }
}

impl ToDinkyParam for [u8] {
    fn to_dinky_param(&self) -> Value {
        Value::Blob(self.to_vec())
    }
}

impl ToDinkyParam for Vec<u8> {
    fn to_dinky_param(&self) -> Value {
        Value::Blob(self.clone())
    }
}

impl<T: ToDinkyParam> ToDinkyParam for Option<T> {
    fn to_dinky_param(&self) -> Value {
        match self {
            Some(v) => v.to_dinky_param(),
            None => Value::Null,
        }
    }
}

impl<T: ToDinkyParam + ?Sized> ToDinkyParam for &T {
    fn to_dinky_param(&self) -> Value {
        (*self).to_dinky_param()
    }
}

/// Ergonomic `DNKY` v2 RPC & SQL client over a local Unix-domain socket, plain TCP, or TLS 1.3.
pub struct DinkyClient {
    transport: ClientTransport,
    /// Cloned underlying socket fd used exclusively for `set_timeout` and `cancel_handle`.
    control_stream: ClientStream,
    peer_cert_sha256: Option<String>,
    active_db: Option<String>,
    broken: bool,
}

impl DinkyClient {
    /// Connects to a running `DinkyServer` or `DinkySqlServer` `DNKY` v2 Unix-domain socket.
    #[cfg(unix)]
    pub fn connect(socket_path: impl AsRef<Path>) -> Result<Self, ClientError> {
        let stream = UnixStream::connect(socket_path)?;
        Self::from_client_stream(ClientStream::Unix(stream))
    }

    /// Unix-domain sockets are unavailable on non-Unix targets; returns [`ClientError::InvalidSocketPath`].
    #[cfg(not(unix))]
    pub fn connect(socket_path: impl AsRef<Path>) -> Result<Self, ClientError> {
        Err(ClientError::InvalidSocketPath(format!(
            "Unix domain sockets are not supported on this platform: {}",
            socket_path.as_ref().display()
        )))
    }

    /// Connects to a running `DinkySqlServer` `DNKY` v2 TCP listener.
    pub fn connect_tcp(addr: SocketAddr) -> Result<Self, ClientError> {
        Self::connect_tcp_timeout(addr, DEFAULT_CONNECT_TIMEOUT)
    }

    /// Connects to a `DNKY` v2 TCP listener with an explicit connection timeout.
    pub fn connect_tcp_timeout(addr: SocketAddr, timeout: Duration) -> Result<Self, ClientError> {
        let stream = TcpStream::connect_timeout(&addr, timeout)?;
        let _ = stream.set_nodelay(true);
        Self::from_client_stream(ClientStream::Tcp(stream))
    }

    /// Connects to a TLS 1.3 `DNKY` v2 TCP listener with SHA-256 fingerprint pinning or TOFU callback.
    #[cfg(feature = "tls")]
    pub fn connect_tls(addr: SocketAddr, tls: TlsConfig) -> Result<Self, ClientError> {
        Self::connect_tls_timeout(addr, DEFAULT_CONNECT_TIMEOUT, tls)
    }

    /// Connects to a TLS 1.3 `DNKY` v2 TCP listener with an explicit timeout and TOFU/pinning config.
    #[cfg(feature = "tls")]
    pub fn connect_tls_timeout(
        addr: SocketAddr,
        timeout: Duration,
        tls: TlsConfig,
    ) -> Result<Self, ClientError> {
        // 1. Open TCP socket and retain a cloned handle for timeouts and cross-thread cancel().
        let mut tcp = TcpStream::connect_timeout(&addr, timeout)?;
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(Some(timeout));
        let _ = tcp.set_write_timeout(Some(timeout));
        let control = ClientStream::Tcp(tcp.try_clone()?);

        // 2. Build TLS 1.3-only rustls client config and complete the handshake eagerly so
        //    fingerprint verification and `peer_cert_sha256()` resolve immediately on connect.
        let (cfg, server_name, capture) = build_tls_client_config(&tls, addr)?;
        let mut conn = rustls::ClientConnection::new(cfg, server_name)
            .map_err(|e| ClientError::Tls(e.to_string()))?;

        while conn.is_handshaking() {
            if let Err(io_err) = conn.complete_io(&mut tcp) {
                if let Ok(rej) = capture.rejected.lock() {
                    if let Some((expected, actual)) = rej.clone() {
                        return Err(ClientError::TlsFingerprintRejected { expected, actual });
                    }
                }
                return Err(ClientError::Tls(io_err.to_string()));
            }
        }
        // Clear handshake-only timeouts so caller-configured timeouts (or blocking reads) apply.
        let _ = tcp.set_read_timeout(None);
        let _ = tcp.set_write_timeout(None);

        let peer_fp = capture.observed_fp.lock().ok().and_then(|g| g.clone());
        let owned = rustls::StreamOwned::new(conn, tcp);
        Ok(Self {
            transport: ClientTransport::Tls(Box::new(owned)),
            control_stream: control,
            peer_cert_sha256: peer_fp,
            active_db: None,
            broken: false,
        })
    }

    /// Connects to a TLS 1.3 `DNKY` v2 TCP listener and selects `db_name` immediately.
    #[cfg(feature = "tls")]
    pub fn connect_tls_db(
        addr: SocketAddr,
        db_name: &str,
        auth_token: Option<&str>,
        tls: TlsConfig,
    ) -> Result<Self, ClientError> {
        let mut client = Self::connect_tls(addr, tls)?;
        client.select_db(db_name, auth_token)?;
        Ok(client)
    }

    /// Connects to `socket_path` and selects `db_name` immediately.
    pub fn connect_db(
        socket_path: impl AsRef<Path>,
        db_name: &str,
        auth_token: Option<&str>,
    ) -> Result<Self, ClientError> {
        let mut client = Self::connect(socket_path)?;
        client.select_db(db_name, auth_token)?;
        Ok(client)
    }

    /// Connects to TCP `addr` and selects `db_name` immediately.
    pub fn connect_tcp_db(
        addr: SocketAddr,
        db_name: &str,
        auth_token: Option<&str>,
    ) -> Result<Self, ClientError> {
        let mut client = Self::connect_tcp(addr)?;
        client.select_db(db_name, auth_token)?;
        Ok(client)
    }

    fn from_client_stream(stream: ClientStream) -> Result<Self, ClientError> {
        let write_stream = stream.try_clone()?;
        let control_stream = stream.try_clone()?;
        Ok(Self {
            transport: ClientTransport::Plain {
                reader: BufReader::with_capacity(32 * 1024, stream),
                writer: BufWriter::with_capacity(32 * 1024, write_stream),
            },
            control_stream,
            peer_cert_sha256: None,
            active_db: None,
            broken: false,
        })
    }

    /// Returns the verified server leaf certificate SHA-256 hex digest on TLS connections.
    #[inline]
    pub fn peer_cert_sha256(&self) -> Option<&str> {
        self.peer_cert_sha256.as_deref()
    }

    /// Sets read and write socket timeouts for this client connection.
    pub fn set_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.control_stream.set_timeouts(timeout)
    }

    /// Creates a cross-thread cancellation handle capable of immediately unblocking an in-flight
    /// synchronous RPC call by shutting down the underlying socket.
    pub fn cancel_handle(&self) -> io::Result<DinkyCancelHandle> {
        Ok(DinkyCancelHandle {
            stream: self.control_stream.try_clone()?,
        })
    }

    /// Returns the currently selected database name on this connection, if any.
    #[inline]
    pub fn active_db(&self) -> Option<&str> {
        self.active_db.as_deref()
    }

    /// Verifies server liveness.
    pub fn ping(&mut self) -> Result<(), ClientError> {
        match self.call(&Request::Ping)? {
            Response::Pong => Ok(()),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Authenticates using structured `username` + `password` (Argon2id multi-user or bootstrap
    /// admin) and optionally selects `db_name` in one round-trip.
    pub fn authenticate(
        &mut self,
        username: &str,
        password: &str,
        db_name: Option<&str>,
    ) -> Result<AuthSessionInfo, ClientError> {
        match self.call(&Request::Authenticate {
            username: username.to_string(),
            password: password.to_string(),
            db_name: db_name.map(str::to_string),
        })? {
            Response::AuthOk(info) => {
                if let Some(db) = db_name {
                    if !db.trim().is_empty() {
                        self.active_db = Some(db.to_string());
                    }
                }
                Ok(info)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Authenticates (if configured; supports legacy raw password or `user:password`) and selects
    /// `db_name` for subsequent SQL statements.
    pub fn select_db(
        &mut self,
        db_name: &str,
        auth_token: Option<&str>,
    ) -> Result<(), ClientError> {
        match self.call(&Request::SelectDb {
            db_name: db_name.to_string(),
            auth_token: auth_token.map(str::to_string),
        })? {
            Response::Ok => {
                if !db_name.trim().is_empty() {
                    self.active_db = Some(db_name.to_string());
                }
                Ok(())
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Lists all multi-user accounts (admin role required).
    pub fn list_users(&mut self) -> Result<Vec<UserInfo>, ClientError> {
        match self.call(&Request::ListUsers)? {
            Response::Users(users) => Ok(users),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Creates a new multi-user account with Argon2id password hashing (admin role required).
    pub fn create_user(
        &mut self,
        username: &str,
        password: &str,
        role: UserRole,
        databases: &[String],
    ) -> Result<(), ClientError> {
        match self.call(&Request::CreateUser {
            username: username.to_string(),
            password: password.to_string(),
            role,
            databases: databases.to_vec(),
        })? {
            Response::Ok => Ok(()),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Drops an existing user account (admin role required).
    pub fn drop_user(&mut self, username: &str, if_exists: bool) -> Result<(), ClientError> {
        match self.call(&Request::DropUser {
            username: username.to_string(),
            if_exists,
        })? {
            Response::Ok => Ok(()),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Updates a user's password (`username == None` rotates the caller's own password; changing
    /// another user's password requires admin role).
    pub fn set_password(
        &mut self,
        username: Option<&str>,
        new_password: &str,
    ) -> Result<(), ClientError> {
        match self.call(&Request::SetPassword {
            username: username.map(str::to_string),
            new_password: new_password.to_string(),
        })? {
            Response::Ok => Ok(()),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Updates a user's role (optional) and granted database list (admin role required).
    pub fn update_user_grants(
        &mut self,
        username: &str,
        role: Option<UserRole>,
        databases: &[String],
    ) -> Result<(), ClientError> {
        match self.call(&Request::UpdateUserGrants {
            username: username.to_string(),
            role,
            databases: databases.to_vec(),
        })? {
            Response::Ok => Ok(()),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Executes a parameterized SQL statement and returns the raw [`SqlResponse`] (`Rows` or `Affected`).
    pub fn execute_sql_raw(
        &mut self,
        sql: &str,
        params: &[Value],
    ) -> Result<SqlResponse, ClientError> {
        match self.call(&Request::QuerySql {
            sql: sql.to_string(),
            params: params.to_vec(),
        })? {
            Response::SqlResult(res) => Ok(res),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Executes a parameterized SQL query and returns typed rows (`SELECT`, `SHOW`, `EXPLAIN`, `RETURNING`).
    pub fn query_sql(&mut self, sql: &str, params: &[Value]) -> Result<SqlRows, ClientError> {
        match self.call(&Request::QuerySql {
            sql: sql.to_string(),
            params: params.to_vec(),
        })? {
            Response::SqlResult(SqlResponse::Rows { columns, rows }) => {
                Ok(SqlRows::from_raw(columns, rows))
            }
            Response::SqlResult(SqlResponse::Affected { .. }) => Ok(SqlRows::default()),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Executes a parameterized SQL query and returns the first row, if any.
    pub fn query_first(
        &mut self,
        sql: &str,
        params: &[Value],
    ) -> Result<Option<SqlRow>, ClientError> {
        Ok(self.query_sql(sql, params)?.into_first())
    }

    /// Executes a parameterized SQL mutation or DDL statement (`INSERT`, `UPDATE`, `DELETE`, `CREATE`, `BEGIN`, `COMMIT`).
    pub fn exec_sql(&mut self, sql: &str, params: &[Value]) -> Result<SqlExecOutcome, ClientError> {
        match self.call(&Request::QuerySql {
            sql: sql.to_string(),
            params: params.to_vec(),
        })? {
            Response::SqlResult(SqlResponse::Affected {
                affected_rows,
                last_auto_id,
            }) => Ok(SqlExecOutcome {
                affected_rows,
                last_auto_id,
            }),
            Response::SqlResult(SqlResponse::Rows { rows, .. }) => Ok(SqlExecOutcome {
                affected_rows: rows.len() as u64,
                last_auto_id: 0,
            }),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Prepares a reusable parameterized SQL statement on this session, returning `(stmt_id, num_params)`.
    pub fn prepare_sql(&mut self, sql: &str) -> Result<(u32, u16), ClientError> {
        match self.call(&Request::PrepareSql {
            sql: sql.to_string(),
        })? {
            Response::Prepared {
                stmt_id,
                num_params,
            } => Ok((stmt_id, num_params)),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Executes a previously prepared statement handle with typed `params`.
    pub fn exec_prepared(
        &mut self,
        stmt_id: u32,
        params: &[Value],
    ) -> Result<SqlResponse, ClientError> {
        match self.call(&Request::ExecPrepared {
            stmt_id,
            params: params.to_vec(),
        })? {
            Response::SqlResult(res) => Ok(res),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Releases a server-side prepared statement handle.
    pub fn close_stmt(&mut self, stmt_id: u32) -> Result<(), ClientError> {
        match self.call(&Request::CloseStmt { stmt_id })? {
            Response::Ok => Ok(()),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Lists all `.dinky` databases managed by `DinkySqlServer` (filtered by caller's grants).
    pub fn list_databases(&mut self) -> Result<Vec<DatabaseInfo>, ClientError> {
        match self.call(&Request::ListDatabases)? {
            Response::Databases(dbs) => Ok(dbs),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Queries server-wide buffer pool, swizzled cache, TLS/auth posture, connection, and checkpoint telemetry.
    pub fn server_status(&mut self) -> Result<FleetServerStatus, ClientError> {
        match self.call(&Request::ServerStatus)? {
            Response::ServerStatus(st) => Ok(st),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Creates a new `.dinky` database on `DinkySqlServer` (admin role required).
    pub fn create_db(&mut self, name: &str, if_not_exists: bool) -> Result<(), ClientError> {
        match self.call(&Request::CreateDb {
            name: name.to_string(),
            if_not_exists,
        })? {
            Response::Ok => Ok(()),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Drops an unused `.dinky` database on `DinkySqlServer` (admin role required).
    pub fn drop_db(&mut self, name: &str, if_exists: bool) -> Result<(), ClientError> {
        match self.call(&Request::DropDb {
            name: name.to_string(),
            if_exists,
        })? {
            Response::Ok => Ok(()),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Clones `src` into a fresh compacted database `dst` (admin role required).
    pub fn clone_db(&mut self, src: &str, dst: &str) -> Result<(u64, u64), ClientError> {
        match self.call(&Request::CloneDb {
            src: src.to_string(),
            dst: dst.to_string(),
        })? {
            Response::Cloned { tables, entries } => Ok((tables, entries)),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Lists active client sessions on `DinkySqlServer` (admin role required).
    pub fn list_sessions(&mut self) -> Result<Vec<SessionInfo>, ClientError> {
        match self.call(&Request::ListSessions)? {
            Response::Sessions(list) => Ok(list),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Requests termination of an active client session by `conn_id` (admin role required).
    pub fn kill_session(&mut self, conn_id: u32) -> Result<bool, ClientError> {
        match self.call(&Request::KillSession { conn_id })? {
            Response::Killed(killed) => Ok(killed),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Ensures a named KV table exists on a single-DB `DinkyServer`.
    pub fn create_table(&mut self, name: &str) -> Result<(), ClientError> {
        match self.call(&Request::CreateTable {
            name: name.to_string(),
        })? {
            Response::Ok => Ok(()),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Lists all tables registered on the active database.
    pub fn list_tables(&mut self) -> Result<Vec<String>, ClientError> {
        match self.call(&Request::ListTables)? {
            Response::Tables(names) => Ok(names),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Inserts or overwrites `(table, key) -> value`.
    pub fn put(&mut self, table: &str, key: &[u8], value: &[u8]) -> Result<(), ClientError> {
        match self.call(&Request::Put {
            table: table.to_string(),
            key: key.to_vec(),
            value: value.to_vec(),
        })? {
            Response::Ok => Ok(()),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Fetches the current value for `(table, key)`, returning `None` if absent.
    pub fn get(&mut self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, ClientError> {
        match self.call(&Request::Get {
            table: table.to_string(),
            key: key.to_vec(),
        })? {
            Response::Value(v) => Ok(v),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Deletes `(table, key)`.
    pub fn delete(&mut self, table: &str, key: &[u8]) -> Result<(), ClientError> {
        match self.call(&Request::Delete {
            table: table.to_string(),
            key: key.to_vec(),
        })? {
            Response::Ok => Ok(()),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Scans all key-value pairs in inclusive range `[lo, hi]`.
    pub fn scan_range(
        &mut self,
        table: &str,
        lo: &[u8],
        hi: &[u8],
    ) -> Result<Vec<KvPair>, ClientError> {
        match self.call(&Request::ScanRange {
            table: table.to_string(),
            lo: lo.to_vec(),
            hi: hi.to_vec(),
        })? {
            Response::Rows(rows) => Ok(rows),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Triggers a `.dinky` checkpoint and WAL truncation.
    pub fn checkpoint(&mut self) -> Result<usize, ClientError> {
        match self.call(&Request::Checkpoint)? {
            Response::Checkpointed(pages) => Ok(pages),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Queries single-database epoch, table count, WAL, and buffer-pool counters.
    pub fn stats(&mut self) -> Result<ServerStats, ClientError> {
        match self.call(&Request::Stats)? {
            Response::Stats(stats) => Ok(stats),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    fn call(&mut self, req: &Request) -> Result<Response, ClientError> {
        let (op, payload) = req.encode()?;
        if let Err(e) = self.transport.write_rpc(op, &payload) {
            self.broken = true;
            return Err(e);
        }
        let (resp_op, _flags, resp_payload) = match self.transport.read_rpc() {
            Ok(f) => f,
            Err(e) => {
                self.broken = true;
                return Err(e);
            }
        };
        match Response::decode(resp_op, &resp_payload) {
            Ok(Response::Err(msg)) => Err(ClientError::Remote(msg)),
            Ok(other) => Ok(other),
            Err(e) => {
                self.broken = true;
                Err(e)
            }
        }
    }
}

/// Configuration for [`DinkyPool`].
#[derive(Debug, Clone)]
pub struct DinkyPoolConfig {
    /// Preferred `AF_UNIX` `DNKY` v2 socket path (e.g., `/run/dinkydb/dinkydb-rpc.sock`).
    pub rpc_socket: Option<PathBuf>,
    /// Optional TCP fallback address (e.g., `127.0.0.1:3466`).
    pub rpc_tcp: Option<SocketAddr>,
    /// Default `.dinky` database selected on each new connection.
    pub database: Option<String>,
    /// Optional authentication username (when set, uses [`DinkyClient::authenticate`]).
    pub username: Option<String>,
    /// Optional authentication password sent during `SelectDb` or `Authenticate`.
    pub password: Option<String>,
    /// Optional TLS 1.3 configuration used when connecting over `rpc_tcp`.
    #[cfg(feature = "tls")]
    pub tls: Option<TlsConfig>,
    /// Maximum idle connections retained in the pool (default `16`).
    pub max_idle: usize,
    /// Per-operation socket read/write timeout (default `30s`).
    pub io_timeout: Option<Duration>,
}

impl Default for DinkyPoolConfig {
    fn default() -> Self {
        Self {
            rpc_socket: Some(PathBuf::from(DEFAULT_DINKY_RPC_SOCKET)),
            rpc_tcp: Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                DEFAULT_DINKY_RPC_PORT,
            )),
            database: None,
            username: None,
            password: None,
            #[cfg(feature = "tls")]
            tls: None,
            max_idle: DEFAULT_POOL_MAX_IDLE,
            io_timeout: Some(Duration::from_secs(30)),
        }
    }
}

const POOL_PING_IDLE_SECS: u64 = 15;

struct PoolInner {
    cfg: DinkyPoolConfig,
    idle: Mutex<Vec<(DinkyClient, std::time::Instant)>>,
}

/// Thread-safe, bounded `DNKY` v2 connection pool with automatic Unix-socket -> TCP/TLS
/// fallback and stale-socket reconnect.
#[derive(Clone)]
pub struct DinkyPool {
    inner: Arc<PoolInner>,
}

impl DinkyPool {
    pub fn new(cfg: DinkyPoolConfig) -> Self {
        Self {
            inner: Arc::new(PoolInner {
                cfg,
                idle: Mutex::new(Vec::new()),
            }),
        }
    }

    /// Connects to local `dinkydb.service` (`/run/dinkydb/dinkydb-rpc.sock`, falling back to
    /// `127.0.0.1:3466`) and selects `database`.
    pub fn local_db(database: impl Into<String>) -> Self {
        Self::new(DinkyPoolConfig {
            database: Some(database.into()),
            ..DinkyPoolConfig::default()
        })
    }

    /// Builds a pool pinned to a specific Unix-domain RPC socket.
    pub fn with_socket(
        socket_path: impl Into<PathBuf>,
        database: Option<String>,
        password: Option<String>,
    ) -> Self {
        Self::new(DinkyPoolConfig {
            rpc_socket: Some(socket_path.into()),
            rpc_tcp: None,
            database,
            password,
            ..DinkyPoolConfig::default()
        })
    }

    /// Builds a pool pinned to a specific TCP RPC address.
    pub fn with_tcp(addr: SocketAddr, database: Option<String>, password: Option<String>) -> Self {
        Self::new(DinkyPoolConfig {
            rpc_socket: None,
            rpc_tcp: Some(addr),
            database,
            password,
            ..DinkyPoolConfig::default()
        })
    }

    /// Checks out a live connection from the idle pool or opens a fresh one.
    pub fn get_conn(&self) -> Result<PooledDinkyClient, ClientError> {
        let candidate = {
            let mut guard = self.inner.idle.lock().unwrap_or_else(|e| e.into_inner());
            guard.pop()
        };
        if let Some((mut client, returned_at)) = candidate {
            let healthy = !client.broken
                && (returned_at.elapsed() < Duration::from_secs(POOL_PING_IDLE_SECS)
                    || client.ping().is_ok());
            if healthy {
                return Ok(PooledDinkyClient {
                    pool: Arc::clone(&self.inner),
                    client: Some(client),
                });
            }
        }
        let client = self.open_fresh()?;
        Ok(PooledDinkyClient {
            pool: Arc::clone(&self.inner),
            client: Some(client),
        })
    }

    fn open_fresh(&self) -> Result<DinkyClient, ClientError> {
        let cfg = &self.inner.cfg;
        let mut last_err: Option<ClientError> = None;
        let mut client_opt: Option<DinkyClient> = None;

        if let Some(ref sock) = cfg.rpc_socket {
            match DinkyClient::connect(sock) {
                Ok(c) => client_opt = Some(c),
                Err(e) => last_err = Some(e),
            }
        }
        if client_opt.is_none() {
            if let Some(addr) = cfg.rpc_tcp {
                #[cfg(feature = "tls")]
                let res = if let Some(ref tls) = cfg.tls {
                    DinkyClient::connect_tls(addr, tls.clone())
                } else {
                    DinkyClient::connect_tcp(addr)
                };
                #[cfg(not(feature = "tls"))]
                let res = DinkyClient::connect_tcp(addr);

                match res {
                    Ok(c) => client_opt = Some(c),
                    Err(e) => {
                        if last_err.is_none() {
                            last_err = Some(e);
                        }
                    }
                }
            }
        }

        let mut client = client_opt.ok_or_else(|| {
            last_err.unwrap_or_else(|| {
                ClientError::InvalidSocketPath("no DinkyPool RPC endpoint configured".into())
            })
        })?;
        let _ = client.set_timeout(cfg.io_timeout);
        if let Some(ref user) = cfg.username {
            client.authenticate(
                user,
                cfg.password.as_deref().unwrap_or(""),
                cfg.database.as_deref(),
            )?;
        } else if let Some(ref db) = cfg.database {
            client.select_db(db, cfg.password.as_deref())?;
        } else if let Some(ref pw) = cfg.password {
            client.select_db("", Some(pw))?;
        }
        Ok(client)
    }

    pub fn ping(&self) -> Result<(), ClientError> {
        let mut conn = self.get_conn()?;
        conn.ping()
    }

    pub fn query_sql(&self, sql: &str, params: &[Value]) -> Result<SqlRows, ClientError> {
        let mut conn = self.get_conn()?;
        conn.query_sql(sql, params)
    }

    pub fn query_first(&self, sql: &str, params: &[Value]) -> Result<Option<SqlRow>, ClientError> {
        let mut conn = self.get_conn()?;
        conn.query_first(sql, params)
    }

    pub fn exec_sql(&self, sql: &str, params: &[Value]) -> Result<SqlExecOutcome, ClientError> {
        let mut conn = self.get_conn()?;
        conn.exec_sql(sql, params)
    }

    pub fn list_databases(&self) -> Result<Vec<DatabaseInfo>, ClientError> {
        let mut conn = self.get_conn()?;
        conn.list_databases()
    }

    pub fn server_status(&self) -> Result<FleetServerStatus, ClientError> {
        let mut conn = self.get_conn()?;
        conn.server_status()
    }
}

/// RAII checkout guard returning healthy [`DinkyClient`] handles back to [`DinkyPool`].
pub struct PooledDinkyClient {
    pool: Arc<PoolInner>,
    client: Option<DinkyClient>,
}

impl PooledDinkyClient {
    /// Marks this connection not to be returned to the idle pool on drop.
    pub fn discard(&mut self) {
        if let Some(ref mut c) = self.client {
            c.broken = true;
        }
    }
}

impl Deref for PooledDinkyClient {
    type Target = DinkyClient;

    fn deref(&self) -> &Self::Target {
        self.client.as_ref().expect("active pooled client")
    }
}

impl DerefMut for PooledDinkyClient {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.client.as_mut().expect("active pooled client")
    }
}

impl Drop for PooledDinkyClient {
    fn drop(&mut self) {
        if let Some(mut client) = self.client.take() {
            if client.broken {
                return;
            }
            if let Some(ref expected_db) = self.pool.cfg.database {
                if client
                    .active_db()
                    .is_none_or(|cur| !cur.eq_ignore_ascii_case(expected_db))
                    && client
                        .select_db(expected_db, self.pool.cfg.password.as_deref())
                        .is_err()
                {
                    return;
                }
            }
            let mut guard = self.pool.idle.lock().unwrap_or_else(|e| e.into_inner());
            if guard.len() < self.pool.cfg.max_idle {
                guard.push((client, std::time::Instant::now()));
            }
        }
    }
}
