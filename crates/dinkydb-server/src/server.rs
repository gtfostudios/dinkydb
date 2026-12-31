//! Multi-process Unix-domain socket RPC server backed by a shared `Arc<Database>`.
//!
//! Security boundary: sockets are locked to `0o600` (owner read/write only) and framed
//! protocol errors (bad magic, oversized frame, checksum mismatch, unknown opcode) drop
//! the offending connection immediately.

use std::fs;
use std::io::{self, BufReader, BufWriter};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use dinkydb::Database;

use crate::protocol::{write_frame, Request, Response, ServerStats, FRAME_FLAGS_NONE};
use crate::{ClientError, ServerError};

const CLIENT_IO_TIMEOUT: Duration = Duration::from_millis(100);
const TX_MAX_RETRIES: usize = 8;

/// Local Unix-domain socket RPC server with per-connection worker threads and graceful shutdown.
pub struct DinkyServer {
    socket_path: PathBuf,
    shutdown_flag: Arc<AtomicBool>,
    accept_handle: Option<JoinHandle<()>>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
    stopped: bool,
}

impl DinkyServer {
    /// Binds a `0o600` Unix-domain socket at `socket_path` serving `db` to concurrent clients.
    ///
    /// If a stale socket file already exists at `socket_path`, it is removed before binding;
    /// non-socket files are rejected to avoid clobbering arbitrary paths.
    pub fn bind(socket_path: impl AsRef<Path>, db: Arc<Database>) -> Result<Self, ServerError> {
        let path = socket_path.as_ref().to_path_buf();

        // 1. Safely clear only a stale Unix socket file before binding.
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if !meta.file_type().is_socket() {
                return Err(ServerError::InvalidSocketPath(path.display().to_string()));
            }
            fs::remove_file(&path)?;
        }

        // 2. Bind listener and restrict socket permissions strictly to owner (0o600).
        //    Keep blocking accept() for 0ms wakeup latency and 0 idle CPU wakeups;
        //    `stop_and_cleanup()` wakes accept() via a self-connect after setting `shutdown_flag`.
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;

        // 3. Spawn accept loop serving each client on its own worker thread.
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let workers: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));

        let loop_shutdown = shutdown_flag.clone();
        let loop_workers = workers.clone();
        let accept_handle = thread::spawn(move || {
            accept_loop(listener, db, loop_shutdown, loop_workers);
        });

        Ok(Self {
            socket_path: path,
            shutdown_flag,
            accept_handle: Some(accept_handle),
            workers,
            stopped: false,
        })
    }

    /// Returns the filesystem path of the bound Unix socket.
    #[inline]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Signals shutdown, joins the accept loop and all client worker threads, and removes the socket.
    pub fn shutdown(mut self) {
        self.stop_and_cleanup();
    }

    fn stop_and_cleanup(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        self.shutdown_flag.store(true, Ordering::Release);
        // Wake blocking `listener.accept()` immediately without polling loops.
        let _ = UnixStream::connect(&self.socket_path);

        if let Some(handle) = self.accept_handle.take() {
            let _ = handle.join();
        }
        let handles: Vec<JoinHandle<()>> = {
            let mut guard = self.workers.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for handle in handles {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

impl Drop for DinkyServer {
    fn drop(&mut self) {
        self.stop_and_cleanup();
    }
}

const MAX_STANDALONE_RPC_CONNECTIONS: usize = 128;
const STANDALONE_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

fn accept_loop(
    listener: UnixListener,
    db: Arc<Database>,
    shutdown: Arc<AtomicBool>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
) {
    let active_conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _addr)) => {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                // Enforce bounded worker threads so idle clients cannot exhaust OS threads/stacks.
                if active_conns.fetch_add(1, Ordering::AcqRel) >= MAX_STANDALONE_RPC_CONNECTIONS {
                    active_conns.fetch_sub(1, Ordering::AcqRel);
                    drop(stream);
                    continue;
                }
                // Reap already-finished worker handles so long-running servers do not leak metadata.
                let mut guard = workers.lock().unwrap_or_else(|e| e.into_inner());
                guard.retain(|h| !h.is_finished());

                let client_db = db.clone();
                let client_shutdown = shutdown.clone();
                let client_active = active_conns.clone();
                match thread::Builder::new()
                    .name("dinky-rpc".into())
                    .stack_size(512 * 1024)
                    .spawn(move || {
                        struct ActiveGuard(Arc<std::sync::atomic::AtomicUsize>);
                        impl Drop for ActiveGuard {
                            fn drop(&mut self) {
                                self.0.fetch_sub(1, Ordering::AcqRel);
                            }
                        }
                        let _g = ActiveGuard(client_active);
                        handle_connection(stream, client_db, client_shutdown);
                    }) {
                    Ok(handle) => guard.push(handle),
                    Err(_) => {
                        active_conns.fetch_sub(1, Ordering::AcqRel);
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn handle_connection(stream: UnixStream, db: Arc<Database>, shutdown: Arc<AtomicBool>) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(CLIENT_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));

    let Ok(write_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::with_capacity(32 * 1024, stream);
    let mut writer = BufWriter::with_capacity(32 * 1024, write_stream);
    let mut rx_buf = Vec::with_capacity(4096);
    let mut last_activity = std::time::Instant::now();

    while !shutdown.load(Ordering::Acquire) {
        // 1. Read and verify one framed RPC request into reusable scratch buffer.
        let (op, _flags) = match crate::protocol::read_frame_into(&mut reader, &mut rx_buf) {
            Ok(frame) => {
                last_activity = std::time::Instant::now();
                frame
            }
            Err(ClientError::Io(ref err))
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                if last_activity.elapsed() >= STANDALONE_IDLE_TIMEOUT {
                    break;
                }
                continue;
            }
            Err(ClientError::Io(ref err)) if err.kind() == io::ErrorKind::Interrupted => {
                continue;
            }
            Err(ClientError::Io(ref err)) if err.kind() == io::ErrorKind::UnexpectedEof => {
                break;
            }
            Err(err @ ClientError::BadMagic)
            | Err(err @ ClientError::FrameTooLarge { .. })
            | Err(err @ ClientError::InvalidOpcode(_))
            | Err(err @ ClientError::ChecksumMismatch) => {
                // Report rejection once and close the socket immediately on framing/integrity failure.
                let _ = send_response(&mut writer, &Response::Err(err.to_string()));
                break;
            }
            Err(_) => break,
        };
        let payload = rx_buf.as_slice();

        // 2. Decode request payload and execute against the shared database handle.
        let response = match Request::decode(op, payload) {
            Ok(req) => dispatch_request(&db, req),
            Err(err) => Response::Err(err.to_string()),
        };

        // 3. Write framed BLAKE3-tagged response.
        if send_response(&mut writer, &response).is_err() {
            break;
        }
    }
}

fn send_response<W: io::Write>(writer: &mut W, response: &Response) -> Result<(), ServerError> {
    let (op, payload) = response.encode()?;
    write_frame(writer, op, FRAME_FLAGS_NONE, &payload)?;
    Ok(())
}

fn dispatch_request(db: &Database, req: Request) -> Response {
    let res: Result<Response, ServerError> = match req {
        Request::Ping => Ok(Response::Pong),
        Request::CreateTable { name } => db
            .create_table(&name)
            .map(|()| Response::Ok)
            .map_err(ServerError::Tx),
        Request::ListTables => Ok(Response::Tables(db.table_names())),
        Request::Get { table, key } => db
            .run_tx(TX_MAX_RETRIES, |tx| tx.get(&table, &key))
            .map(Response::Value)
            .map_err(ServerError::Tx),
        Request::Put { table, key, value } => db
            .run_tx(TX_MAX_RETRIES, |tx| tx.put(&table, &key, &value))
            .map(|()| Response::Ok)
            .map_err(ServerError::Tx),
        Request::Delete { table, key } => db
            .run_tx(TX_MAX_RETRIES, |tx| tx.delete(&table, &key))
            .map(|()| Response::Ok)
            .map_err(ServerError::Tx),
        Request::ScanRange { table, lo, hi } => db
            .run_tx(TX_MAX_RETRIES, |tx| tx.scan_range(&table, &lo, &hi))
            .map(Response::Rows)
            .map_err(ServerError::Tx),
        Request::Checkpoint => db
            .checkpoint()
            .map(Response::Checkpointed)
            .map_err(ServerError::Core),
        Request::Stats => {
            let sb = db.superblock();
            let tables = db.table_names();
            let wal = db.wal_stats();
            let pool = db.buffer_pool_stats();
            Ok(Response::Stats(ServerStats {
                epoch: sb.epoch,
                table_count: tables.len() as u64,
                wal_frames_written: wal.frames_written,
                wal_sync_calls: wal.sync_calls,
                wal_group_batches: wal.group_batches,
                wal_bytes_written: wal.bytes_written,
                pool_hits: pool.hits,
                pool_misses: pool.misses,
                pool_evictions: pool.evictions,
                pool_flushes: pool.flushes,
                pool_cached_pages: pool.cached_pages as u64,
                pool_capacity_pages: pool.capacity_pages as u64,
            }))
        }
        Request::SelectDb { .. }
        | Request::QuerySql { .. }
        | Request::PrepareSql { .. }
        | Request::ExecPrepared { .. }
        | Request::CloseStmt { .. }
        | Request::ListDatabases
        | Request::ServerStatus
        | Request::QueryScalar { .. }
        | Request::ExecMorsel { .. }
        | Request::ResetSession
        | Request::CreateDb { .. }
        | Request::DropDb { .. }
        | Request::CloneDb { .. }
        | Request::ListSessions
        | Request::KillSession { .. }
        | Request::Authenticate { .. }
        | Request::ListUsers
        | Request::CreateUser { .. }
        | Request::DropUser { .. }
        | Request::SetPassword { .. }
        | Request::UpdateUserGrants { .. } => Err(ServerError::Remote(
            "multi-database SQL opcodes require DinkySqlServer RPC listener".into(),
        )),
    };

    match res {
        Ok(resp) => resp,
        Err(err) => Response::Err(err.to_string()),
    }
}
