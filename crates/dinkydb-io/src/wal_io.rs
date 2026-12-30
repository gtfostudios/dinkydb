//! Append-only byte-stream abstraction (`WalIo`) for the Write-Ahead Log,
//! allowing identical WAL encoding, group-commit, and crash-recovery logic to run
//! over both real POSIX files (`PosixWalIo`) and deterministic crash simulators (`SimWalIo`).

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Mutex;

use crate::IoError;

/// Deterministic abstraction over an append-only WAL byte stream.
pub trait WalIo: Send + Sync {
    /// Appends `bytes` to the end of the volatile WAL buffer/file, returning the new byte offset.
    fn append(&self, bytes: &[u8]) -> Result<u64, IoError>;
    /// Persists all appended bytes durably (`fdatasync`).
    fn sync_data(&self) -> Result<(), IoError>;
    /// Reads the entire WAL byte stream from offset 0 (used on startup crash recovery).
    fn read_all(&self) -> Result<Vec<u8>, IoError>;
    /// Truncates the WAL to `new_len` bytes (e.g. `0` after checkpoint or `valid_end_offset` after recovery) and syncs.
    fn truncate_to(&self, new_len: u64) -> Result<(), IoError>;
    /// Truncates the WAL back to `0` bytes after a durable checkpoint and syncs.
    fn truncate_zero(&self) -> Result<(), IoError> {
        self.truncate_to(0)
    }
    /// Current logical length in bytes.
    fn len_bytes(&self) -> Result<u64, IoError>;
}

struct WalHandle {
    file: Option<File>,
    len: u64,
}

/// POSIX file-backed WAL using `O_APPEND` + tracked length (`1` syscall per append) + `fdatasync`
/// (or strictly read-only snapshot mode).
pub struct PosixWalIo {
    handle: Mutex<WalHandle>,
    read_only: bool,
}

impl PosixWalIo {
    pub fn open(path: &Path) -> Result<Self, IoError> {
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(path)?;
        let len = file.metadata()?.len();
        Ok(Self {
            handle: Mutex::new(WalHandle {
                file: Some(file),
                len,
            }),
            read_only: false,
        })
    }

    /// Opens an existing sibling `.wal` strictly read-only without creating or modifying it.
    /// If no `.wal` file exists, yields an empty read-only stream cleanly.
    pub fn open_read_only(path: &Path) -> Result<Self, IoError> {
        let (file, len) = match OpenOptions::new().read(true).open(path) {
            Ok(f) => {
                let len = f.metadata()?.len();
                (Some(f), len)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, 0),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            handle: Mutex::new(WalHandle { file, len }),
            read_only: true,
        })
    }
}

impl WalIo for PosixWalIo {
    fn append(&self, bytes: &[u8]) -> Result<u64, IoError> {
        if self.read_only {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "cannot append to read-only WAL",
            )
            .into());
        }
        let mut guard = self.handle.lock().unwrap();
        let f = guard.file.as_mut().expect("writable WAL handle");
        f.write_all(bytes)?;
        guard.len = guard.len.saturating_add(bytes.len() as u64);
        Ok(guard.len)
    }

    fn sync_data(&self) -> Result<(), IoError> {
        if self.read_only {
            return Ok(());
        }
        let guard = self.handle.lock().unwrap();
        if let Some(f) = guard.file.as_ref() {
            f.sync_data()?;
        }
        Ok(())
    }

    fn read_all(&self) -> Result<Vec<u8>, IoError> {
        let mut guard = self.handle.lock().unwrap();
        let cap = guard.len as usize;
        let Some(f) = guard.file.as_mut() else {
            return Ok(Vec::new());
        };
        f.seek(SeekFrom::Start(0))?;
        let mut buf = Vec::with_capacity(cap);
        f.read_to_end(&mut buf)?;
        Ok(buf)
    }

    fn truncate_to(&self, new_len: u64) -> Result<(), IoError> {
        if self.read_only {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "cannot truncate read-only WAL",
            )
            .into());
        }
        let mut guard = self.handle.lock().unwrap();
        let f = guard.file.as_mut().expect("writable WAL handle");
        f.set_len(new_len)?;
        f.sync_data()?;
        guard.len = new_len;
        Ok(())
    }

    fn len_bytes(&self) -> Result<u64, IoError> {
        let guard = self.handle.lock().unwrap();
        Ok(guard.len)
    }
}
