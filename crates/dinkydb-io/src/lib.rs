//! Low-level storage I/O trait, BLAKE3 page integrity framing, and ARM64-safe 64-byte-aligned
//! Optimistic Lock Coupling (`OLC`) version headers for `dinkydb`.
//!
//! Explicitly avoids `mmap` (eliminating `SIGBUS`, uncontrolled OS writeback, and eviction cliffs).
//! All page reads verify a domain-separated 128-bit BLAKE3 tag bound to `(page_id, epoch, payload)`
//! via `gtfo-sec`, catching silent bitrot and misdirected writes on every read.

#![deny(unsafe_code)]

pub mod buffer_pool;
#[cfg(all(target_os = "linux", feature = "io-uring"))]
#[allow(unsafe_code)]
pub mod uring;
pub mod wal_io;

pub use buffer_pool::{BufferPool, BufferPoolStats, FrameBudget, PageData, SwizzledNodeCache};
#[cfg(all(target_os = "linux", feature = "io-uring"))]
pub use uring::{AlignedBuf, IoUringFileIo, DEFAULT_RING_ENTRIES, SECTOR_ALIGN};
pub use wal_io::{PosixWalIo, WalIo};

use std::fs::{File, OpenOptions};
use std::io;
#[cfg(unix)]
use std::os::unix::fs::FileExt;
#[cfg(windows)]
use std::os::windows::fs::FileExt;
use std::path::Path;
use std::sync::atomic::{fence, AtomicU64, Ordering};
use std::sync::Arc;

use dinkydb_sec::blake3_page_checksum;
use thiserror::Error;

/// Default flash-aligned page size (16 KiB).
pub const DEFAULT_PAGE_SIZE: usize = 16_384;
/// On-disk page header metadata reserved at the start of every framed page.
/// Layout: `[blake3_tag: 16B][page_id: u64][epoch: u64][kind: u8][flags: u8][reserved: u16][payload_len: u32]` = 40 bytes.
/// Hashing `&buf[16..]` authenticates every metadata field and payload byte with zero self-overlap.
pub const PAGE_HEADER_LEN: usize = 40;

#[derive(Debug, Error)]
pub enum IoError {
    #[error("I/O error: {0}")]
    Os(#[from] io::Error),
    #[error("buffer size {got} does not match configured page size {expected}")]
    PageSizeMismatch { expected: usize, got: usize },
    #[error("checksum mismatch on page {page_id} (bitrot, torn write, or misdirected write)")]
    ChecksumMismatch { page_id: u64 },
    #[error("page {page_id} header carries mismatched page_id {found} (misdirected write)")]
    MisdirectedWrite { page_id: u64, found: u64 },
    #[error("out-of-bounds read for page {page_id}")]
    OutOfBounds { page_id: u64 },
}

/// Deterministic abstraction over block/page I/O (implemented by `PosixFileIo`, Linux
/// `IoUringFileIo`, and `dinkydb-sim`'s fault-injecting virtual disk).
pub trait StorageIo: Send + Sync {
    fn page_size(&self) -> usize;
    fn read_page_raw(&self, page_id: u64, buf: &mut [u8]) -> Result<(), IoError>;
    fn write_page_raw(&self, page_id: u64, buf: &[u8]) -> Result<(), IoError>;
    fn sync_data(&self) -> Result<(), IoError>;
    fn file_len(&self) -> Result<u64, IoError>;

    /// Truncates the underlying storage to exactly `num_pages * page_size` bytes after `VACUUM`.
    fn truncate_pages(&self, _num_pages: u64) -> Result<(), IoError> {
        Ok(())
    }

    /// Reads multiple raw pages in order. Backends like `IoUringFileIo` override this to batch
    /// multiple `opcode::Read` SQEs into a single `submit_and_wait` syscall.
    fn read_pages_batch(&self, page_ids: &[u64]) -> Result<Vec<Vec<u8>>, IoError> {
        let ps = self.page_size();
        let mut out = Vec::with_capacity(page_ids.len());
        for &pid in page_ids {
            let mut buf = vec![0u8; ps];
            self.read_page_raw(pid, &mut buf)?;
            out.push(buf);
        }
        Ok(out)
    }

    /// Writes multiple raw pages in order. Backends like `IoUringFileIo` override this to batch
    /// up to 64 `opcode::Write` SQEs into a single `submit_and_wait` syscall.
    fn write_pages_batch(&self, pages: &[(u64, &[u8])]) -> Result<(), IoError> {
        for &(pid, data) in pages {
            self.write_page_raw(pid, data)?;
        }
        Ok(())
    }
}

/// Opens the best available [`StorageIo`] backend for `path`.
///
/// When `prefer_uring` is `true` on Linux with the `io-uring` feature enabled, attempts
/// [`IoUringFileIo::open`] (`O_DIRECT` with automatic buffered `io_uring` fallback) and falls back
/// cleanly to [`PosixFileIo::open`] if `io_uring` is disabled by kernel/seccomp policy.
pub fn open_best_io(
    path: &Path,
    page_size: usize,
    prefer_uring: bool,
) -> Result<Arc<dyn StorageIo>, IoError> {
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    if prefer_uring {
        match IoUringFileIo::open(path, page_size) {
            Ok(uring_io) => return Ok(Arc::new(uring_io)),
            Err(IoError::Os(e)) if e.kind() == io::ErrorKind::WouldBlock => {
                return Err(IoError::Os(e));
            }
            Err(_) => {}
        }
    }
    #[cfg(not(all(target_os = "linux", feature = "io-uring")))]
    let _ = prefer_uring;

    Ok(Arc::new(PosixFileIo::open(path, page_size)?))
}

/// Logical page kinds stored inside a single portable `.dinky` file.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageKind {
    Superblock = 1,
    RowBTreeLeaf = 2,
    RowBTreeInner = 3,
    PaxColumnar = 4,
    BlobExtent = 5,
    BrinSummary = 6,
    FreeList = 7,
}

impl PageKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Superblock),
            2 => Some(Self::RowBTreeLeaf),
            3 => Some(Self::RowBTreeInner),
            4 => Some(Self::PaxColumnar),
            5 => Some(Self::BlobExtent),
            6 => Some(Self::BrinSummary),
            7 => Some(Self::FreeList),
            _ => None,
        }
    }
}

/// Encodes `payload` into a BLAKE3-authenticated page frame of exact length `page_size`.
pub fn encode_page_frame(
    page_id: u64,
    epoch: u64,
    kind: PageKind,
    payload: &[u8],
    out: &mut [u8],
) -> Result<(), IoError> {
    if out.len() < PAGE_HEADER_LEN || payload.len() > out.len() - PAGE_HEADER_LEN {
        return Err(IoError::PageSizeMismatch {
            expected: PAGE_HEADER_LEN + payload.len(),
            got: out.len(),
        });
    }
    out[16..24].copy_from_slice(&page_id.to_le_bytes());
    out[24..32].copy_from_slice(&epoch.to_le_bytes());
    out[32] = kind as u8;
    out[33] = 0; // flags
    out[34..36].copy_from_slice(&0u16.to_le_bytes());
    out[36..40].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    let body_end = PAGE_HEADER_LEN + payload.len();
    out[PAGE_HEADER_LEN..body_end].copy_from_slice(payload);
    // Zero only trailing slack instead of touching the entire 16 KiB frame twice.
    if body_end < out.len() {
        out[body_end..].fill(0);
    }

    // Bind `(page_id, epoch, metadata + full page body)` into the leading 128-bit BLAKE3 tag.
    let tag = blake3_page_checksum(page_id, epoch, &out[16..]);
    out[0..16].copy_from_slice(&tag);
    Ok(())
}

/// Verifies a raw page frame read for `expected_page_id`, returning `(epoch, kind, payload_slice)`.
pub fn verify_page_frame(
    expected_page_id: u64,
    raw: &[u8],
) -> Result<(u64, PageKind, &[u8]), IoError> {
    if raw.len() < PAGE_HEADER_LEN {
        return Err(IoError::ChecksumMismatch {
            page_id: expected_page_id,
        });
    }
    let found_id = u64::from_le_bytes(raw[16..24].try_into().unwrap());
    if found_id != expected_page_id {
        return Err(IoError::MisdirectedWrite {
            page_id: expected_page_id,
            found: found_id,
        });
    }
    let epoch = u64::from_le_bytes(raw[24..32].try_into().unwrap());
    let kind = PageKind::from_u8(raw[32]).ok_or(IoError::ChecksumMismatch {
        page_id: expected_page_id,
    })?;
    let payload_len = u32::from_le_bytes(raw[36..40].try_into().unwrap()) as usize;
    if payload_len > raw.len() - PAGE_HEADER_LEN {
        return Err(IoError::ChecksumMismatch {
            page_id: expected_page_id,
        });
    }
    let stored_tag: [u8; 16] = raw[0..16].try_into().unwrap();
    let expected_tag = blake3_page_checksum(expected_page_id, epoch, &raw[16..]);
    if !dinkydb_sec::ct_eq_fixed(&stored_tag, &expected_tag) {
        return Err(IoError::ChecksumMismatch {
            page_id: expected_page_id,
        });
    }
    Ok((
        epoch,
        kind,
        &raw[PAGE_HEADER_LEN..PAGE_HEADER_LEN + payload_len],
    ))
}

#[cfg(unix)]
#[inline]
fn read_at_portable(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    file.read_at(buf, offset)
}

#[cfg(windows)]
#[inline]
fn read_at_portable(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    file.seek_read(buf, offset)
}

#[cfg(unix)]
#[inline]
fn write_all_at_portable(file: &File, buf: &[u8], offset: u64) -> io::Result<()> {
    file.write_all_at(buf, offset)
}

#[cfg(windows)]
#[inline]
fn write_all_at_portable(file: &File, mut buf: &[u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        let n = file.seek_write(buf, offset)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write whole buffer",
            ));
        }
        buf = &buf[n..];
        offset += n as u64;
    }
    Ok(())
}

/// Portable positioned I/O backend (`pread`/`pwrite` on Unix, `seek_read`/`seek_write` on
/// Windows, zero `mmap`).
pub struct PosixFileIo {
    file: File,
    page_size: usize,
}

impl PosixFileIo {
    pub fn open(path: &Path, page_size: usize) -> Result<Self, IoError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        // Advisory exclusive OS file lock prevents two read-write processes from silently
        // corrupting the same `.dinky` file concurrently (`open_read_only` stays unlocked so
        // live `dinky inspect` / snapshots keep working).
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(IoError::Os(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!(
                        "database file '{}' is already locked by another writer",
                        path.display()
                    ),
                )));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(IoError::Os(e)),
        }
        Ok(Self { file, page_size })
    }

    /// Opens an existing `.dinky` file strictly read-only (`O_RDONLY`, zero write/create syscalls)
    /// so sandboxed readers on read-only mounts (`ReadOnlyPaths=`, `0440`) can inspect snapshots.
    pub fn open_read_only(path: &Path, page_size: usize) -> Result<Self, IoError> {
        let file = OpenOptions::new().read(true).open(path)?;
        Ok(Self { file, page_size })
    }
}

impl StorageIo for PosixFileIo {
    #[inline]
    fn page_size(&self) -> usize {
        self.page_size
    }

    fn read_page_raw(&self, page_id: u64, buf: &mut [u8]) -> Result<(), IoError> {
        if buf.len() != self.page_size {
            return Err(IoError::PageSizeMismatch {
                expected: self.page_size,
                got: buf.len(),
            });
        }
        let offset = page_id
            .checked_mul(self.page_size as u64)
            .ok_or(IoError::OutOfBounds { page_id })?;
        let mut read_total = 0usize;
        while read_total < buf.len() {
            let n = read_at_portable(
                &self.file,
                &mut buf[read_total..],
                offset + read_total as u64,
            )?;
            if n == 0 {
                return Err(IoError::OutOfBounds { page_id });
            }
            read_total += n;
        }
        Ok(())
    }

    fn write_page_raw(&self, page_id: u64, buf: &[u8]) -> Result<(), IoError> {
        if buf.len() != self.page_size {
            return Err(IoError::PageSizeMismatch {
                expected: self.page_size,
                got: buf.len(),
            });
        }
        let offset = page_id
            .checked_mul(self.page_size as u64)
            .ok_or(IoError::OutOfBounds { page_id })?;
        write_all_at_portable(&self.file, buf, offset)?;
        Ok(())
    }

    fn sync_data(&self) -> Result<(), IoError> {
        self.file.sync_data()?;
        Ok(())
    }

    fn file_len(&self) -> Result<u64, IoError> {
        Ok(self.file.metadata()?.len())
    }

    fn truncate_pages(&self, num_pages: u64) -> Result<(), IoError> {
        self.file
            .set_len(num_pages.saturating_mul(self.page_size as u64))?;
        self.file.sync_data()?;
        Ok(())
    }
}

/// 64-byte cache-line-aligned Optimistic Lock Coupling (`OLC`) version word.
///
/// **ARM64 Cortex-A76 Weak Memory Ordering Invariant:**
/// Unlike x86-64 TSO, ARM64 permits speculative loads to reorder across relaxed reads.
/// Readers MUST pair [`Self::read_begin`] (`Ordering::Acquire` -> `LDAR`/`LDAPR`) with
/// [`Self::read_validate`] (`fence(Ordering::Acquire)` + `Ordering::Acquire`) so payload reads
/// never observe torn writes while passing version validation.
/// Writers MUST pair [`Self::write_lock`] (`Acquire`) with [`Self::write_unlock`] (`Release` -> `STLR`).
#[repr(align(64))]
#[derive(Debug)]
pub struct OlcVersion {
    /// Bit 0 = write-locked (odd = writer active, even = unlocked); Bit 1 = obsolete/evicted.
    state: AtomicU64,
}

impl Default for OlcVersion {
    fn default() -> Self {
        Self::new()
    }
}

impl OlcVersion {
    const LOCK_BIT: u64 = 1;
    const OBSOLETE_BIT: u64 = 2;
    const VERSION_STEP: u64 = 4;

    #[inline]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Starts an optimistic read section. Returns `None` if a writer holds the lock or node is obsolete.
    #[inline]
    pub fn read_begin(&self) -> Option<u64> {
        let v = self.state.load(Ordering::Acquire);
        if (v & (Self::LOCK_BIT | Self::OBSOLETE_BIT)) != 0 {
            None
        } else {
            Some(v)
        }
    }

    /// Validates that no concurrent writer modified or invalidated the node since `version`.
    #[inline]
    pub fn read_validate(&self, version: u64) -> bool {
        // Explicit Acquire fence ensures all optimistic payload reads complete before re-reading `state` on ARM64.
        fence(Ordering::Acquire);
        self.state.load(Ordering::Acquire) == version
    }

    /// Attempts to acquire the exclusive write latch without blocking.
    #[inline]
    pub fn try_write_lock(&self) -> Option<u64> {
        let v = self.state.load(Ordering::Relaxed);
        if (v & (Self::LOCK_BIT | Self::OBSOLETE_BIT)) != 0 {
            return None;
        }
        self.state
            .compare_exchange(v, v | Self::LOCK_BIT, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|old| old | Self::LOCK_BIT)
    }

    /// Releases the exclusive write latch and advances the version counter (`STLR` on ARM64).
    #[inline]
    pub fn write_unlock(&self, locked_version: u64) {
        let next = (locked_version & !Self::LOCK_BIT).wrapping_add(Self::VERSION_STEP);
        self.state.store(next, Ordering::Release);
    }

    /// Marks the node obsolete (e.g., on split/merge/eviction) while releasing the write latch.
    #[inline]
    pub fn write_unlock_obsolete(&self, locked_version: u64) {
        let next = (locked_version & !Self::LOCK_BIT).wrapping_add(Self::VERSION_STEP)
            | Self::OBSOLETE_BIT;
        self.state.store(next, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_frame_catches_bitrot_and_misdirected_writes() {
        let mut frame = vec![0u8; 4096];
        encode_page_frame(7, 3, PageKind::RowBTreeLeaf, b"dinky-di", &mut frame).unwrap();

        let (epoch, kind, payload) = verify_page_frame(7, &frame).unwrap();
        assert_eq!(epoch, 3);
        assert_eq!(kind, PageKind::RowBTreeLeaf);
        assert_eq!(payload, b"dinky-di");

        // Misdirected write (reading page 7's bytes from page 8's slot).
        assert!(matches!(
            verify_page_frame(8, &frame),
            Err(IoError::MisdirectedWrite {
                page_id: 8,
                found: 7
            })
        ));

        // Single-bit payload flip.
        frame[PAGE_HEADER_LEN] ^= 0x80;
        assert!(matches!(
            verify_page_frame(7, &frame),
            Err(IoError::ChecksumMismatch { page_id: 7 })
        ));
    }

    #[test]
    fn olc_version_alignment_and_transitions() {
        assert_eq!(std::mem::align_of::<OlcVersion>(), 64);
        let olc = OlcVersion::new();
        let v0 = olc.read_begin().unwrap();
        assert!(olc.read_validate(v0));

        let lv = olc.try_write_lock().unwrap();
        assert!(olc.read_begin().is_none());
        assert!(!olc.read_validate(v0));
        olc.write_unlock(lv);

        assert!(!olc.read_validate(v0));
        let v1 = olc.read_begin().unwrap();
        assert!(olc.read_validate(v1));
    }
}
