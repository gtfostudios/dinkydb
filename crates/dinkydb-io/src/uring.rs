//! Linux `io_uring` + `O_DIRECT` page I/O backend for `dinkydb-io`.
//!
//! Ownership & Safety Invariants:
//! - This is the ONLY module in `dinkydb-io` with `#[allow(unsafe_code)]`; every `unsafe` block
//!   carries an explicit `// SAFETY:` justification.
//! - Uses `IoUring::new(64)` with `SQPOLL` explicitly **disabled** so background kernel polling
//!   threads never starve 4-core ARM64 worker pools.
//! - Opens the `.dinky` file with `O_DIRECT` for deterministic page-cache bypass, falling back
//!   gracefully to buffered `io_uring` if the underlying filesystem (e.g. `tmpfs`) rejects
//!   `O_DIRECT` with `EINVAL`.
//! - All DMA buffers are 4 KiB sector-aligned via RAII [`AlignedBuf`] and are guaranteed to remain
//!   pinned and live until every submitted SQE referencing them has been reaped from the CQ.

use std::alloc::{alloc_zeroed, dealloc, handle_alloc_error, Layout};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::ptr::NonNull;
use std::sync::Mutex;

use io_uring::{opcode, types, IoUring};

use crate::{IoError, StorageIo};

/// Required alignment for Linux `O_DIRECT` buffers, lengths, and file offsets (4 KiB).
pub const SECTOR_ALIGN: usize = 4096;

/// Default submission/completion queue depth (`SQPOLL` disabled).
pub const DEFAULT_RING_ENTRIES: u32 = 64;

// Architecture-specific Linux `O_DIRECT` bit (zero external `libc` dependency).
// Note: on ARM/ARM64 `0o40000` is `O_DIRECTORY` and `O_DIRECT` is `0o200000`!
#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
const O_DIRECT_FLAG: i32 = 0o200_000;
#[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
const O_DIRECT_FLAG: i32 = 0o400_000;
#[cfg(any(target_arch = "mips", target_arch = "mips64"))]
const O_DIRECT_FLAG: i32 = 0o100_000;
#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "mips",
    target_arch = "mips64"
)))]
const O_DIRECT_FLAG: i32 = 0o040_000;

/// RAII 4 KiB sector-aligned heap buffer safe for Linux `O_DIRECT` and `io_uring` DMA.
pub struct AlignedBuf {
    ptr: NonNull<u8>,
    layout: Layout,
}

// SAFETY: `AlignedBuf` owns a unique heap allocation with no interior mutability or thread-local
// affinity, matching the Send/Sync semantics of `Box<[u8]>`.
unsafe impl Send for AlignedBuf {}
// SAFETY: Shared references `&AlignedBuf` only permit immutable slice reads (`&[u8]`).
unsafe impl Sync for AlignedBuf {}

impl AlignedBuf {
    /// Allocates a zeroed buffer of `len` bytes aligned to [`SECTOR_ALIGN`] (4096 bytes).
    ///
    /// Returns an error if `len == 0` or `len` is not a multiple of [`SECTOR_ALIGN`].
    pub fn new(len: usize) -> Result<Self, IoError> {
        if len == 0 || !len.is_multiple_of(SECTOR_ALIGN) {
            return Err(IoError::Os(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("AlignedBuf length {len} must be a non-zero multiple of {SECTOR_ALIGN}"),
            )));
        }
        let layout = Layout::from_size_align(len, SECTOR_ALIGN).map_err(|e| {
            IoError::Os(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid aligned layout: {e}"),
            ))
        })?;
        // SAFETY: `layout.size()` is verified non-zero and `SECTOR_ALIGN` is a valid power of two.
        let raw = unsafe { alloc_zeroed(layout) };
        let Some(ptr) = NonNull::new(raw) else {
            handle_alloc_error(layout);
        };
        Ok(Self { ptr, layout })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.layout.size()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.layout.size() == 0
    }

    #[inline]
    pub fn as_ptr(&self) -> *const u8 {
        self.ptr.as_ptr()
    }

    #[inline]
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `self.ptr` points to `self.layout.size()` initialized bytes owned exclusively
        // by `self` for the lifetime of `&self`.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.layout.size()) }
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `self.ptr` points to `self.layout.size()` initialized bytes owned exclusively
        // by `self` with unique mutable access `&mut self`.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.layout.size()) }
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated with `std::alloc::alloc_zeroed` using the exact same
        // `self.layout` in `AlignedBuf::new`, and is deallocated exactly once here.
        unsafe {
            dealloc(self.ptr.as_ptr(), self.layout);
        }
    }
}

struct RingState {
    ring: IoUring,
    scratch: AlignedBuf,
    /// Reusable pool of 4 KiB-aligned DMA buffers for batched reads/writes (eliminates per-batch `alloc_zeroed`).
    batch_bufs: Vec<AlignedBuf>,
    /// True when `file.as_raw_fd()` was registered at fixed slot `0` (`types::Fixed(0)`).
    has_fixed_fd: bool,
    entries: u32,
}

impl RingState {
    /// Zero-allocation single-CQE wait for single-page reads, writes, and fsyncs.
    fn submit_and_reap_one(&mut self) -> Result<i32, IoError> {
        loop {
            match self.ring.submit_and_wait(1) {
                Ok(_) => {
                    if let Some(cqe) = self.ring.completion().next() {
                        return Ok(cqe.result());
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(IoError::Os(e)),
            }
        }
    }

    fn ensure_batch_bufs(&mut self, count: usize, page_size: usize) -> Result<(), IoError> {
        while self.batch_bufs.len() < count {
            self.batch_bufs.push(AlignedBuf::new(page_size)?);
        }
        Ok(())
    }

    /// Waits until `expected` CQEs are available, retrying transparently on `EINTR` so caller
    /// buffers are NEVER dropped while still referenced by in-flight kernel SQEs.
    fn submit_and_reap_all(&mut self, expected: usize) -> Result<Vec<(u64, i32)>, IoError> {
        loop {
            match self.ring.submit_and_wait(expected) {
                Ok(_) => {
                    if self.ring.completion().len() >= expected {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(IoError::Os(e)),
            }
        }
        let mut completions = Vec::with_capacity(expected);
        let mut cq = self.ring.completion();
        for _ in 0..expected {
            if let Some(cqe) = cq.next() {
                completions.push((cqe.user_data(), cqe.result()));
            }
        }
        Ok(completions)
    }

    fn read_page_into_scratch(
        &mut self,
        fd: types::Fd,
        page_id: u64,
        offset: u64,
        page_size: usize,
        direct_io: bool,
    ) -> Result<(), IoError> {
        let mut read_total = 0usize;
        while read_total < page_size {
            let remaining = page_size - read_total;
            // SAFETY: `read_total < page_size == self.scratch.len()`, so `add(read_total)` stays
            // within the allocated `AlignedBuf` object.
            let dst_ptr = unsafe { self.scratch.as_mut_ptr().add(read_total) };
            let sqe = if self.has_fixed_fd {
                opcode::Read::new(types::Fixed(0), dst_ptr, remaining as u32)
                    .offset(offset + read_total as u64)
                    .build()
                    .user_data(page_id)
            } else {
                opcode::Read::new(fd, dst_ptr, remaining as u32)
                    .offset(offset + read_total as u64)
                    .build()
                    .user_data(page_id)
            };
            // SAFETY: `self.scratch` stays pinned and alive in `self` until `submit_and_reap_one`
            // reaps the completion for this SQE before returning.
            unsafe {
                self.ring.submission().push(&sqe).map_err(|_| {
                    IoError::Os(io::Error::other(
                        "io_uring submission queue unexpectedly full",
                    ))
                })?;
            }
            let res = self.submit_and_reap_one()?;
            if res < 0 {
                let err = io::Error::from_raw_os_error(-res);
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(IoError::Os(err));
            }
            if res == 0 {
                return Err(IoError::OutOfBounds { page_id });
            }
            let n = res as usize;
            read_total += n;
            // Under O_DIRECT a short non-sector-aligned read indicates EOF mid-page.
            if direct_io && read_total < page_size && !n.is_multiple_of(SECTOR_ALIGN) {
                return Err(IoError::OutOfBounds { page_id });
            }
        }
        Ok(())
    }

    fn write_page_from_scratch(
        &mut self,
        fd: types::Fd,
        page_id: u64,
        offset: u64,
        page_size: usize,
    ) -> Result<(), IoError> {
        let mut written = 0usize;
        while written < page_size {
            let remaining = page_size - written;
            // SAFETY: `written < page_size == self.scratch.len()`, so `add(written)` stays within
            // the allocated `AlignedBuf` object.
            let src_ptr = unsafe { self.scratch.as_ptr().add(written) };
            let sqe = if self.has_fixed_fd {
                opcode::Write::new(types::Fixed(0), src_ptr, remaining as u32)
                    .offset(offset + written as u64)
                    .build()
                    .user_data(page_id)
            } else {
                opcode::Write::new(fd, src_ptr, remaining as u32)
                    .offset(offset + written as u64)
                    .build()
                    .user_data(page_id)
            };
            // SAFETY: `self.scratch` stays pinned and alive in `self` until `submit_and_reap_one`
            // reaps the completion for this SQE before returning.
            unsafe {
                self.ring.submission().push(&sqe).map_err(|_| {
                    IoError::Os(io::Error::other(
                        "io_uring submission queue unexpectedly full",
                    ))
                })?;
            }
            let res = self.submit_and_reap_one()?;
            if res < 0 {
                let err = io::Error::from_raw_os_error(-res);
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(IoError::Os(err));
            }
            if res == 0 {
                return Err(IoError::Os(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "io_uring write returned 0 bytes",
                )));
            }
            written += res as usize;
        }
        Ok(())
    }

    fn fsync_data(&mut self, fd: types::Fd) -> Result<(), IoError> {
        loop {
            let sqe = if self.has_fixed_fd {
                opcode::Fsync::new(types::Fixed(0))
                    .flags(types::FsyncFlags::DATASYNC)
                    .build()
                    .user_data(0)
            } else {
                opcode::Fsync::new(fd)
                    .flags(types::FsyncFlags::DATASYNC)
                    .build()
                    .user_data(0)
            };
            // SAFETY: `opcode::Fsync` references only the open file descriptor `fd`, which stays
            // live for the duration of `IoUringFileIo`.
            unsafe {
                self.ring.submission().push(&sqe).map_err(|_| {
                    IoError::Os(io::Error::other(
                        "io_uring submission queue unexpectedly full",
                    ))
                })?;
            }
            let res = self.submit_and_reap_one()?;
            if res < 0 {
                let err = io::Error::from_raw_os_error(-res);
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(IoError::Os(err));
            }
            return Ok(());
        }
    }

    fn read_batch_chunk(
        &mut self,
        fd: types::Fd,
        chunk: &[(u64, u64)],
        page_size: usize,
        direct_io: bool,
    ) -> Result<Vec<Vec<u8>>, IoError> {
        let count = chunk.len();
        debug_assert!(count > 0 && count <= self.entries as usize);

        // 1. Reuse pre-allocated 4 KiB-aligned DMA slab buffers (zero alloc_zeroed per batch!).
        self.ensure_batch_bufs(count, page_size)?;
        let use_fixed = self.has_fixed_fd;

        // 2. Enqueue all `opcode::Read` SQEs before issuing ONE `submit_and_wait(count)` syscall.
        {
            let mut sq = self.ring.submission();
            for (idx, &(_page_id, offset)) in chunk.iter().enumerate() {
                let ptr = self.batch_bufs[idx].as_mut_ptr();
                let sqe = if use_fixed {
                    opcode::Read::new(types::Fixed(0), ptr, page_size as u32)
                        .offset(offset)
                        .build()
                        .user_data(idx as u64)
                } else {
                    opcode::Read::new(fd, ptr, page_size as u32)
                        .offset(offset)
                        .build()
                        .user_data(idx as u64)
                };
                // SAFETY: `self.batch_bufs` is owned by `self`, is never reallocated while SQEs
                // are in flight, and `submit_and_reap_all(count)` reaps every CQE before returning.
                unsafe {
                    sq.push(&sqe).map_err(|_| {
                        IoError::Os(io::Error::other(
                            "io_uring submission queue full during batch",
                        ))
                    })?;
                }
            }
        }

        // 3. Submit all SQEs in a single syscall and wait until ALL `count` CQEs are reaped.
        let completions = self.submit_and_reap_all(count)?;
        let mut results: Vec<Option<i32>> = vec![None; count];
        for (user_data, res) in completions {
            let idx = user_data as usize;
            if idx < count {
                results[idx] = Some(res);
            }
        }

        // 4. Kernel DMA is now 100% finished; validate every result and handle short/EINTR reads.
        let mut out: Vec<Vec<u8>> = Vec::with_capacity(count);
        for (idx, &(page_id, offset)) in chunk.iter().enumerate() {
            let res = results[idx].ok_or_else(|| {
                IoError::Os(io::Error::other("missing CQE in io_uring batch read"))
            })?;
            if res < 0 {
                let err = io::Error::from_raw_os_error(-res);
                if err.kind() == io::ErrorKind::Interrupted {
                    self.read_page_into_scratch(fd, page_id, offset, page_size, direct_io)?;
                    out.push(self.scratch.as_slice().to_vec());
                    continue;
                }
                return Err(IoError::Os(err));
            }
            if res == 0 {
                return Err(IoError::OutOfBounds { page_id });
            }
            let got = res as usize;
            if got == page_size {
                out.push(self.batch_bufs[idx].as_slice().to_vec());
            } else {
                // Short read: finish via single-page read path (catches EOF cleanly).
                self.read_page_into_scratch(fd, page_id, offset, page_size, direct_io)?;
                out.push(self.scratch.as_slice().to_vec());
            }
        }

        Ok(out)
    }

    fn write_batch_chunk(
        &mut self,
        fd: types::Fd,
        chunk: &[(u64, u64, &[u8])],
        page_size: usize,
    ) -> Result<(), IoError> {
        let count = chunk.len();
        debug_assert!(count > 0 && count <= self.entries as usize);

        self.ensure_batch_bufs(count, page_size)?;
        let use_fixed = self.has_fixed_fd;
        for (idx, &(_pid, _off, data)) in chunk.iter().enumerate() {
            self.batch_bufs[idx].as_mut_slice().copy_from_slice(data);
        }

        {
            let mut sq = self.ring.submission();
            for (idx, &(_pid, offset, _data)) in chunk.iter().enumerate() {
                let ptr = self.batch_bufs[idx].as_ptr();
                let sqe = if use_fixed {
                    opcode::Write::new(types::Fixed(0), ptr, page_size as u32)
                        .offset(offset)
                        .build()
                        .user_data(idx as u64)
                } else {
                    opcode::Write::new(fd, ptr, page_size as u32)
                        .offset(offset)
                        .build()
                        .user_data(idx as u64)
                };
                // SAFETY: `self.batch_bufs` stays pinned until `submit_and_reap_all(count)` finishes.
                unsafe {
                    sq.push(&sqe).map_err(|_| {
                        IoError::Os(io::Error::other(
                            "io_uring submission queue full during write batch",
                        ))
                    })?;
                }
            }
        }

        let completions = self.submit_and_reap_all(count)?;
        let mut results: Vec<Option<i32>> = vec![None; count];
        for (user_data, res) in completions {
            let idx = user_data as usize;
            if idx < count {
                results[idx] = Some(res);
            }
        }
        for (idx, &(page_id, offset, data)) in chunk.iter().enumerate() {
            let res = results[idx].ok_or_else(|| {
                IoError::Os(io::Error::other("missing CQE in io_uring batch write"))
            })?;
            if res < 0 {
                let err = io::Error::from_raw_os_error(-res);
                if err.kind() == io::ErrorKind::Interrupted {
                    self.scratch.as_mut_slice().copy_from_slice(data);
                    self.write_page_from_scratch(fd, page_id, offset, page_size)?;
                    continue;
                }
                return Err(IoError::Os(err));
            }
            if (res as usize) != page_size {
                self.scratch.as_mut_slice().copy_from_slice(data);
                self.write_page_from_scratch(fd, page_id, offset, page_size)?;
            }
        }
        Ok(())
    }
}

/// Linux `io_uring` block/page storage backend with `O_DIRECT` + graceful buffered fallback.
pub struct IoUringFileIo {
    file: File,
    page_size: usize,
    direct_io: bool,
    state: Mutex<RingState>,
}

impl IoUringFileIo {
    /// Opens `path` using Linux `io_uring` (64-entry queue, `SQPOLL` off) and `O_DIRECT`.
    ///
    /// Automatically falls back to buffered `io_uring` if the filesystem rejects `O_DIRECT` with
    /// `EINVAL` (for example on `tmpfs`). Returns `Err(IoError::Os(_))` if the kernel or seccomp
    /// policy disallows `io_uring_setup`.
    pub fn open(path: &Path, page_size: usize) -> Result<Self, IoError> {
        if page_size == 0 || !page_size.is_multiple_of(SECTOR_ALIGN) {
            return Err(IoError::Os(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("page_size {page_size} must be a non-zero multiple of {SECTOR_ALIGN}"),
            )));
        }

        // 1. Initialize ring with Linux 6.x `COOP_TASKRUN` (falls back to default ring on older kernels).
        //    `SQPOLL` stays OFF (avoids starving 4-core ARM64); `SINGLE_ISSUER` stays OFF (multi-thread safe).
        let ring = IoUring::builder()
            .setup_coop_taskrun()
            .build(DEFAULT_RING_ENTRIES)
            .or_else(|_| IoUring::new(DEFAULT_RING_ENTRIES))?;
        let scratch = AlignedBuf::new(page_size)?;

        // 2. Try opening with `O_DIRECT`; fall back to buffered I/O on `EINVAL` (e.g. tmpfs).
        let (file, direct_io) = match OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(O_DIRECT_FLAG)
            .open(path)
        {
            Ok(f) => (f, true),
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                let f = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(path)?;
                (f, false)
            }
            Err(e) => return Err(IoError::Os(e)),
        };

        // 2b. Acquire advisory exclusive OS file lock so two RW processes cannot corrupt `.dinky`.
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

        // 3. Register fixed file descriptor at index 0 to bypass kernel fd-table refcount on every SQE.
        let has_fixed_fd = ring.submitter().register_files(&[file.as_raw_fd()]).is_ok();

        Ok(Self {
            file,
            page_size,
            direct_io,
            state: Mutex::new(RingState {
                ring,
                scratch,
                batch_bufs: Vec::new(),
                has_fixed_fd,
                entries: DEFAULT_RING_ENTRIES,
            }),
        })
    }

    /// Returns `true` if the underlying file descriptor was opened with `O_DIRECT`.
    #[inline]
    pub fn is_direct_io(&self) -> bool {
        self.direct_io
    }

    /// Returns the configured `io_uring` submission queue depth.
    #[inline]
    pub fn ring_entries(&self) -> u32 {
        self.state.lock().unwrap().entries
    }

    /// Batched page read: submits up to 64 `opcode::Read` SQEs in ONE `submit_and_wait` syscall.
    pub fn read_pages_batch(&self, page_ids: &[u64]) -> Result<Vec<Vec<u8>>, IoError> {
        if page_ids.is_empty() {
            return Ok(Vec::new());
        }

        // Validate every offset up front before enqueueing any SQEs.
        let mut targets: Vec<(u64, u64)> = Vec::with_capacity(page_ids.len());
        for &pid in page_ids {
            let off = pid
                .checked_mul(self.page_size as u64)
                .ok_or(IoError::OutOfBounds { page_id: pid })?;
            targets.push((pid, off));
        }

        let fd = types::Fd(self.file.as_raw_fd());
        let mut st = self.state.lock().unwrap();
        let max_chunk = st.entries as usize;
        let mut out = Vec::with_capacity(targets.len());
        for chunk in targets.chunks(max_chunk) {
            let mut batch = st.read_batch_chunk(fd, chunk, self.page_size, self.direct_io)?;
            out.append(&mut batch);
        }
        Ok(out)
    }
}

impl Drop for IoUringFileIo {
    fn drop(&mut self) {
        // Explicitly unregister fixed files and unlock the advisory OS file lock synchronously
        // so immediate reopen after `Drop` never races with asynchronous kernel `io_uring`
        // fixed-file refcount teardown.
        if let Ok(mut st) = self.state.lock() {
            if st.has_fixed_fd {
                let _ = st.ring.submitter().unregister_files();
                st.has_fixed_fd = false;
            }
        }
        let _ = self.file.unlock();
    }
}

impl StorageIo for IoUringFileIo {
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
        let fd = types::Fd(self.file.as_raw_fd());
        let mut st = self.state.lock().unwrap();
        st.read_page_into_scratch(fd, page_id, offset, self.page_size, self.direct_io)?;
        buf.copy_from_slice(st.scratch.as_slice());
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
        let fd = types::Fd(self.file.as_raw_fd());
        let mut st = self.state.lock().unwrap();
        st.scratch.as_mut_slice().copy_from_slice(buf);
        st.write_page_from_scratch(fd, page_id, offset, self.page_size)
    }

    fn sync_data(&self) -> Result<(), IoError> {
        let fd = types::Fd(self.file.as_raw_fd());
        let mut st = self.state.lock().unwrap();
        st.fsync_data(fd)
    }

    fn file_len(&self) -> Result<u64, IoError> {
        Ok(self.file.metadata()?.len())
    }

    fn truncate_pages(&self, num_pages: u64) -> Result<(), IoError> {
        self.file
            .set_len(num_pages.saturating_mul(self.page_size as u64))?;
        self.sync_data()?;
        Ok(())
    }

    fn read_pages_batch(&self, page_ids: &[u64]) -> Result<Vec<Vec<u8>>, IoError> {
        IoUringFileIo::read_pages_batch(self, page_ids)
    }

    fn write_pages_batch(&self, pages: &[(u64, &[u8])]) -> Result<(), IoError> {
        if pages.is_empty() {
            return Ok(());
        }
        let mut targets: Vec<(u64, u64, &[u8])> = Vec::with_capacity(pages.len());
        for &(pid, data) in pages {
            if data.len() != self.page_size {
                return Err(IoError::PageSizeMismatch {
                    expected: self.page_size,
                    got: data.len(),
                });
            }
            let off = pid
                .checked_mul(self.page_size as u64)
                .ok_or(IoError::OutOfBounds { page_id: pid })?;
            targets.push((pid, off, data));
        }
        let fd = types::Fd(self.file.as_raw_fd());
        let mut st = self.state.lock().unwrap();
        let max_chunk = st.entries as usize;
        for chunk in targets.chunks(max_chunk) {
            st.write_batch_chunk(fd, chunk, self.page_size)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{encode_page_frame, open_best_io, verify_page_frame, PageKind, DEFAULT_PAGE_SIZE};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_test_path(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "dinkydb-uring-{tag}-{}-{nanos}.dinky",
            std::process::id()
        ))
    }

    #[test]
    fn aligned_buf_enforces_4k_alignment() {
        let mut buf = AlignedBuf::new(DEFAULT_PAGE_SIZE).unwrap();
        assert_eq!(buf.len(), DEFAULT_PAGE_SIZE);
        assert_eq!((buf.as_ptr() as usize) % SECTOR_ALIGN, 0);
        buf.as_mut_slice()[0] = 0x5A;
        buf.as_mut_slice()[DEFAULT_PAGE_SIZE - 1] = 0xA5;
        assert_eq!(buf.as_slice()[0], 0x5A);
        assert_eq!(buf.as_slice()[DEFAULT_PAGE_SIZE - 1], 0xA5);

        assert!(AlignedBuf::new(0).is_err());
        assert!(AlignedBuf::new(5000).is_err());
    }

    #[test]
    fn uring_or_fallback_blake3_frame_roundtrip_and_batch_read() {
        let path = temp_test_path("roundtrip");
        let io = open_best_io(&path, DEFAULT_PAGE_SIZE, true).unwrap();

        // Also test direct IoUringFileIo::open when kernel allows io_uring.
        let direct_probe = IoUringFileIo::open(&path, DEFAULT_PAGE_SIZE);
        let page_count = 72u64; // > 64 to exercise multi-chunk batching too!
        let mut frame = vec![0u8; DEFAULT_PAGE_SIZE];

        for pid in 0..page_count {
            let payload = format!("uring-page-{pid:04}-payload").into_bytes();
            encode_page_frame(pid, pid + 1, PageKind::RowBTreeLeaf, &payload, &mut frame).unwrap();
            io.write_page_raw(pid, &frame).unwrap();
        }
        io.sync_data().unwrap();
        assert_eq!(
            io.file_len().unwrap(),
            page_count * DEFAULT_PAGE_SIZE as u64
        );

        // Verify single-page BLAKE3 reads.
        let mut read_buf = vec![0u8; DEFAULT_PAGE_SIZE];
        for pid in [0u64, 1, 31, 63, 64, page_count - 1] {
            io.read_page_raw(pid, &mut read_buf).unwrap();
            let (ep, kind, payload) = verify_page_frame(pid, &read_buf).unwrap();
            assert_eq!(ep, pid + 1);
            assert_eq!(kind, PageKind::RowBTreeLeaf);
            assert_eq!(payload, format!("uring-page-{pid:04}-payload").as_bytes());
        }

        // Verify batched reads across > 64 pages in reverse + interleaved order.
        let query_ids: Vec<u64> = (0..page_count).rev().collect();
        let batch_pages = io.read_pages_batch(&query_ids).unwrap();
        assert_eq!(batch_pages.len(), query_ids.len());
        for (&pid, raw) in query_ids.iter().zip(batch_pages.iter()) {
            let (ep, kind, payload) = verify_page_frame(pid, raw).unwrap();
            assert_eq!(ep, pid + 1);
            assert_eq!(kind, PageKind::RowBTreeLeaf);
            assert_eq!(payload, format!("uring-page-{pid:04}-payload").as_bytes());
        }

        // If io_uring is permitted by this kernel, test IoUringFileIo directly too.
        match &direct_probe {
            Ok(uring_io) => eprintln!(
                "[io-uring probe] enabled on this kernel (entries={}, direct_io_on_tmp={})",
                uring_io.ring_entries(),
                uring_io.is_direct_io()
            ),
            Err(e) => eprintln!(
                "[io-uring probe] unavailable on this kernel ({e}); PosixFileIo fallback active"
            ),
        }
        if let Ok(uring_io) = direct_probe {
            assert_eq!(uring_io.ring_entries(), DEFAULT_RING_ENTRIES);
            let direct_batch = uring_io.read_pages_batch(&[0, 17, 63, 71]).unwrap();
            assert_eq!(direct_batch.len(), 4);
            for (&pid, raw) in [0u64, 17, 63, 71].iter().zip(direct_batch.iter()) {
                let (ep, _, payload) = verify_page_frame(pid, raw).unwrap();
                assert_eq!(ep, pid + 1);
                assert_eq!(payload, format!("uring-page-{pid:04}-payload").as_bytes());
            }
            // Verify out-of-bounds page fails cleanly.
            assert!(matches!(
                uring_io.read_page_raw(999, &mut read_buf),
                Err(IoError::OutOfBounds { page_id: 999 })
            ));
        }

        let _ = std::fs::remove_file(&path);
    }
}
