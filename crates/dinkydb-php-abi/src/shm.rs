//! Linux anonymous `memfd_create` + `F_ADD_SEALS` + `SCM_RIGHTS` read-only `mmap` zero-copy bulk pages.
//!
//! Ownership: seals large (`>= 64 KiB`) bulk payloads immutable (`F_SEAL_WRITE | F_SEAL_SHRINK |
//! F_SEAL_GROW | F_SEAL_SEAL`) so local `AF_UNIX` peers map read-only pages directly into user
//! space without socket `sk_buff` copies or peer-truncate `SIGBUS` risk.

#![deny(unsafe_op_in_unsafe_fn)]

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::slice;

/// Threshold (64 KiB) above which bulk buffers benefit from sealed `memfd` + `mmap` zero-copy pages.
pub const BULK_SHM_THRESHOLD_BYTES: usize = 64 * 1024;

const F_SEAL_SEAL: libc::c_int = 0x0001;
const F_SEAL_SHRINK: libc::c_int = 0x0002;
const F_SEAL_GROW: libc::c_int = 0x0004;
const F_SEAL_WRITE: libc::c_int = 0x0008;

/// Immutable read-only `mmap` view over a kernel-sealed `memfd` descriptor.
pub struct SealedShmMapping {
    ptr: *mut libc::c_void,
    len: usize,
    _fd: OwnedFd,
}

// SAFETY: The backing `memfd` is kernel-sealed with `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW`
// and mapped `PROT_READ`, so the byte slice is immutable for the lifetime of the mapping.
unsafe impl Send for SealedShmMapping {}
// SAFETY: Read-only immutable pages can be concurrently read without data races.
unsafe impl Sync for SealedShmMapping {}

impl SealedShmMapping {
    /// Creates an anonymous `memfd` with the default `"gtfo-php-shm"` label, writes `payload`,
    /// applies immutable kernel seals, and maps it `PROT_READ`.
    pub fn create_sealed(payload: &[u8]) -> io::Result<Self> {
        Self::create_sealed_named(c"gtfo-php-shm", payload)
    }

    /// Creates an anonymous `memfd` with a custom NUL-terminated debug `name`, writes `payload`,
    /// applies immutable kernel seals, and maps it `PROT_READ`.
    pub fn create_sealed_named(name: &CStr, payload: &[u8]) -> io::Result<Self> {
        if payload.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sealed memfd payload must be non-empty",
            ));
        }

        // SAFETY: Valid NUL-terminated `name` passed to Linux `memfd_create` with `MFD_CLOEXEC | MFD_ALLOW_SEALING`.
        let raw_fd = unsafe {
            libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
        };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw_fd` was freshly returned by `memfd_create` and is owned exclusively here.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let mut written = 0usize;
        while written < payload.len() {
            // SAFETY: Valid slice bounds `[written..payload.len()]` written to owned `memfd`.
            let n = unsafe {
                libc::write(
                    fd.as_raw_fd(),
                    payload[written..].as_ptr().cast::<libc::c_void>(),
                    payload.len() - written,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            written += n as usize;
        }

        // Seal size and contents permanently before mapping or passing over `SCM_RIGHTS`.
        let seals = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL;
        // SAFETY: `F_ADD_SEALS` takes an integer bitmask on a sealing-enabled `memfd`.
        let rc = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, seals) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }

        Self::map_from_fd(fd, payload.len())
    }

    /// Verifies `F_SEAL_WRITE | F_SEAL_SHRINK` are active on an `SCM_RIGHTS`-received `OwnedFd`
    /// and maps `expected_len` bytes `PROT_READ`.
    pub fn map_from_fd(fd: OwnedFd, expected_len: usize) -> io::Result<Self> {
        if expected_len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot mmap 0-byte shm frame",
            ));
        }
        // Verify peer actually sealed `F_SEAL_WRITE | F_SEAL_SHRINK` to eliminate peer-truncate `SIGBUS`.
        // SAFETY: `F_GET_SEALS` queries the integer seal mask without additional pointer arguments.
        let seals = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GET_SEALS) };
        if seals < 0 || (seals & (F_SEAL_WRITE | F_SEAL_SHRINK)) != (F_SEAL_WRITE | F_SEAL_SHRINK) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "rejected unsealed memfd descriptor",
            ));
        }

        // SAFETY: `PROT_READ` + `MAP_PRIVATE` over verified sealed `memfd` of `expected_len` bytes.
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                expected_len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                fd.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }

        Ok(Self {
            ptr,
            len: expected_len,
            _fd: fd,
        })
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: `self.ptr` is a valid read-only `mmap` of `self.len` immutable kernel-sealed bytes.
        unsafe { slice::from_raw_parts(self.ptr.cast::<u8>(), self.len) }
    }

    #[inline]
    pub fn raw_fd(&self) -> RawFd {
        self._fd.as_raw_fd()
    }
}

impl Drop for SealedShmMapping {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.ptr != libc::MAP_FAILED && self.len > 0 {
            // SAFETY: `self.ptr` and `self.len` came from a successful `mmap` in `map_from_fd`.
            unsafe {
                let _ = libc::munmap(self.ptr, self.len);
            }
        }
    }
}

/// Sends a 4-byte control length + 1 file descriptor over an `AF_UNIX` stream socket via `SCM_RIGHTS`.
pub fn send_fd_over_unix(sock_fd: RawFd, shm_fd: RawFd, byte_len: u32) -> io::Result<()> {
    let mut len_bytes = byte_len.to_le_bytes();
    let mut iov = libc::iovec {
        iov_base: len_bytes.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: len_bytes.len(),
    };

    // SAFETY: `CMSG_SPACE` for a single `RawFd` fits inside 64 bytes aligned to `cmsghdr`.
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    let mut cmsg_buf = [0u64; 8];
    assert!(cmsg_space <= std::mem::size_of_val(&cmsg_buf));

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = cmsg_space;

    // SAFETY: `CMSG_FIRSTHDR` points into zeroed aligned `cmsg_buf` of `cmsg_space` bytes.
    unsafe {
        let hdr = libc::CMSG_FIRSTHDR(&msg);
        (*hdr).cmsg_level = libc::SOL_SOCKET;
        (*hdr).cmsg_type = libc::SCM_RIGHTS;
        (*hdr).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as usize;
        let data_ptr = libc::CMSG_DATA(hdr).cast::<RawFd>();
        ptr::write_unaligned(data_ptr, shm_fd);
    }

    // SAFETY: `msg` references stack-live `iov` and `cmsg_buf`.
    let sent = unsafe { libc::sendmsg(sock_fd, &msg, libc::MSG_NOSIGNAL) };
    if sent != 4 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Receives a 4-byte control length + 1 `SCM_RIGHTS` file descriptor (`MSG_CMSG_CLOEXEC`) from `sock_fd`.
pub fn recv_fd_over_unix(sock_fd: RawFd) -> io::Result<(OwnedFd, usize)> {
    let mut len_bytes = [0u8; 4];
    let mut iov = libc::iovec {
        iov_base: len_bytes.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: len_bytes.len(),
    };

    // SAFETY: `CMSG_SPACE` for one `RawFd`.
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    let mut cmsg_buf = [0u64; 8];

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = cmsg_space;

    // SAFETY: `recvmsg` writes into valid stack `len_bytes` and `cmsg_buf` with `MSG_CMSG_CLOEXEC`.
    let n = unsafe { libc::recvmsg(sock_fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n != 4 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: Inspect received ancillary control message header inside `cmsg_buf`.
    let hdr = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    if hdr.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing SCM_RIGHTS control header",
        ));
    }
    // SAFETY: `hdr` is non-null within `cmsg_buf`.
    let (level, ty) = unsafe { ((*hdr).cmsg_level, (*hdr).cmsg_type) };
    if level != libc::SOL_SOCKET || ty != libc::SCM_RIGHTS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected ancillary control message type",
        ));
    }
    // SAFETY: `CMSG_DATA(hdr)` holds the `RawFd` transferred by the kernel.
    let raw_fd = unsafe { ptr::read_unaligned(libc::CMSG_DATA(hdr).cast::<RawFd>()) };
    if raw_fd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid negative fd in SCM_RIGHTS",
        ));
    }
    // SAFETY: `raw_fd` is a brand-new descriptor duplicated into our process by `recvmsg`.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let len = u32::from_le_bytes(len_bytes) as usize;
    Ok((owned, len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn sealed_memfd_roundtrip_over_unix_socket() {
        let payload = vec![0xA5u8; BULK_SHM_THRESHOLD_BYTES + 123];
        let sender_map = SealedShmMapping::create_sealed(&payload).expect("create sealed memfd");
        assert_eq!(sender_map.as_bytes(), payload.as_slice());

        let (tx, rx) = UnixStream::pair().expect("unix socketpair");
        send_fd_over_unix(tx.as_raw_fd(), sender_map.raw_fd(), payload.len() as u32)
            .expect("send fd");
        let (recv_fd, recv_len) = recv_fd_over_unix(rx.as_raw_fd()).expect("recv fd");
        assert_eq!(recv_len, payload.len());

        let recv_map = SealedShmMapping::map_from_fd(recv_fd, recv_len).expect("map sealed fd");
        assert_eq!(recv_map.as_bytes(), payload.as_slice());
    }

    #[test]
    fn rejects_unsealed_memfd() {
        // SAFETY: Valid static name passed to Linux `memfd_create`.
        let raw_fd = unsafe {
            libc::memfd_create(
                c"unsealed-test".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        assert!(raw_fd >= 0);
        // SAFETY: Freshly created owned descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let err = SealedShmMapping::map_from_fd(fd, 16)
            .err()
            .expect("unsealed memfd must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }
}
