//! Kernel-aware TCP socket tuning for high-throughput control & data streams (`#![forbid(unsafe_code)]`).
//!
//! Probes effective `wmem_max`/`rmem_max` limits using a throwaway socket (works inside containers
//! and namespaces where sysctls may be hidden), and only calls `SO_SNDBUF`/`SO_RCVBUF` when the
//! requested buffer exceeds the kernel's autotuning ceiling — never shrinking autotuning.

#![forbid(unsafe_code)]

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::OnceLock;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};

/// Distinguishes latency-sensitive control streams from bulk payload data streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketRole {
    /// Applies `TCP_USER_TIMEOUT` on Linux so dead control links fail promptly.
    Control,
    /// Omits `TCP_USER_TIMEOUT` so receiver-side disk backpressure never aborts live bulk transfers.
    Data,
}

/// Probed kernel TCP buffer limits (bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelBufferLimits {
    pub wmem_max: usize,
    pub rmem_max: usize,
    pub tcp_wmem_max: usize,
    pub tcp_rmem_max: usize,
}

#[cfg(target_os = "linux")]
fn read_tcp_mem_max(path: &str) -> usize {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .nth(2)
                .and_then(|v| v.parse::<usize>().ok())
        })
        .unwrap_or(0)
}

#[cfg(not(target_os = "linux"))]
fn read_tcp_mem_max(_path: &str) -> usize {
    0
}

/// Probes effective kernel send/receive buffer ceilings once and caches the result.
pub fn probe_kernel_socket_limits() -> KernelBufferLimits {
    static CACHE: OnceLock<KernelBufferLimits> = OnceLock::new();
    *CACHE.get_or_init(|| {
        let mut wmem_max = 0usize;
        let mut rmem_max = 0usize;
        if let Ok(sock) = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) {
            let _ = sock.set_send_buffer_size(i32::MAX as usize);
            let _ = sock.set_recv_buffer_size(i32::MAX as usize);
            // Linux doubles reported SO_SNDBUF/SO_RCVBUF for internal bookkeeping.
            let div = if cfg!(target_os = "linux") { 2 } else { 1 };
            wmem_max = sock.send_buffer_size().unwrap_or(0) / div;
            rmem_max = sock.recv_buffer_size().unwrap_or(0) / div;
        }
        KernelBufferLimits {
            wmem_max,
            rmem_max,
            tcp_wmem_max: read_tcp_mem_max("/proc/sys/net/ipv4/tcp_wmem"),
            tcp_rmem_max: read_tcp_mem_max("/proc/sys/net/ipv4/tcp_rmem"),
        }
    })
}

/// Configures low-latency, keepalive, and conditional buffer tuning on a `socket2::Socket`.
///
/// Must be called **before** `connect()` / `listen()` so TCP window scaling negotiates properly.
pub fn configure_bulk_tcp_socket(sock: &Socket, role: SocketRole, target_buf: usize) {
    let _ = sock.set_nodelay(true);
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(10));
    let _ = sock.set_tcp_keepalive(&keepalive);

    #[cfg(any(target_os = "linux", target_os = "android"))]
    if matches!(role, SocketRole::Control) {
        let _ = sock.set_tcp_user_timeout(Some(Duration::from_secs(30)));
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = role;

    if target_buf == 0 {
        return;
    }
    let limits = probe_kernel_socket_limits();
    // Only override kernel autotuning when sysctl/netns max actually grants a larger buffer.
    if target_buf > limits.tcp_wmem_max && limits.wmem_max > limits.tcp_wmem_max {
        let want = target_buf.min(limits.wmem_max);
        let _ = sock.set_send_buffer_size(want);
    }
    if target_buf > limits.tcp_rmem_max && limits.rmem_max > limits.tcp_rmem_max {
        let want = target_buf.min(limits.rmem_max);
        let _ = sock.set_recv_buffer_size(want);
    }
}

/// Connects a pre-tuned TCP stream with `timeout` (sets buffers before `SYN`).
pub fn connect_tuned_tcp(
    addr: SocketAddr,
    role: SocketRole,
    target_buf: usize,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    configure_bulk_tcp_socket(&sock, role, target_buf);
    sock.connect_timeout(&addr.into(), timeout)?;
    Ok(sock.into())
}

/// Binds and listens on a pre-tuned TCP listener (`SO_REUSEADDR` + buffers before `bind`/`listen`).
pub fn bind_tuned_listener(
    addr: SocketAddr,
    target_buf: usize,
    backlog: i32,
) -> io::Result<TcpListener> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    if addr.is_ipv6() {
        let _ = sock.set_only_v6(false);
    }
    configure_bulk_tcp_socket(&sock, SocketRole::Data, target_buf);
    sock.bind(&addr.into())?;
    sock.listen(backlog)?;
    Ok(sock.into())
}

/// Tunes `SO_SNDBUF`/`SO_RCVBUF` on a bulk UDP socket (QUIC / WebTransport) up to the kernel's
/// effective `wmem_max`/`rmem_max` ceiling so high-BDP streams do not drop packets at Linux's
/// default 212 KiB UDP buffer limit.
pub fn configure_bulk_udp_socket(sock: &Socket, target_buf: usize) {
    if target_buf == 0 {
        return;
    }
    let limits = probe_kernel_socket_limits();
    let send_want = if limits.wmem_max > 0 {
        target_buf.min(limits.wmem_max)
    } else {
        target_buf
    };
    let recv_want = if limits.rmem_max > 0 {
        target_buf.min(limits.rmem_max)
    } else {
        target_buf
    };
    let _ = sock.set_send_buffer_size(send_want);
    let _ = sock.set_recv_buffer_size(recv_want);
}

/// Binds a pre-tuned non-blocking UDP socket (`SO_REUSEADDR` + enlarged send/recv buffers)
/// ready for `quinn::Endpoint::new` / WebTransport servers.
pub fn bind_tuned_udp_socket(addr: SocketAddr, target_buf: usize) -> io::Result<UdpSocket> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    if addr.is_ipv6() {
        let _ = sock.set_only_v6(false);
    }
    configure_bulk_udp_socket(&sock, target_buf);
    sock.bind(&addr.into())?;
    Ok(sock.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn probes_nonzero_kernel_limits() {
        let lim = probe_kernel_socket_limits();
        assert!(lim.wmem_max > 0);
        assert!(lim.rmem_max > 0);
    }

    #[test]
    fn tuned_listener_and_client_roundtrip() {
        let listener =
            bind_tuned_listener("127.0.0.1:0".parse().unwrap(), 4 * 1024 * 1024, 8).unwrap();
        let addr = listener.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).unwrap();
            s.write_all(&buf).unwrap();
        });
        let mut client = connect_tuned_tcp(
            addr,
            SocketRole::Data,
            4 * 1024 * 1024,
            Duration::from_secs(2),
        )
        .unwrap();
        client.write_all(b"ping").unwrap();
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"ping");
        t.join().unwrap();
    }
}
