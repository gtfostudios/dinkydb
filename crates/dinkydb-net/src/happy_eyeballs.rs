//! RFC 8305 Happy Eyeballs v2 address interleaving and optional Tokio staggered TCP racer.
//!
//! `interleave_happy_eyeballs_addrs` is zero-dependency and always available; enable the `tokio`
//! feature to use [`connect_happy_eyeballs`].

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::time::Duration;

/// RFC 8305 §5 recommended Connection Attempt Delay (`250 ms`).
pub const HAPPY_EYEBALLS_DEFAULT_DELAY: Duration = Duration::from_millis(250);

/// Interleaves IPv6 and IPv4 candidate addresses (`v6, v4, v6, v4, ...`) per RFC 8305 §4,
/// preserving relative order within each address family.
#[must_use]
pub fn interleave_happy_eyeballs_addrs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    for &addr in addrs {
        if addr.is_ipv6() {
            v6.push(addr);
        } else {
            v4.push(addr);
        }
    }
    let mut out = Vec::with_capacity(addrs.len());
    let mut i6 = 0usize;
    let mut i4 = 0usize;
    while i6 < v6.len() || i4 < v4.len() {
        if i6 < v6.len() {
            out.push(v6[i6]);
            i6 += 1;
        }
        if i4 < v4.len() {
            out.push(v4[i4]);
            i4 += 1;
        }
    }
    out
}

/// RFC 8305 §5 Happy Eyeballs v2 staggered TCP connection racer.
///
/// Fast-paths single-address targets with zero extra allocations, launches the next candidate
/// immediately when an active attempt fails, and cancels losing sockets automatically by dropping
/// their `Connect` futures as soon as the first handshake completes.
///
/// # Errors
/// Returns `std::io::Error` if `addrs` is empty or every candidate connection attempt fails.
#[cfg(feature = "tokio")]
pub async fn connect_happy_eyeballs(
    addrs: &[SocketAddr],
    stagger_delay: Duration,
) -> std::io::Result<tokio::net::TcpStream> {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::Poll;
    use tokio::net::TcpStream;

    if addrs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "no resolved socket addresses",
        ));
    }
    if addrs.len() == 1 {
        let tcp = TcpStream::connect(addrs[0]).await?;
        let _ = tcp.set_nodelay(true);
        return Ok(tcp);
    }

    let ordered = interleave_happy_eyeballs_addrs(addrs);
    type ConnectFut = Pin<Box<dyn Future<Output = std::io::Result<TcpStream>> + Send>>;
    let mut in_flight: Vec<ConnectFut> = Vec::with_capacity(ordered.len().min(4));
    let mut next_idx = 1usize;
    in_flight.push(Box::pin(TcpStream::connect(ordered[0])));
    let mut stagger_timer: Option<Pin<Box<tokio::time::Sleep>>> =
        (next_idx < ordered.len()).then(|| Box::pin(tokio::time::sleep(stagger_delay)));
    let mut last_err: Option<std::io::Error> = None;

    std::future::poll_fn(|cx| loop {
        let mut progressed = false;
        let mut idx = 0usize;
        while idx < in_flight.len() {
            match in_flight[idx].as_mut().poll(cx) {
                Poll::Ready(Ok(tcp)) => {
                    let _ = tcp.set_nodelay(true);
                    return Poll::Ready(Ok(tcp));
                }
                Poll::Ready(Err(e)) => {
                    last_err = Some(e);
                    drop(in_flight.swap_remove(idx));
                    progressed = true;
                    // RFC 8305 §5: immediate failure launches the next candidate immediately.
                    if in_flight.is_empty() && next_idx < ordered.len() {
                        let target = ordered[next_idx];
                        next_idx += 1;
                        in_flight.push(Box::pin(TcpStream::connect(target)));
                        stagger_timer = (next_idx < ordered.len())
                            .then(|| Box::pin(tokio::time::sleep(stagger_delay)));
                    }
                }
                Poll::Pending => {
                    idx += 1;
                }
            }
        }

        if next_idx < ordered.len() {
            if let Some(timer) = stagger_timer.as_mut() {
                if timer.as_mut().poll(cx).is_ready() {
                    let target = ordered[next_idx];
                    next_idx += 1;
                    in_flight.push(Box::pin(TcpStream::connect(target)));
                    stagger_timer = (next_idx < ordered.len())
                        .then(|| Box::pin(tokio::time::sleep(stagger_delay)));
                    progressed = true;
                }
            }
        }

        if in_flight.is_empty() && next_idx >= ordered.len() {
            return Poll::Ready(Err(last_err.take().unwrap_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotConnected, "connect failed")
            })));
        }
        if !progressed {
            return Poll::Pending;
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn interleaves_ipv6_first_with_ipv4() {
        let v4_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
        let v4_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)), 443);
        let v6_1 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443);
        let v6_2 = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1)),
            443,
        );

        let interleaved = interleave_happy_eyeballs_addrs(&[v4_1, v4_2, v6_1, v6_2]);
        assert_eq!(interleaved, vec![v6_1, v4_1, v6_2, v4_2]);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn happy_eyeballs_falls_back_to_live_listener() {
        let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = dead.local_addr().unwrap();
        drop(dead);

        let live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live.local_addr().unwrap();
        let accept = tokio::spawn(async move { live.accept().await });

        let stream = connect_happy_eyeballs(&[closed_addr, live_addr], Duration::from_millis(50))
            .await
            .expect("should connect to fallback addr");
        assert_eq!(stream.peer_addr().unwrap(), live_addr);
        let _ = accept.await;
    }
}
