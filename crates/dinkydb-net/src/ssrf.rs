//! RFC-strict private, loopback, link-local, and SSRF bogon IP classification.

use std::net::IpAddr;

use crate::cidr::{normalize_ip, parse_ip};

/// Returns `true` if `ip` is loopback (`127.0.0.0/8` or `::1`, including `::ffff:127.x.x.x`).
#[inline]
pub fn is_loopback_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

/// Returns `true` if `ip` is private/local (RFC 1918, loopback, link-local, unspecified,
/// RFC 6598 CGNAT `100.64.0.0/10`, IPv6 ULA `fc00::/7`, IPv6 link-local `fe80::/10`).
#[inline]
pub fn is_private_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || (a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

/// Strict SSRF bogon classifier: returns `true` for all private/local ranges PLUS
/// `0.0.0.0/8`, IETF protocol/documentation/benchmark ranges (`192.0.0/24`, `192.0.2/24`,
/// `198.18/15`, `198.51.100/24`, `203.0.113/24`), multicast (`224/4`, `ff00::/8`),
/// broadcast/reserved (`240/4`), and IPv6 documentation (`2001:db8::/32`).
#[inline]
pub fn is_private_or_reserved(ip: IpAddr) -> bool {
    if is_private_ip(ip) {
        return true;
    }
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            a == 0
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || a >= 240
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (b == 18 || b == 19))
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_multicast()
                || (segs[0] == 0x2001 && segs[1] == 0x0db8) // 2001:db8::/32 documentation
                || (segs[0] & 0xffc0) == 0xfec0 // deprecated site-local
        }
    }
}

/// Convenience helper for log/telemetry pipelines: returns `true` only if `raw` parses as private/loopback.
pub fn is_private_or_loopback_str(raw: &str) -> bool {
    parse_ip(raw).is_some_and(is_private_ip)
}

/// Returns `true` for reserved local/internal hostnames (`localhost`, `*.localhost`, `*.local`,
/// `*.internal`, `*.home.arpa`, `*.lan`, `metadata.google.internal`) that must never be reached
/// by SSRF-guarded outbound HTTP/DNS fetchers.
pub fn is_blocked_internal_host(host: &str) -> bool {
    let trimmed = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower == "localhost"
        || lower == "metadata.google.internal"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa")
        || lower.ends_with(".lan")
}

/// Connect-time DNS-rebinding TOCTOU guard: validates `host` and every resolved `SocketAddr`,
/// returning the pinned `Vec<SocketAddr>` safe to pass directly to `TcpStream::connect`.
pub fn validate_connect_addrs(
    host: &str,
    addrs: &[std::net::SocketAddr],
    block_private: bool,
) -> Result<Vec<std::net::SocketAddr>, String> {
    if block_private && is_blocked_internal_host(host) {
        return Err(format!("blocked internal hostname '{host}'"));
    }
    if addrs.is_empty() {
        return Err(format!("DNS resolution returned no addresses for '{host}'"));
    }
    let mut allowed = Vec::with_capacity(addrs.len());
    for &addr in addrs {
        if block_private && is_private_or_reserved(addr.ip()) {
            return Err(format!(
                "blocked private/reserved resolved IP {} for '{host}'",
                addr.ip()
            ));
        }
        allowed.push(addr);
    }
    Ok(allowed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_private_bogon_and_public_ips() {
        for priv_ip in [
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.5",
            "::ffff:192.168.1.5",
            "100.64.0.1",
            "169.254.169.254",
            "fc00::1",
            "fe80::1%eth0",
        ] {
            let ip = parse_ip(priv_ip).unwrap();
            assert!(is_private_ip(ip), "expected private: {priv_ip}");
            assert!(is_private_or_reserved(ip), "expected reserved: {priv_ip}");
        }

        for bogon_ip in [
            "0.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "2001:db8::1",
            "ff02::1",
        ] {
            let ip = parse_ip(bogon_ip).unwrap();
            assert!(is_private_or_reserved(ip), "expected bogon: {bogon_ip}");
        }

        for public_ip in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
        ] {
            let ip = parse_ip(public_ip).unwrap();
            assert!(!is_private_ip(ip), "expected public: {public_ip}");
            assert!(
                !is_private_or_reserved(ip),
                "expected non-reserved: {public_ip}"
            );
        }
    }
}
