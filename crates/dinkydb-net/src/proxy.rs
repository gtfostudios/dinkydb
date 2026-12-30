//! Apache `mod_remoteip`-compatible right-to-left trusted proxy IP resolver.
//!
//! Resolves the effective client IP (`useragent_ip`) while keeping the raw TCP socket peer
//! (`peer_ip`) distinct and blocking untrusted/external proxies from spoofing RFC 1918/loopback IPs.

use std::net::IpAddr;

use crate::cidr::{normalize_ip, parse_ip, CidrSet};
use crate::ssrf::is_private_ip;

/// Result of trusted-proxy header resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteIpResult {
    /// Raw TCP socket peer address (Apache `CONN_REMOTE_ADDR`).
    pub peer_ip: IpAddr,
    /// Resolved effective client IP (Apache `REMOTE_ADDR` / `useragent_ip`).
    pub client_ip: IpAddr,
    /// Trusted proxy hops consumed while walking the header right-to-left.
    pub proxies_traversed: Vec<IpAddr>,
    /// True if `client_ip` was updated from a trusted proxy header.
    pub rewritten: bool,
}

/// Walks a proxy IP header (e.g. `CF-Connecting-IP` or `X-Forwarded-For`) right-to-left.
///
/// Mirrors Apache `mod_remoteip.c`:
/// 1. Only inspects the header if `peer_ip` belongs to `trusted_proxies` or `internal_proxies`.
/// 2. Walks comma-separated entries right-to-left while each hop is trusted.
/// 3. External (`trusted_proxies` only, NOT in `internal_proxies`) hops are **forbidden** from
///    asserting a private/loopback/link-local client IP (blocks external LAN-ACL spoofing!).
pub fn resolve_remote_ip(
    peer_ip: IpAddr,
    header_val: Option<&str>,
    trusted_proxies: &CidrSet,
    internal_proxies: Option<&CidrSet>,
) -> RemoteIpResult {
    let peer = normalize_ip(peer_ip);
    let mut result = RemoteIpResult {
        peer_ip: peer,
        client_ip: peer,
        proxies_traversed: Vec::new(),
        rewritten: false,
    };

    let Some(raw) = header_val.map(str::trim).filter(|s| !s.is_empty()) else {
        return result;
    };

    let is_internal = |ip: IpAddr| internal_proxies.is_some_and(|s| s.contains(ip));
    let is_trusted = |ip: IpAddr| is_internal(ip) || trusted_proxies.contains(ip);

    if !is_trusted(peer) {
        return result;
    }

    let mut current_hop = peer;
    for tok in raw.rsplit(',') {
        let Some(candidate) = parse_ip(tok) else {
            // Stop walking on malformed hop (fail-closed, keep last valid IP).
            break;
        };

        // Security invariant: an external (non-internal) proxy cannot spoof a private/LAN IP!
        if !is_internal(current_hop) && is_private_ip(candidate) {
            break;
        }

        result.proxies_traversed.push(current_hop);
        result.client_ip = candidate;
        result.rewritten = true;

        if !is_trusted(candidate) {
            break;
        }
        current_hop = candidate;
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_ip_walks_right_to_left_and_blocks_external_lan_spoofing() {
        let trusted = CidrSet::from_entries(&["198.51.100.0/24"]).unwrap();
        let internal = CidrSet::from_entries(&["127.0.0.1/8"]).unwrap();

        // Untrusted peer cannot spoof client IP
        let r1 = resolve_remote_ip(
            parse_ip("203.0.113.5").unwrap(),
            Some("1.1.1.1"),
            &trusted,
            Some(&internal),
        );
        assert_eq!(r1.client_ip, parse_ip("203.0.113.5").unwrap());
        assert!(!r1.rewritten);

        // Trusted external proxy forwarding a public client IP succeeds
        let r2 = resolve_remote_ip(
            parse_ip("198.51.100.10").unwrap(),
            Some("8.8.8.8, 198.51.100.20"),
            &trusted,
            Some(&internal),
        );
        assert_eq!(r2.client_ip, parse_ip("8.8.8.8").unwrap());
        assert!(r2.rewritten);
        assert_eq!(r2.proxies_traversed.len(), 2);

        // External (non-internal) trusted proxy CANNOT spoof a private LAN IP!
        let r3 = resolve_remote_ip(
            parse_ip("198.51.100.10").unwrap(),
            Some("192.168.1.50"),
            &trusted,
            Some(&internal),
        );
        assert_eq!(r3.client_ip, parse_ip("198.51.100.10").unwrap());
        assert!(!r3.rewritten);

        // Internal loopback proxy CAN forward a private LAN IP
        let r4 = resolve_remote_ip(
            parse_ip("127.0.0.1").unwrap(),
            Some("192.168.1.50"),
            &trusted,
            Some(&internal),
        );
        assert_eq!(r4.client_ip, parse_ip("192.168.1.50").unwrap());
        assert!(r4.rewritten);
    }
}
