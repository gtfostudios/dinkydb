//! Compact IPv4/IPv6 CIDR parsing, normalization (unmapping `::ffff:a.b.c.d`), and set matching.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to plain `IpAddr::V4` so callers
/// never suffer ACL/ban/SSRF bypasses through dual-stack sockets.
#[inline]
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Strictly parses an IP address (stripping optional `[...]` brackets and `%zone` identifiers),
/// rejecting octal/ambiguous forms and normalizing IPv4-mapped IPv6 addresses.
pub fn parse_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim();
    if trimmed.is_empty() {
        return None;
    }
    let no_zone = trimmed.split('%').next().unwrap_or(trimmed);
    no_zone.parse::<IpAddr>().ok().map(normalize_ip)
}

/// Compact `Copy` IPv4/IPv6 CIDR network matcher (zero heap allocations).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpCidr {
    V4 { net: u32, mask: u32, prefix: u8 },
    V6 { net: u128, mask: u128, prefix: u8 },
}

impl IpCidr {
    /// Parses `"192.0.2.0/24"`, `"2001:db8::/32"`, or a bare host IP (`"198.51.100.1"` -> `/32`).
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        if let Some((ip_part, pfx_part)) = s.split_once('/') {
            let ip = parse_ip(ip_part)?;
            let prefix: u8 = pfx_part.trim().parse().ok()?;
            Self::from_ip_prefix(ip, prefix)
        } else {
            let ip = parse_ip(s)?;
            match ip {
                IpAddr::V4(_) => Self::from_ip_prefix(ip, 32),
                IpAddr::V6(_) => Self::from_ip_prefix(ip, 128),
            }
        }
    }

    /// Constructs a canonical (host-bits-masked) CIDR from an IP and prefix length.
    pub fn from_ip_prefix(ip: IpAddr, prefix: u8) -> Option<Self> {
        match normalize_ip(ip) {
            IpAddr::V4(v4) if prefix <= 32 => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                Some(Self::V4 {
                    net: u32::from(v4) & mask,
                    mask,
                    prefix,
                })
            }
            IpAddr::V6(v6) if prefix <= 128 => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                Some(Self::V6 {
                    net: u128::from(v6) & mask,
                    mask,
                    prefix,
                })
            }
            _ => None,
        }
    }

    /// Returns `true` if `ip` (after IPv4-mapped normalization) belongs to this CIDR.
    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, normalize_ip(ip)) {
            (Self::V4 { net, mask, .. }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == net,
            (Self::V6 { net, mask, .. }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == net,
            _ => false,
        }
    }

    /// Returns `true` if `self` and `other` share at least one IP address.
    #[inline]
    pub fn overlaps(&self, other: &Self) -> bool {
        match (*self, *other) {
            (
                Self::V4 {
                    net: n1, mask: m1, ..
                },
                Self::V4 {
                    net: n2, mask: m2, ..
                },
            ) => {
                let common_mask = m1 & m2;
                (n1 & common_mask) == (n2 & common_mask)
            }
            (
                Self::V6 {
                    net: n1, mask: m1, ..
                },
                Self::V6 {
                    net: n2, mask: m2, ..
                },
            ) => {
                let common_mask = m1 & m2;
                (n1 & common_mask) == (n2 & common_mask)
            }
            _ => false,
        }
    }

    /// Returns the canonical network base address.
    #[inline]
    pub fn network(&self) -> IpAddr {
        match *self {
            Self::V4 { net, .. } => IpAddr::V4(Ipv4Addr::from(net)),
            Self::V6 { net, .. } => IpAddr::V6(Ipv6Addr::from(net)),
        }
    }

    /// Returns the last (broadcast / highest) address in this CIDR.
    #[inline]
    pub fn broadcast(&self) -> IpAddr {
        match *self {
            Self::V4 { net, mask, .. } => IpAddr::V4(Ipv4Addr::from(net | !mask)),
            Self::V6 { net, mask, .. } => IpAddr::V6(Ipv6Addr::from(net | !mask)),
        }
    }

    /// Returns the prefix length (`0..=32` for IPv4, `0..=128` for IPv6).
    #[inline]
    pub const fn prefix_len(&self) -> u8 {
        match *self {
            Self::V4 { prefix, .. } | Self::V6 { prefix, .. } => prefix,
        }
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network(), self.prefix_len())
    }
}

/// Computes the containing `/24` (IPv4) or `/64` (IPv6) subnet for `ip`.
pub fn escalation_subnet(ip: IpAddr) -> Option<IpCidr> {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => IpCidr::from_ip_prefix(IpAddr::V4(v4), 24),
        IpAddr::V6(v6) => IpCidr::from_ip_prefix(IpAddr::V6(v6), 64),
    }
}

/// Compiled CIDR allowlist/blocklist separating IPv4 and IPv6 slices in a packed SoA layout
/// (`v4`: 8B/entry, `v6`: 32B/entry) so `contains()` scans dense `(net, mask)` pairs with 1.5x
/// higher cache-line density and clean SIMD auto-vectorization (prefixes split into cold arrays).
#[derive(Debug, Clone, Default)]
pub struct CidrSet {
    v4: Vec<(u32, u32)>,
    v4_prefix: Vec<u8>,
    v6: Vec<(u128, u128)>,
    v6_prefix: Vec<u8>,
}

impl CidrSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a `CidrSet` from CIDR or bare-IP strings; fails closed on any malformed entry.
    pub fn from_entries<S: AsRef<str>>(entries: &[S]) -> Result<Self, String> {
        let mut set = Self::new();
        for raw in entries {
            let tok = raw.as_ref().trim();
            if tok.is_empty() {
                continue;
            }
            let Some(cidr) = IpCidr::parse(tok) else {
                return Err(format!("invalid CIDR or IP entry: '{tok}'"));
            };
            set.push(cidr);
        }
        Ok(set)
    }

    /// Inserts a CIDR into the set (deduplicating exact entries).
    pub fn push(&mut self, cidr: IpCidr) {
        match cidr {
            IpCidr::V4 { net, mask, prefix } => {
                let pair = (net, mask);
                if !self.v4.contains(&pair) {
                    self.v4.push(pair);
                    self.v4_prefix.push(prefix);
                }
            }
            IpCidr::V6 { net, mask, prefix } => {
                let pair = (net, mask);
                if !self.v6.contains(&pair) {
                    self.v6.push(pair);
                    self.v6_prefix.push(prefix);
                }
            }
        }
    }

    /// Ensures loopback (`127.0.0.0/8` and `::1/128`) are always present.
    pub fn with_loopback_guard(mut self) -> Self {
        if let Some(v4) = IpCidr::parse("127.0.0.0/8") {
            self.push(v4);
        }
        if let Some(v6) = IpCidr::parse("::1/128") {
            self.push(v6);
        }
        self
    }

    /// Returns `true` if `ip` matches any CIDR in this set (normalizing `::ffff:` mapped IPv6).
    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match normalize_ip(ip) {
            IpAddr::V4(v4) => {
                let raw = u32::from(v4);
                self.v4.iter().any(|&(net, mask)| (raw & mask) == net)
            }
            IpAddr::V6(v6) => {
                let raw = u128::from(v6);
                self.v6.iter().any(|&(net, mask)| (raw & mask) == net)
            }
        }
    }

    /// Returns `true` if `candidate` overlaps any protected CIDR in this set.
    pub fn overlaps(&self, candidate: &IpCidr) -> bool {
        match *candidate {
            IpCidr::V4 { .. } => {
                self.v4
                    .iter()
                    .zip(self.v4_prefix.iter())
                    .any(|(&(net, mask), &prefix)| {
                        IpCidr::V4 { net, mask, prefix }.overlaps(candidate)
                    })
            }
            IpCidr::V6 { .. } => {
                self.v6
                    .iter()
                    .zip(self.v6_prefix.iter())
                    .any(|(&(net, mask), &prefix)| {
                        IpCidr::V6 { net, mask, prefix }.overlaps(candidate)
                    })
            }
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_set_handles_v4_v6_mapped_and_overlaps() {
        let set = CidrSet::from_entries(&["192.0.2.0/24", "2001:db8::/32", "198.51.100.7"])
            .unwrap()
            .with_loopback_guard();

        assert!(set.contains(parse_ip("192.0.2.42").unwrap()));
        assert!(set.contains(parse_ip("::ffff:192.0.2.42").unwrap()));
        assert!(set.contains(parse_ip("[2001:db8::1]").unwrap()));
        assert!(set.contains(parse_ip("127.0.0.1").unwrap()));
        assert!(set.contains(parse_ip("::1").unwrap()));
        assert!(!set.contains(parse_ip("203.0.113.1").unwrap()));

        // Rejects octal-ambiguous IPv4
        assert!(parse_ip("192.030.0.6").is_none());

        // Overlap detection prevents banning a wider subnet that covers protected IPs
        let wide = IpCidr::parse("192.0.0.0/16").unwrap();
        assert!(set.overlaps(&wide));
        let disjoint = IpCidr::parse("203.0.113.0/24").unwrap();
        assert!(!set.overlaps(&disjoint));

        let esc = escalation_subnet(parse_ip("::ffff:198.51.100.77").unwrap()).unwrap();
        assert_eq!(esc.to_string(), "198.51.100.0/24");
    }
}
