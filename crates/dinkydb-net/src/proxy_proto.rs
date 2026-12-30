//! Zero-dependency, `#![forbid(unsafe_code)]` HAProxy PROXY Protocol v1 (text) & v2 (binary)
//! connection header parser (`https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt`).
//!
//! Security invariants:
//! - Strictly bounded header lengths (v1 <= 107 bytes, v2 payload <= 1024 bytes) to prevent OOM.
//! - Rejects malformed protocols, invalid IP/port tokens, truncated v2 frames, and non-PROXY
//!   signatures with [`ProxyProtoParse::Invalid`] so callers fail closed by dropping the socket.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// 12-byte HAProxy PROXY Protocol v2 binary signature (`\r\n\r\n\0\r\nQUIT\n`).
pub const PROXY_V2_SIG: &[u8; 12] = b"\r\n\r\n\x00\r\nQUIT\n";

/// Maximum legal length of a PROXY Protocol v1 text line including `\r\n` (spec §2.1).
pub const MAX_PROXY_V1_LEN: usize = 107;

/// Hard upper bound on PROXY Protocol v2 address + TLV payload bytes (defense against OOM).
pub const MAX_PROXY_V2_PAYLOAD: usize = 1024;

/// Incremental parse outcome for a buffered TCP connection prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyProtoParse {
    /// Complete, valid PROXY header parsed: drain `consumed` bytes from the stream prefix.
    /// `src` is `Some` for proxied TCP4/TCP6 endpoints, or `None` for v1 `UNKNOWN` / v2 `LOCAL`.
    Parsed {
        consumed: usize,
        src: Option<SocketAddr>,
    },
    /// Prefix matches a valid PROXY v1/v2 start, but more bytes must be read from the wire.
    Incomplete,
    /// Invalid or disallowed PROXY header; caller MUST drop the connection immediately.
    Invalid,
}

/// Parses a HAProxy PROXY Protocol v1 or v2 header from the beginning of `buf`.
pub fn parse_proxy_protocol_header(buf: &[u8]) -> ProxyProtoParse {
    if buf.is_empty() {
        return ProxyProtoParse::Incomplete;
    }

    // 1. Check PROXY Protocol v2 binary signature (`\r\n\r\n\0\r\nQUIT\n`)
    let v2_prefix_len = buf.len().min(PROXY_V2_SIG.len());
    if buf[..v2_prefix_len] == PROXY_V2_SIG[..v2_prefix_len] {
        return parse_v2(buf);
    }

    // 2. Check PROXY Protocol v1 text prefix (`PROXY `)
    const V1_PREFIX: &[u8] = b"PROXY ";
    let v1_prefix_len = buf.len().min(V1_PREFIX.len());
    if buf[..v1_prefix_len] == V1_PREFIX[..v1_prefix_len] {
        return parse_v1(buf);
    }

    ProxyProtoParse::Invalid
}

fn parse_v1(buf: &[u8]) -> ProxyProtoParse {
    if buf.len() < 6 {
        return ProxyProtoParse::Incomplete;
    }
    let scan_limit = buf.len().min(MAX_PROXY_V1_LEN);
    let mut crlf_pos = None;
    for i in 0..scan_limit.saturating_sub(1) {
        if buf[i] == b'\r' && buf[i + 1] == b'\n' {
            crlf_pos = Some(i);
            break;
        }
    }
    let Some(crlf) = crlf_pos else {
        return if buf.len() >= MAX_PROXY_V1_LEN {
            ProxyProtoParse::Invalid
        } else {
            ProxyProtoParse::Incomplete
        };
    };

    let Ok(line) = std::str::from_utf8(&buf[..crlf]) else {
        return ProxyProtoParse::Invalid;
    };
    let consumed = crlf + 2;

    // Spec §2.1: fields are single-space separated; no embedded CR/LF/NUL allowed.
    if line.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return ProxyProtoParse::Invalid;
    }
    let mut parts = line.split(' ');
    if parts.next() != Some("PROXY") {
        return ProxyProtoParse::Invalid;
    }
    let Some(proto) = parts.next() else {
        return ProxyProtoParse::Invalid;
    };

    match proto {
        "UNKNOWN" => ProxyProtoParse::Parsed {
            consumed,
            src: None,
        },
        "TCP4" => {
            let (Some(src_s), Some(dst_s), Some(sp_s), Some(dp_s), None) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) else {
                return ProxyProtoParse::Invalid;
            };
            let (Ok(src_ip), Ok(_dst_ip), Ok(src_port), Ok(_dst_port)) = (
                src_s.parse::<Ipv4Addr>(),
                dst_s.parse::<Ipv4Addr>(),
                sp_s.parse::<u16>(),
                dp_s.parse::<u16>(),
            ) else {
                return ProxyProtoParse::Invalid;
            };
            ProxyProtoParse::Parsed {
                consumed,
                src: Some(SocketAddr::new(IpAddr::V4(src_ip), src_port)),
            }
        }
        "TCP6" => {
            let (Some(src_s), Some(dst_s), Some(sp_s), Some(dp_s), None) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) else {
                return ProxyProtoParse::Invalid;
            };
            let (Ok(src_ip), Ok(_dst_ip), Ok(src_port), Ok(_dst_port)) = (
                src_s.parse::<Ipv6Addr>(),
                dst_s.parse::<Ipv6Addr>(),
                sp_s.parse::<u16>(),
                dp_s.parse::<u16>(),
            ) else {
                return ProxyProtoParse::Invalid;
            };
            ProxyProtoParse::Parsed {
                consumed,
                src: Some(SocketAddr::new(IpAddr::V6(src_ip), src_port)),
            }
        }
        _ => ProxyProtoParse::Invalid,
    }
}

fn parse_v2(buf: &[u8]) -> ProxyProtoParse {
    if buf.len() < 16 {
        return ProxyProtoParse::Incomplete;
    }
    let ver_cmd = buf[12];
    let version = ver_cmd >> 4;
    let cmd = ver_cmd & 0x0f;
    if version != 2 || (cmd != 0x00 && cmd != 0x01) {
        return ProxyProtoParse::Invalid;
    }

    let fam_proto = buf[13];
    let payload_len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
    if payload_len > MAX_PROXY_V2_PAYLOAD {
        return ProxyProtoParse::Invalid;
    }
    let total_len = 16 + payload_len;
    if buf.len() < total_len {
        return ProxyProtoParse::Incomplete;
    }

    // Command 0x00 = LOCAL (health check / keep original peer address)
    if cmd == 0x00 {
        return ProxyProtoParse::Parsed {
            consumed: total_len,
            src: None,
        };
    }

    // Command 0x01 = PROXY
    let payload = &buf[16..total_len];
    match fam_proto {
        0x00 => ProxyProtoParse::Parsed {
            consumed: total_len,
            src: None,
        },
        // AF_INET STREAM (0x11) or DGRAM (0x12): 4B src + 4B dst + 2B sport + 2B dport = 12B
        0x11 | 0x12 => {
            if payload.len() < 12 {
                return ProxyProtoParse::Invalid;
            }
            let src_ip = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
            let src_port = u16::from_be_bytes([payload[8], payload[9]]);
            ProxyProtoParse::Parsed {
                consumed: total_len,
                src: Some(SocketAddr::new(IpAddr::V4(src_ip), src_port)),
            }
        }
        // AF_INET6 STREAM (0x21) or DGRAM (0x22): 16B src + 16B dst + 2B sport + 2B dport = 36B
        0x21 | 0x22 => {
            if payload.len() < 36 {
                return ProxyProtoParse::Invalid;
            }
            let mut src_octets = [0u8; 16];
            src_octets.copy_from_slice(&payload[0..16]);
            let src_ip = Ipv6Addr::from(src_octets);
            let src_port = u16::from_be_bytes([payload[32], payload[33]]);
            ProxyProtoParse::Parsed {
                consumed: total_len,
                src: Some(SocketAddr::new(IpAddr::V6(src_ip), src_port)),
            }
        }
        // AF_UNIX (0x31/0x32): 108B src + 108B dst = 216B -> keep peer socket address
        0x31 | 0x32 => {
            if payload.len() < 216 {
                return ProxyProtoParse::Invalid;
            }
            ProxyProtoParse::Parsed {
                consumed: total_len,
                src: None,
            }
        }
        _ => ProxyProtoParse::Invalid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_v1_tcp4_tcp6_unknown_and_rejects_malformed() {
        let tcp4 = b"PROXY TCP4 192.0.2.66 192.0.2.77 1111 2222\r\nGET / HTTP/1.1\r\n";
        assert_eq!(
            parse_proxy_protocol_header(tcp4),
            ProxyProtoParse::Parsed {
                consumed: 44,
                src: Some("192.0.2.66:1111".parse().unwrap()),
            }
        );

        let tcp6 = b"PROXY TCP6 2001:DB8::21f:5bff:febf:ce22:8a2e 2001:DB8::1 3333 4444\r\n";
        assert_eq!(
            parse_proxy_protocol_header(tcp6),
            ProxyProtoParse::Parsed {
                consumed: tcp6.len(),
                src: Some("[2001:db8::21f:5bff:febf:ce22:8a2e]:3333".parse().unwrap()),
            }
        );

        let unk = b"PROXY UNKNOWN ignored extra\r\nGET /";
        assert_eq!(
            parse_proxy_protocol_header(unk),
            ProxyProtoParse::Parsed {
                consumed: 29,
                src: None,
            }
        );

        assert_eq!(
            parse_proxy_protocol_header(b"PROXY FOO 192.0.2.1 192.0.2.2 1 2\r\n"),
            ProxyProtoParse::Invalid
        );
        assert_eq!(
            parse_proxy_protocol_header(b"GET / HTTP/1.1\r\n"),
            ProxyProtoParse::Invalid
        );
        assert_eq!(
            parse_proxy_protocol_header(b"PROXY TCP4 192.0.2.1"),
            ProxyProtoParse::Incomplete
        );
    }

    #[test]
    fn parses_v2_binary_tcp4_tcp6_local_and_rejects_bad_frames() {
        let mut v2 = Vec::from(&PROXY_V2_SIG[..]);
        v2.push(0x21); // version 2, PROXY
        v2.push(0x11); // AF_INET STREAM
        v2.extend_from_slice(&12u16.to_be_bytes());
        v2.extend_from_slice(&[198, 51, 100, 10, 198, 51, 100, 20, 0x01, 0xF0, 0x01, 0xF1]);
        v2.extend_from_slice(b"GET / HTTP/1.1\r\n");

        assert_eq!(
            parse_proxy_protocol_header(&v2),
            ProxyProtoParse::Parsed {
                consumed: 28,
                src: Some("198.51.100.10:496".parse().unwrap()),
            }
        );

        // Truncated header -> Incomplete
        assert_eq!(
            parse_proxy_protocol_header(&v2[..20]),
            ProxyProtoParse::Incomplete
        );

        // Invalid command nibble -> Invalid
        let mut bad_cmd = v2.clone();
        bad_cmd[12] = 0x25;
        assert_eq!(
            parse_proxy_protocol_header(&bad_cmd),
            ProxyProtoParse::Invalid
        );

        // LOCAL command -> Parsed { src: None }
        let mut local = Vec::from(&PROXY_V2_SIG[..]);
        local.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
        assert_eq!(
            parse_proxy_protocol_header(&local),
            ProxyProtoParse::Parsed {
                consumed: 16,
                src: None,
            }
        );
    }
}
