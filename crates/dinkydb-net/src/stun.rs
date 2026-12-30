//! Pure-Rust RFC 5389 STUN Binding Request parser & `XOR-MAPPED-ADDRESS` response builder.
//!
//! Zero dependencies, `#![forbid(unsafe_code)]`. Designed for LAN-local WebRTC ICE reflection
//! without relying on external public STUN servers. Rejects non-Binding-Request, bad-cookie,
//! truncated, or unaligned packets so it cannot act as a generic UDP amplifier/reflector.

#![forbid(unsafe_code)]

use std::net::{IpAddr, SocketAddr};

/// Standard RFC 5389 STUN UDP port.
pub const STUN_DEFAULT_PORT: u16 = 3478;

/// RFC 5389 fixed magic cookie (`0x2112A442`).
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;

const STUN_HEADER_LEN: usize = 20;
const MSG_BINDING_REQUEST: u16 = 0x0001;
const MSG_BINDING_SUCCESS: u16 = 0x0101;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const ATTR_SOFTWARE: u16 = 0x8022;
const ADDR_FAMILY_IPV4: u8 = 0x01;
const ADDR_FAMILY_IPV6: u8 = 0x02;

/// Validates an RFC 5389 STUN Binding Request and returns its 12-byte transaction ID.
///
/// Returns `None` for any non-STUN packet, wrong message type, wrong magic cookie,
/// truncated length, or unaligned attribute length.
#[must_use]
pub fn parse_binding_request(packet: &[u8]) -> Option<[u8; 12]> {
    if packet.len() < STUN_HEADER_LEN {
        return None;
    }
    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    // RFC 5389 §6: top two bits MUST be 0b00 for STUN packets.
    if (msg_type & 0xC000) != 0 || msg_type != MSG_BINDING_REQUEST {
        return None;
    }
    let msg_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if msg_len % 4 != 0 || STUN_HEADER_LEN + msg_len > packet.len() {
        return None;
    }
    let magic = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if magic != STUN_MAGIC_COOKIE {
        return None;
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&packet[8..20]);
    Some(tx_id)
}

/// Builds an RFC 5389 STUN Binding Success Response (`0x0101`) with `XOR-MAPPED-ADDRESS`
/// (IPv4 or IPv6) and an optional 4-byte padded `SOFTWARE` attribute.
#[must_use]
pub fn build_binding_response(
    tx_id: [u8; 12],
    peer: SocketAddr,
    software: Option<&str>,
) -> Vec<u8> {
    let magic_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
    let mut attrs = Vec::with_capacity(64);

    // 1. Encode XOR-MAPPED-ADDRESS (0x0020)
    let xport = peer.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    attrs.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    match peer.ip() {
        IpAddr::V4(v4) => {
            attrs.extend_from_slice(&8u16.to_be_bytes());
            attrs.push(0);
            attrs.push(ADDR_FAMILY_IPV4);
            attrs.extend_from_slice(&xport.to_be_bytes());
            let octets = v4.octets();
            for i in 0..4 {
                attrs.push(octets[i] ^ magic_bytes[i]);
            }
        }
        IpAddr::V6(v6) => {
            attrs.extend_from_slice(&20u16.to_be_bytes());
            attrs.push(0);
            attrs.push(ADDR_FAMILY_IPV6);
            attrs.extend_from_slice(&xport.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&magic_bytes);
            mask[4..16].copy_from_slice(&tx_id);
            let octets = v6.octets();
            for i in 0..16 {
                attrs.push(octets[i] ^ mask[i]);
            }
        }
    }

    // 2. Encode optional SOFTWARE attribute (padded to 4-byte boundary)
    if let Some(sw) = software {
        let bytes = sw.as_bytes();
        let len = bytes.len().min(128);
        if len > 0 {
            attrs.extend_from_slice(&ATTR_SOFTWARE.to_be_bytes());
            attrs.extend_from_slice(&(len as u16).to_be_bytes());
            attrs.extend_from_slice(&bytes[..len]);
            let pad = (4 - (len % 4)) % 4;
            attrs.resize(attrs.len() + pad, 0);
        }
    }

    // 3. Prepend 20-byte STUN header
    let mut resp = Vec::with_capacity(STUN_HEADER_LEN + attrs.len());
    resp.extend_from_slice(&MSG_BINDING_SUCCESS.to_be_bytes());
    resp.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    resp.extend_from_slice(&magic_bytes);
    resp.extend_from_slice(&tx_id);
    resp.extend_from_slice(&attrs);
    resp
}

/// Builds an RFC 5389 STUN Binding Request (`0x0001`) with a 12-byte transaction ID.
#[must_use]
pub fn build_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; STUN_HEADER_LEN];
    pkt[0..2].copy_from_slice(&MSG_BINDING_REQUEST.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(&tx_id);
    pkt
}

/// Parses an RFC 5389 STUN Binding Success Response (`0x0101`) matching `expected_tx_id`
/// and extracts the reflected `XOR-MAPPED-ADDRESS` (IPv4 or IPv6).
#[must_use]
pub fn parse_binding_response(packet: &[u8], expected_tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if packet.len() < STUN_HEADER_LEN {
        return None;
    }
    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    if (msg_type & 0xC000) != 0 || msg_type != MSG_BINDING_SUCCESS {
        return None;
    }
    let msg_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if msg_len % 4 != 0 || STUN_HEADER_LEN + msg_len > packet.len() {
        return None;
    }
    let magic_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
    if packet[4..8] != magic_bytes || packet[8..20] != *expected_tx_id {
        return None;
    }

    let end = STUN_HEADER_LEN + msg_len;
    let mut pos = STUN_HEADER_LEN;
    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let attr_len = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]) as usize;
        pos += 4;
        if pos + attr_len > end {
            return None;
        }
        if attr_type == ATTR_XOR_MAPPED_ADDRESS && attr_len >= 8 {
            let family = packet[pos + 1];
            let xport = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
            let port = xport ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            if family == ADDR_FAMILY_IPV4 && attr_len == 8 {
                let ip = std::net::Ipv4Addr::new(
                    packet[pos + 4] ^ magic_bytes[0],
                    packet[pos + 5] ^ magic_bytes[1],
                    packet[pos + 6] ^ magic_bytes[2],
                    packet[pos + 7] ^ magic_bytes[3],
                );
                return Some(SocketAddr::new(IpAddr::V4(ip), port));
            } else if family == ADDR_FAMILY_IPV6 && attr_len == 20 {
                let mut mask = [0u8; 16];
                mask[..4].copy_from_slice(&magic_bytes);
                mask[4..16].copy_from_slice(expected_tx_id);
                let mut octets = [0u8; 16];
                for i in 0..16 {
                    octets[i] = packet[pos + 4 + i] ^ mask[i];
                }
                return Some(SocketAddr::new(
                    IpAddr::V6(std::net::Ipv6Addr::from(octets)),
                    port,
                ));
            }
        }
        let pad = (4 - (attr_len % 4)) % 4;
        pos = pos.saturating_add(attr_len).saturating_add(pad);
    }
    None
}

/// Parses an incoming UDP datagram as a STUN Binding Request and returns the wire response
/// if valid, or `None` if the packet should be silently dropped.
#[must_use]
pub fn handle_stun_packet(
    packet: &[u8],
    peer: SocketAddr,
    software: Option<&str>,
) -> Option<Vec<u8>> {
    let tx_id = parse_binding_request(packet)?;
    Some(build_binding_response(tx_id, peer, software))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn make_binding_req(tx_id: [u8; 12]) -> Vec<u8> {
        let mut p = Vec::with_capacity(20);
        p.extend_from_slice(&MSG_BINDING_REQUEST.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        p.extend_from_slice(&tx_id);
        p
    }

    #[test]
    fn roundtrips_ipv4_and_ipv6_xor_mapped_address() {
        let tx_id = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
        ];
        let req = make_binding_req(tx_id);

        // IPv4 with non-4-aligned SOFTWARE string ("lemmein" = 7 bytes -> 1 pad byte)
        let peer4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40)), 54321);
        let resp4 = handle_stun_packet(&req, peer4, Some("lemmein")).unwrap();
        assert_eq!(
            u16::from_be_bytes([resp4[0], resp4[1]]),
            MSG_BINDING_SUCCESS
        );
        let body_len = u16::from_be_bytes([resp4[2], resp4[3]]) as usize;
        assert_eq!(body_len % 4, 0);
        assert_eq!(resp4.len(), 20 + body_len);
        assert_eq!(&resp4[4..8], &STUN_MAGIC_COOKIE.to_be_bytes());
        assert_eq!(&resp4[8..20], &tx_id);

        // Decode XOR-MAPPED-ADDRESS (attr starts at offset 20)
        assert_eq!(
            u16::from_be_bytes([resp4[20], resp4[21]]),
            ATTR_XOR_MAPPED_ADDRESS
        );
        assert_eq!(u16::from_be_bytes([resp4[22], resp4[23]]), 8);
        assert_eq!(resp4[25], ADDR_FAMILY_IPV4);
        let xport = u16::from_be_bytes([resp4[26], resp4[27]]);
        assert_eq!(xport ^ 0x2112, 54321);
        let magic = STUN_MAGIC_COOKIE.to_be_bytes();
        let ip4 = Ipv4Addr::new(
            resp4[28] ^ magic[0],
            resp4[29] ^ magic[1],
            resp4[30] ^ magic[2],
            resp4[31] ^ magic[3],
        );
        assert_eq!(ip4, Ipv4Addr::new(10, 20, 30, 40));

        // Verify SOFTWARE attribute & padding (starts at offset 32)
        assert_eq!(u16::from_be_bytes([resp4[32], resp4[33]]), ATTR_SOFTWARE);
        assert_eq!(u16::from_be_bytes([resp4[34], resp4[35]]), 7);
        assert_eq!(&resp4[36..43], b"lemmein");
        assert_eq!(&resp4[43..44], &[0]);

        // IPv6 round-trip
        let v6 = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0042);
        let peer6 = SocketAddr::new(IpAddr::V6(v6), 40000);
        let resp6 = handle_stun_packet(&req, peer6, None).unwrap();
        assert_eq!(u16::from_be_bytes([resp6[22], resp6[23]]), 20);
        assert_eq!(resp6[25], ADDR_FAMILY_IPV6);
        assert_eq!(u16::from_be_bytes([resp6[26], resp6[27]]) ^ 0x2112, 40000);
        let mut mask = [0u8; 16];
        mask[..4].copy_from_slice(&magic);
        mask[4..16].copy_from_slice(&tx_id);
        let mut out6 = [0u8; 16];
        for i in 0..16 {
            out6[i] = resp6[28 + i] ^ mask[i];
        }
        assert_eq!(Ipv6Addr::from(out6), v6);
    }

    #[test]
    fn client_request_and_response_roundtrip_and_rejects_mismatch() {
        let tx = [0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8];
        let req = build_binding_request(tx);
        assert_eq!(parse_binding_request(&req), Some(tx));

        let peer4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 49152);
        let resp4 = handle_stun_packet(&req, peer4, Some("lemmein")).unwrap();
        assert_eq!(parse_binding_response(&resp4, &tx), Some(peer4));
        let mut wrong_tx = tx;
        wrong_tx[0] ^= 1;
        assert_eq!(parse_binding_response(&resp4, &wrong_tx), None);

        let peer6 = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 1, 0, 0, 0, 7)),
            55555,
        );
        let resp6 = handle_stun_packet(&req, peer6, None).unwrap();
        assert_eq!(parse_binding_response(&resp6, &tx), Some(peer6));
    }

    #[test]
    fn rejects_invalid_or_amplification_candidate_packets() {
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345);
        assert!(handle_stun_packet(&[0u8; 19], peer, None).is_none());

        let mut bad_type = make_binding_req([1u8; 12]);
        bad_type[0] = 0x01; // Binding Response, not Request
        assert!(handle_stun_packet(&bad_type, peer, None).is_none());

        let mut bad_bits = make_binding_req([1u8; 12]);
        bad_bits[0] = 0x80; // Top two bits must be 00
        assert!(handle_stun_packet(&bad_bits, peer, None).is_none());

        let mut bad_cookie = make_binding_req([1u8; 12]);
        bad_cookie[4] ^= 0xff;
        assert!(handle_stun_packet(&bad_cookie, peer, None).is_none());

        let mut unaligned = make_binding_req([1u8; 12]);
        unaligned[3] = 2;
        unaligned.extend_from_slice(&[0, 0]);
        assert!(handle_stun_packet(&unaligned, peer, None).is_none());

        let mut truncated = make_binding_req([1u8; 12]);
        truncated[3] = 8;
        assert!(handle_stun_packet(&truncated, peer, None).is_none());
    }
}
