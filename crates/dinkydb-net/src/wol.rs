//! Zero-dependency, `#![forbid(unsafe_code)]` Wake-on-LAN (AMD Magic Packet) builder & UDP sender.

use std::fmt;
use std::net::{SocketAddr, UdpSocket};

/// Error returned when parsing a MAC address or broadcasting a Wake-on-LAN packet fails.
#[derive(Debug)]
pub enum WolError {
    InvalidMac(String),
    Io(std::io::Error),
}

impl fmt::Display for WolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMac(mac) => {
                write!(
                    f,
                    "invalid MAC address '{mac}' (expected AA:BB:CC:DD:EE:FF)"
                )
            }
            Self::Io(err) => write!(f, "UDP socket error: {err}"),
        }
    }
}

impl std::error::Error for WolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::InvalidMac(_) => None,
        }
    }
}

impl From<std::io::Error> for WolError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Parses a `:` or `-` separated MAC address into 6 bytes.
pub fn parse_mac(mac: &str) -> Result<[u8; 6], WolError> {
    let mut out = [0u8; 6];
    let mut count = 0usize;
    for part in mac.trim().split([':', '-']) {
        if count >= 6 || part.len() != 2 {
            return Err(WolError::InvalidMac(mac.to_string()));
        }
        out[count] =
            u8::from_str_radix(part, 16).map_err(|_| WolError::InvalidMac(mac.to_string()))?;
        count += 1;
    }
    if count != 6 {
        return Err(WolError::InvalidMac(mac.to_string()));
    }
    Ok(out)
}

/// Builds the standard 102-byte Wake-on-LAN magic packet (`6×0xFF` + `16×MAC`).
pub fn build_magic_packet(mac: [u8; 6]) -> [u8; 102] {
    let mut pkt = [0xffu8; 102];
    for i in 0..16 {
        let off = 6 + i * 6;
        pkt[off..off + 6].copy_from_slice(&mac);
    }
    pkt
}

/// Broadcasts a Wake-on-LAN magic packet to `broadcast_addr` (e.g., `255.255.255.255:9`).
pub fn send_wol(mac: &str, broadcast_addr: SocketAddr) -> Result<(), WolError> {
    let parsed = parse_mac(mac)?;
    let pkt = build_magic_packet(parsed);
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_broadcast(true)?;
    sock.send_to(&pkt, broadcast_addr)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_packet_is_102_bytes_with_16_mac_repeats() {
        let mac = parse_mac("aa:bb:cc:dd:ee:ff").unwrap();
        let pkt = build_magic_packet(mac);
        assert_eq!(&pkt[..6], &[0xff; 6]);
        assert_eq!(&pkt[6..12], &mac);
        assert_eq!(&pkt[96..102], &mac);
    }

    #[test]
    fn parses_dash_mac_and_rejects_malformed() {
        assert_eq!(
            parse_mac("01-23-45-67-89-AB").unwrap(),
            [0x01, 0x23, 0x45, 0x67, 0x89, 0xab]
        );
        assert!(parse_mac("aa:bb:cc").is_err());
        assert!(parse_mac("zz:bb:cc:dd:ee:ff").is_err());
        assert!(parse_mac("a:bb:cc:dd:ee:ff").is_err());
    }
}
