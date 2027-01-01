//! Pure-Rust RFC 6762 / RFC 6763 lightweight mDNS/DNS-SD responder (`#![forbid(unsafe_code)]`)
//! advertising `_dinkydb._tcp.local.` on `224.0.0.251:5353` when `--lan-discover` is enabled.
//!
//! Advertises hostname, RPC TCP port, version, `tls=0|1`, `auth=0|1`, and `fp=<16-hex-prefix>`
//! in TXT records, and responds cleanly to PTR, SRV, TXT, A, and ANY queries.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};

use crate::tls::detect_local_hostname;

/// RFC 6762 IPv4 link-local mDNS multicast address (`224.0.0.251`).
pub const MDNS_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
/// RFC 6762 standard mDNS UDP port (`5353`).
pub const MDNS_PORT: u16 = 5353;
/// DNS-SD service type advertised by `dinky serve --lan-discover`.
pub const DINKY_MDNS_SERVICE_TYPE: &str = "_dinkydb._tcp.local";
const DNSSD_META_QUERY: &str = "_services._dns-sd._udp.local";

const QTYPE_A: u16 = 1;
const QTYPE_PTR: u16 = 12;
const QTYPE_TXT: u16 = 16;
const QTYPE_SRV: u16 = 33;
const QTYPE_ANY: u16 = 255;

const CLASS_IN: u16 = 1;
const CLASS_IN_FLUSH: u16 = 0x8001;
const DEFAULT_TTL_SECS: u32 = 120;

/// Metadata advertised over mDNS/DNS-SD for a running `DinkySqlServer` RPC TCP endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsAdvertisement {
    pub instance_name: String,
    pub host_label: String,
    pub ipv4: Ipv4Addr,
    pub port: u16,
    pub version: String,
    pub tls: bool,
    pub auth: bool,
    pub fp_prefix: Option<String>,
}

impl MdnsAdvertisement {
    /// Builds an advertisement for `rpc_addr` using the local hostname and detected LAN IPv4.
    pub fn for_server(
        rpc_addr: SocketAddr,
        version: impl Into<String>,
        tls: bool,
        auth: bool,
        cert_sha256: Option<&str>,
    ) -> Self {
        let raw_host = detect_local_hostname().unwrap_or_else(|| "dinkydb".to_string());
        let host_label = sanitize_dns_label(&raw_host);
        let ipv4 = match rpc_addr.ip() {
            IpAddr::V4(v4) if !v4.is_unspecified() => v4,
            _ => detect_lan_ipv4().unwrap_or(Ipv4Addr::LOCALHOST),
        };
        let fp_prefix = cert_sha256.map(|fp| fp.chars().take(16).collect());
        Self {
            instance_name: host_label.clone(),
            host_label,
            ipv4,
            port: rpc_addr.port(),
            version: version.into(),
            tls,
            auth,
            fp_prefix,
        }
    }

    /// Full service instance FQDN (`<instance>._dinkydb._tcp.local`).
    pub fn instance_fqdn(&self) -> String {
        format!("{}.{DINKY_MDNS_SERVICE_TYPE}", self.instance_name)
    }

    /// Host FQDN (`<host_label>.local`).
    pub fn host_fqdn(&self) -> String {
        format!("{}.local", self.host_label)
    }

    /// TXT key-value pairs emitted in the DNS-SD TXT record.
    pub fn txt_entries(&self) -> Vec<String> {
        let mut out = vec![
            format!("v={}", self.version),
            format!("tls={}", u8::from(self.tls)),
            format!("auth={}", u8::from(self.auth)),
            format!("port={}", self.port),
        ];
        if let Some(ref fp) = self.fp_prefix {
            out.push(format!("fp={fp}"));
        }
        out
    }
}

/// Decoded DNS question from an incoming mDNS query packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsQuestion {
    pub qname: String,
    pub qtype: u16,
    pub unicast_response: bool,
}

/// Running background mDNS responder thread with graceful TTL=0 goodbye on shutdown.
pub struct MdnsResponder {
    local_addr: SocketAddr,
    handle: Option<JoinHandle<()>>,
}

impl MdnsResponder {
    /// Spawns an mDNS responder on `224.0.0.251:5353` (when `override_bind` is `None`) or on a
    /// dedicated local UDP socket (when `override_bind` is `Some(...)`, for deterministic tests).
    pub fn start(
        ad: MdnsAdvertisement,
        override_bind: Option<SocketAddr>,
        shutdown: Arc<AtomicBool>,
    ) -> io::Result<Self> {
        let (socket, multicast_dest) = match override_bind {
            Some(bind_addr) => {
                let sock = UdpSocket::bind(bind_addr)?;
                sock.set_read_timeout(Some(Duration::from_millis(100)))?;
                (sock, None)
            }
            None => {
                let sock = bind_mdns_multicast_socket()?;
                sock.set_read_timeout(Some(Duration::from_millis(150)))?;
                let dest = SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST_V4, MDNS_PORT));
                (sock, Some(dest))
            }
        };
        let local_addr = socket.local_addr()?;

        // Send initial RFC 6762 unsolicited announcement when running in multicast mode.
        if let Some(dest) = multicast_dest {
            let announce = build_mdns_announcement(&ad, DEFAULT_TTL_SECS);
            let _ = socket.send_to(&announce, dest);
        }

        let handle = thread::Builder::new()
            .name("dinky-mdns".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                mdns_loop(socket, ad, multicast_dest, shutdown);
            })?;

        Ok(Self {
            local_addr,
            handle: Some(handle),
        })
    }

    /// Returns the local UDP socket address bound by this responder.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Joins the background responder thread (caller should set `shutdown` first).
    pub fn join(&mut self) {
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn bind_mdns_multicast_socket() -> io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
    {
        let _ = sock.set_reuse_port(true);
    }
    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT);
    sock.bind(&bind_addr.into())?;
    let udp: UdpSocket = sock.into();
    let _ = udp.join_multicast_v4(&MDNS_MULTICAST_V4, &Ipv4Addr::UNSPECIFIED);
    let _ = udp.set_multicast_ttl_v4(255);
    let _ = udp.set_multicast_loop_v4(true);
    Ok(udp)
}

fn mdns_loop(
    socket: UdpSocket,
    ad: MdnsAdvertisement,
    multicast_dest: Option<SocketAddr>,
    shutdown: Arc<AtomicBool>,
) {
    let mut buf = [0u8; 4096];
    while !shutdown.load(Ordering::Acquire) {
        let (n, src) = match socket.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => break,
        };
        let Some(questions) = parse_mdns_questions(&buf[..n]) else {
            continue;
        };
        if let Some(reply) = build_mdns_response(&ad, &questions, DEFAULT_TTL_SECS) {
            let wants_unicast = questions.iter().any(|q| q.unicast_response);
            let target = match multicast_dest {
                Some(dest) if !wants_unicast => dest,
                _ => src,
            };
            let _ = socket.send_to(&reply, target);
        }
    }

    // Send RFC 6762 goodbye packet (TTL = 0) on graceful daemon shutdown.
    if let Some(dest) = multicast_dest {
        let goodbye = build_mdns_announcement(&ad, 0);
        let _ = socket.send_to(&goodbye, dest);
    }
}

/// Parses DNS query questions from a raw UDP packet (returns `None` for responses or malformed packets).
pub fn parse_mdns_questions(packet: &[u8]) -> Option<Vec<MdnsQuestion>> {
    if packet.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let qr = (flags >> 15) & 1;
    let opcode = (flags >> 11) & 0x0F;
    if qr != 0 || opcode != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    if qdcount == 0 || qdcount > 64 {
        return None;
    }

    let mut pos = 12usize;
    let mut out = Vec::with_capacity(qdcount);
    for _ in 0..qdcount {
        let (qname, next_pos) = decode_dns_name(packet, pos)?;
        pos = next_pos;
        if pos + 4 > packet.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let qclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
        pos += 4;
        let base_class = qclass & 0x7FFF;
        if base_class != CLASS_IN && base_class != QTYPE_ANY {
            continue;
        }
        out.push(MdnsQuestion {
            qname: qname.to_ascii_lowercase(),
            qtype,
            unicast_response: (qclass & 0x8000) != 0,
        });
    }
    (!out.is_empty()).then_some(out)
}

/// Builds a complete unsolicited RFC 6762 mDNS announcement (or TTL=0 goodbye) containing
/// PTR, SRV, TXT, and A records.
pub fn build_mdns_announcement(ad: &MdnsAdvertisement, ttl: u32) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(256);
    // Header: ID=0, Flags=0x8400 (QR=1, AA=1), QD=0, AN=4, NS=0, AR=0
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0x8400u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&4u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());

    append_ptr_rr(&mut pkt, DINKY_MDNS_SERVICE_TYPE, &ad.instance_fqdn(), ttl);
    append_srv_rr(&mut pkt, &ad.instance_fqdn(), ad.port, &ad.host_fqdn(), ttl);
    append_txt_rr(&mut pkt, &ad.instance_fqdn(), &ad.txt_entries(), ttl);
    append_a_rr(&mut pkt, &ad.host_fqdn(), ad.ipv4, ttl);
    pkt
}

/// Builds an RFC 6762 response packet for any matching PTR, SRV, TXT, A, or ANY questions.
pub fn build_mdns_response(
    ad: &MdnsAdvertisement,
    questions: &[MdnsQuestion],
    ttl: u32,
) -> Option<Vec<u8>> {
    let service_lc = DINKY_MDNS_SERVICE_TYPE.to_ascii_lowercase();
    let instance_lc = ad.instance_fqdn().to_ascii_lowercase();
    let host_lc = ad.host_fqdn().to_ascii_lowercase();

    let mut want_meta_ptr = false;
    let mut want_ptr = false;
    let mut want_srv = false;
    let mut want_txt = false;
    let mut want_a = false;

    for q in questions {
        if q.qname == DNSSD_META_QUERY && matches!(q.qtype, QTYPE_PTR | QTYPE_ANY) {
            want_meta_ptr = true;
        } else if q.qname == service_lc && matches!(q.qtype, QTYPE_PTR | QTYPE_ANY) {
            want_ptr = true;
        } else if q.qname == instance_lc {
            match q.qtype {
                QTYPE_SRV => want_srv = true,
                QTYPE_TXT => want_txt = true,
                QTYPE_ANY => {
                    want_srv = true;
                    want_txt = true;
                }
                _ => {}
            }
        } else if q.qname == host_lc && matches!(q.qtype, QTYPE_A | QTYPE_ANY) {
            want_a = true;
        }
    }

    if !(want_meta_ptr || want_ptr || want_srv || want_txt || want_a) {
        return None;
    }

    let mut answers = Vec::with_capacity(256);
    let mut ancount = 0u16;
    let mut additionals = Vec::with_capacity(256);
    let mut arcount = 0u16;

    if want_meta_ptr {
        append_ptr_rr(&mut answers, DNSSD_META_QUERY, DINKY_MDNS_SERVICE_TYPE, ttl);
        ancount += 1;
    }
    if want_ptr {
        append_ptr_rr(
            &mut answers,
            DINKY_MDNS_SERVICE_TYPE,
            &ad.instance_fqdn(),
            ttl,
        );
        ancount += 1;
    }
    if want_srv {
        append_srv_rr(
            &mut answers,
            &ad.instance_fqdn(),
            ad.port,
            &ad.host_fqdn(),
            ttl,
        );
        ancount += 1;
    }
    if want_txt {
        append_txt_rr(&mut answers, &ad.instance_fqdn(), &ad.txt_entries(), ttl);
        ancount += 1;
    }
    if want_a {
        append_a_rr(&mut answers, &ad.host_fqdn(), ad.ipv4, ttl);
        ancount += 1;
    }

    // RFC 6763 section 12: attach SRV, TXT, and A as Additional Records on PTR/SRV replies so
    // mobile clients resolve host + port + TLS fingerprint in a single UDP round-trip!
    if want_ptr && !want_srv {
        append_srv_rr(
            &mut additionals,
            &ad.instance_fqdn(),
            ad.port,
            &ad.host_fqdn(),
            ttl,
        );
        arcount += 1;
    }
    if (want_ptr || want_srv) && !want_txt {
        append_txt_rr(
            &mut additionals,
            &ad.instance_fqdn(),
            &ad.txt_entries(),
            ttl,
        );
        arcount += 1;
    }
    if (want_ptr || want_srv) && !want_a {
        append_a_rr(&mut additionals, &ad.host_fqdn(), ad.ipv4, ttl);
        arcount += 1;
    }

    let mut pkt = Vec::with_capacity(12 + answers.len() + additionals.len());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ID
    pkt.extend_from_slice(&0x8400u16.to_be_bytes()); // QR=1, AA=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // QDCOUNT
    pkt.extend_from_slice(&ancount.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&arcount.to_be_bytes());
    pkt.extend_from_slice(&answers);
    pkt.extend_from_slice(&additionals);
    Some(pkt)
}

/// Builds a minimal mDNS query packet for `(qname, qtype)` (used in tests and probes).
pub fn build_mdns_query(qname: &str, qtype: u16, unicast_response: bool) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ID
    pkt.extend_from_slice(&0u16.to_be_bytes()); // Standard query
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    encode_dns_name(&mut pkt, qname);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    let qclass = if unicast_response {
        CLASS_IN | 0x8000
    } else {
        CLASS_IN
    };
    pkt.extend_from_slice(&qclass.to_be_bytes());
    pkt
}

fn encode_dns_name(out: &mut Vec<u8>, fqdn: &str) {
    for label in fqdn.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        let bytes = label.as_bytes();
        let len = bytes.len().min(63);
        out.push(len as u8);
        out.extend_from_slice(&bytes[..len]);
    }
    out.push(0);
}

fn decode_dns_name(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut end_pos = None;
    let mut jumps = 0usize;

    loop {
        if pos >= packet.len() {
            return None;
        }
        let len = packet[pos];
        if len == 0 {
            if end_pos.is_none() {
                end_pos = Some(pos + 1);
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (packet[pos + 1] as usize);
            if ptr >= packet.len() || jumps >= 16 {
                return None;
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            pos = ptr;
            jumps += 1;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let l = len as usize;
        pos += 1;
        if pos + l > packet.len() {
            return None;
        }
        let s = std::str::from_utf8(&packet[pos..pos + l]).ok()?;
        labels.push(s.to_string());
        pos += l;
        if labels.len() > 64 {
            return None;
        }
    }

    Some((labels.join("."), end_pos.unwrap_or(pos)))
}

fn append_ptr_rr(out: &mut Vec<u8>, name: &str, target: &str, ttl: u32) {
    let mut rdata = Vec::new();
    encode_dns_name(&mut rdata, target);
    append_rr(out, name, QTYPE_PTR, CLASS_IN, ttl, &rdata);
}

fn append_srv_rr(out: &mut Vec<u8>, name: &str, port: u16, target: &str, ttl: u32) {
    let mut rdata = Vec::new();
    rdata.extend_from_slice(&0u16.to_be_bytes()); // priority
    rdata.extend_from_slice(&0u16.to_be_bytes()); // weight
    rdata.extend_from_slice(&port.to_be_bytes());
    encode_dns_name(&mut rdata, target);
    append_rr(out, name, QTYPE_SRV, CLASS_IN_FLUSH, ttl, &rdata);
}

fn append_txt_rr(out: &mut Vec<u8>, name: &str, entries: &[String], ttl: u32) {
    let mut rdata = Vec::new();
    if entries.is_empty() {
        rdata.push(0);
    } else {
        for entry in entries {
            let bytes = entry.as_bytes();
            let len = bytes.len().min(255);
            rdata.push(len as u8);
            rdata.extend_from_slice(&bytes[..len]);
        }
    }
    append_rr(out, name, QTYPE_TXT, CLASS_IN_FLUSH, ttl, &rdata);
}

fn append_a_rr(out: &mut Vec<u8>, name: &str, ip: Ipv4Addr, ttl: u32) {
    append_rr(out, name, QTYPE_A, CLASS_IN_FLUSH, ttl, &ip.octets());
}

fn append_rr(out: &mut Vec<u8>, name: &str, rtype: u16, class: u16, ttl: u32, rdata: &[u8]) {
    encode_dns_name(out, name);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&class.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
}

fn sanitize_dns_label(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .split('.')
        .next()
        .unwrap_or("dinkydb")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(48)
        .collect();
    if cleaned.is_empty() {
        "dinkydb".to_string()
    } else {
        cleaned
    }
}

/// Detects the preferred outbound LAN IPv4 address without sending any network packets.
fn detect_lan_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_unspecified() && !v4.is_loopback() => Some(v4),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mdns_query_response_encodes_ptr_srv_txt_a_and_udp_roundtrip() {
        let ad = MdnsAdvertisement {
            instance_name: "dbnode".into(),
            host_label: "dbnode".into(),
            ipv4: Ipv4Addr::new(192, 0, 2, 50),
            port: 3466,
            version: "0.4.3".into(),
            tls: true,
            auth: true,
            fp_prefix: Some("0123456789abcdef".into()),
        };

        // 1. Direct PTR packet check.
        let q_bytes = build_mdns_query(DINKY_MDNS_SERVICE_TYPE, QTYPE_PTR, true);
        let qs = parse_mdns_questions(&q_bytes).unwrap();
        assert_eq!(qs.len(), 1);
        assert_eq!(qs[0].qname, "_dinkydb._tcp.local");
        assert_eq!(qs[0].qtype, QTYPE_PTR);
        assert!(qs[0].unicast_response);

        let resp = build_mdns_response(&ad, &qs, 120).unwrap();
        // Header: QR=1 AA=1 (0x8400), AN=1 (PTR), AR=3 (SRV, TXT, A)
        assert_eq!(u16::from_be_bytes([resp[2], resp[3]]), 0x8400);
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1);
        assert_eq!(u16::from_be_bytes([resp[10], resp[11]]), 3);
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("tls=1"));
        assert!(resp_str.contains("auth=1"));
        assert!(resp_str.contains("fp=0123456789abcdef"));
        assert!(resp_str.contains("v=0.4.3"));

        // 2. Unrelated service query produces None (silent ignore).
        let other_q =
            parse_mdns_questions(&build_mdns_query("_http._tcp.local", QTYPE_PTR, false)).unwrap();
        assert!(build_mdns_response(&ad, &other_q, 120).is_none());

        // 3. Live loopback UDP responder round-trip.
        let shutdown = Arc::new(AtomicBool::new(false));
        let mut responder = MdnsResponder::start(
            ad.clone(),
            Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            Arc::clone(&shutdown),
        )
        .unwrap();
        let addr = responder.local_addr();

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client.send_to(&q_bytes, addr).unwrap();
        let mut reply_buf = [0u8; 2048];
        let (n, _) = client.recv_from(&mut reply_buf).unwrap();
        assert!(n > 20);
        assert_eq!(u16::from_be_bytes([reply_buf[2], reply_buf[3]]), 0x8400);
        let txt_check = String::from_utf8_lossy(&reply_buf[..n]);
        assert!(txt_check.contains("fp=0123456789abcdef"));

        // Also test A query for `dbnode.local`.
        let a_query = build_mdns_query("dbnode.local", QTYPE_A, true);
        client.send_to(&a_query, addr).unwrap();
        let (n_a, _) = client.recv_from(&mut reply_buf).unwrap();
        assert!(reply_buf[..n_a].ends_with(&[192, 0, 2, 50]));

        shutdown.store(true, Ordering::Release);
        responder.join();
    }
}
