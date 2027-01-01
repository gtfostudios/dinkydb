//! Pure-std RFC 6762 mDNS client (`_dinkydb._tcp.local.`) + bounded `/24` TCP `DNKY` v2 Ping sweep.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use dinkydb_client::DEFAULT_DINKY_RPC_PORT;
use dinkydb_server::{build_mdns_query, DINKY_MDNS_SERVICE_TYPE, MDNS_MULTICAST_V4, MDNS_PORT};

use crate::remote::probe_remote;
use crate::types::{DiscoverResultDto, DiscoveredServerDto};

const QTYPE_A: u16 = 1;
const QTYPE_PTR: u16 = 12;
const QTYPE_TXT: u16 = 16;
const QTYPE_SRV: u16 = 33;

/// Runs mDNS discovery + bounded local `/24` TCP probe sweep and returns deduplicated servers.
pub fn discover_lan_servers(
    port: Option<u16>,
    mdns_window_ms: Option<u64>,
    sweep_timeout_ms: Option<u64>,
) -> DiscoverResultDto {
    let started = Instant::now();
    let target_port = port.unwrap_or(DEFAULT_DINKY_RPC_PORT);
    let mdns_dur = Duration::from_millis(mdns_window_ms.unwrap_or(600).clamp(150, 3000));
    let sweep_timeout = sweep_timeout_ms.unwrap_or(220).clamp(80, 1500);
    let local_ip = detect_local_ipv4();

    let mut found: BTreeMap<(String, u16), DiscoveredServerDto> = BTreeMap::new();

    // 1. Query RFC 6762 multicast mDNS for `_dinkydb._tcp.local.` PTR/SRV/TXT/A responses.
    for srv in query_mdns(mdns_dur) {
        found.insert((srv.host.clone(), srv.port), srv);
    }

    // 2. Always probe loopback quickly so local daemons appear even without LAN multicast.
    let mut sweep_targets: Vec<String> = vec!["127.0.0.1".to_string()];
    if let Some(ip) = local_ip {
        let oct = ip.octets();
        // Bound sweep to private RFC 1918 / link-local `/24` subnet.
        if is_private_v4(ip) {
            for host_byte in 1u8..=254u8 {
                let candidate = Ipv4Addr::new(oct[0], oct[1], oct[2], host_byte).to_string();
                if !found.contains_key(&(candidate.clone(), target_port)) {
                    sweep_targets.push(candidate);
                }
            }
        }
    }

    // 3. Bounded worker pool (32 threads, 256 KiB stacks) sweeps candidate hosts in parallel.
    let results: Arc<Mutex<Vec<DiscoveredServerDto>>> = Arc::new(Mutex::new(Vec::new()));
    let queue = Arc::new(Mutex::new(sweep_targets));
    let worker_count = 32usize;
    let mut handles = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let q = Arc::clone(&queue);
        let out = Arc::clone(&results);
        if let Ok(h) = thread::Builder::new()
            .name("dinky-lan-sweep".into())
            .stack_size(256 * 1024)
            .spawn(move || loop {
                let next_host = {
                    let mut g = q.lock().unwrap();
                    g.pop()
                };
                let Some(host) = next_host else { break };
                let probe = probe_remote(&host, target_port, None, Some(sweep_timeout));
                if probe.reachable {
                    let item = DiscoveredServerDto {
                        host: host.clone(),
                        port: target_port,
                        instance_name: host,
                        version: probe.server_version,
                        tls: probe.tls,
                        auth: probe.auth_enabled,
                        fp: probe.tls_cert_sha256.map(|f| f.chars().take(16).collect()),
                        latency_ms: Some(probe.latency_ms),
                        source: "tcp_sweep".to_string(),
                    };
                    out.lock().unwrap().push(item);
                }
            })
        {
            handles.push(h);
        }
    }
    for h in handles {
        let _ = h.join();
    }

    for srv in results.lock().unwrap().drain(..) {
        found.entry((srv.host.clone(), srv.port)).or_insert(srv);
    }

    DiscoverResultDto {
        elapsed_ms: started.elapsed().as_millis() as u64,
        local_ip: local_ip.map(|ip| ip.to_string()),
        servers: found.into_values().collect(),
    }
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_link_local()
}

fn detect_local_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    let _ = sock.connect((Ipv4Addr::new(192, 0, 2, 1), 80));
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => Some(v4),
        _ => None,
    }
}

fn query_mdns(window: Duration) -> Vec<DiscoveredServerDto> {
    let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else {
        return Vec::new();
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(80)));
    let query = build_mdns_query(DINKY_MDNS_SERVICE_TYPE, QTYPE_PTR, true);
    let dest = SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST_V4, MDNS_PORT));
    let _ = sock.send_to(&query, dest);

    let mut srv_map: BTreeMap<String, (String, u16)> = BTreeMap::new();
    let mut txt_map: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut a_map: BTreeMap<String, Ipv4Addr> = BTreeMap::new();

    let deadline = Instant::now() + window;
    let mut buf = [0u8; 4096];
    while Instant::now() < deadline {
        match sock.recv_from(&mut buf) {
            Ok((n, _src)) => {
                parse_mdns_response_records(&buf[..n], &mut srv_map, &mut txt_map, &mut a_map);
            }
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
        }
    }

    let mut out = Vec::new();
    for (inst, (target_host, port)) in srv_map {
        let host = a_map
            .get(&target_host.to_ascii_lowercase())
            .map(Ipv4Addr::to_string)
            .unwrap_or_else(|| target_host.clone());
        let txts = txt_map
            .get(&inst.to_ascii_lowercase())
            .cloned()
            .unwrap_or_default();
        let short_name = inst
            .split('.')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(&inst)
            .to_string();
        out.push(DiscoveredServerDto {
            host,
            port,
            instance_name: short_name,
            version: txts.get("v").cloned(),
            tls: txts.get("tls").is_some_and(|v| v == "1" || v == "true"),
            auth: txts.get("auth").map(|v| v == "1" || v == "true"),
            fp: txts.get("fp").cloned(),
            latency_ms: None,
            source: "mdns".to_string(),
        });
    }
    out
}

fn parse_mdns_response_records(
    pkt: &[u8],
    srv_map: &mut BTreeMap<String, (String, u16)>,
    txt_map: &mut BTreeMap<String, BTreeMap<String, String>>,
    a_map: &mut BTreeMap<String, Ipv4Addr>,
) {
    if pkt.len() < 12 {
        return;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags >> 15) != 1 {
        return;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some((_, next)) = decode_dns_name(pkt, pos) else {
            return;
        };
        pos = next + 4;
        if pos > pkt.len() {
            return;
        }
    }

    let total_rr = ancount
        .saturating_add(nscount)
        .saturating_add(arcount)
        .min(128);
    for _ in 0..total_rr {
        let Some((name, next)) = decode_dns_name(pkt, pos) else {
            break;
        };
        pos = next;
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        let rdata_start = pos;
        let rdata = &pkt[pos..pos + rdlen];
        pos += rdlen;

        match rtype {
            QTYPE_SRV if rdlen >= 6 => {
                let port = u16::from_be_bytes([rdata[4], rdata[5]]);
                if let Some((target, _)) = decode_dns_name(pkt, rdata_start + 6) {
                    srv_map.insert(name.to_ascii_lowercase(), (target, port));
                }
            }
            QTYPE_TXT => {
                let mut map = BTreeMap::new();
                let mut i = 0usize;
                while i < rdata.len() {
                    let l = rdata[i] as usize;
                    i += 1;
                    if i + l > rdata.len() {
                        break;
                    }
                    if let Ok(s) = std::str::from_utf8(&rdata[i..i + l]) {
                        if let Some((k, v)) = s.split_once('=') {
                            map.insert(k.to_ascii_lowercase(), v.to_string());
                        }
                    }
                    i += l;
                }
                txt_map.insert(name.to_ascii_lowercase(), map);
            }
            QTYPE_A if rdlen == 4 => {
                let ip = Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]);
                a_map.insert(name.to_ascii_lowercase(), ip);
            }
            _ => {}
        }
    }
}

fn decode_dns_name(pkt: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end_pos = 0usize;
    let mut hops = 0usize;

    while pos < pkt.len() {
        if hops > 32 {
            return None;
        }
        let len = pkt[pos];
        if len == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            let ptr = (usize::from(len & 0x3F) << 8) | usize::from(pkt[pos + 1]);
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            pos = ptr;
            hops += 1;
            continue;
        }
        let l = len as usize;
        pos += 1;
        if pos + l > pkt.len() {
            return None;
        }
        labels.push(std::str::from_utf8(&pkt[pos..pos + l]).ok()?.to_string());
        pos += l;
        hops += 1;
    }
    Some((labels.join("."), end_pos))
}
