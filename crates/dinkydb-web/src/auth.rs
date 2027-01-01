//! Host header allowlist (anti-DNS-rebinding), Origin enforcement, `dinky_sid` cookies,
//! constant-time `X-Dinky-CSRF` verification, and per-session connection/cancellation state.

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use dinkydb_sec::{ct_eq_str, random_token_b64url};

use crate::backend::{Backend, CancelSlot, WebError};
use crate::types::{AuthInfoDto, SafetyMode};

const SESSION_COOKIE_NAME: &str = "dinky_sid";
const MAX_SESSIONS: usize = 64;
const SESSION_IDLE_TTL: Duration = Duration::from_secs(12 * 3600);

/// Host header allowlist protecting local and LAN web listeners from DNS rebinding.
#[derive(Debug, Clone)]
pub struct HostAllowlist {
    listen_port: u16,
    tls: bool,
    allow_loopback: bool,
    exact_hosts: Vec<String>,
}

impl HostAllowlist {
    pub fn from_listen_addr(addr: SocketAddr, tls: bool) -> Self {
        let listen_port = addr.port();
        let ip = addr.ip();
        let mut exact_hosts = Vec::new();
        let allow_loopback = ip.is_loopback() || ip.is_unspecified();

        if ip.is_unspecified() {
            if let Some(lan_ip) = detect_local_ipv4() {
                exact_hosts.push(lan_ip.to_string());
            }
            if let Some(host) = detect_hostname() {
                let low = host.to_ascii_lowercase();
                exact_hosts.push(low.clone());
                exact_hosts.push(format!("{low}.local"));
            }
        } else if !ip.is_loopback() {
            exact_hosts.push(match ip {
                IpAddr::V4(v4) => v4.to_string(),
                IpAddr::V6(v6) => format!("[{v6}]"),
            });
        }

        Self {
            listen_port,
            tls,
            allow_loopback,
            exact_hosts,
        }
    }

    /// Validates an HTTP `Host` header against the bound listener address and port.
    pub fn validate(&self, raw_host: Option<&str>) -> Result<String, WebError> {
        let Some(host_val) = raw_host.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(WebError::OriginDenied("missing Host header".into()));
        };
        if host_val.contains('/')
            || host_val.contains('@')
            || host_val.chars().any(char::is_whitespace)
        {
            return Err(WebError::OriginDenied("malformed Host header".into()));
        }

        let (host_only, port) = split_host_port(host_val, self.default_port())
            .ok_or_else(|| WebError::OriginDenied("invalid Host header syntax".into()))?;
        if port != self.listen_port {
            return Err(WebError::OriginDenied(format!(
                "Host port {port} does not match listener port {}",
                self.listen_port
            )));
        }

        let low = host_only.to_ascii_lowercase();
        if self.allow_loopback && matches!(low.as_str(), "localhost" | "127.0.0.1" | "[::1]") {
            return Ok(host_val.to_string());
        }
        if self.exact_hosts.iter().any(|h| h == &low) {
            return Ok(host_val.to_string());
        }

        Err(WebError::OriginDenied(format!(
            "Host '{host_val}' is not allowed"
        )))
    }

    fn default_port(&self) -> u16 {
        if self.tls {
            443
        } else {
            80
        }
    }
}

/// Validates an optional `Origin` header on mutating HTTP requests and WebSocket upgrades.
///
/// If present, `Origin` must match the exact `scheme://host[:port]` of the validated `Host` header.
pub fn validate_origin(
    origin_hdr: Option<&str>,
    validated_host: &str,
    tls: bool,
) -> Result<(), WebError> {
    let Some(raw) = origin_hdr.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let expected_scheme = if tls { "https" } else { "http" };
    let default_port = if tls { 443 } else { 80 };
    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err(WebError::OriginDenied("malformed Origin header".into()));
    };
    if !scheme.eq_ignore_ascii_case(expected_scheme) {
        return Err(WebError::OriginDenied(format!(
            "Origin scheme '{scheme}' does not match '{expected_scheme}'"
        )));
    }
    if rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return Err(WebError::OriginDenied(
            "Origin contains unexpected path".into(),
        ));
    }
    let Some((orig_host, orig_port)) = split_host_port(rest, default_port) else {
        return Err(WebError::OriginDenied("invalid Origin host".into()));
    };
    let Some((req_host, req_port)) = split_host_port(validated_host, default_port) else {
        return Err(WebError::OriginDenied("invalid Host comparison".into()));
    };
    if !orig_host.eq_ignore_ascii_case(req_host) || orig_port != req_port {
        return Err(WebError::OriginDenied(format!(
            "Origin '{raw}' does not match Host '{validated_host}'"
        )));
    }
    Ok(())
}

fn split_host_port(raw: &str, default_port: u16) -> Option<(&str, u16)> {
    if raw.starts_with('[') {
        let close = raw.find(']')?;
        let host = &raw[..=close];
        let after = &raw[close + 1..];
        if after.is_empty() {
            return Some((host, default_port));
        }
        let port_str = after.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        return Some((host, port));
    }
    if let Some((h, p)) = raw.rsplit_once(':') {
        if h.contains(':') {
            // Unbracketed IPv6 is invalid in HTTP Host headers.
            return None;
        }
        let port = p.parse::<u16>().ok()?;
        if h.is_empty() {
            return None;
        }
        return Some((h, port));
    }
    if raw.is_empty() {
        return None;
    }
    Some((raw, default_port))
}

/// Extracts the `dinky_sid` cookie value from a `Cookie` header.
pub fn parse_session_cookie(cookie_hdr: Option<&str>) -> Option<String> {
    let raw = cookie_hdr?;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == SESSION_COOKIE_NAME {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

/// Formats a hardened `Set-Cookie` header value for `dinky_sid`.
pub fn format_session_cookie(sid: &str, tls: bool) -> String {
    if tls {
        format!("{SESSION_COOKIE_NAME}={sid}; HttpOnly; SameSite=Strict; Path=/; Secure")
    } else {
        format!("{SESSION_COOKIE_NAME}={sid}; HttpOnly; SameSite=Strict; Path=/")
    }
}

/// Formats a `Set-Cookie` header value clearing `dinky_sid`.
pub fn format_clear_session_cookie(tls: bool) -> String {
    if tls {
        format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0; Secure")
    } else {
        format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
    }
}

/// Per-browser-session state kept strictly in RAM (passwords and sessions never touch disk).
pub struct SessionState {
    pub sid: String,
    pub csrf_token: String,
    pub authenticated: bool,
    pub auth_info: Option<AuthInfoDto>,
    pub safety_mode: SafetyMode,
    pub active_connection_id: Option<String>,
    pub connections: HashMap<String, Arc<dyn Backend>>,
    pub cancels: HashMap<String, CancelSlot>,
    pub last_seen: Instant,
}

impl SessionState {
    fn new(authenticated: bool, safety_mode: SafetyMode) -> Self {
        Self {
            sid: random_token_b64url(32),
            csrf_token: random_token_b64url(32),
            authenticated,
            auth_info: None,
            safety_mode,
            active_connection_id: None,
            connections: HashMap::new(),
            cancels: HashMap::new(),
            last_seen: Instant::now(),
        }
    }

    pub fn verify_csrf(&self, provided: Option<&str>) -> Result<(), WebError> {
        let Some(tok) = provided.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(WebError::CsrfInvalid("missing X-Dinky-CSRF header".into()));
        };
        if ct_eq_str(tok, &self.csrf_token) {
            Ok(())
        } else {
            Err(WebError::CsrfInvalid("invalid X-Dinky-CSRF token".into()))
        }
    }
}

/// Bounded, thread-safe in-memory session table.
pub struct SessionStore {
    sessions: RwLock<HashMap<String, Arc<RwLock<SessionState>>>>,
}

impl SessionStore {
    pub fn new() -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
        }
    }

    pub fn get(&self, sid: &str) -> Option<Arc<RwLock<SessionState>>> {
        let map = self.sessions.read().unwrap();
        let entry = map.get(sid).cloned()?;
        if let Ok(mut st) = entry.write() {
            if st.last_seen.elapsed() > SESSION_IDLE_TTL {
                return None;
            }
            st.last_seen = Instant::now();
        }
        Some(entry)
    }

    pub fn create(
        &self,
        authenticated: bool,
        safety_mode: SafetyMode,
    ) -> Arc<RwLock<SessionState>> {
        let mut map = self.sessions.write().unwrap();
        // Evict expired sessions first, then oldest if at capacity.
        map.retain(|_, s| {
            s.read()
                .map(|g| g.last_seen.elapsed() <= SESSION_IDLE_TTL)
                .unwrap_or(false)
        });
        if map.len() >= MAX_SESSIONS {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, s)| {
                    s.read()
                        .map(|g| g.last_seen)
                        .unwrap_or_else(|_| Instant::now())
                })
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
        let state = SessionState::new(authenticated, safety_mode);
        let sid = state.sid.clone();
        let arc = Arc::new(RwLock::new(state));
        map.insert(sid, Arc::clone(&arc));
        arc
    }

    pub fn remove(&self, sid: &str) {
        if let Ok(mut map) = self.sessions.write() {
            map.remove(sid);
        }
    }
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new()
    }
}

fn detect_local_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    let _ = sock.connect((Ipv4Addr::new(192, 0, 2, 1), 80));
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => Some(v4),
        _ => None,
    }
}

fn detect_hostname() -> Option<String> {
    if let Ok(raw) = fs::read_to_string("/etc/hostname") {
        let h = raw.trim();
        if !h.is_empty() {
            return Some(h.to_string());
        }
    }
    std::env::var("HOSTNAME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_allowlist_blocks_dns_rebinding_and_allows_loopback_aliases() {
        let addr: SocketAddr = "127.0.0.1:7480".parse().unwrap();
        let allow = HostAllowlist::from_listen_addr(addr, false);
        assert!(allow.validate(Some("127.0.0.1:7480")).is_ok());
        assert!(allow.validate(Some("localhost:7480")).is_ok());
        assert!(allow.validate(Some("[::1]:7480")).is_ok());
        assert!(allow.validate(Some("evil.example:7480")).is_err());
        assert!(allow.validate(Some("127.0.0.1:9999")).is_err());
        assert!(allow.validate(None).is_err());
    }

    #[test]
    fn origin_enforcement_checks_scheme_host_and_port() {
        assert!(validate_origin(None, "localhost:7480", false).is_ok());
        assert!(validate_origin(Some("http://localhost:7480"), "localhost:7480", false).is_ok());
        assert!(validate_origin(Some("https://localhost:7480"), "localhost:7480", false).is_err());
        assert!(validate_origin(Some("http://evil.test:7480"), "localhost:7480", false).is_err());
        assert!(validate_origin(Some("https://127.0.0.1:7480"), "127.0.0.1:7480", true).is_ok());
    }

    #[test]
    fn csrf_and_cookie_roundtrip() {
        let store = SessionStore::new();
        let sess = store.create(true, SafetyMode::Safe);
        let (sid, csrf) = {
            let g = sess.read().unwrap();
            (g.sid.clone(), g.csrf_token.clone())
        };
        let cookie_hdr = format!("other=1; dinky_sid={sid}; foo=bar");
        assert_eq!(
            parse_session_cookie(Some(&cookie_hdr)).as_deref(),
            Some(sid.as_str())
        );
        assert!(sess.read().unwrap().verify_csrf(Some(&csrf)).is_ok());
        assert!(sess
            .read()
            .unwrap()
            .verify_csrf(Some("wrong-token"))
            .is_err());
        assert!(format_session_cookie(&sid, true).contains("; Secure"));
        assert!(!format_session_cookie(&sid, false).contains("; Secure"));
    }
}
