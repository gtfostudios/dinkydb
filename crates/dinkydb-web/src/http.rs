//! Lean pure-std HTTP/1.1 parser & writer over `TcpStream` or `rustls` TLS 1.3 with bounded
//! headers, body limits, security headers, keep-alive, chunked transfer, and WebSocket handoff.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::Duration;

use serde::Serialize;

use crate::types::{ApiErr, ApiOk};

/// Hard header caps preventing Slowloris and header-flood memory exhaustion.
pub const MAX_HEADERS: usize = 64;
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const DEFAULT_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const IMPORT_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

pub const STRICT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'";

/// Underlying plain TCP or TLS 1.3 stream.
pub enum HttpStream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ServerConnection, TcpStream>>),
}

impl HttpStream {
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.set_read_timeout(dur),
            Self::Tls(s) => s.sock.set_read_timeout(dur),
        }
    }

    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.set_write_timeout(dur),
            Self::Tls(s) => s.sock.set_write_timeout(dur),
        }
    }

    pub fn shutdown_both(&self) {
        match self {
            Self::Plain(s) => {
                let _ = s.shutdown(Shutdown::Both);
            }
            Self::Tls(s) => {
                let _ = s.sock.shutdown(Shutdown::Both);
            }
        }
    }
}

impl Read for HttpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for HttpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

/// Buffered connection reader/writer preserving leftover bytes across HTTP/1.1 keep-alive
/// requests and RFC 6455 WebSocket upgrades.
pub struct ConnReader {
    stream: HttpStream,
    buf: Vec<u8>,
    pos: usize,
}

impl ConnReader {
    pub fn new(stream: HttpStream) -> Self {
        Self {
            stream,
            buf: Vec::with_capacity(8 * 1024),
            pos: 0,
        }
    }

    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(dur)
    }

    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.stream.set_write_timeout(dur)
    }

    pub fn shutdown_both(&self) {
        self.stream.shutdown_both();
    }

    fn unread(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn compact_if_needed(&mut self) {
        if self.pos > 0 {
            if self.pos >= self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            } else if self.pos >= 4096 {
                self.buf.drain(..self.pos);
                self.pos = 0;
            }
        }
    }

    fn read_more(&mut self) -> io::Result<usize> {
        self.compact_if_needed();
        let mut tmp = [0u8; 4096];
        let n = self.stream.read(&mut tmp)?;
        if n > 0 {
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(n)
    }

    /// Reads one HTTP/1.1 request head + body. Returns `Ok(None)` on clean EOF between requests.
    pub fn read_http_request(&mut self) -> Result<Option<HttpRequest>, HttpParseError> {
        // 1. Read until `\r\n\r\n` within `MAX_HEADER_BYTES`.
        let header_end = loop {
            if let Some(rel) = find_crlfcrlf(self.unread()) {
                break rel;
            }
            if self.unread().len() >= MAX_HEADER_BYTES {
                return Err(HttpParseError::HeaderTooLarge);
            }
            match self.read_more() {
                Ok(0) => {
                    if self.unread().is_empty() {
                        return Ok(None);
                    }
                    return Err(HttpParseError::UnexpectedEof);
                }
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(HttpParseError::Io(e)),
            }
        };

        let head_bytes = self.unread()[..header_end].to_vec();
        self.pos += header_end + 4;

        let (method, raw_target, version, headers) = parse_request_head(&head_bytes)?;
        let (path, query_raw) = match raw_target.split_once('?') {
            Some((p, q)) => (p.to_string(), q.to_string()),
            None => (raw_target, String::new()),
        };
        let query = parse_query_string(&query_raw);

        // 2. Enforce route-aware body limit (64 MiB for streaming `/import`, 4 MiB otherwise).
        let max_body = if path.ends_with("/import") {
            IMPORT_MAX_BODY_BYTES
        } else {
            DEFAULT_MAX_BODY_BYTES
        };

        let is_chunked = headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));

        let body = if is_chunked {
            self.read_chunked_body(max_body)?
        } else if let Some(cl_raw) = headers.get("content-length") {
            let cl: usize = cl_raw
                .trim()
                .parse()
                .map_err(|_| HttpParseError::BadRequest("invalid Content-Length".into()))?;
            if cl > max_body {
                return Err(HttpParseError::PayloadTooLarge { max: max_body });
            }
            let mut body = vec![0u8; cl];
            if cl > 0 {
                self.read_exact(&mut body).map_err(HttpParseError::Io)?;
            }
            body
        } else {
            Vec::new()
        };

        Ok(Some(HttpRequest {
            method,
            path,
            query,
            version,
            headers,
            body,
        }))
    }

    fn read_chunked_body(&mut self, max_body: usize) -> Result<Vec<u8>, HttpParseError> {
        let mut out = Vec::new();
        loop {
            let line = self.read_crlf_line(128)?;
            let size_hex = line.split(';').next().unwrap_or("").trim();
            let chunk_size = usize::from_str_radix(size_hex, 16)
                .map_err(|_| HttpParseError::BadRequest("invalid chunked size".into()))?;
            if chunk_size == 0 {
                // Consume trailing empty line / optional trailers until blank line.
                loop {
                    let trailer = self.read_crlf_line(1024)?;
                    if trailer.is_empty() {
                        break;
                    }
                }
                break;
            }
            if out.len().saturating_add(chunk_size) > max_body {
                return Err(HttpParseError::PayloadTooLarge { max: max_body });
            }
            let start = out.len();
            out.resize(start + chunk_size, 0);
            self.read_exact(&mut out[start..])
                .map_err(HttpParseError::Io)?;
            let mut crlf = [0u8; 2];
            self.read_exact(&mut crlf).map_err(HttpParseError::Io)?;
            if crlf != *b"\r\n" {
                return Err(HttpParseError::BadRequest("missing chunk CRLF".into()));
            }
        }
        Ok(out)
    }

    fn read_crlf_line(&mut self, max_len: usize) -> Result<String, HttpParseError> {
        loop {
            if let Some(pos) = self.unread().windows(2).position(|w| w == b"\r\n") {
                let line = std::str::from_utf8(&self.unread()[..pos])
                    .map_err(|_| HttpParseError::BadRequest("non-UTF8 chunk header".into()))?
                    .to_string();
                self.pos += pos + 2;
                return Ok(line);
            }
            if self.unread().len() > max_len {
                return Err(HttpParseError::BadRequest("chunk line too long".into()));
            }
            if self.read_more().map_err(HttpParseError::Io)? == 0 {
                return Err(HttpParseError::UnexpectedEof);
            }
        }
    }
}

impl Read for ConnReader {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.buf.len() {
            let avail = self.buf.len() - self.pos;
            let n = avail.min(dst.len());
            dst[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
            self.pos += n;
            self.compact_if_needed();
            return Ok(n);
        }
        self.stream.read(dst)
    }
}

impl Write for ConnReader {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Parsed HTTP/1.1 request.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: BTreeMap<String, String>,
    pub version: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn header(&self, name_lower: &str) -> Option<&str> {
        self.headers.get(name_lower).map(String::as_str)
    }

    pub fn query_param(&self, name: &str) -> Option<&str> {
        self.query.get(name).map(String::as_str)
    }

    pub fn wants_keep_alive(&self) -> bool {
        if let Some(conn) = self.header("connection") {
            let low = conn.to_ascii_lowercase();
            if low.contains("close") {
                return false;
            }
            if low.contains("keep-alive") {
                return true;
            }
        }
        self.version == "HTTP/1.1"
    }

    pub fn is_mutating(&self) -> bool {
        matches!(self.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
    }
}

/// HTTP response ready to serialize with mandatory security headers.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub chunked: bool,
}

impl HttpResponse {
    pub fn json_ok<T: Serialize>(status: u16, data: T) -> Self {
        let body = serde_json::to_vec(&ApiOk::new(data)).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            content_type: "application/json; charset=utf-8".to_string(),
            headers: vec![("Cache-Control".to_string(), "no-store".to_string())],
            body,
            chunked: false,
        }
    }

    pub fn json_err(
        status: u16,
        code: impl Into<String>,
        message: impl Into<String>,
        details: Option<serde_json::Value>,
    ) -> Self {
        let body = serde_json::to_vec(&ApiErr::new(code, message, details))
            .unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            content_type: "application/json; charset=utf-8".to_string(),
            headers: vec![("Cache-Control".to_string(), "no-store".to_string())],
            body,
            chunked: false,
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn write_to<W: Write>(
        &self,
        writer: &mut W,
        keep_alive: bool,
        is_head: bool,
    ) -> io::Result<()> {
        let reason = reason_phrase(self.status);
        let mut head = String::with_capacity(512);
        head.push_str(&format!("HTTP/1.1 {} {reason}\r\n", self.status));
        if !self.content_type.is_empty() {
            head.push_str(&format!("Content-Type: {}\r\n", self.content_type));
        }
        // Mandatory security headers on every response.
        head.push_str("X-Content-Type-Options: nosniff\r\n");
        head.push_str("X-Frame-Options: DENY\r\n");
        head.push_str("Referrer-Policy: no-referrer\r\n");
        head.push_str(&format!("Content-Security-Policy: {STRICT_CSP}\r\n"));
        for (k, v) in &self.headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        if self.chunked {
            head.push_str("Transfer-Encoding: chunked\r\n");
        } else {
            head.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
        }
        head.push_str(if keep_alive {
            "Connection: keep-alive\r\n\r\n"
        } else {
            "Connection: close\r\n\r\n"
        });

        writer.write_all(head.as_bytes())?;
        if !is_head {
            if self.chunked {
                for chunk in self.body.chunks(32 * 1024) {
                    let hdr = format!("{:x}\r\n", chunk.len());
                    writer.write_all(hdr.as_bytes())?;
                    writer.write_all(chunk)?;
                    writer.write_all(b"\r\n")?;
                }
                writer.write_all(b"0\r\n\r\n")?;
            } else if !self.body.is_empty() {
                writer.write_all(&self.body)?;
            }
        }
        writer.flush()
    }
}

/// Writes an HTTP `101 Switching Protocols` response for RFC 6455 WebSocket upgrade.
pub fn write_ws_upgrade_response<W: Write>(writer: &mut W, accept_key: &str) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept_key}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\r\n"
    );
    writer.write_all(resp.as_bytes())?;
    writer.flush()
}

#[derive(Debug)]
pub enum HttpParseError {
    HeaderTooLarge,
    TooManyHeaders,
    PayloadTooLarge { max: usize },
    BadRequest(String),
    UnexpectedEof,
    Io(io::Error),
}

pub fn parse_request_head(
    head: &[u8],
) -> Result<(String, String, String, BTreeMap<String, String>), HttpParseError> {
    let text = std::str::from_utf8(head)
        .map_err(|_| HttpParseError::BadRequest("request headers must be valid UTF-8".into()))?;
    let mut lines = text.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| HttpParseError::BadRequest("empty request line".into()))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| HttpParseError::BadRequest("missing HTTP method".into()))?
        .to_ascii_uppercase();
    let target = parts
        .next()
        .ok_or_else(|| HttpParseError::BadRequest("missing request target".into()))?
        .to_string();
    let version = parts
        .next()
        .ok_or_else(|| HttpParseError::BadRequest("missing HTTP version".into()))?
        .to_string();
    if !matches!(version.as_str(), "HTTP/1.1" | "HTTP/1.0") {
        return Err(HttpParseError::BadRequest(format!(
            "unsupported HTTP version '{version}'"
        )));
    }

    let mut headers = BTreeMap::new();
    let mut count = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        count += 1;
        if count > MAX_HEADERS {
            return Err(HttpParseError::TooManyHeaders);
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(HttpParseError::BadRequest("malformed header line".into()));
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        if key == "cookie" {
            headers
                .entry(key)
                .and_modify(|existing: &mut String| {
                    existing.push_str("; ");
                    existing.push_str(&val);
                })
                .or_insert(val);
        } else {
            headers.insert(key, val);
        }
    }
    Ok((method, target, version, headers))
}

fn find_crlfcrlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Parses URL query string (`a=1&b=hello%20world`) into a map of decoded keys/values.
pub fn parse_query_string(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k, true), percent_decode(v, true)),
            None => (percent_decode(pair, true), String::new()),
        };
        if !k.is_empty() {
            map.insert(k, v);
        }
    }
    map
}

/// Percent-decodes a URL path segment (`plus_as_space = false`) or query component (`true`).
pub fn percent_decode(raw: &str, plus_as_space: bool) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        426 => "Upgrade Required",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "OK",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_request_headers_and_query() {
        let raw = b"GET /api/v1/history?limit=50&q=hello+world%21 HTTP/1.1\r\nHost: localhost:7480\r\nCookie: a=1\r\nCookie: dinky_sid=xyz";
        let (method, target, version, headers) = parse_request_head(raw).unwrap();
        assert_eq!(method, "GET");
        assert_eq!(version, "HTTP/1.1");
        let (path, q) = target.split_once('?').unwrap();
        assert_eq!(path, "/api/v1/history");
        let qm = parse_query_string(q);
        assert_eq!(qm.get("limit").map(String::as_str), Some("50"));
        assert_eq!(qm.get("q").map(String::as_str), Some("hello world!"));
        assert_eq!(
            headers.get("cookie").map(String::as_str),
            Some("a=1; dinky_sid=xyz")
        );
    }

    #[test]
    fn rejects_excessive_header_count() {
        let mut raw = String::from("GET / HTTP/1.1\r\nHost: localhost:7480\r\n");
        for i in 0..70 {
            raw.push_str(&format!("X-H-{i}: v\r\n"));
        }
        assert!(matches!(
            parse_request_head(raw.as_bytes()),
            Err(HttpParseError::TooManyHeaders)
        ));
    }
}
