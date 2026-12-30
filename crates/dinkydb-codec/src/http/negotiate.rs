use crate::entropy;

/// Default minimum response body size (bytes) eligible for dynamic HTTP compression.
pub const DEFAULT_MIN_COMPRESS_BYTES: usize = 256;

/// Supported HTTP `Content-Encoding` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpEncoding {
    Zstd,
    Brotli,
    Gzip,
    Deflate,
    Identity,
}

impl HttpEncoding {
    /// Parses a case-insensitive HTTP encoding token (`zstd`, `br`, `gzip`, `x-gzip`, `deflate`, `identity`).
    pub fn parse_token(raw: &str) -> Option<Self> {
        let t = raw.trim();
        if t.eq_ignore_ascii_case("zstd") {
            Some(Self::Zstd)
        } else if t.eq_ignore_ascii_case("br") {
            Some(Self::Brotli)
        } else if t.eq_ignore_ascii_case("gzip") || t.eq_ignore_ascii_case("x-gzip") {
            Some(Self::Gzip)
        } else if t.eq_ignore_ascii_case("deflate") {
            Some(Self::Deflate)
        } else if t.eq_ignore_ascii_case("identity") {
            Some(Self::Identity)
        } else {
            None
        }
    }

    /// Canonical `Content-Encoding` header token.
    pub const fn as_header_str(self) -> &'static str {
        match self {
            Self::Zstd => "zstd",
            Self::Brotli => "br",
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::Identity => "identity",
        }
    }

    /// Pre-compressed static sidecar file extension (`sqwsh precompress`).
    pub const fn sidecar_ext(self) -> Option<&'static str> {
        match self {
            Self::Zstd => Some("zst"),
            Self::Brotli => Some("br"),
            Self::Gzip => Some("gz"),
            Self::Deflate | Self::Identity => None,
        }
    }

    /// Per-encoding ETag suffix inserted inside closing quotes (`"abc"` -> `"abc-br"`).
    pub const fn etag_suffix(self) -> Option<&'static str> {
        match self {
            Self::Zstd => Some("-zstd"),
            Self::Brotli => Some("-br"),
            Self::Gzip => Some("-gzip"),
            Self::Deflate => Some("-deflate"),
            Self::Identity => None,
        }
    }
}

/// Server-side `Accept-Encoding` negotiation policy.
#[derive(Debug, Clone)]
pub struct NegotiationPolicy {
    /// Preference order for tie-breaking equal client `q=` weights.
    pub preference: Vec<HttpEncoding>,
    /// Disables gzip and deflate negotiation when set by server request policy.
    pub no_gzip: bool,
    /// Disables Brotli negotiation when set by server request policy.
    pub no_brotli: bool,
    /// Disables Zstd negotiation when legacy Brotli/Gzip-only negotiation is requested.
    pub no_zstd: bool,
    /// Forces gzip even when the client omits `Accept-Encoding`.
    pub force_gzip: bool,
}

impl Default for NegotiationPolicy {
    fn default() -> Self {
        Self {
            preference: vec![
                HttpEncoding::Zstd,
                HttpEncoding::Brotli,
                HttpEncoding::Gzip,
                HttpEncoding::Deflate,
            ],
            no_gzip: false,
            no_brotli: false,
            no_zstd: false,
            force_gzip: false,
        }
    }
}

impl NegotiationPolicy {
    /// Classic HTTP server preference order (`br`, then `gzip`; `zstd` disabled).
    pub fn classic_http() -> Self {
        Self {
            preference: vec![HttpEncoding::Brotli, HttpEncoding::Gzip],
            no_gzip: false,
            no_brotli: false,
            no_zstd: true,
            force_gzip: false,
        }
    }

    fn is_enabled(&self, enc: HttpEncoding) -> bool {
        if !self.preference.contains(&enc) {
            return false;
        }
        match enc {
            HttpEncoding::Zstd => !self.no_zstd,
            HttpEncoding::Brotli => !self.no_brotli,
            HttpEncoding::Gzip => !self.no_gzip,
            HttpEncoding::Deflate => !self.no_gzip,
            HttpEncoding::Identity => true,
        }
    }
}

/// Negotiates the best HTTP `Content-Encoding` from an RFC 9110 `Accept-Encoding` header.
///
/// Respects explicit `q=0` rejections, wildcard `*`, per-request `no_gzip`/`no_brotli`/`force_gzip`
/// overrides, and server preference tie-breaking. Returns `None` when the response
/// should remain uncompressed (`identity`).
pub fn negotiate_encoding(
    accept_encoding: Option<&str>,
    policy: &NegotiationPolicy,
) -> Option<HttpEncoding> {
    let raw = match accept_encoding {
        Some(v) if !v.trim().is_empty() => v,
        _ => {
            if policy.force_gzip && policy.is_enabled(HttpEncoding::Gzip) {
                return Some(HttpEncoding::Gzip);
            }
            return None;
        }
    };

    // 1. Parse all weighted tokens into exact-match map + wildcard q-value.
    let mut explicit_q: [(HttpEncoding, Option<f32>); 5] = [
        (HttpEncoding::Zstd, None),
        (HttpEncoding::Brotli, None),
        (HttpEncoding::Gzip, None),
        (HttpEncoding::Deflate, None),
        (HttpEncoding::Identity, None),
    ];
    let mut wildcard_q: Option<f32> = None;

    for item in raw.split(',') {
        let mut parts = item.split(';');
        let Some(token_raw) = parts.next() else {
            continue;
        };
        let token = token_raw.trim();
        if token.is_empty() {
            continue;
        }

        let mut q: f32 = 1.0;
        let mut valid_q = true;
        for param in parts {
            let trimmed = param.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim().eq_ignore_ascii_case("q") {
                    match v.trim().parse::<f32>() {
                        Ok(parsed) if parsed.is_finite() && (0.0..=1.0).contains(&parsed) => {
                            q = parsed;
                        }
                        _ => {
                            valid_q = false;
                            break;
                        }
                    }
                }
            }
        }
        if !valid_q {
            continue;
        }

        if token == "*" {
            wildcard_q = Some(wildcard_q.map_or(q, |prev| prev.max(q)));
            continue;
        }
        if let Some(enc) = HttpEncoding::parse_token(token) {
            for (slot_enc, slot_q) in &mut explicit_q {
                if *slot_enc == enc {
                    // Explicit q=0 must win if duplicated with a positive value (fail-closed)
                    *slot_q = Some(match *slot_q {
                        Some(prev) if prev == 0.0 || q == 0.0 => 0.0,
                        Some(prev) => prev.max(q),
                        None => q,
                    });
                    break;
                }
            }
        }
    }

    // 2. Score each enabled candidate in server preference order; highest q wins, ties keep preference.
    let mut best: Option<(HttpEncoding, f32)> = None;
    for &enc in &policy.preference {
        if enc == HttpEncoding::Identity || !policy.is_enabled(enc) {
            continue;
        }
        let q = explicit_q
            .iter()
            .find(|(e, _)| *e == enc)
            .and_then(|(_, q)| *q)
            .or(wildcard_q)
            .unwrap_or(0.0);
        if q <= 0.0 {
            continue;
        }
        match best {
            Some((_, best_q)) if q <= best_q => {}
            _ => best = Some((enc, q)),
        }
    }

    if best.is_none() && policy.force_gzip && policy.is_enabled(HttpEncoding::Gzip) {
        return Some(HttpEncoding::Gzip);
    }
    best.map(|(enc, _)| enc)
}

/// ETag transformation mode applied when compressing HTTP responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EtagMode {
    /// Default (`AddSuffix`): inserts `-br`/`-gzip`/`-zstd` inside the closing quote.
    AddSuffix,
    /// Removes the `ETag` header when compressing.
    Remove,
    /// Leaves the `ETag` header untouched.
    NoChange,
}

/// Transforms a response `ETag` when applying HTTP content encoding.
///
/// Inserts `-br` / `-gzip` / `-zstd` *inside* the closing double-quote (`"abc"` -> `"abc-br"`),
/// preserving any existing `W/` prefix rather than forcing weak ETags.
pub fn transform_etag(etag: &str, encoding: HttpEncoding, mode: EtagMode) -> Option<String> {
    match mode {
        EtagMode::Remove => None,
        EtagMode::NoChange => Some(etag.to_string()),
        EtagMode::AddSuffix => {
            let Some(suffix) = encoding.etag_suffix() else {
                return Some(etag.to_string());
            };
            let trimmed = etag.trim();
            if trimmed.len() > 2 && trimmed.ends_with('"') {
                // Avoid double-suffixing on internal re-runs
                let stem = &trimmed[..trimmed.len() - 1];
                if stem.ends_with(suffix) {
                    return Some(trimmed.to_string());
                }
                let mut out = String::with_capacity(trimmed.len() + suffix.len());
                out.push_str(stem);
                out.push_str(suffix);
                out.push('"');
                Some(out)
            } else {
                Some(trimmed.to_string())
            }
        }
    }
}

/// Idempotently merges `Accept-Encoding` into a response `Vary` header value.
pub fn merge_vary_accept_encoding(existing: Option<&str>) -> String {
    let Some(raw) = existing.map(str::trim).filter(|s| !s.is_empty()) else {
        return "Accept-Encoding".to_string();
    };
    if raw == "*" {
        return "*".to_string();
    }
    if raw
        .split(',')
        .any(|tok| tok.trim().eq_ignore_ascii_case("accept-encoding"))
    {
        return raw.to_string();
    }
    format!("{raw}, Accept-Encoding")
}

/// Returns `true` if an existing `Content-Encoding` header indicates the payload is already encoded.
///
/// Allows compression only when empty or consisting strictly of transparent tokens
/// (`identity`, `7bit`, `8bit`, `binary`).
pub fn is_already_encoded(content_encoding: Option<&str>) -> bool {
    let Some(raw) = content_encoding.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    raw.split(',').any(|tok| {
        let t = tok.trim();
        !t.is_empty()
            && !t.eq_ignore_ascii_case("identity")
            && !t.eq_ignore_ascii_case("7bit")
            && !t.eq_ignore_ascii_case("8bit")
            && !t.eq_ignore_ascii_case("binary")
    })
}

/// Response metadata inspected before enabling HTTP compression.
#[derive(Debug, Clone, Copy)]
pub struct ResponseCompressionMeta<'a> {
    pub status: u16,
    pub content_encoding: Option<&'a str>,
    pub has_content_range: bool,
    pub is_subrequest: bool,
    pub content_length: Option<u64>,
    pub min_bytes: usize,
}

/// Compression decision produced by [`decide_response_compression`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionDecision {
    /// Do not compress and do not mutate `Vary` (e.g. subrequest, 204, 206 Range, already encoded).
    Bypass,
    /// Eligible resource, but client rejected all encodings: still merge `Vary: Accept-Encoding`!
    VaryOnly,
    /// `304 Not Modified`: mutate `Vary`, `Content-Encoding`, `ETag`, strip `Content-Length`, no body.
    HeadersOnly304 { encoding: HttpEncoding },
    /// Compress response body with `encoding`, merge `Vary`, transform `ETag`, strip `Content-Length`.
    Compress { encoding: HttpEncoding },
}

/// Evaluates RFC 9110 response compression eligibility, `Vary`, and `Accept-Encoding` negotiation.
pub fn decide_response_compression(
    meta: &ResponseCompressionMeta<'_>,
    accept_encoding: Option<&str>,
    policy: &NegotiationPolicy,
) -> CompressionDecision {
    // 1. Structural bypasses (no Vary mutation on these paths)
    if meta.is_subrequest
        || meta.status < 200
        || meta.status == 204
        || meta.has_content_range
        || is_already_encoded(meta.content_encoding)
    {
        return CompressionDecision::Bypass;
    }

    // 2. Tiny known-length bodies skip compression when below configured threshold (unless 304)
    if meta.status != 304 {
        if let Some(len) = meta.content_length {
            if len < meta.min_bytes as u64 {
                return CompressionDecision::Bypass;
            }
        }
    }

    // 3. Negotiate encoding; merge Vary: Accept-Encoding even when no encoding is selected.
    let Some(encoding) = negotiate_encoding(accept_encoding, policy) else {
        return CompressionDecision::VaryOnly;
    };

    if meta.status == 304 {
        return CompressionDecision::HeadersOnly304 { encoding };
    }

    CompressionDecision::Compress { encoding }
}

/// Returns `true` when the first body chunk is high-entropy or already-compressed media and
/// dynamic HTTP compression should be short-circuited (<30 us check via `sqwsh::entropy`).
pub fn should_bypass_first_chunk(first_chunk: &[u8]) -> bool {
    entropy::should_store_raw(first_chunk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiate_encoding_handles_weights_wildcards_and_policy_overrides() {
        let default_pol = NegotiationPolicy::default();
        assert_eq!(
            negotiate_encoding(Some("gzip, deflate, br, zstd"), &default_pol),
            Some(HttpEncoding::Zstd)
        );
        assert_eq!(
            negotiate_encoding(Some("gzip;q=0.9, br;q=0.5, zstd;q=0"), &default_pol),
            Some(HttpEncoding::Gzip)
        );
        assert_eq!(
            negotiate_encoding(Some("br;q=0, gzip;q=0, *;q=0.8"), &default_pol),
            Some(HttpEncoding::Zstd)
        );
        assert_eq!(
            negotiate_encoding(
                Some("gzip;q=0, br;q=0, zstd;q=0, deflate;q=0"),
                &default_pol
            ),
            None
        );

        let mut classic_pol = NegotiationPolicy::classic_http();
        assert_eq!(
            negotiate_encoding(Some("gzip, deflate, br, zstd"), &classic_pol),
            Some(HttpEncoding::Brotli)
        );
        classic_pol.no_brotli = true;
        assert_eq!(
            negotiate_encoding(Some("gzip, br"), &classic_pol),
            Some(HttpEncoding::Gzip)
        );
        classic_pol.force_gzip = true;
        assert_eq!(
            negotiate_encoding(None, &classic_pol),
            Some(HttpEncoding::Gzip)
        );
    }

    #[test]
    fn etag_vary_and_decision_rules() {
        assert_eq!(
            transform_etag("\"abc123\"", HttpEncoding::Brotli, EtagMode::AddSuffix).as_deref(),
            Some("\"abc123-br\"")
        );
        assert_eq!(
            transform_etag("W/\"abc123\"", HttpEncoding::Gzip, EtagMode::AddSuffix).as_deref(),
            Some("W/\"abc123-gzip\"")
        );
        assert_eq!(
            transform_etag("\"abc123-br\"", HttpEncoding::Brotli, EtagMode::AddSuffix).as_deref(),
            Some("\"abc123-br\"")
        );
        assert_eq!(
            transform_etag("\"abc123\"", HttpEncoding::Zstd, EtagMode::Remove),
            None
        );

        assert_eq!(merge_vary_accept_encoding(None), "Accept-Encoding");
        assert_eq!(
            merge_vary_accept_encoding(Some("Origin")),
            "Origin, Accept-Encoding"
        );
        assert_eq!(
            merge_vary_accept_encoding(Some("Origin, accept-encoding")),
            "Origin, accept-encoding"
        );
        assert_eq!(merge_vary_accept_encoding(Some("*")), "*");

        let pol = NegotiationPolicy::classic_http();
        // 304 still produces HeadersOnly304
        let meta_304 = ResponseCompressionMeta {
            status: 304,
            content_encoding: None,
            has_content_range: false,
            is_subrequest: false,
            content_length: Some(0),
            min_bytes: 256,
        };
        assert_eq!(
            decide_response_compression(&meta_304, Some("br, gzip"), &pol),
            CompressionDecision::HeadersOnly304 {
                encoding: HttpEncoding::Brotli
            }
        );

        // 206 with Content-Range bypasses completely
        let meta_206 = ResponseCompressionMeta {
            status: 206,
            content_encoding: None,
            has_content_range: true,
            is_subrequest: false,
            content_length: Some(65536),
            min_bytes: 256,
        };
        assert_eq!(
            decide_response_compression(&meta_206, Some("br"), &pol),
            CompressionDecision::Bypass
        );

        // Eligible 200 without Accept-Encoding still returns VaryOnly
        let meta_200 = ResponseCompressionMeta {
            status: 200,
            content_encoding: Some("identity"),
            has_content_range: false,
            is_subrequest: false,
            content_length: Some(4096),
            min_bytes: 256,
        };
        assert_eq!(
            decide_response_compression(&meta_200, None, &pol),
            CompressionDecision::VaryOnly
        );
    }
}
