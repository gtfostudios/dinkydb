use std::io::{Cursor, Read};
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use base64::Engine as _;
use brotli::{Allocator as BrotliAllocatorTrait, SliceWrapperMut as BrotliSliceWrapperMut};
use sha2::{Digest, Sha256};
use zstd::stream::raw::{InBuffer, OutBuffer};
use zstd::zstd_safe::{self, CParameter};

use super::negotiate::EtagMode;
use super::STREAM_SCRATCH_BYTES;

/// RFC 9842 §5 `dcz` 8-byte magic header (Zstd skippable frame `0x184D2A5E` + 32-byte payload length).
pub const DCZ_MAGIC: [u8; 8] = [0x5e, 0x2a, 0x4d, 0x18, 0x20, 0x00, 0x00, 0x00];
/// Total RFC 9842 §5 `dcz` header length (`8-byte magic + 32-byte SHA-256`).
pub const DCZ_HEADER_LEN: usize = 40;

/// RFC 9842 §4 `dcb` 4-byte magic header (`\xFFDCB`).
pub const DCB_MAGIC: [u8; 4] = [0xff, 0x44, 0x43, 0x42];
/// Total RFC 9842 §4 `dcb` header length (`4-byte magic + 32-byte SHA-256`).
pub const DCB_HEADER_LEN: usize = 36;

/// Default hard RAM ceiling for a single server-side shared dictionary (1 MiB).
pub const MAX_SHARED_DICT_BYTES: usize = 1024 * 1024;
/// Upper bound for offline CLI shared-dictionary encoding (4 MiB; stays within standard 16 MiB window).
pub const MAX_OFFLINE_SHARED_DICT_BYTES: usize = 4 * 1024 * 1024;

/// Supported RFC 9842 shared-dictionary HTTP `Content-Encoding` tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SharedDictEncoding {
    /// RFC 9842 §5 Dictionary-Compressed Zstandard (`dcz`).
    Dcz,
    /// RFC 9842 §4 Dictionary-Compressed Brotli (`dcb`).
    Dcb,
}

impl SharedDictEncoding {
    /// Parses a case-insensitive RFC 9842 encoding token (`dcz` or `dcb`).
    pub fn parse_token(raw: &str) -> Option<Self> {
        let t = raw.trim();
        if t.eq_ignore_ascii_case("dcz") {
            Some(Self::Dcz)
        } else if t.eq_ignore_ascii_case("dcb") {
            Some(Self::Dcb)
        } else {
            None
        }
    }

    /// Canonical HTTP `Content-Encoding` token.
    pub const fn as_header_str(self) -> &'static str {
        match self {
            Self::Dcz => "dcz",
            Self::Dcb => "dcb",
        }
    }

    /// Pre-compressed delta sidecar extension (`dcz` or `dcb`).
    pub const fn sidecar_ext(self) -> &'static str {
        match self {
            Self::Dcz => "dcz",
            Self::Dcb => "dcb",
        }
    }
}

/// Computes the raw 32-byte SHA-256 digest of a dictionary per RFC 9842 §2.2.
pub fn sha256_dict(dict_bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(dict_bytes).into()
}

/// Returns the first 8 bytes (16 lowercase hex chars) of a 32-byte dictionary SHA-256 hash
/// for compact ETag suffixes and sidecar filenames.
pub fn dict_hash_hex_prefix(hash: &[u8; 32]) -> String {
    let mut out = String::with_capacity(16);
    for b in &hash[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Formats a precomputed 32-byte dictionary SHA-256 hash as RFC 8941 SF Byte Sequence `:base64:`.
pub fn format_available_dictionary_hash(hash: &[u8; 32]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(hash);
    format!(":{b64}:")
}

/// Formats an RFC 9842 / RFC 8941 Structured-Field Byte Sequence `:base64(sha256(dict)):`
/// matching the browser `Available-Dictionary` request header.
pub fn available_dictionary_header(dict_bytes: &[u8]) -> String {
    format_available_dictionary_hash(&sha256_dict(dict_bytes))
}

/// Parses an RFC 9842 `Available-Dictionary: :<base64>:` header into a 32-byte SHA-256 digest.
pub fn parse_available_dictionary_header(header: &str) -> Option<[u8; 32]> {
    let trimmed = header.trim();
    let inner = trimmed.strip_prefix(':')?.strip_suffix(':')?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(inner)
        .ok()?;
    let arr: [u8; 32] = decoded.try_into().ok()?;
    Some(arr)
}

/// Parses an RFC 9842 §2.3 `Dictionary-ID: "..."` Structured-Field String header.
pub fn parse_dictionary_id_header(header: &str) -> Option<String> {
    let trimmed = header.trim();
    let inner = trimmed.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let escaped = chars.next()?;
            if escaped != '"' && escaped != '\\' {
                return None;
            }
            out.push(escaped);
        } else if ch == '"' || ch.is_control() {
            return None;
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

/// Structured RFC 9842 §2.1 `Use-As-Dictionary` response header builder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UseAsDictionaryDirective {
    /// Required URLPattern match string (e.g. `"/assets/css/output*.css"`).
    pub match_pattern: String,
    /// Optional `match-dest` inner list of Fetch destination tokens (e.g. `["style"]`, `["script"]`).
    pub match_dest: Vec<String>,
    /// Optional `id` string echoed back by clients in `Dictionary-ID` (max 1024 ASCII bytes).
    pub id: Option<String>,
    /// Dictionary format token (`"raw"` is the RFC 9842 default).
    pub dict_type: String,
}

impl UseAsDictionaryDirective {
    /// Formats a valid RFC 8941 Structured-Field Dictionary string for `Use-As-Dictionary`.
    pub fn to_header_value(&self) -> Result<String> {
        if self.match_pattern.is_empty()
            || self.match_pattern.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            bail!("Use-As-Dictionary match pattern must be non-empty printable ASCII");
        }
        let mut parts = vec![format!(
            "match=\"{}\"",
            escape_sf_string(&self.match_pattern)
        )];
        if !self.match_dest.is_empty() {
            let mut dests = Vec::with_capacity(self.match_dest.len());
            for d in &self.match_dest {
                if d.is_empty() || d.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    bail!("invalid match-dest token");
                }
                dests.push(format!("\"{}\"", escape_sf_string(d)));
            }
            parts.push(format!("match-dest=({})", dests.join(" ")));
        }
        if let Some(id) = &self.id {
            if id.len() > 1024 || id.bytes().any(|b| b < 0x20 || b == 0x7f) {
                bail!("Use-As-Dictionary id must be <= 1024 printable ASCII bytes");
            }
            parts.push(format!("id=\"{}\"", escape_sf_string(id)));
        }
        let dtype = self.dict_type.trim();
        if !dtype.is_empty() && !dtype.eq_ignore_ascii_case("raw") {
            parts.push(format!("type={dtype}"));
        }
        Ok(parts.join(", "))
    }
}

fn escape_sf_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out
}

/// Negotiates RFC 9842 shared-dictionary encodings (`dcz`, `dcb`) from `Accept-Encoding`.
///
/// Per RFC 9842 §6.1, wildcard `*` does NOT advertise `dcz` or `dcb`; clients must explicitly
/// list the token with a non-zero `q` weight. Returns candidate encodings ordered by client
/// `q` weight descending (tie-broken by `prefer_dcz`).
pub fn negotiate_shared_dict_encodings(
    accept_encoding: Option<&str>,
    prefer_dcz: bool,
) -> Vec<SharedDictEncoding> {
    let Some(raw) = accept_encoding.map(str::trim).filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    let mut dcz_q: Option<f32> = None;
    let mut dcb_q: Option<f32> = None;

    for item in raw.split(',') {
        let mut parts = item.split(';');
        let Some(token) = parts.next().map(str::trim).filter(|t| !t.is_empty()) else {
            continue;
        };
        let Some(enc) = SharedDictEncoding::parse_token(token) else {
            continue;
        };
        let mut q = 1.0f32;
        let mut valid_q = true;
        for param in parts {
            if let Some((k, v)) = param.trim().split_once('=') {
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
        let slot = match enc {
            SharedDictEncoding::Dcz => &mut dcz_q,
            SharedDictEncoding::Dcb => &mut dcb_q,
        };
        *slot = Some(match *slot {
            Some(prev) if prev == 0.0 || q == 0.0 => 0.0,
            Some(prev) => prev.max(q),
            None => q,
        });
    }

    let mut out = Vec::with_capacity(2);
    let ordered = if prefer_dcz {
        [
            (SharedDictEncoding::Dcz, dcz_q),
            (SharedDictEncoding::Dcb, dcb_q),
        ]
    } else {
        [
            (SharedDictEncoding::Dcb, dcb_q),
            (SharedDictEncoding::Dcz, dcz_q),
        ]
    };
    let mut scored: Vec<(SharedDictEncoding, f32, usize)> = ordered
        .into_iter()
        .enumerate()
        .filter_map(|(idx, (enc, q))| q.filter(|&v| v > 0.0).map(|v| (enc, v, idx)))
        .collect();
    scored.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.2.cmp(&b.2))
    });
    for (enc, _, _) in scored {
        out.push(enc);
    }
    out
}

/// Merges one or more required header names into an HTTP `Vary` header value (case-insensitive,
/// preserving `*` and original ordering).
pub fn merge_vary_tokens(existing: Option<&str>, required: &[&str]) -> String {
    let mut tokens: Vec<String> = Vec::new();
    if let Some(raw) = existing {
        for tok in raw.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            if tok == "*" {
                return "*".to_string();
            }
            if !tokens.iter().any(|t| t.eq_ignore_ascii_case(tok)) {
                tokens.push(tok.to_string());
            }
        }
    }
    for req in required {
        let req = req.trim();
        if !req.is_empty() && !tokens.iter().any(|t| t.eq_ignore_ascii_case(req)) {
            tokens.push(req.to_string());
        }
    }
    tokens.join(", ")
}

/// Transforms an HTTP `ETag` for RFC 9842 dictionary-encoded representations (`"abc"` ->
/// `"abc-dcz-01234567"`), preventing `If-None-Match` / cache collisions across dictionaries.
pub fn transform_etag_shared_dict(
    etag: &str,
    encoding: SharedDictEncoding,
    dict_hash: &[u8; 32],
    mode: EtagMode,
) -> Option<String> {
    match mode {
        EtagMode::Remove => None,
        EtagMode::NoChange => Some(etag.to_string()),
        EtagMode::AddSuffix => {
            let short = &dict_hash_hex_prefix(dict_hash)[..8];
            let suffix = format!("-{}-{short}", encoding.as_header_str());
            let trimmed = etag.trim();
            if trimmed.len() > 2 && trimmed.ends_with('"') {
                let stem = &trimmed[..trimmed.len() - 1];
                if stem.ends_with(&suffix) {
                    return Some(trimmed.to_string());
                }
                Some(format!("{stem}{suffix}\""))
            } else {
                Some(trimmed.to_string())
            }
        }
    }
}

/// Extracts the 32-byte dictionary SHA-256 from an RFC 9842 §5 `dcz` payload header.
pub fn extract_dcz_dict_hash(wire: &[u8]) -> Option<[u8; 32]> {
    if wire.len() < DCZ_HEADER_LEN || wire[..8] != DCZ_MAGIC {
        return None;
    }
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&wire[8..DCZ_HEADER_LEN]);
    Some(hash)
}

/// Extracts the 32-byte dictionary SHA-256 from an RFC 9842 §4 `dcb` payload header.
pub fn extract_dcb_dict_hash(wire: &[u8]) -> Option<[u8; 32]> {
    if wire.len() < DCB_HEADER_LEN || wire[..4] != DCB_MAGIC {
        return None;
    }
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&wire[4..DCB_HEADER_LEN]);
    Some(hash)
}

/// Extracts the 32-byte dictionary SHA-256 from either a `dcz` or `dcb` wire payload.
pub fn extract_shared_dict_hash(encoding: SharedDictEncoding, wire: &[u8]) -> Option<[u8; 32]> {
    match encoding {
        SharedDictEncoding::Dcz => extract_dcz_dict_hash(wire),
        SharedDictEncoding::Dcb => extract_dcb_dict_hash(wire),
    }
}

/// Computes a browser-safe Zstd `windowLog` (`17..=23`, max 8 MiB) covering `dict_len`.
fn dcz_window_log_for_dict(dict_len: usize) -> u32 {
    let needed = dict_len.saturating_mul(2).max(128 * 1024);
    let mut wlog = 17u32;
    while wlog < 23 && (1usize << wlog) < needed {
        wlog += 1;
    }
    wlog
}

/// Computes a browser-safe standard RFC 7932 Brotli `lgwin` (`20..=24`) covering `dict_len`.
fn dcb_lgwin_for_dict(dict_len: usize) -> i32 {
    let needed = dict_len.saturating_add(64 * 1024);
    let mut lgwin = 20i32;
    while lgwin < 24 && (1usize << lgwin) < needed {
        lgwin += 1;
    }
    lgwin
}

/// Zstandard formatted-dictionary magic (`0xEC30A437` little-endian).
/// RFC 9842 §5 mandates raw dictionary content (`ZSTD_dct_rawContent`), so any raw asset that
/// happens to start with these 4 bytes must use `ref_prefix` instead of `load_dictionary` (which
/// auto-detects formatted Zstd dictionaries).
const ZSTD_FORMATTED_DICT_MAGIC: [u8; 4] = [0x37, 0xA4, 0x30, 0xEC];

fn configure_dcz_cctx_params(
    cctx: &mut zstd_safe::CCtx<'_>,
    dict_len: usize,
    level: i32,
) -> Result<()> {
    let lvl = level.clamp(1, 22);
    cctx.set_parameter(CParameter::CompressionLevel(lvl))
        .map_err(|e| anyhow::anyhow!("zstd set level failed: {}", zstd_safe::get_error_name(e)))?;
    cctx.set_parameter(CParameter::WindowLog(dcz_window_log_for_dict(dict_len)))
        .map_err(|e| {
            anyhow::anyhow!(
                "zstd set windowLog failed: {}",
                zstd_safe::get_error_name(e)
            )
        })?;
    Ok(())
}

/// Encodes `input` as an RFC 9842 §5 `dcz` payload using raw dictionary `dict`.
pub fn encode_dcz(input: &[u8], dict: &[u8], level: i32) -> Result<Vec<u8>> {
    let hash = sha256_dict(dict);
    encode_dcz_with_hash(input, dict, &hash, level)
}

/// Encodes `input` as an RFC 9842 §5 `dcz` payload reusing a precomputed `sha256_dict(dict)` hash.
pub fn encode_dcz_with_hash(
    input: &[u8],
    dict: &[u8],
    dict_hash: &[u8; 32],
    level: i32,
) -> Result<Vec<u8>> {
    if dict.is_empty() {
        bail!("RFC 9842 dcz dictionary must not be empty");
    }
    if dict.len() > MAX_OFFLINE_SHARED_DICT_BYTES {
        bail!(
            "RFC 9842 dcz dictionary exceeds {} byte ceiling (got {})",
            MAX_OFFLINE_SHARED_DICT_BYTES,
            dict.len()
        );
    }
    let mut cctx = zstd_safe::CCtx::create();
    configure_dcz_cctx_params(&mut cctx, dict.len(), level)?;
    // `ref_prefix` wraps ZSTD_CCtx_refPrefix which strictly enforces ZSTD_dct_rawContent.
    cctx.ref_prefix(dict).map_err(|e| {
        anyhow::anyhow!(
            "zstd raw prefix load failed: {}",
            zstd_safe::get_error_name(e)
        )
    })?;
    encode_dcz_with_cctx(&mut cctx, input, dict_hash)
}

fn encode_dcz_with_cctx(
    cctx: &mut zstd_safe::CCtx<'_>,
    input: &[u8],
    dict_hash: &[u8; 32],
) -> Result<Vec<u8>> {
    let bound = zstd_safe::compress_bound(input.len()) + 128;
    let mut out = vec![0u8; DCZ_HEADER_LEN + bound];
    out[..8].copy_from_slice(&DCZ_MAGIC);
    out[8..DCZ_HEADER_LEN].copy_from_slice(dict_hash);
    let written = cctx
        .compress2(&mut out[DCZ_HEADER_LEN..], input)
        .map_err(|e| anyhow::anyhow!("dcz compress2 failed: {}", zstd_safe::get_error_name(e)))?;
    out.truncate(DCZ_HEADER_LEN + written);
    Ok(out)
}

/// Decodes an RFC 9842 §5 `dcz` payload with strict magic, SHA-256, and bomb-ceiling enforcement.
pub fn decode_dcz(wire: &[u8], dict: &[u8], max_output_bytes: usize) -> Result<Vec<u8>> {
    let Some(header_hash) = extract_dcz_dict_hash(wire) else {
        bail!("invalid RFC 9842 dcz header (expected 40-byte magic + sha256)");
    };
    let expected_hash = sha256_dict(dict);
    if header_hash != expected_hash {
        bail!("RFC 9842 dcz dictionary SHA-256 mismatch");
    }

    let mut dctx = zstd_safe::DCtx::create();
    // `ref_prefix` wraps ZSTD_DCtx_refPrefix which strictly enforces ZSTD_dct_rawContent.
    dctx.ref_prefix(dict).map_err(|e| {
        anyhow::anyhow!(
            "dcz raw prefix load failed: {}",
            zstd_safe::get_error_name(e)
        )
    })?;

    let payload = &wire[DCZ_HEADER_LEN..];
    if payload.is_empty() {
        bail!("truncated RFC 9842 dcz stream (empty Zstd payload)");
    }
    let mut in_buf = InBuffer::around(payload);
    let mut scratch = [0u8; STREAM_SCRATCH_BYTES];
    let mut out = Vec::new();
    let mut last_res = 1usize;

    while in_buf.pos() < payload.len() || last_res > 0 {
        let before_in = in_buf.pos();
        let mut out_buf = OutBuffer::around(&mut scratch);
        last_res = dctx
            .decompress_stream(&mut out_buf, &mut in_buf)
            .map_err(|e| {
                anyhow::anyhow!("dcz decompress failed: {}", zstd_safe::get_error_name(e))
            })?;
        let produced = out_buf.as_slice();
        if out.len().saturating_add(produced.len()) > max_output_bytes {
            bail!(
                "dcz decoded size exceeded hard limit of {} bytes",
                max_output_bytes
            );
        }
        out.extend_from_slice(produced);
        if last_res == 0 && in_buf.pos() >= payload.len() {
            break;
        }
        if in_buf.pos() == before_in && produced.is_empty() {
            bail!("truncated RFC 9842 dcz frame (decoder made no progress)");
        }
    }
    if last_res != 0 {
        bail!("truncated RFC 9842 dcz frame (incomplete Zstd stream)");
    }
    Ok(out)
}

/// Encodes `input` as an RFC 9842 §4 `dcb` payload using pure-Rust Brotli raw LZ77 prefix dict.
pub fn encode_dcb(input: &[u8], dict: &[u8], quality: i32) -> Result<Vec<u8>> {
    let hash = sha256_dict(dict);
    encode_dcb_with_hash(input, dict, &hash, quality)
}

/// Encodes `input` as an RFC 9842 §4 `dcb` payload reusing a precomputed `sha256_dict(dict)` hash.
pub fn encode_dcb_with_hash(
    input: &[u8],
    dict: &[u8],
    dict_hash: &[u8; 32],
    quality: i32,
) -> Result<Vec<u8>> {
    if dict.is_empty() {
        bail!("RFC 9842 dcb dictionary must not be empty");
    }
    if dict.len() > MAX_OFFLINE_SHARED_DICT_BYTES {
        bail!(
            "RFC 9842 dcb dictionary exceeds {} byte ceiling (got {})",
            MAX_OFFLINE_SHARED_DICT_BYTES,
            dict.len()
        );
    }
    let mut out = Vec::with_capacity(DCB_HEADER_LEN + input.len() / 2 + 64);
    out.extend_from_slice(&DCB_MAGIC);
    out.extend_from_slice(dict_hash);

    let params = brotli::enc::BrotliEncoderParams {
        quality: quality.clamp(0, 11),
        lgwin: dcb_lgwin_for_dict(dict.len()),
        ..Default::default()
    };
    let mut in_buf = [0u8; STREAM_SCRATCH_BYTES];
    let mut out_buf = [0u8; STREAM_SCRATCH_BYTES];
    let mut cursor = Cursor::new(input);
    let mut r = brotli::IoReaderWrapper(&mut cursor);
    let mut w = brotli::IoWriterWrapper(&mut out);
    let mut noop_cb =
        |_: &mut brotli::interface::PredictionModeContextMap<brotli::InputReferenceMut>,
         _: &mut [brotli::interface::StaticCommand],
         _: brotli::InputPair,
         _: &mut brotli::reader::StandardAlloc| {};

    brotli::BrotliCompressCustomIoCustomDict(
        &mut r,
        &mut w,
        &mut in_buf,
        &mut out_buf,
        &params,
        brotli::reader::StandardAlloc::default(),
        &mut noop_cb,
        dict,
        std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "unexpected EOF"),
    )
    .context("RFC 9842 dcb compression failed")?;
    Ok(out)
}

/// Decodes an RFC 9842 §4 `dcb` payload with strict magic, SHA-256, and bomb-ceiling enforcement.
pub fn decode_dcb(wire: &[u8], dict: &[u8], max_output_bytes: usize) -> Result<Vec<u8>> {
    let Some(header_hash) = extract_dcb_dict_hash(wire) else {
        bail!("invalid RFC 9842 dcb header (expected 36-byte magic + sha256)");
    };
    let expected_hash = sha256_dict(dict);
    if header_hash != expected_hash {
        bail!("RFC 9842 dcb dictionary SHA-256 mismatch");
    }

    let mut alloc = brotli::reader::StandardAlloc::default();
    let mut dict_mem = <brotli::reader::StandardAlloc as BrotliAllocatorTrait<u8>>::alloc_cell(
        &mut alloc,
        dict.len(),
    );
    dict_mem.slice_mut().copy_from_slice(dict);

    let mut dec = brotli::Decompressor::new_with_custom_dict(
        &wire[DCB_HEADER_LEN..],
        STREAM_SCRATCH_BYTES,
        dict_mem,
    );
    let mut out = Vec::new();
    let mut scratch = [0u8; STREAM_SCRATCH_BYTES];
    loop {
        let n = dec
            .read(&mut scratch)
            .context("RFC 9842 dcb decompression failed")?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_output_bytes {
            bail!(
                "dcb decoded size exceeded hard limit of {} bytes",
                max_output_bytes
            );
        }
        out.extend_from_slice(&scratch[..n]);
    }
    Ok(out)
}

/// Server-ready, `Send + Sync`, pooled RFC 9842 shared-dictionary encoder.
///
/// Preloads raw dictionary bytes into a bounded pool of warm `zstd_safe::CCtx` instances so
/// concurrent async HTTP workers compress `dcz` responses without per-request dictionary parsing.
pub struct SharedDictEncoder {
    hash: [u8; 32],
    raw_dict: Arc<[u8]>,
    dcz_level: i32,
    dcb_quality: i32,
    max_pool: usize,
    zstd_pool: Mutex<Vec<zstd_safe::CCtx<'static>>>,
}

impl std::fmt::Debug for SharedDictEncoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedDictEncoder")
            .field("hash_prefix", &dict_hash_hex_prefix(&self.hash))
            .field("dict_bytes", &self.raw_dict.len())
            .field("dcz_level", &self.dcz_level)
            .field("dcb_quality", &self.dcb_quality)
            .finish()
    }
}

impl SharedDictEncoder {
    /// Creates a bounded server-side shared-dictionary encoder (`dict.len() <= MAX_SHARED_DICT_BYTES`).
    pub fn new(dict: Vec<u8>, dcz_level: i32, dcb_quality: i32, max_pool: usize) -> Result<Self> {
        if dict.is_empty() {
            bail!("SharedDictEncoder dictionary must not be empty");
        }
        if dict.len() > MAX_SHARED_DICT_BYTES {
            bail!(
                "SharedDictEncoder dictionary exceeds {} byte server cap (got {})",
                MAX_SHARED_DICT_BYTES,
                dict.len()
            );
        }
        let hash = sha256_dict(&dict);
        let dcz_level = dcz_level.clamp(1, 19);
        let dcb_quality = dcb_quality.clamp(0, 11);
        let max_pool = max_pool.clamp(1, 32);

        // Pre-warm one CCtx eagerly when the raw dict does not mimic Zstd's formatted-dict magic
        let mut initial_pool = Vec::new();
        if !dict.starts_with(&ZSTD_FORMATTED_DICT_MAGIC) {
            let mut warm = zstd_safe::CCtx::create();
            configure_dcz_cctx_params(&mut warm, dict.len(), dcz_level)?;
            warm.load_dictionary(&dict).map_err(|e| {
                anyhow::anyhow!(
                    "zstd raw dict preload failed: {}",
                    zstd_safe::get_error_name(e)
                )
            })?;
            initial_pool.push(warm);
        }

        Ok(Self {
            hash,
            raw_dict: Arc::from(dict.into_boxed_slice()),
            dcz_level,
            dcb_quality,
            max_pool,
            zstd_pool: Mutex::new(initial_pool),
        })
    }

    pub const fn hash(&self) -> &[u8; 32] {
        &self.hash
    }

    pub fn dict_len(&self) -> usize {
        self.raw_dict.len()
    }

    /// Encodes `input` as RFC 9842 `dcz` reusing a pooled warm Zstd `CCtx`.
    pub fn encode_dcz(&self, input: &[u8]) -> Result<Vec<u8>> {
        if self.raw_dict.starts_with(&ZSTD_FORMATTED_DICT_MAGIC) {
            return encode_dcz(input, &self.raw_dict, self.dcz_level);
        }
        let mut cctx = {
            let mut guard = self.zstd_pool.lock().unwrap_or_else(|e| e.into_inner());
            guard.pop()
        }
        .map(Ok)
        .unwrap_or_else(|| -> Result<zstd_safe::CCtx<'static>> {
            let mut c = zstd_safe::CCtx::create();
            configure_dcz_cctx_params(&mut c, self.raw_dict.len(), self.dcz_level)?;
            c.load_dictionary(&self.raw_dict).map_err(|e| {
                anyhow::anyhow!(
                    "zstd raw dict preload failed: {}",
                    zstd_safe::get_error_name(e)
                )
            })?;
            Ok(c)
        })?;

        let res = encode_dcz_with_cctx(&mut cctx, input, &self.hash);
        if res.is_ok() {
            let mut guard = self.zstd_pool.lock().unwrap_or_else(|e| e.into_inner());
            if guard.len() < self.max_pool {
                guard.push(cctx);
            }
        }
        res
    }

    /// Encodes `input` as RFC 9842 `dcb` using pure-Rust Brotli raw prefix dictionary.
    pub fn encode_dcb(&self, input: &[u8]) -> Result<Vec<u8>> {
        encode_dcb(input, &self.raw_dict, self.dcb_quality)
    }

    /// Dispatches to `encode_dcz` or `encode_dcb` for the negotiated encoding.
    pub fn encode(&self, enc: SharedDictEncoding, input: &[u8]) -> Result<Vec<u8>> {
        match enc {
            SharedDictEncoding::Dcz => self.encode_dcz(input),
            SharedDictEncoding::Dcb => self.encode_dcb(input),
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::BytesMut;

    use super::super::encoder::{HttpCompressionPreset, HttpEncoder};
    use super::super::negotiate::HttpEncoding;
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn rfc9842_dictionary_header_roundtrip() {
        let dict = b"sqwsh-http-sample-dictionary-bytes";
        let hdr = available_dictionary_header(dict);
        assert!(hdr.starts_with(':') && hdr.ends_with(':'));
        let parsed = parse_available_dictionary_header(&hdr).unwrap();
        let expected: [u8; 32] = Sha256::digest(dict).into();
        assert_eq!(parsed, expected);
        assert!(parse_available_dictionary_header("not-sf-bytes").is_none());

        assert_eq!(
            parse_dictionary_id_header("\"css-v1\"").as_deref(),
            Some("css-v1")
        );
        assert_eq!(
            parse_dictionary_id_header("\"a\\\"b\\\\c\"").as_deref(),
            Some("a\"b\\c")
        );
        assert!(parse_dictionary_id_header("unquoted").is_none());

        let uad = UseAsDictionaryDirective {
            match_pattern: "/assets/css/output*.css".to_string(),
            match_dest: vec!["style".to_string()],
            id: Some("css-v1".to_string()),
            dict_type: "raw".to_string(),
        };
        assert_eq!(
            uad.to_header_value().unwrap(),
            "match=\"/assets/css/output*.css\", match-dest=(\"style\"), id=\"css-v1\""
        );

        assert_eq!(
            merge_vary_tokens(Some("Origin"), &["Accept-Encoding", "Available-Dictionary"]),
            "Origin, Accept-Encoding, Available-Dictionary"
        );
        assert_eq!(
            merge_vary_tokens(
                Some("accept-encoding, Origin"),
                &["Accept-Encoding", "Available-Dictionary"]
            ),
            "accept-encoding, Origin, Available-Dictionary"
        );
        assert_eq!(
            merge_vary_tokens(Some("*"), &["Accept-Encoding", "Available-Dictionary"]),
            "*"
        );

        // RFC 9842 §6.1: wildcard `*` must NEVER advertise `dcz` or `dcb`
        assert!(negotiate_shared_dict_encodings(Some("gzip, br, *"), true).is_empty());
        assert_eq!(
            negotiate_shared_dict_encodings(Some("gzip, br, zstd, dcb, dcz"), true),
            vec![SharedDictEncoding::Dcz, SharedDictEncoding::Dcb]
        );
        assert_eq!(
            negotiate_shared_dict_encodings(Some("dcb;q=0.9, dcz;q=0.5"), true),
            vec![SharedDictEncoding::Dcb, SharedDictEncoding::Dcz]
        );
        assert_eq!(
            negotiate_shared_dict_encodings(Some("dcz;q=0, dcb;q=1.0"), true),
            vec![SharedDictEncoding::Dcb]
        );

        let etag = transform_etag_shared_dict(
            "\"abc\"",
            SharedDictEncoding::Dcz,
            &expected,
            EtagMode::AddSuffix,
        )
        .unwrap();
        assert!(etag.starts_with("\"abc-dcz-") && etag.ends_with('"'));
    }

    #[test]
    fn rfc9842_dcz_and_dcb_roundtrip_tamper_bomb_and_delta_savings() {
        assert_send_sync::<SharedDictEncoder>();

        // Realistic CSS v1 -> v2 delta: 95% shared styles + small new ruleset
        let mut css_v1 = String::new();
        for i in 0..300 {
            css_v1.push_str(&format!(
                ".card-{i}{{background:var(--surface-raised);border:1px solid var(--border-subtle);padding:12px 16px;border-radius:16px;display:flex;gap:8px;}}\n"
            ));
        }
        let mut css_v2 = css_v1.clone();
        css_v2.push_str(".card-new{background:var(--accent-container);color:var(--on-accent-container);font-weight:600;}\n");
        let dict = css_v1.as_bytes();
        let target = css_v2.as_bytes();

        // Compare against plain zstd/br
        let mut plain_zstd_enc =
            HttpEncoder::new(HttpEncoding::Zstd, HttpCompressionPreset::WebDynamic).unwrap();
        let mut plain_zstd = BytesMut::new();
        plain_zstd_enc.push_chunk(target, &mut plain_zstd).unwrap();
        plain_zstd_enc.finish(&mut plain_zstd).unwrap();

        let shared = SharedDictEncoder::new(dict.to_vec(), 3, 6, 4).unwrap();
        let dcz_wire = shared.encode_dcz(target).unwrap();
        let dcb_wire = shared.encode_dcb(target).unwrap();

        assert_eq!(&dcz_wire[..8], &DCZ_MAGIC);
        assert_eq!(extract_dcz_dict_hash(&dcz_wire), Some(*shared.hash()));
        assert_eq!(&dcb_wire[..4], &DCB_MAGIC);
        assert_eq!(extract_dcb_dict_hash(&dcb_wire), Some(*shared.hash()));

        // Delta must be substantially smaller than standalone zstd!
        assert!(
            dcz_wire.len() < plain_zstd.len() / 2,
            "expected dcz ({}) < 50% of plain zstd ({})",
            dcz_wire.len(),
            plain_zstd.len()
        );
        assert!(
            dcb_wire.len() < plain_zstd.len() / 2,
            "expected dcb ({}) < 50% of plain zstd ({})",
            dcb_wire.len(),
            plain_zstd.len()
        );

        assert_eq!(
            decode_dcz(&dcz_wire, dict, 2 * 1024 * 1024).unwrap(),
            target
        );
        assert_eq!(
            decode_dcb(&dcb_wire, dict, 2 * 1024 * 1024).unwrap(),
            target
        );

        // Tampered dict hash must be rejected
        let mut bad_dcz = dcz_wire.clone();
        bad_dcz[10] ^= 0xFF;
        assert!(decode_dcz(&bad_dcz, dict, 2 * 1024 * 1024).is_err());

        let mut bad_dcb = dcb_wire.clone();
        bad_dcb[6] ^= 0xFF;
        assert!(decode_dcb(&bad_dcb, dict, 2 * 1024 * 1024).is_err());

        // Decompression bomb ceiling must reject oversized outputs
        let zeros = vec![0u8; 512 * 1024];
        let bomb_dcz = shared.encode_dcz(&zeros).unwrap();
        let bomb_dcb = shared.encode_dcb(&zeros).unwrap();
        assert!(decode_dcz(&bomb_dcz, dict, 64 * 1024).is_err());
        assert!(decode_dcb(&bomb_dcb, dict, 64 * 1024).is_err());

        // RFC 9842 raw-dict invariant: a raw asset starting with Zstd's formatted-dict magic
        // (0x37, 0xA4, 0x30, 0xEC) must STILL be treated strictly as RawContent!
        let mut magic_raw_dict = vec![0x37, 0xA4, 0x30, 0xEC];
        magic_raw_dict.extend_from_slice(
            b"raw payload prefix that mimics zstd dict magic bytes repeated repeated repeated",
        );
        let raw_target = b"raw payload prefix that mimics zstd dict magic bytes repeated repeated repeated + delta";
        let raw_dcz = encode_dcz(raw_target, &magic_raw_dict, 3).unwrap();
        assert_eq!(
            decode_dcz(&raw_dcz, &magic_raw_dict, 1024 * 1024).unwrap(),
            raw_target
        );
    }
}
