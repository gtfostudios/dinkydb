//! Compile-time embedded PWA static asset catalog (21 files) with `OnceLock`-cached BLAKE3 ETags
//! and negotiated `br` / `gzip` pre-compression via `dinkydb-codec`.

use std::sync::OnceLock;

use bytes::BytesMut;
use dinkydb_codec::http::{
    negotiate_encoding, transform_etag, EtagMode, HttpCompressionPreset, HttpEncoder, HttpEncoding,
    NegotiationPolicy,
};
use dinkydb_sec::blake3_hex;

/// Static asset metadata plus lazily computed ETag and compressed variants.
struct EmbeddedAsset {
    raw: &'static [u8],
    content_type: &'static str,
    cache_control: &'static str,
    compressible: bool,
    sw_allowed: bool,
    prepared: OnceLock<PreparedAsset>,
}

struct PreparedAsset {
    etag: String,
    gzip: Option<Vec<u8>>,
    brotli: Option<Vec<u8>>,
}

/// Resolved HTTP payload ready to send for a static asset request.
pub struct ResolvedAsset {
    pub not_modified: bool,
    pub content_type: &'static str,
    pub cache_control: &'static str,
    pub etag: String,
    pub content_encoding: Option<&'static str>,
    pub sw_allowed: bool,
    pub body: Vec<u8>,
}

macro_rules! asset_entry {
    ($path:literal, $ct:literal, $cc:expr, $comp:expr, $sw:expr) => {
        EmbeddedAsset {
            raw: include_bytes!(concat!("../assets/", $path)),
            content_type: $ct,
            cache_control: $cc,
            compressible: $comp,
            sw_allowed: $sw,
            prepared: OnceLock::new(),
        }
    };
}

const CC_NO_CACHE: &str = "no-cache";
const CC_IMMUTABLE: &str = "public, max-age=31536000, immutable";

// Exact 21-file manifest owned by `web-ui-pwa` under `crates/dinkydb-web/assets/`.
static ASSET_INDEX_HTML: EmbeddedAsset = asset_entry!(
    "index.html",
    "text/html; charset=utf-8",
    CC_NO_CACHE,
    true,
    false
);
static ASSET_MANIFEST: EmbeddedAsset = asset_entry!(
    "manifest.webmanifest",
    "application/manifest+json; charset=utf-8",
    CC_NO_CACHE,
    true,
    false
);
static ASSET_SW_JS: EmbeddedAsset = asset_entry!(
    "sw.js",
    "application/javascript; charset=utf-8",
    CC_NO_CACHE,
    true,
    true
);
static ASSET_TOKENS_CSS: EmbeddedAsset = asset_entry!(
    "styles/tokens.css",
    "text/css; charset=utf-8",
    CC_NO_CACHE,
    true,
    false
);
static ASSET_APP_CSS: EmbeddedAsset = asset_entry!(
    "styles/app.css",
    "text/css; charset=utf-8",
    CC_NO_CACHE,
    true,
    false
);
static ASSET_ICON_192: EmbeddedAsset = asset_entry!(
    "icons/icon-192.svg",
    "image/svg+xml",
    CC_IMMUTABLE,
    true,
    false
);
static ASSET_ICON_512: EmbeddedAsset = asset_entry!(
    "icons/icon-512.svg",
    "image/svg+xml",
    CC_IMMUTABLE,
    true,
    false
);
static ASSET_ICON_MASKABLE: EmbeddedAsset = asset_entry!(
    "icons/icon-maskable.svg",
    "image/svg+xml",
    CC_IMMUTABLE,
    true,
    false
);
#[cfg(feature = "embed-fonts")]
static ASSET_FONT_CODE: EmbeddedAsset = asset_entry!(
    "fonts/google_sans_code.ttf",
    "font/ttf",
    CC_IMMUTABLE,
    true,
    false
);
#[cfg(feature = "embed-fonts")]
static ASSET_FONT_FLEX: EmbeddedAsset = asset_entry!(
    "fonts/google_sans_flex.ttf",
    "font/ttf",
    CC_IMMUTABLE,
    true,
    false
);
static ASSET_JS_APP: EmbeddedAsset = asset_entry!(
    "js/app.js",
    "application/javascript; charset=utf-8",
    CC_NO_CACHE,
    true,
    false
);
static ASSET_JS_API: EmbeddedAsset = asset_entry!(
    "js/api.js",
    "application/javascript; charset=utf-8",
    CC_NO_CACHE,
    true,
    false
);
static ASSET_JS_STATE: EmbeddedAsset = asset_entry!(
    "js/state.js",
    "application/javascript; charset=utf-8",
    CC_NO_CACHE,
    true,
    false
);
static ASSET_JS_SIDEBAR: EmbeddedAsset = asset_entry!(
    "js/sidebar.js",
    "application/javascript; charset=utf-8",
    CC_NO_CACHE,
    true,
    false
);
static ASSET_JS_GRID: EmbeddedAsset = asset_entry!(
    "js/grid.js",
    "application/javascript; charset=utf-8",
    CC_NO_CACHE,
    true,
    false
);
static ASSET_JS_SQL_EDITOR: EmbeddedAsset = asset_entry!(
    "js/sql_editor.js",
    "application/javascript; charset=utf-8",
    CC_NO_CACHE,
    true,
    false
);
static ASSET_JS_DESIGNER: EmbeddedAsset = asset_entry!(
    "js/designer.js",
    "application/javascript; charset=utf-8",
    CC_NO_CACHE,
    true,
    false
);
static ASSET_JS_USERS: EmbeddedAsset = asset_entry!(
    "js/users.js",
    "application/javascript; charset=utf-8",
    CC_NO_CACHE,
    true,
    false
);
static ASSET_JS_MONITOR: EmbeddedAsset = asset_entry!(
    "js/monitor.js",
    "application/javascript; charset=utf-8",
    CC_NO_CACHE,
    true,
    false
);
static ASSET_JS_IMPORT_EXPORT: EmbeddedAsset = asset_entry!(
    "js/import_export.js",
    "application/javascript; charset=utf-8",
    CC_NO_CACHE,
    true,
    false
);
static ASSET_JS_MODALS: EmbeddedAsset = asset_entry!(
    "js/modals.js",
    "application/javascript; charset=utf-8",
    CC_NO_CACHE,
    true,
    false
);

fn lookup_asset(path: &str) -> Option<&'static EmbeddedAsset> {
    let norm = path.strip_prefix("/assets/").unwrap_or(path);
    match norm {
        "/" | "" | "/index.html" | "index.html" => Some(&ASSET_INDEX_HTML),
        "/manifest.webmanifest" | "manifest.webmanifest" => Some(&ASSET_MANIFEST),
        "/sw.js" | "sw.js" => Some(&ASSET_SW_JS),
        "/favicon.ico" | "icons/icon-192.svg" | "/icons/icon-192.svg" => Some(&ASSET_ICON_192),
        "icons/icon-512.svg" | "/icons/icon-512.svg" => Some(&ASSET_ICON_512),
        "icons/icon-maskable.svg" | "/icons/icon-maskable.svg" => Some(&ASSET_ICON_MASKABLE),
        "styles/tokens.css" | "/styles/tokens.css" => Some(&ASSET_TOKENS_CSS),
        "styles/app.css" | "/styles/app.css" => Some(&ASSET_APP_CSS),
        #[cfg(feature = "embed-fonts")]
        "fonts/google_sans_code.ttf" | "/fonts/google_sans_code.ttf" => Some(&ASSET_FONT_CODE),
        #[cfg(feature = "embed-fonts")]
        "fonts/google_sans_flex.ttf" | "/fonts/google_sans_flex.ttf" => Some(&ASSET_FONT_FLEX),
        "js/app.js" | "/js/app.js" => Some(&ASSET_JS_APP),
        "js/api.js" | "/js/api.js" => Some(&ASSET_JS_API),
        "js/state.js" | "/js/state.js" => Some(&ASSET_JS_STATE),
        "js/sidebar.js" | "/js/sidebar.js" => Some(&ASSET_JS_SIDEBAR),
        "js/grid.js" | "/js/grid.js" => Some(&ASSET_JS_GRID),
        "js/sql_editor.js" | "/js/sql_editor.js" => Some(&ASSET_JS_SQL_EDITOR),
        "js/designer.js" | "/js/designer.js" => Some(&ASSET_JS_DESIGNER),
        "js/users.js" | "/js/users.js" => Some(&ASSET_JS_USERS),
        "js/monitor.js" | "/js/monitor.js" => Some(&ASSET_JS_MONITOR),
        "js/import_export.js" | "/js/import_export.js" => Some(&ASSET_JS_IMPORT_EXPORT),
        "js/modals.js" | "/js/modals.js" => Some(&ASSET_JS_MODALS),
        _ => None,
    }
}

fn prepare_asset(asset: &EmbeddedAsset) -> &PreparedAsset {
    asset.prepared.get_or_init(|| {
        let digest = blake3_hex(asset.raw);
        let etag = format!("\"b3-{}\"", &digest[..16]);
        let (gzip, brotli) = if asset.compressible && asset.raw.len() >= 256 {
            (
                compress_bytes(asset.raw, HttpEncoding::Gzip),
                compress_bytes(asset.raw, HttpEncoding::Brotli),
            )
        } else {
            (None, None)
        };
        PreparedAsset { etag, gzip, brotli }
    })
}

fn compress_bytes(raw: &[u8], enc: HttpEncoding) -> Option<Vec<u8>> {
    let mut encoder = HttpEncoder::new(enc, HttpCompressionPreset::Balanced).ok()?;
    let mut out = BytesMut::with_capacity(raw.len() / 2);
    encoder.push_chunk(raw, &mut out).ok()?;
    encoder.finish(&mut out).ok()?;
    if out.len() < raw.len() {
        Some(out.to_vec())
    } else {
        None
    }
}

/// Resolves a static asset by URL path, applying `Accept-Encoding` negotiation and `If-None-Match` ETag matching.
pub fn resolve_static_asset(
    path: &str,
    accept_encoding: Option<&str>,
    if_none_match: Option<&str>,
) -> Option<ResolvedAsset> {
    let asset = lookup_asset(path)?;
    let prep = prepare_asset(asset);

    let policy = NegotiationPolicy::classic_http();
    let negotiated = negotiate_encoding(accept_encoding, &policy);
    let (encoding, encoded_slice) = match negotiated {
        Some(HttpEncoding::Brotli) if prep.brotli.is_some() => (
            Some(HttpEncoding::Brotli),
            prep.brotli.as_deref().unwrap_or(asset.raw),
        ),
        Some(HttpEncoding::Gzip) if prep.gzip.is_some() => (
            Some(HttpEncoding::Gzip),
            prep.gzip.as_deref().unwrap_or(asset.raw),
        ),
        _ => (None, asset.raw),
    };

    let etag = match encoding {
        Some(enc) => transform_etag(&prep.etag, enc, EtagMode::AddSuffix)
            .unwrap_or_else(|| prep.etag.clone()),
        None => prep.etag.clone(),
    };

    let not_modified = if_none_match.is_some_and(|hdr| {
        hdr.split(',').any(|candidate| {
            let c = candidate.trim().trim_start_matches("W/");
            c == "*" || c == etag || c == prep.etag
        })
    });

    Some(ResolvedAsset {
        not_modified,
        content_type: asset.content_type,
        cache_control: asset.cache_control,
        etag,
        content_encoding: encoding.map(HttpEncoding::as_header_str),
        sw_allowed: asset.sw_allowed,
        body: if not_modified {
            Vec::new()
        } else {
            encoded_slice.to_vec()
        },
    })
}
