//! Non-blocking HTTP streaming compression, bounded encoder pooling, decompression-bomb defense,
//! RFC 9110 `Accept-Encoding`/`Vary`/`ETag` negotiation, RFC 9842 dictionary helpers, and
//! offline Zopfli static compression.
//!
//! Designed specifically for async HTTP servers under the lean `http-codecs`
//! feature flag: strictly single-threaded per request (never fights async worker pools),
//! `#![forbid(unsafe_code)]`, and `Send + Sync` safe across `.await` points.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod decoder;
mod encoder;
mod negotiate;
mod shared_dict;
#[cfg(feature = "zopfli")]
mod zopfli;

pub use decoder::{HttpDecodeLimits, HttpDecoder};
pub use encoder::{EncoderPool, HttpCompressionPreset, HttpEncoder, PooledHttpEncoder};
pub use negotiate::{
    decide_response_compression, is_already_encoded, merge_vary_accept_encoding,
    negotiate_encoding, should_bypass_first_chunk, transform_etag, CompressionDecision, EtagMode,
    HttpEncoding, NegotiationPolicy, ResponseCompressionMeta, DEFAULT_MIN_COMPRESS_BYTES,
};
pub use shared_dict::{
    available_dictionary_header, decode_dcb, decode_dcz, dict_hash_hex_prefix, encode_dcb,
    encode_dcb_with_hash, encode_dcz, encode_dcz_with_hash, extract_dcb_dict_hash,
    extract_dcz_dict_hash, extract_shared_dict_hash, format_available_dictionary_hash,
    merge_vary_tokens, negotiate_shared_dict_encodings, parse_available_dictionary_header,
    parse_dictionary_id_header, sha256_dict, transform_etag_shared_dict, SharedDictEncoder,
    SharedDictEncoding, UseAsDictionaryDirective, DCB_HEADER_LEN, DCB_MAGIC, DCZ_HEADER_LEN,
    DCZ_MAGIC, MAX_OFFLINE_SHARED_DICT_BYTES, MAX_SHARED_DICT_BYTES,
};
#[cfg(feature = "zopfli")]
pub use zopfli::{zopfli_deflate_compress, zopfli_gzip_compress};

/// Scratch buffer size per incremental compression/decompression step (16 KiB keeps stack/RSS tight).
pub(crate) const STREAM_SCRATCH_BYTES: usize = 16 * 1024;
