//! Embedded columnar codecs (`FastLanes`, `LeCo`, `ALP`/`ALPRD`, `FSST+`, `RoaringBitmap`),
//! bomb-capped LZ4 block/frame compression, and streaming HTTP codecs (`zstd`, `br`, `gzip`,
//! `deflate`) backed by `dinkydb-hw`.

#[cfg(feature = "columnar")]
#[forbid(unsafe_code)]
pub mod columnar;
pub mod dict;
pub mod entropy;
pub mod format;
#[forbid(unsafe_code)]
pub mod http;
#[cfg(feature = "lz4")]
#[forbid(unsafe_code)]
pub mod lz4;
