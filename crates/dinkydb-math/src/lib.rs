//! # `gtfo-math` — Zero-Dep `#![forbid(unsafe_code)]` Math, Sketches, Filters, Spatial & Vector Primitives
//!
//! **Posture:** `#![forbid(unsafe_code)]`, zero external deps in all core math modules
//! (`stats`, `prng`, `hash`, `sketch`, `cache`, `filters`, `learned`, `spatial`, `decimal`, `vec`).
//!
//! **Research & Patterns Embodied:**
//! - Welford/Chan `OnlineStats`, `NeumaierSum`, `Ewma`, `Log2Histogram` (`536 B`, `O(1)`)
//! - `SplitMix64` + decorrelated full-jitter exponential backoff (`full_jitter_backoff_us`)
//! - `HyperLogLog` + `CountMinSketch` + scan-resistant `WTinyLfuCache`
//! - `BinaryFuse8` (`~9.5 bits/key`, `<10 ns`), `GrafiteFilter`, dynamic `MementoFilter`
//! - `RadixSpline` & `PgmIndex` learned indexes, N-D quadratic-split `RTreeIndex` (`spatial`)
//! - Exact 128-bit fixed-point `Decimal` (`decimal`) & 4-lane auto-vectorized `f32` cosine/L2 (`vec`)
//!
//! **Anti-Patterns Avoided:**
//! - **NEVER** pull `rand`, `rust_decimal`, or `hyperloglog` when these feature flags cover your need.
//! - **NEVER** use `SplitMix64` for cryptographic tokens — use `gtfo-sec::token` instead.

#![forbid(unsafe_code)]

#[cfg(feature = "cache")]
pub mod cache;
#[cfg(feature = "decimal")]
pub mod decimal;
#[cfg(feature = "filters")]
pub mod filters;
#[cfg(feature = "hash")]
pub mod hash;
#[cfg(feature = "learned")]
pub mod learned;
#[cfg(feature = "matchers")]
pub mod matchers;
#[cfg(feature = "prng")]
pub mod prng;
#[cfg(feature = "sketch")]
pub mod sketch;
#[cfg(feature = "spatial")]
pub mod spatial;
#[cfg(feature = "stats")]
pub mod stats;
#[cfg(feature = "vec")]
pub mod vec;

#[cfg(feature = "cache")]
pub use cache::WTinyLfuCache;
#[cfg(feature = "decimal")]
pub use decimal::{Decimal, DecimalError, MAX_DECIMAL_SCALE};
#[cfg(feature = "filters")]
pub use filters::{
    AncestorBloom, BinaryFuse8, DomainBlockFilter, FilterError, GrafiteFilter, MementoFilter,
};
#[cfg(feature = "hash")]
pub use hash::{
    fast_hash_ascii_ci, simd_hash_bytes, simd_hash_region_2d, SimdBuildHasher, SimdRowHasher,
    SimdStdHasher,
};
#[cfg(feature = "learned")]
pub use learned::{PgmIndex, RadixSpline};
#[cfg(feature = "matchers")]
pub use matchers::{compile_ascii_regex, compile_glob_regex, glob_to_regex, AsciiLiteralSet};
#[cfg(feature = "prng")]
pub use prng::SplitMix64;
#[cfg(feature = "sketch")]
pub use sketch::{CountMinSketch, HyperLogLog, SketchError};
#[cfg(feature = "spatial")]
pub use spatial::{BBox, RTreeIndex, SpatialError};
#[cfg(feature = "stats")]
pub use stats::{
    median_f64, percentile_f64, percentile_u64, round2, Ewma, LatencySummary, Log2Histogram,
    NeumaierSum, OnlineStats,
};
#[cfg(feature = "vec")]
pub use vec::{
    cosine_similarity_f32, decode_f32_le, dot_f32, encode_f32_le, l2_distance_f32, l2_squared_f32,
    normalize_l2_f32,
};
