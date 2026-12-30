//! Auto-shredded subcolumnar JSONB storage for `dinkydb`, powered by `jarrah-json`
//! (hardened zero-copy RFC 8259 tape parser) and `dinkydb_codec::columnar` (`AdaptiveIntBlock`,
//! `AlpBlock`, `DictFsstBlock`, and `RoaringBitmap`).

#![forbid(unsafe_code)]

mod codec;
mod error;
mod shred;

pub use error::JsonError;
pub use shred::{ShredConfig, ShredType, ShreddedJsonColumn, MAX_DEPTH};
