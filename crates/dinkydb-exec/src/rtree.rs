//! Re-export of central `dinkydb_math::spatial` N-dimensional quadratic-split R-Tree spatial index
//! (`MAX_ENTRIES = 16`, `MIN_ENTRIES = 6`, `#![forbid(unsafe_code)]`).

pub use dinkydb_math::spatial::{BBox, RTreeIndex, SpatialError, MAX_ENTRIES, MIN_ENTRIES};
