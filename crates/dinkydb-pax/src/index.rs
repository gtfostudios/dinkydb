//! Cold PAX summary and index structures: per-block BRIN zone maps, Grafite range filters,
//! and PGM/RadixSpline learned indexes on sorted columns (`#![forbid(unsafe_code)]`).

use dinkydb_math::{GrafiteFilter, PgmIndex, RadixSpline};

use crate::encode_i64_ord;

/// Default Grafite range-filter bit budget per unique key.
const DEFAULT_GRAFITE_BPK: u8 = 16;
/// Default prediction error bound for cold learned indexes.
const DEFAULT_LEARNED_EPSILON: usize = 16;
/// Default radix table prefix bits for `RadixSpline`.
const DEFAULT_RADIX_BITS: u8 = 10;
/// Minimum non-null row count before constructing learned indexes on a sorted column.
const MIN_LEARNED_ROWS: usize = 16;

/// Inclusive `[min_i64, max_i64]` zone map for a single 1024-row PAX block.
/// `None` indicates every row in the block is NULL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrinBlockBound {
    pub min_i64: i64,
    pub max_i64: i64,
}

impl BrinBlockBound {
    #[inline]
    pub const fn overlaps(self, lo: i64, hi: i64) -> bool {
        lo <= hi && hi >= self.min_i64 && lo <= self.max_i64
    }

    #[inline]
    pub const fn contained_in(self, lo: i64, hi: i64) -> bool {
        self.min_i64 >= lo && self.max_i64 <= hi
    }
}

/// Block-Range Index (BRIN) storing per-1024-row-block `[min_i64, max_i64]` bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrinIndex {
    pub blocks: Vec<Option<BrinBlockBound>>,
    pub global_min: Option<i64>,
    pub global_max: Option<i64>,
}

impl BrinIndex {
    /// Builds a BRIN summary across per-block optional bounds.
    pub fn from_block_bounds(blocks: Vec<Option<BrinBlockBound>>) -> Self {
        let mut global_min: Option<i64> = None;
        let mut global_max: Option<i64> = None;
        for b in blocks.iter().flatten() {
            global_min = Some(global_min.map_or(b.min_i64, |m| m.min(b.min_i64)));
            global_max = Some(global_max.map_or(b.max_i64, |m| m.max(b.max_i64)));
        }
        Self {
            blocks,
            global_min,
            global_max,
        }
    }

    /// Returns `true` if any row in the segment may lie within `[lo, hi]`.
    #[inline]
    pub fn may_overlap_segment(&self, lo: i64, hi: i64) -> bool {
        match (self.global_min, self.global_max) {
            (Some(gmin), Some(gmax)) => lo <= hi && hi >= gmin && lo <= gmax,
            _ => false,
        }
    }

    /// Returns `true` if block `block_idx` may contain rows within `[lo, hi]`.
    #[inline]
    pub fn may_overlap_block(&self, block_idx: usize, lo: i64, hi: i64) -> bool {
        self.blocks
            .get(block_idx)
            .and_then(|b| *b)
            .is_some_and(|b| b.overlaps(lo, hi))
    }

    /// Counts how many blocks can be skipped outright for inclusive range `[lo, hi]`.
    pub fn skipped_blocks(&self, lo: i64, hi: i64) -> usize {
        self.blocks
            .iter()
            .filter(|b| !b.is_some_and(|bound| bound.overlaps(lo, hi)))
            .count()
    }

    /// Approximate in-memory size in bytes.
    #[inline]
    pub fn size_bytes(&self) -> usize {
        self.blocks.len() * std::mem::size_of::<Option<BrinBlockBound>>() + 32
    }
}

/// Cold immutable range-filter and learned-index bundle for an `Int`/`Timestamp` column.
#[derive(Debug, Clone)]
pub struct ColdRangeIndex {
    pub grafite: Option<GrafiteFilter>,
    pub pgm: Option<PgmIndex>,
    pub radix_spline: Option<RadixSpline>,
    /// True when the column has zero NULLs and is monotonically non-decreasing.
    /// Allows `pgm` / `radix_spline` predictions to index row positions directly.
    pub sorted_dense: bool,
    /// Original `i64` min/max of non-null indexed keys.
    pub non_null_count: usize,
}

impl ColdRangeIndex {
    /// Builds cold range accelerators for an `Int` or `Timestamp` column.
    ///
    /// - `non_null_ord`: sign-flipped `u64` keys for all non-null rows in row order.
    /// - `has_nulls`: if true, positional learned indexes are skipped while BRIN + Grafite remain active.
    pub fn build(non_null_ord: &[u64], has_nulls: bool) -> Self {
        if non_null_ord.is_empty() {
            return Self {
                grafite: None,
                pgm: None,
                radix_spline: None,
                sorted_dense: false,
                non_null_count: 0,
            };
        }

        // 1. Static Grafite range filter over all non-null keys (handles duplicates internally).
        let grafite = GrafiteFilter::build(non_null_ord, DEFAULT_GRAFITE_BPK).ok();

        // 2. Build PGM and RadixSpline only when zero-null and non-decreasing so predicted positions
        //    map 1:1 to segment row IDs without storing a separate indirection array.
        let is_sorted = !has_nulls && non_null_ord.windows(2).all(|w| w[1] >= w[0]);
        let (pgm, radix_spline) = if is_sorted && non_null_ord.len() >= MIN_LEARNED_ROWS {
            (
                PgmIndex::build(non_null_ord, DEFAULT_LEARNED_EPSILON),
                RadixSpline::build(non_null_ord, DEFAULT_LEARNED_EPSILON, DEFAULT_RADIX_BITS),
            )
        } else {
            (None, None)
        };

        Self {
            grafite,
            pgm,
            radix_spline,
            sorted_dense: is_sorted,
            non_null_count: non_null_ord.len(),
        }
    }

    /// Queries the static Grafite range filter for inclusive signed range `[lo, hi]`.
    #[inline]
    pub fn may_contain_range_i64(&self, lo: i64, hi: i64) -> bool {
        if lo > hi {
            return false;
        }
        match &self.grafite {
            Some(gf) => gf.may_contain_range(encode_i64_ord(lo), encode_i64_ord(hi)),
            None => self.non_null_count > 0,
        }
    }

    /// Predicts the `[start..end)` row index window for `value` using `PgmIndex` / `RadixSpline`
    /// without requiring the caller to decompress the entire column.
    #[inline]
    pub fn predict_range_i64(&self, value: i64) -> Option<std::ops::Range<usize>> {
        if !self.sorted_dense || self.non_null_count == 0 {
            return None;
        }
        let target = encode_i64_ord(value);
        if let Some(ref pgm) = self.pgm {
            Some(pgm.predict_range(target))
        } else {
            self.radix_spline
                .as_ref()
                .map(|rs| rs.predict_range(target))
        }
    }

    /// Predicts an exact matching index inside a dense sorted `u64` slice using `PgmIndex`
    /// (falling back to `RadixSpline` if only `RadixSpline` is present).
    /// Returns all matching duplicate row IDs for `value`.
    pub fn lookup_sorted_i64(&self, sorted_ord: &[u64], value: i64) -> Option<Vec<u32>> {
        if !self.sorted_dense || sorted_ord.is_empty() {
            return None;
        }
        let target = encode_i64_ord(value);
        let hit = if let Some(ref pgm) = self.pgm {
            pgm.binary_search(sorted_ord, target)
        } else if let Some(ref rs) = self.radix_spline {
            rs.binary_search(sorted_ord, target)
        } else {
            sorted_ord.binary_search(&target)
        };

        let Ok(mid) = hit else {
            return Some(Vec::new());
        };
        // Expand left and right to collect every duplicate equal to `target`.
        let mut lo = mid;
        while lo > 0 && sorted_ord[lo - 1] == target {
            lo -= 1;
        }
        let mut hi = mid + 1;
        while hi < sorted_ord.len() && sorted_ord[hi] == target {
            hi += 1;
        }
        Some((lo as u32..hi as u32).collect())
    }

    /// Approximate in-memory size of cold filters and learned indexes in bytes.
    pub fn size_bytes(&self) -> usize {
        let gf = self.grafite.as_ref().map_or(0, GrafiteFilter::size_bytes);
        let pgm = self.pgm.as_ref().map_or(0, PgmIndex::size_bytes);
        let rs = self
            .radix_spline
            .as_ref()
            .map_or(0, RadixSpline::size_bytes);
        gf + pgm + rs
    }
}
