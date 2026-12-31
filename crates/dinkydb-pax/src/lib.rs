//! `#![forbid(unsafe_code)]` adaptive cold PAX columnar storage segments, BRIN zone maps,
//! Grafite static range filters, and PGM/RadixSpline learned indexes for `dinkydb`.
//!
//! Reuses central GTFO crates (`dinkydb_codec::columnar`, `dinkydb_math`, `dinkydb_core`, `dinkydb_io`)
//! without re-implementing codecs, filters, or learned indexes.

#![forbid(unsafe_code)]

mod codec_wire;
mod column;
mod index;
mod segment;

pub use column::{BytesColumn, ColumnBlock, PaxColumn};
pub use index::{BrinBlockBound, BrinIndex, ColdRangeIndex};
pub use segment::{compact_table_to_pax, PaxTableSegment, RangeFilterResult};

use dinkydb_codec::columnar::ColumnarError;
use dinkydb_core::CoreError;
use dinkydb_core::TxError;
use dinkydb_io::IoError;
use thiserror::Error;

/// Canonical number of rows per PAX columnar block (aligned with 1024-lane FastLanes tiles).
pub const PAX_BLOCK_ROWS: usize = 1024;

/// Maximum assembled byte size allowed when decoding a chained PAX segment from the buffer pool.
pub const MAX_SEGMENT_BYTES: usize = 256 * 1024 * 1024;

/// Errors returned by cold PAX encoding, filtering, materialization, and page-pool I/O.
#[derive(Debug, Error)]
pub enum PaxError {
    #[error("schema must contain at least one column")]
    EmptySchema,
    #[error("row {row} has {got} columns, expected {expected}")]
    ColumnCountMismatch {
        row: usize,
        expected: usize,
        got: usize,
    },
    #[error("column {col_idx} out of bounds (schema has {col_count} columns)")]
    ColumnOutOfBounds { col_idx: usize, col_count: usize },
    #[error("type mismatch in column '{column}': expected {expected:?}, got {got}")]
    TypeMismatch {
        column: String,
        expected: ColumnType,
        got: &'static str,
    },
    #[error("row id {row_id} out of bounds (segment has {row_count} rows)")]
    RowOutOfBounds { row_id: u32, row_count: usize },
    #[error("invalid PAX segment data: {0}")]
    InvalidFormat(String),
    #[error("columnar codec error: {0}")]
    Columnar(#[from] ColumnarError),
    #[error("storage I/O error: {0}")]
    Io(#[from] IoError),
    #[error("core storage error: {0}")]
    Core(#[from] CoreError),
    #[error("transaction error: {0}")]
    Tx(#[from] TxError),
}

/// Logical column type stored inside a [`PaxTableSegment`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnType {
    Int = 1,
    Float = 2,
    Bool = 3,
    Text = 4,
    Blob = 5,
    Timestamp = 6,
    Uuid = 7,
    Ip = 8,
    Decimal = 9,
}

impl ColumnType {
    pub fn from_u8(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Int),
            2 => Some(Self::Float),
            3 => Some(Self::Bool),
            4 => Some(Self::Text),
            5 => Some(Self::Blob),
            6 => Some(Self::Timestamp),
            7 => Some(Self::Uuid),
            8 => Some(Self::Ip),
            9 => Some(Self::Decimal),
            _ => None,
        }
    }

    #[inline]
    pub const fn is_i64_like(self) -> bool {
        matches!(self, Self::Int | Self::Timestamp)
    }
}

/// Named column definition for a [`PaxTableSegment`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnSchema {
    pub name: String,
    pub col_type: ColumnType,
}

impl ColumnSchema {
    pub fn new(name: impl Into<String>, col_type: ColumnType) -> Self {
        Self {
            name: name.into(),
            col_type,
        }
    }
}

/// Maps signed `i64` to order-preserving `u64` (identical math to `dinkydb_core::encode_i64_key`).
#[inline]
pub const fn encode_i64_ord(v: i64) -> u64 {
    (v as u64) ^ (1u64 << 63)
}

/// Inverse of [`encode_i64_ord`].
#[inline]
pub const fn decode_i64_ord(u: u64) -> i64 {
    (u ^ (1u64 << 63)) as i64
}
