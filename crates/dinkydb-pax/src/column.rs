//! Per-column 1024-row PAX block storage wrapping `dinkydb_codec::columnar` codecs, run-optimized
//! `RoaringBitmap` NULL masks, and optional cold range accelerators (`#![forbid(unsafe_code)]`).

use dinkydb_codec::columnar::alp::AlpBlock;
use dinkydb_codec::columnar::fsst::DictFsstBlock;
use dinkydb_codec::columnar::roaring::RoaringBitmap;
use dinkydb_codec::columnar::AdaptiveIntBlock;

use crate::index::{BrinIndex, ColdRangeIndex};
use crate::ColumnType;

/// Compact variable-length byte column for `Blob`, `Uuid`, and `Ip` values.
/// Picks `DictFsst` automatically when dictionary compression beats raw length-prefixed storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BytesColumn {
    /// Length-prefixed packed byte buffer (`offsets.len() == row_count + 1`).
    Raw { offsets: Vec<u32>, data: Vec<u8> },
    /// Dictionary + FSST+ compressed byte column for repeated IPs/UUIDs/blobs.
    DictFsst(DictFsstBlock),
}

impl BytesColumn {
    /// Encodes a slice of byte slices using the smaller of raw offset-buffer or `DictFsst`.
    pub fn encode(items: &[&[u8]]) -> Self {
        let mut offsets = Vec::with_capacity(items.len() + 1);
        let mut total_bytes = 0usize;
        offsets.push(0);
        for &item in items {
            total_bytes += item.len();
            offsets.push(total_bytes as u32);
        }
        let raw_size = offsets.len() * 4 + total_bytes + 8;

        // Try DictFsst only when there are enough entries to amortize its symbol table header.
        if items.len() >= 16 {
            let dict = DictFsstBlock::encode(items);
            if dict.size_bytes() < raw_size {
                return Self::DictFsst(dict);
            }
        }

        let mut data = Vec::with_capacity(total_bytes);
        for &item in items {
            data.extend_from_slice(item);
        }
        Self::Raw { offsets, data }
    }

    #[inline]
    pub fn len(&self) -> usize {
        match self {
            Self::Raw { offsets, .. } => offsets.len().saturating_sub(1),
            Self::DictFsst(d) => d.len(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Decodes all byte values in this block in row order.
    pub fn decode_all(&self) -> Vec<Vec<u8>> {
        match self {
            Self::Raw { offsets, data } => offsets
                .windows(2)
                .map(|w| data[w[0] as usize..w[1] as usize].to_vec())
                .collect(),
            Self::DictFsst(d) => d.decode_all(),
        }
    }

    #[inline]
    pub fn size_bytes(&self) -> usize {
        match self {
            Self::Raw { offsets, data } => offsets.len() * 4 + data.len() + 8,
            Self::DictFsst(d) => d.size_bytes(),
        }
    }
}

/// Typed compressed payload for a single 1024-row PAX column block.
#[derive(Debug, Clone)]
pub enum ColumnBlock {
    /// Used for `Int`, `Timestamp` (sign-flipped `u64`), and `Bool` (`0` / `1`).
    Int(AdaptiveIntBlock),
    /// Bit-exact IEEE-754 `f64` block via ALP/ALPRD.
    Float(AlpBlock),
    /// `DICT-FSST` block supporting compressed-domain SQL `LIKE`.
    Text(DictFsstBlock),
    /// Compact byte column for `Blob`, `Uuid`, and `Ip`.
    Bytes(BytesColumn),
}

impl ColumnBlock {
    #[inline]
    pub fn size_bytes(&self) -> usize {
        match self {
            Self::Int(b) => b.size_bytes(),
            Self::Float(b) => b.size_bytes(),
            Self::Text(b) => b.size_bytes(),
            Self::Bytes(b) => b.size_bytes(),
        }
    }
}

/// Full columnar representation of one column across all 1024-row blocks in a segment.
#[derive(Debug, Clone)]
pub struct PaxColumn {
    pub col_type: ColumnType,
    pub blocks: Vec<ColumnBlock>,
    /// Run-optimized RoaringBitmap storing **NULL** row IDs (empty = zero NULLs, ~0 B).
    pub null_mask: RoaringBitmap,
    /// Per-block `[min_i64, max_i64]` zone maps (populated for `Int` and `Timestamp`).
    pub brin: Option<BrinIndex>,
    /// Static Grafite filter + optional PGM/RadixSpline learned indexes (`Int` / `Timestamp`).
    pub cold_index: Option<ColdRangeIndex>,
}

impl PaxColumn {
    /// Approximate total encoded footprint (blocks + NULL bitmap + cold indexes).
    pub fn encoded_size_bytes(&self) -> usize {
        let data_bytes: usize = self.blocks.iter().map(ColumnBlock::size_bytes).sum();
        let null_bytes = if self.null_mask.is_empty() {
            0
        } else {
            self.null_mask.size_bytes()
        };
        let brin_bytes = self.brin.as_ref().map_or(0, BrinIndex::size_bytes);
        let idx_bytes = self
            .cold_index
            .as_ref()
            .map_or(0, ColdRangeIndex::size_bytes);
        data_bytes + null_bytes + brin_bytes + idx_bytes
    }

    /// Data-only encoded footprint (excluding optional index/zone-map metadata).
    pub fn data_size_bytes(&self) -> usize {
        self.blocks
            .iter()
            .map(ColumnBlock::size_bytes)
            .sum::<usize>()
            + if self.null_mask.is_empty() {
                0
            } else {
                self.null_mask.size_bytes()
            }
    }
}
