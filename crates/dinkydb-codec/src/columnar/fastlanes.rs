//! Virtual 1024-value transposed FastLanes bit-packing, Frame-of-Reference (`FOR`),
//! monotonic `Delta`, `RLE`, and compressed-domain range filtering (`#![forbid(unsafe_code)]`).
//!
//! Uses a 16-lane × 64-step unified transposed order per 1024-element tile so LLVM cleanly
//! auto-vectorizes across both ARM64 NEON and x86-64 AVX2 from pure safe Rust loops.

use crate::columnar::ColumnarError;

/// Canonical FastLanes vector tile size (1024 elements = 16 virtual lanes × 64 steps).
pub const FL_TILE_LEN: usize = 1024;
const FL_LANES: usize = 16;
const FL_STEPS: usize = FL_TILE_LEN / FL_LANES; // 64

/// Computes the minimum bit width (`0..=64`) needed to represent `max_val`.
#[inline]
pub const fn bits_needed_u64(max_val: u64) -> u8 {
    if max_val == 0 {
        0
    } else {
        (64 - max_val.leading_zeros()) as u8
    }
}

/// Bit-packs `values` (width `0..=64`) in 16-lane interleaved FastLanes layout into `u64` words.
pub fn pack_u64_fastlanes(values: &[u64], bit_width: u8) -> Result<Vec<u64>, ColumnarError> {
    if bit_width > 64 {
        return Err(ColumnarError::InvalidBitWidth(bit_width));
    }
    if bit_width == 0 || values.is_empty() {
        return Ok(Vec::new());
    }
    let bw = usize::from(bit_width);
    let mask = if bit_width == 64 {
        u64::MAX
    } else {
        (1u64 << bit_width) - 1
    };

    // Pack full 1024-value tiles in 16-lane transposed order for SIMD auto-vectorization.
    let full_tiles = values.len() / FL_TILE_LEN;
    let tail_len = values.len() % FL_TILE_LEN;
    let total_bits = values.len() * bw;
    let mut words = vec![0u64; total_bits.div_ceil(64)];
    let mut bit_cursor = 0usize;

    for t in 0..full_tiles {
        let base = t * FL_TILE_LEN;
        for step in 0..FL_STEPS {
            for lane in 0..FL_LANES {
                let v = values[base + lane * FL_STEPS + step] & mask;
                let wi = bit_cursor / 64;
                let bo = bit_cursor % 64;
                words[wi] |= v << bo;
                if bo + bw > 64 {
                    words[wi + 1] |= v >> (64 - bo);
                }
                bit_cursor += bw;
            }
        }
    }
    // Tail elements (< 1024) packed linearly.
    let tail_base = full_tiles * FL_TILE_LEN;
    for &raw in &values[tail_base..tail_base + tail_len] {
        let v = raw & mask;
        let wi = bit_cursor / 64;
        let bo = bit_cursor % 64;
        words[wi] |= v << bo;
        if bo + bw > 64 {
            words[wi + 1] |= v >> (64 - bo);
        }
        bit_cursor += bw;
    }
    Ok(words)
}

/// Compile-time bit-width specialized 1024-element FastLanes tile unpacker.
///
/// Every 4 steps (64 values) consumes exactly `BW` `u64` words (`64 * BW` bits), so every word
/// index, bit offset, and word-straddle check inside the inner 64-element group constant-folds
/// away with zero branches and zero integer division.
#[inline]
fn unpack_tile_const<const BW: usize>(words: &[u64], tile_word_base: usize, dst: &mut [u64]) {
    debug_assert_eq!(dst.len(), FL_TILE_LEN);
    let mask: u64 = if BW == 64 { u64::MAX } else { (1u64 << BW) - 1 };
    let tile_slice = &words[tile_word_base..tile_word_base + 16 * BW];
    for group in 0..16usize {
        let gw = group * BW;
        for s in 0..4usize {
            let step = group * 4 + s;
            for lane in 0..FL_LANES {
                let bit_in_group = (s * FL_LANES + lane) * BW;
                let wi = gw + bit_in_group / 64;
                let bo = bit_in_group % 64;
                let mut v = tile_slice[wi] >> bo;
                if bo + BW > 64 {
                    v |= tile_slice[wi + 1] << (64 - bo);
                }
                dst[lane * FL_STEPS + step] = v & mask;
            }
        }
    }
}

#[inline]
fn unpack_tile_dispatch(words: &[u64], tile_word_base: usize, bw: u8, dst: &mut [u64]) {
    macro_rules! dispatch_bw {
        ($($w:literal),+ $(,)?) => {
            match bw {
                $($w => unpack_tile_const::<$w>(words, tile_word_base, dst),)+
                _ => unreachable!("bit_width 1..=64 covered"),
            }
        };
    }
    dispatch_bw!(
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
        26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48,
        49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64,
    );
}

/// Unpacks `len` elements packed by [`pack_u64_fastlanes`].
pub fn unpack_u64_fastlanes(
    words: &[u64],
    len: usize,
    bit_width: u8,
) -> Result<Vec<u64>, ColumnarError> {
    if bit_width > 64 {
        return Err(ColumnarError::InvalidBitWidth(bit_width));
    }
    if bit_width == 0 || len == 0 {
        return Ok(vec![0u64; len]);
    }
    let bw = usize::from(bit_width);
    let required_words = (len * bw).div_ceil(64);
    if words.len() < required_words {
        return Err(ColumnarError::MalformedBlock);
    }
    let mask = if bit_width == 64 {
        u64::MAX
    } else {
        (1u64 << bit_width) - 1
    };

    let mut out = vec![0u64; len];
    let full_tiles = len / FL_TILE_LEN;
    let tail_len = len % FL_TILE_LEN;
    let words_per_tile = 16 * bw;

    for t in 0..full_tiles {
        let base = t * FL_TILE_LEN;
        unpack_tile_dispatch(
            words,
            t * words_per_tile,
            bit_width,
            &mut out[base..base + FL_TILE_LEN],
        );
    }
    let mut bit_cursor = full_tiles * FL_TILE_LEN * bw;
    let tail_base = full_tiles * FL_TILE_LEN;
    for slot in &mut out[tail_base..tail_base + tail_len] {
        let wi = bit_cursor / 64;
        let bo = bit_cursor % 64;
        let mut v = words[wi] >> bo;
        if bo + bw > 64 {
            v |= words[wi + 1] << (64 - bo);
        }
        *slot = v & mask;
        bit_cursor += bw;
    }
    Ok(out)
}

/// Reads a single element directly from a FastLanes 16-lane × 64-step bit-packed word slice in `O(1)`.
///
/// Mirrors the exact transposed layout produced by [`pack_u64_fastlanes`].
#[inline]
pub fn get_u64_fastlanes(words: &[u64], len: usize, bit_width: u8, idx: usize) -> u64 {
    if bit_width == 0 || idx >= len {
        return 0;
    }
    let full_tiles = len / FL_TILE_LEN;
    let slot = if idx < full_tiles * FL_TILE_LEN {
        let tile = idx / FL_TILE_LEN;
        let rem = idx % FL_TILE_LEN;
        let lane = rem / FL_STEPS;
        let step = rem % FL_STEPS;
        tile * FL_TILE_LEN + step * FL_LANES + lane
    } else {
        idx
    };
    let bw = usize::from(bit_width);
    let mask = if bit_width == 64 {
        u64::MAX
    } else {
        (1u64 << bit_width) - 1
    };
    let bit_pos = slot * bw;
    let wi = bit_pos / 64;
    let bo = bit_pos % 64;
    let mut v = words[wi] >> bo;
    if bo + bw > 64 {
        v |= words[wi + 1] << (64 - bo);
    }
    v & mask
}

/// Zero-allocation stack-tiled FastLanes slice visitor: decodes each 1024-element tile (and
/// final tail) into a stack `[u64; 1024]` array and invokes `visit_tile(base_row, slice)` so
/// callers can run batch SIMD filters or transforms without per-element closure overhead.
pub fn for_each_tile_u64_fastlanes<F>(
    words: &[u64],
    len: usize,
    bit_width: u8,
    mut visit_tile: F,
) -> Result<(), ColumnarError>
where
    F: FnMut(usize, &[u64]),
{
    if bit_width > 64 {
        return Err(ColumnarError::InvalidBitWidth(bit_width));
    }
    if len == 0 {
        return Ok(());
    }
    let mut tile = [0u64; FL_TILE_LEN];
    if bit_width == 0 {
        let mut base = 0usize;
        while base < len {
            let take = (len - base).min(FL_TILE_LEN);
            visit_tile(base, &tile[..take]);
            base += take;
        }
        return Ok(());
    }
    let bw = usize::from(bit_width);
    let required_words = (len * bw).div_ceil(64);
    if words.len() < required_words {
        return Err(ColumnarError::MalformedBlock);
    }
    let mask = if bit_width == 64 {
        u64::MAX
    } else {
        (1u64 << bit_width) - 1
    };

    let full_tiles = len / FL_TILE_LEN;
    let tail_len = len % FL_TILE_LEN;
    let words_per_tile = 16 * bw;

    for t in 0..full_tiles {
        unpack_tile_dispatch(words, t * words_per_tile, bit_width, &mut tile);
        visit_tile(t * FL_TILE_LEN, &tile);
    }

    if tail_len > 0 {
        let mut bit_cursor = full_tiles * FL_TILE_LEN * bw;
        let tail_base = full_tiles * FL_TILE_LEN;
        for slot in &mut tile[..tail_len] {
            let wi = bit_cursor / 64;
            let bo = bit_cursor % 64;
            let mut v = words[wi] >> bo;
            if bo + bw > 64 {
                v |= words[wi + 1] << (64 - bo);
            }
            *slot = v & mask;
            bit_cursor += bw;
        }
        visit_tile(tail_base, &tile[..tail_len]);
    }
    Ok(())
}

/// Zero-allocation stack-tiled FastLanes visitor: decodes each 1024-element tile into a
/// stack `[u64; 1024]` array and invokes `visit(row_index, value)` in ascending row order.
pub fn for_each_u64_fastlanes<F>(
    words: &[u64],
    len: usize,
    bit_width: u8,
    mut visit: F,
) -> Result<(), ColumnarError>
where
    F: FnMut(usize, u64),
{
    for_each_tile_u64_fastlanes(words, len, bit_width, |base, slice| {
        for (off, &val) in slice.iter().enumerate() {
            visit(base + off, val);
        }
    })
}

// =============================================================================
// FastLanes v2: 4-Lane Word-Interleaved Contiguous SIMD Bit-Packing (Zero Scatter)
// =============================================================================

/// Bit-packs `values` (width `0..=64`) using the FastLanes v2 4-lane word-interleaved layout
/// so full 1024-element tiles unpack with 100% contiguous 256-bit AVX2 / 2×128-bit NEON loads
/// and stores in ascending row order (exact same storage footprint as v1).
pub fn pack_u64_fastlanes_v2(values: &[u64], bit_width: u8) -> Result<Vec<u64>, ColumnarError> {
    if bit_width > 64 {
        return Err(ColumnarError::InvalidBitWidth(bit_width));
    }
    if bit_width == 0 || values.is_empty() {
        return Ok(Vec::new());
    }
    let bw = usize::from(bit_width);
    let mask = if bit_width == 64 {
        u64::MAX
    } else {
        (1u64 << bit_width) - 1
    };
    let full_tiles = values.len() / FL_TILE_LEN;
    let tail_len = values.len() % FL_TILE_LEN;
    let words_per_tile = 16 * bw;
    let tail_words = (tail_len * bw).div_ceil(64);
    let mut words = vec![0u64; full_tiles * words_per_tile + tail_words];

    for t in 0..full_tiles {
        let base = t * FL_TILE_LEN;
        let tile_ref: &[u64; FL_TILE_LEN] = values[base..base + FL_TILE_LEN]
            .try_into()
            .expect("exact 1024-element tile");
        let wbase = t * words_per_tile;
        dinkydb_hw::fl_v2_pack_tile_u64(
            tile_ref,
            bit_width,
            &mut words[wbase..wbase + words_per_tile],
        );
    }
    let tail_word_base = full_tiles * words_per_tile;
    let tail_base = full_tiles * FL_TILE_LEN;
    let mut bit_cursor = 0usize;
    for &raw in &values[tail_base..tail_base + tail_len] {
        let v = raw & mask;
        let wi = tail_word_base + bit_cursor / 64;
        let bo = bit_cursor % 64;
        words[wi] |= v << bo;
        if bo + bw > 64 {
            words[wi + 1] |= v >> (64 - bo);
        }
        bit_cursor += bw;
    }
    Ok(words)
}

/// Unpacks `len` elements packed by [`pack_u64_fastlanes_v2`] directly into `Vec<u64>`,
/// fusing `+ base_add` inside the SIMD unpack loop.
pub fn unpack_u64_fastlanes_v2_add(
    words: &[u64],
    len: usize,
    bit_width: u8,
    base_add: u64,
) -> Result<Vec<u64>, ColumnarError> {
    if bit_width > 64 {
        return Err(ColumnarError::InvalidBitWidth(bit_width));
    }
    if bit_width == 0 || len == 0 {
        return Ok(vec![base_add; len]);
    }
    let bw = usize::from(bit_width);
    let full_tiles = len / FL_TILE_LEN;
    let tail_len = len % FL_TILE_LEN;
    let words_per_tile = 16 * bw;
    let required = full_tiles * words_per_tile + (tail_len * bw).div_ceil(64);
    if words.len() < required {
        return Err(ColumnarError::MalformedBlock);
    }
    let mask = if bit_width == 64 {
        u64::MAX
    } else {
        (1u64 << bit_width) - 1
    };

    let mut out = vec![0u64; len];
    for t in 0..full_tiles {
        let base = t * FL_TILE_LEN;
        let dst_arr: &mut [u64; FL_TILE_LEN] = (&mut out[base..base + FL_TILE_LEN])
            .try_into()
            .expect("exact 1024-element tile");
        dinkydb_hw::fl_v2_unpack_tile_u64_add(
            &words[t * words_per_tile..(t + 1) * words_per_tile],
            bit_width,
            base_add,
            dst_arr,
        );
    }
    let tail_word_base = full_tiles * words_per_tile;
    let tail_base = full_tiles * FL_TILE_LEN;
    let mut bit_cursor = 0usize;
    for slot in &mut out[tail_base..tail_base + tail_len] {
        let wi = tail_word_base + bit_cursor / 64;
        let bo = bit_cursor % 64;
        let mut v = words[wi] >> bo;
        if bo + bw > 64 {
            v |= words[wi + 1] << (64 - bo);
        }
        *slot = (v & mask).wrapping_add(base_add);
        bit_cursor += bw;
    }
    Ok(out)
}

/// `O(1)` random element read from a FastLanes v2 word-interleaved slice.
#[inline]
pub fn get_u64_fastlanes_v2(words: &[u64], len: usize, bit_width: u8, idx: usize) -> u64 {
    if bit_width == 0 || idx >= len {
        return 0;
    }
    let bw = usize::from(bit_width);
    let mask = if bit_width == 64 {
        u64::MAX
    } else {
        (1u64 << bit_width) - 1
    };
    let full_tiles = len / FL_TILE_LEN;
    let words_per_tile = 16 * bw;
    if idx < full_tiles * FL_TILE_LEN {
        let tile = idx / FL_TILE_LEN;
        let rem = idx % FL_TILE_LEN;
        let lane = rem & 3;
        let step = rem >> 2;
        let bit_pos = step * bw;
        let wi = tile * words_per_tile + (bit_pos / 64) * 4 + lane;
        let bo = bit_pos % 64;
        let mut v = words[wi] >> bo;
        if bo + bw > 64 {
            v |= words[wi + 4] << (64 - bo);
        }
        v & mask
    } else {
        let tail_idx = idx - full_tiles * FL_TILE_LEN;
        let bit_pos = tail_idx * bw;
        let wi = full_tiles * words_per_tile + bit_pos / 64;
        let bo = bit_pos % 64;
        let mut v = words[wi] >> bo;
        if bo + bw > 64 {
            v |= words[wi + 1] << (64 - bo);
        }
        v & mask
    }
}

/// Versioned FastLanes v2 Frame-of-Reference (`FOR`) block with contiguous 4-lane SIMD
/// unpack (`fl_v2_unpack_tile_u64_add`) and branchless SIMD range filtering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForBlockV2 {
    pub len: usize,
    pub min_val: u64,
    pub max_val: u64,
    pub bit_width: u8,
    pub packed: Vec<u64>,
}

impl ForBlockV2 {
    /// Encodes `values` in FastLanes v2 4-lane word-interleaved format.
    pub fn encode(values: &[u64]) -> Self {
        if values.is_empty() {
            return Self {
                len: 0,
                min_val: 0,
                max_val: 0,
                bit_width: 0,
                packed: Vec::new(),
            };
        }
        let mut min_val = u64::MAX;
        let mut max_val = 0u64;
        for &v in values {
            min_val = min_val.min(v);
            max_val = max_val.max(v);
        }
        let bit_width = bits_needed_u64(max_val - min_val);
        let deltas: Vec<u64> = values.iter().map(|&v| v - min_val).collect();
        let packed = pack_u64_fastlanes_v2(&deltas, bit_width).unwrap_or_default();
        Self {
            len: values.len(),
            min_val,
            max_val,
            bit_width,
            packed,
        }
    }

    #[inline]
    pub fn get(&self, idx: usize) -> Option<u64> {
        if idx >= self.len {
            return None;
        }
        let d = get_u64_fastlanes_v2(&self.packed, self.len, self.bit_width, idx);
        Some(d.wrapping_add(self.min_val))
    }

    /// Decodes all values in a single contiguous AVX2/NEON SIMD pass (fusing `+ min_val`).
    pub fn decode_all(&self) -> Vec<u64> {
        unpack_u64_fastlanes_v2_add(&self.packed, self.len, self.bit_width, self.min_val)
            .unwrap_or_else(|_| vec![self.min_val; self.len])
    }

    /// Evaluates `lo <= v <= hi` via zero-alloc stack tiles with contiguous SIMD unpack + filter.
    pub fn filter_range(&self, lo: u64, hi: u64) -> Vec<u32> {
        if self.len == 0 || lo > hi || hi < self.min_val || lo > self.max_val {
            return Vec::new();
        }
        if lo <= self.min_val && hi >= self.max_val {
            return (0..self.len as u32).collect();
        }
        let shifted_lo = lo.saturating_sub(self.min_val);
        let shifted_hi = hi.saturating_sub(self.min_val);
        let mut matches = Vec::new();
        if self.bit_width == 0 {
            if shifted_lo == 0 {
                matches.extend(0..self.len as u32);
            }
            return matches;
        }
        let bw = usize::from(self.bit_width);
        let full_tiles = self.len / FL_TILE_LEN;
        let tail_len = self.len % FL_TILE_LEN;
        let words_per_tile = 16 * bw;
        let mut tile = [0u64; FL_TILE_LEN];

        for t in 0..full_tiles {
            dinkydb_hw::fl_v2_unpack_tile_u64_add(
                &self.packed[t * words_per_tile..(t + 1) * words_per_tile],
                self.bit_width,
                0,
                &mut tile,
            );
            dinkydb_hw::filter_range_u64_indices(
                &tile,
                (t * FL_TILE_LEN) as u32,
                shifted_lo,
                shifted_hi,
                &mut matches,
            );
        }
        if tail_len > 0 {
            let tail_base = full_tiles * FL_TILE_LEN;
            for (i, slot) in tile.iter_mut().enumerate().take(tail_len) {
                *slot =
                    get_u64_fastlanes_v2(&self.packed, self.len, self.bit_width, tail_base + i);
            }
            dinkydb_hw::filter_range_u64_indices(
                &tile[..tail_len],
                tail_base as u32,
                shifted_lo,
                shifted_hi,
                &mut matches,
            );
        }
        matches
    }

    /// Serializes with a self-describing version byte (`2`) so readers can coexist with v1.
    pub fn encode_wire(&self, out: &mut Vec<u8>) {
        out.push(2u8); // FastLanes v2 layout tag
        out.extend_from_slice(&(self.len as u32).to_le_bytes());
        out.extend_from_slice(&self.min_val.to_le_bytes());
        out.extend_from_slice(&self.max_val.to_le_bytes());
        out.push(self.bit_width);
        out.extend_from_slice(&(self.packed.len() as u32).to_le_bytes());
        for &w in &self.packed {
            out.extend_from_slice(&w.to_le_bytes());
        }
    }

    /// Deserializes a versioned [`ForBlockV2`] written by [`Self::encode_wire`].
    pub fn decode_wire(buf: &[u8], pos: &mut usize) -> Option<Self> {
        if *pos + 26 > buf.len() {
            return None;
        }
        let version = buf[*pos];
        if version != 2 {
            return None;
        }
        *pos += 1;
        let len = u32::from_le_bytes(buf[*pos..*pos + 4].try_into().ok()?) as usize;
        *pos += 4;
        let min_val = u64::from_le_bytes(buf[*pos..*pos + 8].try_into().ok()?);
        *pos += 8;
        let max_val = u64::from_le_bytes(buf[*pos..*pos + 8].try_into().ok()?);
        *pos += 8;
        let bit_width = buf[*pos];
        *pos += 1;
        if bit_width > 64 {
            return None;
        }
        let nwords = u32::from_le_bytes(buf[*pos..*pos + 4].try_into().ok()?) as usize;
        *pos += 4;
        if *pos + nwords.checked_mul(8)? > buf.len() {
            return None;
        }
        let mut packed = Vec::with_capacity(nwords);
        for _ in 0..nwords {
            packed.push(u64::from_le_bytes(buf[*pos..*pos + 8].try_into().ok()?));
            *pos += 8;
        }
        Some(Self {
            len,
            min_val,
            max_val,
            bit_width,
            packed,
        })
    }

    #[inline]
    pub fn size_bytes(&self) -> usize {
        self.packed.len() * 8 + 32
    }
}

/// Frame-of-Reference (`FOR`) FastLanes compressed `u64` block with `O(1)` min/max zone metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForBlock {
    pub len: usize,
    pub min_val: u64,
    pub max_val: u64,
    pub bit_width: u8,
    pub packed: Vec<u64>,
}

impl ForBlock {
    /// Encodes `values` as `min_val + FastLanes(v - min_val)`.
    pub fn encode(values: &[u64]) -> Self {
        if values.is_empty() {
            return Self {
                len: 0,
                min_val: 0,
                max_val: 0,
                bit_width: 0,
                packed: Vec::new(),
            };
        }
        let mut min_val = u64::MAX;
        let mut max_val = 0u64;
        for &v in values {
            min_val = min_val.min(v);
            max_val = max_val.max(v);
        }
        let span = max_val - min_val;
        let bit_width = bits_needed_u64(span);
        let deltas: Vec<u64> = values.iter().map(|&v| v - min_val).collect();
        let packed = pack_u64_fastlanes(&deltas, bit_width).unwrap_or_default();
        Self {
            len: values.len(),
            min_val,
            max_val,
            bit_width,
            packed,
        }
    }

    /// Decodes all values.
    pub fn decode_all(&self) -> Vec<u64> {
        let mut out = unpack_u64_fastlanes(&self.packed, self.len, self.bit_width)
            .unwrap_or_else(|_| vec![0u64; self.len]);
        if self.min_val != 0 {
            for v in &mut out {
                *v = v.wrapping_add(self.min_val);
            }
        }
        out
    }

    /// Evaluates `lo <= v <= hi` directly on the FOR-shifted domain, returning matching row indexes.
    ///
    /// Short-circuits in `O(1)` when the block's `[min_val, max_val]` zone map cannot intersect `[lo, hi]`,
    /// or when the entire block is contained inside `[lo, hi]`.
    pub fn filter_range(&self, lo: u64, hi: u64) -> Vec<u32> {
        if self.len == 0 || lo > hi || hi < self.min_val || lo > self.max_val {
            return Vec::new();
        }
        if lo <= self.min_val && hi >= self.max_val {
            return (0..self.len as u32).collect();
        }
        let shifted_lo = lo.saturating_sub(self.min_val);
        let shifted_hi = hi.saturating_sub(self.min_val);
        let mut matches = Vec::new();
        let _ =
            for_each_tile_u64_fastlanes(&self.packed, self.len, self.bit_width, |base, tile| {
                dinkydb_hw::filter_range_u64_indices(
                    tile,
                    base as u32,
                    shifted_lo,
                    shifted_hi,
                    &mut matches,
                );
            });
        matches
    }

    #[inline]
    pub fn size_bytes(&self) -> usize {
        self.packed.len() * 8 + 32
    }
}

/// Monotonic Delta + FastLanes bit-packed `u64` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaBlock {
    pub len: usize,
    pub first_val: u64,
    pub min_delta: u64,
    pub bit_width: u8,
    pub packed_deltas: Vec<u64>,
}

impl DeltaBlock {
    /// Encodes a non-decreasing slice of `u64` values as `first_val` + FOR-packed adjacent deltas.
    pub fn encode_monotonic(values: &[u64]) -> Result<Self, ColumnarError> {
        if values.is_empty() {
            return Ok(Self {
                len: 0,
                first_val: 0,
                min_delta: 0,
                bit_width: 0,
                packed_deltas: Vec::new(),
            });
        }
        let first_val = values[0];
        if values.len() == 1 {
            return Ok(Self {
                len: 1,
                first_val,
                min_delta: 0,
                bit_width: 0,
                packed_deltas: Vec::new(),
            });
        }
        let mut deltas = Vec::with_capacity(values.len() - 1);
        let mut min_delta = u64::MAX;
        let mut max_delta = 0u64;
        for w in values.windows(2) {
            if w[1] < w[0] {
                return Err(ColumnarError::MalformedBlock);
            }
            let d = w[1] - w[0];
            min_delta = min_delta.min(d);
            max_delta = max_delta.max(d);
            deltas.push(d);
        }
        let bit_width = bits_needed_u64(max_delta - min_delta);
        for d in &mut deltas {
            *d -= min_delta;
        }
        let packed_deltas = pack_u64_fastlanes(&deltas, bit_width)?;
        Ok(Self {
            len: values.len(),
            first_val,
            min_delta,
            bit_width,
            packed_deltas,
        })
    }

    /// Reconstructs the monotonic sequence via zero-alloc stack tiles (avoids 2× intermediate Vec).
    pub fn decode_all(&self) -> Vec<u64> {
        if self.len == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(self.len);
        out.push(self.first_val);
        if self.len == 1 {
            return out;
        }
        let mut acc = self.first_val;
        let min_d = self.min_delta;
        let _ = for_each_tile_u64_fastlanes(
            &self.packed_deltas,
            self.len - 1,
            self.bit_width,
            |_base, tile| {
                for &d in tile {
                    acc = acc.wrapping_add(d + min_d);
                    out.push(acc);
                }
            },
        );
        out
    }

    #[inline]
    pub fn size_bytes(&self) -> usize {
        self.packed_deltas.len() * 8 + 32
    }
}

/// Run-Length Encoded (`RLE`) `u64` block for low-cardinality or sorted status columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RleBlock {
    pub len: usize,
    pub values: Vec<u64>,
    pub run_lengths: Vec<u32>,
}

impl RleBlock {
    pub fn encode(input: &[u64]) -> Self {
        if input.is_empty() {
            return Self {
                len: 0,
                values: Vec::new(),
                run_lengths: Vec::new(),
            };
        }
        let mut values = Vec::new();
        let mut run_lengths = Vec::new();
        let mut cur_val = input[0];
        let mut cur_len = 1u32;
        for &v in &input[1..] {
            if v == cur_val && cur_len < u32::MAX {
                cur_len += 1;
            } else {
                values.push(cur_val);
                run_lengths.push(cur_len);
                cur_val = v;
                cur_len = 1;
            }
        }
        values.push(cur_val);
        run_lengths.push(cur_len);
        Self {
            len: input.len(),
            values,
            run_lengths,
        }
    }

    pub fn decode_all(&self) -> Vec<u64> {
        let mut out = Vec::with_capacity(self.len);
        for (&v, &rl) in self.values.iter().zip(self.run_lengths.iter()) {
            out.extend(std::iter::repeat_n(v, rl as usize));
        }
        out
    }

    #[inline]
    pub fn size_bytes(&self) -> usize {
        self.values.len() * 8 + self.run_lengths.len() * 4 + 24
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fastlanes_for_roundtrip_and_zone_filter() {
        let vals: Vec<u64> = (0..2500u64).map(|i| 50_000 + (i * 7) % 1024).collect();
        let blk = ForBlock::encode(&vals);
        assert_eq!(blk.bit_width, 10);
        assert_eq!(blk.decode_all(), vals);

        let expected: Vec<u32> = vals
            .iter()
            .enumerate()
            .filter_map(|(i, &v)| (50_100..=50_200).contains(&v).then_some(i as u32))
            .collect();
        assert_eq!(blk.filter_range(50_100, 50_200), expected);
        assert!(blk.filter_range(99_000, 100_000).is_empty());
    }

    #[test]
    fn fastlanes_delta_handles_timestamps() {
        let ts: Vec<u64> = (0..1500u64)
            .map(|i| 1_735_000_000 + i * 10 + (i % 4))
            .collect();
        let blk = DeltaBlock::encode_monotonic(&ts).unwrap();
        assert!(blk.bit_width <= 4);
        assert_eq!(blk.decode_all(), ts);
    }

    #[test]
    fn fastlanes_v2_for_roundtrip_filter_and_wire() {
        let vals: Vec<u64> = (0..2500u64).map(|i| 50_000 + (i * 7) % 1024).collect();
        let blk = ForBlockV2::encode(&vals);
        assert_eq!(blk.bit_width, 10);
        assert_eq!(blk.decode_all(), vals);
        for probe in [0usize, 1, 3, 4, 1023, 1024, 2048, 2499] {
            assert_eq!(blk.get(probe), Some(vals[probe]));
        }
        let expected: Vec<u32> = vals
            .iter()
            .enumerate()
            .filter_map(|(i, &v)| (50_100..=50_200).contains(&v).then_some(i as u32))
            .collect();
        assert_eq!(blk.filter_range(50_100, 50_200), expected);

        let mut wire = Vec::new();
        blk.encode_wire(&mut wire);
        let mut pos = 0;
        let dec = ForBlockV2::decode_wire(&wire, &mut pos).unwrap();
        assert_eq!(pos, wire.len());
        assert_eq!(dec, blk);
    }
}
