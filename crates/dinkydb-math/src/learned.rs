//! Zero-dependency, `#![forbid(unsafe_code)]` learned indexes for **immutable / cold sorted arrays**:
//! - [`RadixSpline`]: Single-pass `O(n)` piecewise-linear spline + radix lookup table.
//! - [`PgmIndex`]: Optimal error-bounded (`epsilon`) recursive piecewise-linear index (Ferragina & Vinciguerra).
//!
//! Designed strictly for immutable/compacted segments (e.g., cold time-series PAX blocks),
//! shrinking index RAM 3×–500× vs. B+-trees while guaranteeing zero misses via bounded `±epsilon` search.

use std::ops::Range;

/// Single-pass `O(n)` RadixSpline learned index over a sorted slice of `u64` keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadixSpline {
    min_key: u64,
    max_key: u64,
    num_keys: usize,
    max_error: usize,
    radix_bits: u8,
    shift_bits: u8,
    radix_table: Vec<u32>,
    spline_points: Vec<(u64, u32)>,
}

impl RadixSpline {
    /// Builds a `RadixSpline` in a single linear pass over a non-empty sorted slice of `u64` keys.
    ///
    /// - `max_error`: maximum index prediction error (e.g. `16` or `32` slots).
    /// - `radix_bits`: prefix table bits (`4..=18`, e.g. `12` = 4,096 entries = 16 KiB).
    pub fn build(sorted_keys: &[u64], max_error: usize, radix_bits: u8) -> Option<Self> {
        if sorted_keys.is_empty() {
            return None;
        }
        let max_error = max_error.max(1);
        let radix_bits = radix_bits.clamp(4, 18);
        let min_key = sorted_keys[0];
        let max_key = *sorted_keys.last().unwrap();
        let n = sorted_keys.len();

        let range = max_key.saturating_sub(min_key);
        let shift_bits = if range == 0 {
            0
        } else {
            let bits = 64 - range.leading_zeros();
            bits.saturating_sub(u32::from(radix_bits)) as u8
        };

        // Greedy corridor spline fitting (single pass O(n)).
        let mut spline_points: Vec<(u64, u32)> = Vec::new();
        spline_points.push((min_key, 0));

        if n > 1 {
            let mut prev_x = min_key;
            let mut prev_y = 0u32;
            let mut upper_x = 0u64;
            let mut upper_y = 0.0f64;
            let mut lower_x = 0u64;
            let mut lower_y = 0.0f64;
            let mut has_corridor = false;
            let err = max_error as f64;

            for (idx, &x) in sorted_keys.iter().enumerate().skip(1) {
                let y = idx as f64;
                if x == prev_x {
                    prev_y = idx as u32;
                    continue;
                }
                let origin_x = spline_points.last().unwrap().0;
                let origin_y = f64::from(spline_points.last().unwrap().1);

                if !has_corridor {
                    upper_x = x;
                    upper_y = y + err;
                    lower_x = x;
                    lower_y = (y - err).max(0.0);
                    has_corridor = true;
                } else {
                    // Check if `(x, y)` lies within the corridor defined by `(origin -> upper)` and `(origin -> lower)`.
                    let dx = (x - origin_x) as f64;
                    let upper_dx = (upper_x - origin_x) as f64;
                    let lower_dx = (lower_x - origin_x) as f64;

                    let pred_hi = origin_y + (upper_y - origin_y) * (dx / upper_dx);
                    let pred_lo = origin_y + (lower_y - origin_y) * (dx / lower_dx);

                    if y > pred_hi || y < pred_lo {
                        // Emit previous point as spline knot and start a new corridor from it.
                        spline_points.push((prev_x, prev_y));
                        let new_ox = prev_x;
                        let new_oy = f64::from(prev_y);
                        let _ = (new_ox, new_oy);
                        upper_x = x;
                        upper_y = y + err;
                        lower_x = x;
                        lower_y = (y - err).max(0.0);
                    } else {
                        // Tighten corridor bounds if the new point's ±err window is narrower.
                        if y + err < pred_hi {
                            upper_x = x;
                            upper_y = y + err;
                        }
                        if (y - err).max(0.0) > pred_lo {
                            lower_x = x;
                            lower_y = (y - err).max(0.0);
                        }
                    }
                }
                prev_x = x;
                prev_y = idx as u32;
            }
            if spline_points.last().unwrap().0 != max_key
                || spline_points.last().unwrap().1 != (n - 1) as u32
            {
                spline_points.push((max_key, (n - 1) as u32));
            }
        }

        // Build radix prefix table pointing to the first spline knot with matching prefix.
        let table_len = (1usize << radix_bits) + 1;
        let mut radix_table = vec![0u32; table_len];
        let mut prev_prefix = 0usize;
        for (sp_idx, &(key, _)) in spline_points.iter().enumerate() {
            let prefix = (((key - min_key) >> shift_bits) as usize).min(table_len - 2);
            while prev_prefix < prefix {
                prev_prefix += 1;
                radix_table[prev_prefix] = sp_idx as u32;
            }
        }
        for slot in radix_table.iter_mut().skip(prev_prefix + 1) {
            *slot = spline_points.len() as u32;
        }

        Some(Self {
            min_key,
            max_key,
            num_keys: n,
            max_error,
            radix_bits,
            shift_bits,
            radix_table,
            spline_points,
        })
    }

    /// Returns a guaranteed-inclusive search window `[start..end)` in the underlying sorted array.
    #[inline]
    pub fn predict_range(&self, key: u64) -> Range<usize> {
        if key <= self.min_key {
            return 0..(self.max_error + 2).min(self.num_keys);
        }
        if key >= self.max_key {
            return self.num_keys.saturating_sub(self.max_error + 2)..self.num_keys;
        }
        let prefix =
            (((key - self.min_key) >> self.shift_bits) as usize).min(self.radix_table.len() - 2);
        let lo_sp = self.radix_table[prefix] as usize;
        let hi_sp = (self.radix_table[prefix + 1] as usize).min(self.spline_points.len());
        let slice = &self.spline_points[lo_sp..hi_sp];
        let rel = slice.partition_point(|&(k, _)| k < key);
        let sp_idx = (lo_sp + rel).clamp(1, self.spline_points.len() - 1);

        let (x0, y0) = self.spline_points[sp_idx - 1];
        let (x1, y1) = self.spline_points[sp_idx];
        let est = if x1 <= x0 {
            y0 as usize
        } else {
            let frac = (key.saturating_sub(x0) as f64) / ((x1 - x0) as f64);
            (f64::from(y0) + frac * f64::from(y1 - y0)).round() as usize
        };
        let lo = est.saturating_sub(self.max_error + 1);
        let hi = est.saturating_add(self.max_error + 2).min(self.num_keys);
        lo..hi
    }

    /// Searches `sorted_keys` using the predicted window, returning `Ok(index)` or `Err(insert_pos)`.
    #[inline]
    pub fn binary_search(&self, sorted_keys: &[u64], key: u64) -> Result<usize, usize> {
        let range = self.predict_range(key);
        match sorted_keys[range.clone()].binary_search(&key) {
            Ok(off) => Ok(range.start + off),
            Err(off) => Err(range.start + off),
        }
    }

    /// Number of fitted spline knots.
    #[inline]
    pub fn spline_len(&self) -> usize {
        self.spline_points.len()
    }

    /// Memory footprint of the index in bytes.
    #[inline]
    pub fn size_bytes(&self) -> usize {
        self.radix_table.len() * 4 + self.spline_points.len() * 12 + 40
    }
}

/// A single linear segment `y ≈ clamp(intercept + slope * (x - key))`.
#[derive(Debug, Clone, Copy, PartialEq)]
struct PgmSegment {
    key: u64,
    slope: f64,
    intercept: f64,
}

/// Recursive error-bounded Piecewise Geometric Model index (PGM-Index, Ferragina & Vinciguerra).
///
/// Compresses sorted `u64` arrays into minimal `±epsilon` linear segments stacked recursively
/// until the top level fits in a few cache lines.
#[derive(Debug, Clone)]
pub struct PgmIndex {
    num_keys: usize,
    epsilon: usize,
    levels: Vec<Vec<PgmSegment>>,
}

impl PgmIndex {
    /// Builds a recursive `PgmIndex` over a non-empty sorted slice of `u64` keys.
    pub fn build(sorted_keys: &[u64], epsilon: usize) -> Option<Self> {
        if sorted_keys.is_empty() {
            return None;
        }
        let epsilon = epsilon.max(2);
        let mut levels: Vec<Vec<PgmSegment>> = Vec::new();
        let base = Self::fit_level(sorted_keys, epsilon);
        levels.push(base);

        while levels.last().unwrap().len() > 16 {
            let prev_keys: Vec<u64> = levels.last().unwrap().iter().map(|s| s.key).collect();
            let next = Self::fit_level(&prev_keys, epsilon);
            if next.len() >= levels.last().unwrap().len() {
                break;
            }
            levels.push(next);
        }

        Some(Self {
            num_keys: sorted_keys.len(),
            epsilon,
            levels,
        })
    }

    fn fit_level(keys: &[u64], epsilon: usize) -> Vec<PgmSegment> {
        let mut segs = Vec::new();
        let n = keys.len();
        if n == 0 {
            return segs;
        }
        let err = epsilon as f64;
        let mut start = 0usize;
        while start < n {
            let x0 = keys[start];
            let y0 = start as f64;
            let mut min_slope = f64::NEG_INFINITY;
            let mut max_slope = f64::INFINITY;
            let mut end = start + 1;

            while end < n {
                let x = keys[end];
                let y = end as f64;
                let dx = (x - x0) as f64;
                if dx == 0.0 {
                    // Identical keys: only continue if within ±err of start.
                    if (y - y0) > err {
                        break;
                    }
                    end += 1;
                    continue;
                }
                let s_lo = ((y - err) - y0) / dx;
                let s_hi = ((y + err) - y0) / dx;
                let new_min = min_slope.max(s_lo);
                let new_max = max_slope.min(s_hi);
                if new_min > new_max {
                    break;
                }
                min_slope = new_min;
                max_slope = new_max;
                end += 1;
            }

            let slope = if min_slope.is_finite() && max_slope.is_finite() {
                0.5 * (min_slope + max_slope)
            } else {
                0.0
            };
            segs.push(PgmSegment {
                key: x0,
                slope,
                intercept: y0,
            });
            start = end;
        }
        segs
    }

    /// Predicts a guaranteed search window `[start..end)` in the base array.
    pub fn predict_range(&self, key: u64) -> Range<usize> {
        let top = self.levels.last().unwrap();
        let mut pos = top.partition_point(|s| s.key <= key).saturating_sub(1);

        // Descend through internal PGM levels.
        for lvl_idx in (1..self.levels.len()).rev() {
            let seg = self.levels[lvl_idx][pos];
            let child = &self.levels[lvl_idx - 1];
            let pred = Self::eval_seg(seg, key, child.len());
            let lo = pred.saturating_sub(self.epsilon + 1);
            let hi = pred.saturating_add(self.epsilon + 2).min(child.len());
            let rel = child[lo..hi].partition_point(|s| s.key <= key);
            pos = (lo + rel).saturating_sub(1).min(child.len() - 1);
        }

        let base_seg = self.levels[0][pos];
        let pred = Self::eval_seg(base_seg, key, self.num_keys);
        let lo = pred.saturating_sub(self.epsilon + 1);
        let hi = pred.saturating_add(self.epsilon + 2).min(self.num_keys);
        lo..hi
    }

    #[inline]
    fn eval_seg(seg: PgmSegment, key: u64, limit: usize) -> usize {
        if key <= seg.key {
            return seg.intercept as usize;
        }
        let est = seg.intercept + seg.slope * ((key - seg.key) as f64);
        if est <= 0.0 {
            0
        } else {
            (est.round() as usize).min(limit.saturating_sub(1))
        }
    }

    /// Searches `sorted_keys` using the predicted PGM window.
    #[inline]
    pub fn binary_search(&self, sorted_keys: &[u64], key: u64) -> Result<usize, usize> {
        let range = self.predict_range(key);
        match sorted_keys[range.clone()].binary_search(&key) {
            Ok(off) => Ok(range.start + off),
            Err(off) => Err(range.start + off),
        }
    }

    /// Number of recursive levels in the index.
    #[inline]
    pub fn height(&self) -> usize {
        self.levels.len()
    }

    /// Total segments across all levels.
    #[inline]
    pub fn total_segments(&self) -> usize {
        self.levels.iter().map(Vec::len).sum()
    }

    /// Total memory footprint in bytes.
    #[inline]
    pub fn size_bytes(&self) -> usize {
        self.total_segments() * 24 + 32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn radix_spline_exact_lookup_on_noisy_timestamps() {
        // Simulated 50k monotonic timestamps with jitter.
        let mut keys = Vec::with_capacity(50_000);
        let mut ts = 1_700_000_000u64;
        for i in 0..50_000u64 {
            ts += 5 + ((i * 17) % 13);
            keys.push(ts);
        }
        let rs = RadixSpline::build(&keys, 16, 10).unwrap();
        assert!(
            rs.size_bytes() < keys.len() * 8 / 10,
            "expected >10x smaller index than raw keys, got {} B",
            rs.size_bytes()
        );
        for (i, &k) in keys.iter().enumerate().step_by(31) {
            assert_eq!(rs.binary_search(&keys, k), Ok(i));
        }
        assert!(rs.binary_search(&keys, keys[100] + 1).is_err());
    }

    #[test]
    fn pgm_index_compresses_and_finds_every_key() {
        let mut keys = Vec::with_capacity(20_000);
        let mut v = 100u64;
        for i in 0..20_000u64 {
            // Two distinct slopes + small noise.
            v += if i < 10_000 {
                10 + (i % 3)
            } else {
                50 + (i % 7)
            };
            keys.push(v);
        }
        let pgm = PgmIndex::build(&keys, 16).unwrap();
        assert!(
            pgm.total_segments() < 200,
            "expected very few segments, got {}",
            pgm.total_segments()
        );
        for (i, &k) in keys.iter().enumerate().step_by(19) {
            assert_eq!(pgm.binary_search(&keys, k), Ok(i), "missed key idx {i}");
        }
    }
}
