//! Numerically stable streaming statistics (Welford's algorithm), EWMA, percentiles, and
//! fixed-memory `O(1)` power-of-2 latency histograms. Zero external dependencies.

/// Numerically stable 1-pass streaming statistics (Welford's online algorithm + Chan's parallel merge).
///
/// Ignores non-finite values (`NaN`, `±Inf`) so telemetry streams can never poison aggregates.
#[derive(Debug, Clone, Copy)]
pub struct OnlineStats {
    count: u64,
    mean: f64,
    m2: f64,
    min: f64,
    max: f64,
}

impl Default for OnlineStats {
    fn default() -> Self {
        Self::new()
    }
}

impl OnlineStats {
    pub const fn new() -> Self {
        Self {
            count: 0,
            mean: 0.0,
            m2: 0.0,
            min: f64::INFINITY,
            max: f64::NEG_INFINITY,
        }
    }

    #[inline]
    pub fn push(&mut self, value: f64) {
        if !value.is_finite() {
            return;
        }
        self.count += 1;
        if value < self.min {
            self.min = value;
        }
        if value > self.max {
            self.max = value;
        }
        let delta = value - self.mean;
        self.mean += delta / (self.count as f64);
        let delta2 = value - self.mean;
        self.m2 += delta * delta2;
    }

    /// Merges another `OnlineStats` accumulator cleanly (Chan's parallel variance formula).
    pub fn merge(&mut self, other: &Self) {
        if other.count == 0 {
            return;
        }
        if self.count == 0 {
            *self = *other;
            return;
        }
        let combined = self.count + other.count;
        let delta = other.mean - self.mean;
        let n_a = self.count as f64;
        let n_b = other.count as f64;
        let n_ab = combined as f64;

        self.mean += delta * (n_b / n_ab);
        self.m2 += other.m2 + delta * delta * (n_a * n_b / n_ab);
        self.min = self.min.min(other.min);
        self.max = self.max.max(other.max);
        self.count = combined;
    }

    #[inline]
    pub const fn count(&self) -> u64 {
        self.count
    }

    #[inline]
    pub fn mean(&self) -> Option<f64> {
        (self.count > 0).then_some(self.mean)
    }

    #[inline]
    pub fn min(&self) -> Option<f64> {
        (self.count > 0).then_some(self.min)
    }

    #[inline]
    pub fn max(&self) -> Option<f64> {
        (self.count > 0).then_some(self.max)
    }

    /// Population variance (`m2 / n`).
    #[inline]
    pub fn variance(&self) -> Option<f64> {
        (self.count > 0).then_some((self.m2 / (self.count as f64)).max(0.0))
    }

    /// Unbiased sample variance (`m2 / (n - 1)`), `None` when `count < 2`.
    #[inline]
    pub fn sample_variance(&self) -> Option<f64> {
        (self.count >= 2).then_some((self.m2 / ((self.count - 1) as f64)).max(0.0))
    }

    /// Population standard deviation.
    #[inline]
    pub fn stddev(&self) -> Option<f64> {
        self.variance().map(f64::sqrt)
    }
}

/// Exponentially Weighted Moving Average (EWMA) for smooth latency/load/rate tracking.
#[derive(Debug, Clone, Copy)]
pub struct Ewma {
    alpha: f64,
    value: Option<f64>,
}

impl Ewma {
    /// Creates an EWMA with smoothing factor `alpha` clamped to `(0.0, 1.0]`.
    pub fn new(alpha: f64) -> Self {
        Self {
            alpha: alpha.clamp(1e-6, 1.0),
            value: None,
        }
    }

    /// Creates an EWMA whose weight decays by 50% after `half_life_samples` updates.
    pub fn from_half_life(half_life_samples: f64) -> Self {
        let hl = half_life_samples.max(1e-6);
        let alpha = 1.0 - (-std::f64::consts::LN_2 / hl).exp();
        Self::new(alpha)
    }

    /// Incorporates a finite sample and returns the updated EWMA value.
    pub fn update(&mut self, sample: f64) -> Option<f64> {
        if !sample.is_finite() {
            return self.value;
        }
        let next = match self.value {
            Some(prev) => self.alpha * sample + (1.0 - self.alpha) * prev,
            None => sample,
        };
        self.value = Some(next);
        self.value
    }

    #[inline]
    pub const fn value(&self) -> Option<f64> {
        self.value
    }
}

/// Rounds a float to 2 decimal places (returns `0.0` for non-finite inputs).
#[inline]
pub fn round2(v: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    (v * 100.0).round() / 100.0
}

/// Computes the nearest-rank percentile `pct` (`0.0..=1.0`) from an already-sorted `u64` slice.
#[inline]
pub fn percentile_u64(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let p = pct.clamp(0.0, 1.0);
    let idx = (((sorted.len() - 1) as f64) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Computes linear-interpolated percentile `pct` (`0.0..=1.0`) from a sorted finite `f64` slice.
pub fn percentile_f64(sorted: &[f64], pct: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let p = pct.clamp(0.0, 1.0);
    let pos = p * ((sorted.len() - 1) as f64);
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    if lo == hi {
        Some(sorted[lo])
    } else {
        let frac = pos - (lo as f64);
        Some(sorted[lo] + frac * (sorted[hi] - sorted[lo]))
    }
}

/// Computes the exact median of finite `f64` values (filtering out `NaN`/`±Inf`).
pub fn median_f64(vals: &[f64]) -> Option<f64> {
    let mut clean: Vec<f64> = vals.iter().copied().filter(|v| v.is_finite()).collect();
    if clean.is_empty() {
        return None;
    }
    clean.sort_by(|a, b| a.total_cmp(b));
    let mid = clean.len() / 2;
    if clean.len() % 2 == 1 {
        Some(clean[mid])
    } else {
        Some((clean[mid - 1] + clean[mid]) * 0.5)
    }
}

/// Compact latency summary computed from raw `u64` samples (e.g. microseconds).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct LatencySummary {
    pub count: usize,
    pub min: u64,
    pub p50: u64,
    pub p95: u64,
    pub p99: u64,
    pub p999: u64,
    pub max: u64,
    pub mean: f64,
}

impl LatencySummary {
    /// Sorts `samples` in place and computes full summary quantiles.
    pub fn from_samples(samples: &mut [u64]) -> Self {
        if samples.is_empty() {
            return Self::default();
        }
        samples.sort_unstable();
        let sum: u128 = samples.iter().map(|&v| u128::from(v)).sum();
        Self {
            count: samples.len(),
            min: samples[0],
            p50: percentile_u64(samples, 0.50),
            p95: percentile_u64(samples, 0.95),
            p99: percentile_u64(samples, 0.99),
            p999: percentile_u64(samples, 0.999),
            max: samples[samples.len() - 1],
            mean: (sum as f64) / (samples.len() as f64),
        }
    }
}

/// Fixed-memory (`536 B`) `O(1)` power-of-2 latency histogram for high-RPS request streams.
///
/// Bucket `0` records `0`; bucket `k` (`1..=64`) records values with bit-length `k`
/// (`2^(k-1) .. 2^k - 1`). Uses zero heap allocations even across billions of samples.
#[derive(Debug, Clone)]
pub struct Log2Histogram {
    buckets: [u64; 65],
    total: u64,
    min: u64,
    max: u64,
}

impl Default for Log2Histogram {
    fn default() -> Self {
        Self::new()
    }
}

impl Log2Histogram {
    pub const fn new() -> Self {
        Self {
            buckets: [0; 65],
            total: 0,
            min: u64::MAX,
            max: 0,
        }
    }

    #[inline]
    pub fn record(&mut self, value: u64) {
        let idx = if value == 0 {
            0
        } else {
            (64 - value.leading_zeros()) as usize
        };
        self.buckets[idx] = self.buckets[idx].saturating_add(1);
        self.total = self.total.saturating_add(1);
        if value < self.min {
            self.min = value;
        }
        if value > self.max {
            self.max = value;
        }
    }

    #[inline]
    pub const fn count(&self) -> u64 {
        self.total
    }

    /// Returns the upper bound of the bucket containing percentile `pct` (`0.0..=1.0`).
    pub fn percentile_upper(&self, pct: f64) -> u64 {
        if self.total == 0 {
            return 0;
        }
        let target = ((self.total as f64) * pct.clamp(0.0, 1.0)).ceil().max(1.0) as u64;
        let mut seen = 0u64;
        for (idx, &c) in self.buckets.iter().enumerate() {
            seen += c;
            if seen >= target {
                if idx == 0 {
                    return 0;
                }
                let hi = if idx >= 64 {
                    u64::MAX
                } else {
                    (1u64 << idx) - 1
                };
                return hi.min(self.max);
            }
        }
        self.max
    }

    /// Exposes the 65 power-of-2 bucket counters (`0`, `1`, `2..3`, ..., `2^63..u64::MAX`).
    #[inline]
    pub const fn buckets(&self) -> &[u64; 65] {
        &self.buckets
    }
}

/// Neumaier-compensated floating-point accumulator (eliminates catastrophic cancellation
/// when summing mixed-magnitude `f64` streams, `16` bytes of state).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct NeumaierSum {
    sum: f64,
    comp: f64,
}

impl NeumaierSum {
    #[inline]
    pub const fn new() -> Self {
        Self {
            sum: 0.0,
            comp: 0.0,
        }
    }

    #[inline]
    pub fn add(&mut self, value: f64) {
        let t = self.sum + value;
        if self.sum.abs() >= value.abs() {
            self.comp += (self.sum - t) + value;
        } else {
            self.comp += (value - t) + self.sum;
        }
        self.sum = t;
    }

    #[inline]
    pub fn total(&self) -> f64 {
        self.sum + self.comp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn online_stats_welford_and_merge_match_exact() {
        let mut a = OnlineStats::new();
        let mut b = OnlineStats::new();
        for x in [10.0, 20.0, 30.0, f64::NAN, f64::INFINITY] {
            a.push(x);
        }
        for x in [40.0, 50.0] {
            b.push(x);
        }
        a.merge(&b);
        assert_eq!(a.count(), 5);
        assert!((a.mean().unwrap() - 30.0).abs() < 1e-9);
        assert!((a.variance().unwrap() - 200.0).abs() < 1e-9);
        assert!((a.sample_variance().unwrap() - 250.0).abs() < 1e-9);
        assert_eq!(a.min(), Some(10.0));
        assert_eq!(a.max(), Some(50.0));
    }

    #[test]
    fn percentiles_median_ewma_and_log2_histogram_work() {
        let mut samples = vec![500, 100, 200, 300, 400, 1000, 2000, 50, 75, 150];
        let summary = LatencySummary::from_samples(&mut samples);
        assert_eq!(summary.min, 50);
        assert_eq!(summary.max, 2000);
        assert_eq!(summary.p50, 300);

        assert_eq!(median_f64(&[3.0, 1.0, 2.0, f64::NAN]), Some(2.0));
        assert_eq!(median_f64(&[4.0, 1.0, 3.0, 2.0]), Some(2.5));
        assert_eq!(round2(12.3456), 12.35);

        let mut ewma = Ewma::from_half_life(2.0);
        assert_eq!(ewma.update(100.0), Some(100.0));
        assert!(ewma.update(0.0).unwrap() < 100.0);

        let mut hist = Log2Histogram::new();
        for v in 1..=1024u64 {
            hist.record(v);
        }
        assert_eq!(hist.count(), 1024);
        assert!(hist.percentile_upper(0.50) >= 512);
        assert!(hist.percentile_upper(0.99) >= 1000);
    }
}
