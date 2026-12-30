//! Bounded-memory, OOM-resistant per-IP rate limiters (Sliding Window, GCRA, and `mod_evasive` Shield).
//!
//! All state tables enforce a strict `max_tracked_keys` cap with stale-entry eviction so random
//! spoofed-IP floods can never grow memory unboundedly.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::cidr::{normalize_ip, CidrSet};

/// Outcome of a rate-limit admission check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed,
    Limited { retry_after: Duration },
}

impl RateLimitDecision {
    #[inline]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allowed)
    }
}

// =========================================================================
// 1. TWO-WINDOW SLIDING COUNTER LIMITER (DNS / HTTP general rate limit)
// =========================================================================

#[derive(Debug, Clone, Copy)]
struct SlidingEntry {
    window_idx: u64,
    prev_count: u32,
    curr_count: u32,
}

const RL_SHARDS: usize = 16;
/// Bounded eviction sample size (prevents O(N) CPU DoS scans under 262k spoofed-IP floods).
const EVICT_SAMPLE: usize = 64;

#[repr(align(64))]
#[derive(Debug)]
struct CachePadded<T>(T);

#[inline]
fn ip_shard_idx(ip: IpAddr) -> usize {
    let v: u64 = match ip {
        IpAddr::V4(v4) => u64::from(u32::from(v4)),
        IpAddr::V6(v6) => {
            let b = v6.octets();
            let hi = u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
            let lo = u64::from_ne_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
            hi ^ lo
        }
    };
    let mixed = v.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    ((mixed >> 60) as usize) & (RL_SHARDS - 1)
}

/// Two-window weighted sliding-counter per-IP rate limiter (`prev * (1 - frac) + curr`).
/// Sharded across 16 cache-line-aligned buckets for lock-free multi-core DNS/HTTP scaling.
#[derive(Debug)]
pub struct SlidingWindowLimiter {
    limit: u32,
    window_ms: u64,
    per_shard_cap: usize,
    exempt: CidrSet,
    epoch: Instant,
    shards: [CachePadded<Mutex<HashMap<IpAddr, SlidingEntry>>>; RL_SHARDS],
}

impl SlidingWindowLimiter {
    pub fn new(limit: u32, window: Duration, max_tracked: usize, exempt: CidrSet) -> Self {
        let cap = max_tracked.clamp(64, 262_144);
        let per_shard_cap = cap.div_ceil(RL_SHARDS).max(8);
        let shards = std::array::from_fn(|_| {
            CachePadded(Mutex::new(HashMap::with_capacity(per_shard_cap.min(64))))
        });
        Self {
            limit,
            window_ms: (window.as_millis() as u64).max(1),
            per_shard_cap,
            exempt,
            epoch: Instant::now(),
            shards,
        }
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.limit > 0
    }

    /// Checks and records one event for `ip`, returning `Allowed` or `Limited`.
    pub fn check(&self, ip: IpAddr) -> RateLimitDecision {
        if !self.is_enabled() {
            return RateLimitDecision::Allowed;
        }
        let norm = normalize_ip(ip);
        if self.exempt.contains(norm) {
            return RateLimitDecision::Allowed;
        }

        let elapsed_ms = self.epoch.elapsed().as_millis() as u64;
        let cur_win = elapsed_ms / self.window_ms;
        let offset_ms = elapsed_ms % self.window_ms;

        let Ok(mut map) = self.shards[ip_shard_idx(norm)].0.lock() else {
            return RateLimitDecision::Allowed;
        };

        if !map.contains_key(&norm) && map.len() >= self.per_shard_cap {
            // Bounded O(1) eviction: first reclaim any stale key within sample, else oldest window.
            let evict = map
                .iter()
                .take(EVICT_SAMPLE)
                .find(|(_, w)| cur_win.saturating_sub(w.window_idx) > 1)
                .or_else(|| {
                    map.iter()
                        .take(EVICT_SAMPLE)
                        .min_by_key(|(_, w)| w.window_idx)
                })
                .map(|(k, _)| *k);
            if let Some(k) = evict {
                map.remove(&k);
            }
        }

        let entry = map.entry(norm).or_insert(SlidingEntry {
            window_idx: cur_win,
            prev_count: 0,
            curr_count: 0,
        });

        if entry.window_idx < cur_win {
            let delta = cur_win - entry.window_idx;
            entry.prev_count = if delta == 1 { entry.curr_count } else { 0 };
            entry.curr_count = 0;
            entry.window_idx = cur_win;
        }

        let prev_weight =
            (u64::from(entry.prev_count) * (self.window_ms - offset_ms)) / self.window_ms;
        let est = prev_weight + u64::from(entry.curr_count);
        if est >= u64::from(self.limit) {
            return RateLimitDecision::Limited {
                retry_after: Duration::from_millis(self.window_ms.saturating_sub(offset_ms).max(1)),
            };
        }

        entry.curr_count = entry.curr_count.saturating_add(1);
        RateLimitDecision::Allowed
    }
}

// =========================================================================
// 2. GCRA (GENERIC CELL RATE ALGORITHM) LIMITER (Smooth burst + HTTP/2 RST guard)
// =========================================================================

/// Detailed GCRA quota snapshot suitable for emitting IETF `RateLimit-*` / `Retry-After` headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcraInfo {
    pub allowed: bool,
    pub remaining: u32,
    pub reset_after: Duration,
    pub retry_after: Duration,
}

/// Smooth leaky-bucket / GCRA rate limiter keyed by any `K: Eq + Hash + Clone` (e.g. `IpAddr`, `u64`).
#[derive(Debug)]
pub struct GcraLimiter<K: Eq + Hash + Clone> {
    emission_interval_ns: u64,
    burst_tolerance_ns: u64,
    max_tracked: usize,
    epoch: Instant,
    /// Maps key -> Theoretical Arrival Time (TAT) in nanoseconds since `epoch`.
    state: Mutex<HashMap<K, u64>>,
}

impl<K: Eq + Hash + Clone> GcraLimiter<K> {
    /// Creates a GCRA limiter permitting `rate_per_sec` sustained events with `burst` extra burst.
    pub fn new(rate_per_sec: f64, burst: u32, max_tracked: usize) -> Self {
        let rate = rate_per_sec.max(0.001);
        let emission_ns = ((1_000_000_000.0 / rate).round() as u64).max(1);
        let burst_ns = emission_ns.saturating_mul(u64::from(burst.max(1)));
        let cap = max_tracked.clamp(64, 262_144);
        Self {
            emission_interval_ns: emission_ns,
            burst_tolerance_ns: burst_ns,
            max_tracked: cap,
            epoch: Instant::now(),
            state: Mutex::new(HashMap::with_capacity(cap.min(256))),
        }
    }

    /// Checks and consumes 1 cell for `key`.
    pub fn check(&self, key: K) -> RateLimitDecision {
        self.check_n(key, 1)
    }

    /// Checks and consumes 1 cell for `key`, returning remaining quota and reset/retry timings.
    pub fn check_detailed(&self, key: K) -> GcraInfo {
        let now_ns = self.epoch.elapsed().as_nanos() as u64;
        let max_debt = self
            .burst_tolerance_ns
            .saturating_add(self.emission_interval_ns);
        let Ok(mut map) = self.state.lock() else {
            return GcraInfo {
                allowed: true,
                remaining: 1,
                reset_after: Duration::ZERO,
                retry_after: Duration::ZERO,
            };
        };

        if !map.contains_key(&key) && map.len() >= self.max_tracked {
            let evict = map
                .iter()
                .take(EVICT_SAMPLE)
                .find(|(_, &tat)| tat <= now_ns)
                .or_else(|| map.iter().take(EVICT_SAMPLE).min_by_key(|(_, &tat)| tat))
                .map(|(k, _)| k.clone());
            if let Some(k) = evict {
                map.remove(&k);
            }
        }

        let tat = *map.get(&key).unwrap_or(&now_ns);
        let allow_at = tat.saturating_sub(self.burst_tolerance_ns);
        if now_ns < allow_at {
            return GcraInfo {
                allowed: false,
                remaining: 0,
                reset_after: Duration::from_nanos(tat.saturating_sub(now_ns)),
                retry_after: Duration::from_nanos(allow_at - now_ns),
            };
        }

        let next_tat = tat.max(now_ns).saturating_add(self.emission_interval_ns);
        map.insert(key, next_tat);
        let debt = next_tat.saturating_sub(now_ns);
        let remaining = (max_debt.saturating_sub(debt) / self.emission_interval_ns)
            .min(u64::from(u32::MAX)) as u32;
        GcraInfo {
            allowed: true,
            remaining,
            reset_after: Duration::from_nanos(debt),
            retry_after: Duration::ZERO,
        }
    }

    /// Checks and consumes `cost` cells for `key` (e.g. byte-rate bandwidth throttling or
    /// weighted API requests). A `cost` of `0` is always allowed without mutating state.
    pub fn check_n(&self, key: K, cost: u32) -> RateLimitDecision {
        if cost == 0 {
            return RateLimitDecision::Allowed;
        }
        let now_ns = self.epoch.elapsed().as_nanos() as u64;
        let Ok(mut map) = self.state.lock() else {
            return RateLimitDecision::Allowed;
        };

        if !map.contains_key(&key) && map.len() >= self.max_tracked {
            let evict = map
                .iter()
                .take(EVICT_SAMPLE)
                .find(|(_, &tat)| tat <= now_ns)
                .or_else(|| map.iter().take(EVICT_SAMPLE).min_by_key(|(_, &tat)| tat))
                .map(|(k, _)| k.clone());
            if let Some(k) = evict {
                map.remove(&k);
            }
        }

        let extra_ns = self
            .emission_interval_ns
            .saturating_mul(u64::from(cost - 1));
        let cost_ns = self.emission_interval_ns.saturating_mul(u64::from(cost));
        let tat = *map.get(&key).unwrap_or(&now_ns);
        let allow_at = tat
            .saturating_add(extra_ns)
            .saturating_sub(self.burst_tolerance_ns);
        if now_ns < allow_at {
            return RateLimitDecision::Limited {
                retry_after: Duration::from_nanos(allow_at - now_ns),
            };
        }

        let next_tat = tat.max(now_ns).saturating_add(cost_ns);
        map.insert(key, next_tat);
        RateLimitDecision::Allowed
    }
}

// =========================================================================
// 3. APACHE `mod_evasive`-COMPATIBLE DUAL-THRESHOLD HTTP DOS SHIELD
// =========================================================================

/// Configuration matching Apache `mod_evasive` directives.
#[derive(Debug, Clone)]
pub struct EvasiveConfig {
    pub page_count: u32,
    pub page_interval: Duration,
    pub site_count: u32,
    pub site_interval: Duration,
    pub blocking_period: Duration,
    pub max_tracked_ips: usize,
    pub whitelist: CidrSet,
}

impl Default for EvasiveConfig {
    fn default() -> Self {
        Self {
            page_count: 5,
            page_interval: Duration::from_secs(1),
            site_count: 100,
            site_interval: Duration::from_secs(1),
            blocking_period: Duration::from_secs(10),
            max_tracked_ips: 8_192,
            whitelist: CidrSet::new().with_loopback_guard(),
        }
    }
}

#[derive(Debug)]
struct EvasiveIpState {
    blocked_until_ms: u64,
    site_win: u64,
    site_hits: u32,
    page_win: u64,
    last_uri_hash: u64,
    page_hits: u32,
}

/// Bounded-memory HTTP DoS shield reproducing Apache `mod_evasive` dual-threshold blocking.
#[derive(Debug)]
pub struct EvasiveShield {
    cfg: EvasiveConfig,
    epoch: Instant,
    state: Mutex<HashMap<IpAddr, EvasiveIpState>>,
}

impl EvasiveShield {
    pub fn new(cfg: EvasiveConfig) -> Self {
        let cap = cfg.max_tracked_ips.clamp(64, 262_144);
        Self {
            cfg,
            epoch: Instant::now(),
            state: Mutex::new(HashMap::with_capacity(cap.min(256))),
        }
    }

    /// Evaluates one HTTP request `(ip, uri_hash)` against page & site flood thresholds.
    pub fn check(&self, ip: IpAddr, uri_hash: u64) -> RateLimitDecision {
        let norm = normalize_ip(ip);
        if self.cfg.whitelist.contains(norm) {
            return RateLimitDecision::Allowed;
        }

        let now_ms = self.epoch.elapsed().as_millis() as u64;
        let site_win_ms = (self.cfg.site_interval.as_millis() as u64).max(1);
        let page_win_ms = (self.cfg.page_interval.as_millis() as u64).max(1);
        let block_ms = (self.cfg.blocking_period.as_millis() as u64).max(1);

        let cur_site_win = now_ms / site_win_ms;
        let cur_page_win = now_ms / page_win_ms;

        let Ok(mut map) = self.state.lock() else {
            return RateLimitDecision::Allowed;
        };

        if !map.contains_key(&norm) && map.len() >= self.cfg.max_tracked_ips {
            let evict = map
                .iter()
                .take(EVICT_SAMPLE)
                .find(|(_, s)| s.blocked_until_ms <= now_ms && s.site_win != cur_site_win)
                .or_else(|| {
                    map.iter()
                        .take(EVICT_SAMPLE)
                        .min_by_key(|(_, s)| s.site_win)
                })
                .map(|(k, _)| *k);
            if let Some(k) = evict {
                map.remove(&k);
            }
        }

        let st = map.entry(norm).or_insert(EvasiveIpState {
            blocked_until_ms: 0,
            site_win: cur_site_win,
            site_hits: 0,
            page_win: cur_page_win,
            last_uri_hash: uri_hash,
            page_hits: 0,
        });

        // 1. Active block window: extend block on repeat hits (matching mod_evasive)
        if st.blocked_until_ms > now_ms {
            st.blocked_until_ms = now_ms.saturating_add(block_ms);
            return RateLimitDecision::Limited {
                retry_after: Duration::from_millis(block_ms),
            };
        }

        // 2. Site-wide request counter
        if st.site_win != cur_site_win {
            st.site_win = cur_site_win;
            st.site_hits = 0;
        }
        st.site_hits = st.site_hits.saturating_add(1);

        // 3. Same-page request counter
        if st.page_win != cur_page_win || st.last_uri_hash != uri_hash {
            st.page_win = cur_page_win;
            st.last_uri_hash = uri_hash;
            st.page_hits = 0;
        }
        st.page_hits = st.page_hits.saturating_add(1);

        if (self.cfg.page_count > 0 && st.page_hits > self.cfg.page_count)
            || (self.cfg.site_count > 0 && st.site_hits > self.cfg.site_count)
        {
            st.blocked_until_ms = now_ms.saturating_add(block_ms);
            return RateLimitDecision::Limited {
                retry_after: Duration::from_millis(block_ms),
            };
        }

        RateLimitDecision::Allowed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cidr::parse_ip;

    #[test]
    fn sliding_window_limits_and_respects_exemptions() {
        let exempt = CidrSet::from_entries(&["127.0.0.1/8"]).unwrap();
        let lim = SlidingWindowLimiter::new(3, Duration::from_secs(60), 64, exempt);
        let ext = parse_ip("203.0.113.10").unwrap();
        let local = parse_ip("127.0.0.1").unwrap();

        assert!(lim.check(ext).is_allowed());
        assert!(lim.check(ext).is_allowed());
        assert!(lim.check(ext).is_allowed());
        assert!(!lim.check(ext).is_allowed());

        for _ in 0..10 {
            assert!(lim.check(local).is_allowed());
        }
    }

    #[test]
    fn gcra_enforces_burst_and_bounds_memory() {
        let lim = GcraLimiter::new(1.0, 2, 64);
        assert!(lim.check(1u32).is_allowed());
        assert!(lim.check(1u32).is_allowed());
        assert!(lim.check(1u32).is_allowed());
        assert!(!lim.check(1u32).is_allowed());

        // Flood with 200 distinct keys — map must never exceed 64
        for k in 100..300u32 {
            let _ = lim.check(k);
        }
        assert!(lim.state.lock().unwrap().len() <= 64);
    }

    #[test]
    fn gcra_check_n_throttles_byte_chunks() {
        let lim = GcraLimiter::new(1000.0, 2000, 64);
        assert!(lim.check_n(7u32, 0).is_allowed());
        assert!(lim.check_n(7u32, 1500).is_allowed());
        assert!(!lim.check_n(7u32, 2000).is_allowed());
    }

    #[test]
    fn evasive_shield_blocks_same_page_flood_and_exempts_loopback() {
        let shield = EvasiveShield::new(EvasiveConfig {
            page_count: 3,
            page_interval: Duration::from_secs(5),
            site_count: 100,
            site_interval: Duration::from_secs(5),
            blocking_period: Duration::from_secs(10),
            max_tracked_ips: 64,
            whitelist: CidrSet::new().with_loopback_guard(),
        });
        let attacker = parse_ip("198.51.100.9").unwrap();
        assert!(shield.check(attacker, 42).is_allowed());
        assert!(shield.check(attacker, 42).is_allowed());
        assert!(shield.check(attacker, 42).is_allowed());
        assert!(!shield.check(attacker, 42).is_allowed());
        // Still blocked even on a different URI during blocking_period
        assert!(!shield.check(attacker, 99).is_allowed());

        let local = parse_ip("127.0.0.1").unwrap();
        for _ in 0..10 {
            assert!(shield.check(local, 42).is_allowed());
        }
    }
}
