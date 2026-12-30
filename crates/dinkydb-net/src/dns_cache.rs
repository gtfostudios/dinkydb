//! 16-shard lock-striped TTL DNS cache (`#![forbid(unsafe_code)]`, zero external deps).
//!
//! Avoids a single global `Mutex` bottleneck across concurrent outbound HTTP/TLS workers while
//! bounding memory per shard.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const DNS_SHARD_COUNT: usize = 16;
const DEFAULT_DNS_TTL: Duration = Duration::from_secs(60);
const DEFAULT_MAX_ENTRIES_PER_SHARD: usize = 128;

#[derive(Debug, Clone)]
struct CachedDnsEntry {
    addrs: Vec<SocketAddr>,
    expires_at: Instant,
}

/// 16-shard lock-striped DNS address cache with TTL expiry and bounded per-shard capacity.
#[derive(Debug)]
pub struct ShardedDnsCache {
    shards: [Mutex<HashMap<(String, u16), CachedDnsEntry>>; DNS_SHARD_COUNT],
    ttl: Duration,
    max_per_shard: usize,
}

impl Default for ShardedDnsCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ShardedDnsCache {
    /// Creates a cache with a 60-second TTL and up to `128` entries per shard (`2048` total).
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(DEFAULT_DNS_TTL, DEFAULT_MAX_ENTRIES_PER_SHARD)
    }

    /// Creates a cache with custom TTL and per-shard entry cap.
    #[must_use]
    pub fn with_config(ttl: Duration, max_per_shard: usize) -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
            ttl,
            max_per_shard: max_per_shard.max(1),
        }
    }

    #[inline]
    fn shard_index(host: &str, port: u16) -> usize {
        // FNV-1a 64-bit mixing — zero external deps, good distribution across 16 shards.
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in host.as_bytes() {
            h ^= u64::from(b.to_ascii_lowercase());
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h ^= u64::from(port);
        h ^= h >> 33;
        (h as usize) & (DNS_SHARD_COUNT - 1)
    }

    /// Returns cached `SocketAddr`s if present and unexpired.
    #[must_use]
    pub fn get(&self, host: &str, port: u16) -> Option<Vec<SocketAddr>> {
        let idx = Self::shard_index(host, port);
        let mut guard = self.shards[idx].lock().ok()?;
        let key = (host.to_ascii_lowercase(), port);
        if let Some(entry) = guard.get(&key) {
            if Instant::now() < entry.expires_at {
                return Some(entry.addrs.clone());
            }
            guard.remove(&key);
        }
        None
    }

    /// Inserts resolved addresses for `(host, port)` under the configured TTL.
    pub fn put(&self, host: &str, port: u16, addrs: Vec<SocketAddr>) {
        if addrs.is_empty() {
            return;
        }
        let idx = Self::shard_index(host, port);
        if let Ok(mut guard) = self.shards[idx].lock() {
            let now = Instant::now();
            if guard.len() >= self.max_per_shard {
                guard.retain(|_, v| now < v.expires_at);
                if guard.len() >= self.max_per_shard {
                    guard.clear();
                }
            }
            guard.insert(
                (host.to_ascii_lowercase(), port),
                CachedDnsEntry {
                    addrs,
                    expires_at: now + self.ttl,
                },
            );
        }
    }

    /// Clears all shards.
    pub fn clear(&self) {
        for shard in &self.shards {
            if let Ok(mut guard) = shard.lock() {
                guard.clear();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn caches_case_insensitively_and_expires() {
        let cache = ShardedDnsCache::with_config(Duration::from_secs(30), 8);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        cache.put("Example.COM", 443, vec![addr]);
        assert_eq!(cache.get("example.com", 443), Some(vec![addr]));

        let instant_expire = ShardedDnsCache::with_config(Duration::ZERO, 8);
        instant_expire.put("expired.test", 80, vec![addr]);
        assert_eq!(instant_expire.get("expired.test", 80), None);
    }
}
