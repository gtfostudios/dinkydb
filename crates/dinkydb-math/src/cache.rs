//! Scan-resistant bounded W-TinyLFU cache built directly on [`crate::sketch::CountMinSketch`].
//!
//! One-hit scans never evict hot entries because a candidate key is admitted over the oldest
//! victim only when its estimated frequency exceeds the victim's frequency.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};

use crate::sketch::CountMinSketch;

/// Bounded, scan-resistant W-TinyLFU cache (`#![forbid(unsafe_code)]`, zero external deps).
#[derive(Debug, Clone)]
pub struct WTinyLfuCache<K: Eq + Hash, V> {
    capacity: usize,
    map: HashMap<K, (V, u64)>,
    sketch: CountMinSketch,
    tick: u64,
    hits: u64,
    misses: u64,
}

impl<K: Eq + Hash, V> WTinyLfuCache<K, V> {
    /// Creates a W-TinyLFU cache bounded to `capacity.max(1)` entries.
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        let width = (cap * 2).next_power_of_two().clamp(64, 4096);
        let sketch = CountMinSketch::new(width, 4).expect("clamped sketch dims are always valid");
        Self {
            capacity: cap,
            map: HashMap::with_capacity(cap),
            sketch,
            tick: 0,
            hits: 0,
            misses: 0,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    #[inline]
    pub fn hits(&self) -> u64 {
        self.hits
    }

    #[inline]
    pub fn misses(&self) -> u64 {
        self.misses
    }

    #[inline]
    fn key_hash(key: &K) -> u64 {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        key.hash(&mut h);
        h.finish()
    }

    /// Looks up `key`, recording access frequency and updating recency tick.
    pub fn get(&mut self, key: &K) -> Option<&V> {
        self.tick = self.tick.wrapping_add(1);
        let kh = Self::key_hash(key);
        self.sketch.add_u64(kh, 1);
        if let Some((val, last_used)) = self.map.get_mut(key) {
            *last_used = self.tick;
            self.hits += 1;
            Some(val)
        } else {
            self.misses += 1;
            None
        }
    }

    /// Inserts `(key, value)` if space is available or if `key`'s sketch frequency beats the
    /// oldest victim in the cache. Returns `true` if admitted/updated.
    pub fn insert(&mut self, key: K, value: V) -> bool {
        self.tick = self.tick.wrapping_add(1);
        let kh = Self::key_hash(&key);
        self.sketch.add_u64(kh, 1);

        if let Some((slot, last_used)) = self.map.get_mut(&key) {
            *slot = value;
            *last_used = self.tick;
            return true;
        }

        if self.map.len() < self.capacity {
            self.map.insert(key, (value, self.tick));
            return true;
        }

        let cand_freq = self.sketch.estimate_u64(kh);
        let victim = self
            .map
            .iter()
            .min_by_key(|(_, (_, last_used))| *last_used)
            .map(|(vk, (_, t))| (Self::key_hash(vk), *t));

        if let Some((vhash, oldest_tick)) = victim {
            if cand_freq < self.sketch.estimate_u64(vhash) {
                return false;
            }
            let mut removed = false;
            self.map.retain(|k, (_, t)| {
                if !removed && *t == oldest_tick && Self::key_hash(k) == vhash {
                    removed = true;
                    false
                } else {
                    true
                }
            });
        }

        self.map.insert(key, (value, self.tick));
        true
    }

    pub fn clear(&mut self) {
        self.map.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wtinylfu_resists_one_hit_scan_pollution() {
        let mut cache = WTinyLfuCache::new(4);
        for k in ["hot_a", "hot_b", "hot_c", "hot_d"] {
            cache.insert(k.to_string(), k.len());
            for _ in 0..8 {
                assert!(cache.get(&k.to_string()).is_some());
            }
        }
        for i in 0..20 {
            let cold = format!("cold_{i}");
            let _ = cache.insert(cold, i);
        }
        for k in ["hot_a", "hot_b", "hot_c", "hot_d"] {
            assert!(cache.get(&k.to_string()).is_some(), "hot key {k} evicted");
        }
    }
}
