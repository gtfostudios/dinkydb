//! Modern persistent B+Tree storage engine (`#![forbid(unsafe_code)]`):
//! - **Swizzled in-memory node cache (`Arc<RwLock<CachedNode>>`)**: decodes pages once on hot
//!   point-lookup miss and encodes dirty nodes once on `flush_dirty()`, bounded by both per-tree
//!   and server-wide [`dinkydb_io::FrameBudget`] swizzled node limits.
//! - **Scan bypass**: sequential range and full-table scans read dirty swizzled leaves directly
//!   from RAM while decoding clean uncached leaves transiently on the stack via
//!   `BufferPool::fetch_page_unpinned` (zero scan cache pollution).
//! - **4-byte inline key heads** (`u32` big-endian) + **16-entry sampled hints** per node.
//! - **Separator suffix truncation** + **90/10 rightmost-append split** (doubles leaf density on
//!   sequential time-series / auto-increment inserts, cutting flash writes in half).
//! - **Out-of-line `BlobExtent` separation** (`> 1024 B` values stored in `PageKind::BlobExtent` chains).
//! - **Direct-pointer Adaptive Hash Index (AHI)** jumping straight to hot `Arc<RwLock<CachedNode>>` leaves.
//! - **Lazy dynamic `MementoFilter` range filter** (via `gtfo-math`) pruning empty `u64`-key range scans.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock, Weak};

use dinkydb_io::{BufferPool, IoError, PageKind, SwizzledNodeCache, PAGE_HEADER_LEN};
use dinkydb_math::MementoFilter;
use dinkydb_sec::blake3_bytes;

use crate::CoreError;

/// Owned key-value pair returned by B+Tree and MVCC range scans.
pub type KvPair = (Vec<u8>, Vec<u8>);

/// Values larger than this threshold spill out-of-line into `PageKind::BlobExtent` chains.
pub const INLINE_VALUE_THRESHOLD: usize = 1024;
pub(crate) const HINT_COUNT: usize = 16;
const AHI_MAX_ENTRIES: usize = 2048;
/// Per-tree swizzled node cache floor (kept small; cold/idle trees pre-allocate 0 slots).
const MIN_CACHED_NODES: usize = 16;
/// Upper bound on swizzled nodes for a single hot tree.
const MAX_CACHED_NODES: usize = 1024;
/// Evict ~20% of the swizzled node budget per batch to amortize eviction scans.
const EVICT_BATCH_DIVISOR: usize = 5;
const MIN_EVICT_BATCH: usize = 4;

/// Derives the per-tree swizzled B+Tree node ceiling from the backing `BufferPool` budget.
/// Global swizzled node memory across all open tables and databases is simultaneously capped by
/// `pool.max_swizzled_nodes()` (`(total_capacity_pages / 4).max(32)`).
#[inline]
fn derive_max_cached_nodes(pool: &BufferPool) -> usize {
    (pool.stats().capacity_pages / 8)
        .clamp(MIN_CACHED_NODES, MAX_CACHED_NODES)
        .min(pool.max_swizzled_nodes())
}

/// Key-value pair recovered directly from an intact `RowBTreeLeaf` page.
pub type SalvagedKv = (Vec<u8>, Vec<u8>);

/// Salvages all inline `(key, value)` pairs directly from a verified `RowBTreeLeaf` page payload.
///
/// Used by offline recovery (`dinky recover`) when the superblock or inner B+Tree pages are damaged.
pub fn salvage_leaf_entries(raw: &[u8]) -> Result<Vec<SalvagedKv>, CoreError> {
    let leaf = LeafNode::decode(0, raw, 0)?;
    let mut out = Vec::with_capacity(leaf.entries.len());
    for entry in leaf.entries {
        if let LeafValue::Inline(val) = entry.val {
            out.push((entry.key, val));
        }
    }
    Ok(out)
}

/// Computes the 4-byte big-endian key head for fast integer-order prefix comparisons.
#[inline]
pub fn key_head(key: &[u8]) -> u32 {
    let mut buf = [0u8; 4];
    let n = key.len().min(4);
    buf[..n].copy_from_slice(&key[..n]);
    u32::from_be_bytes(buf)
}

/// Computes the shortest separator key `sep` such that `left_max < sep <= right_min`.
pub fn shortest_separator(left_max: &[u8], right_min: &[u8]) -> Vec<u8> {
    let common = left_max
        .iter()
        .zip(right_min.iter())
        .take_while(|(a, b)| a == b)
        .count();
    if common < right_min.len() {
        right_min[..=common].to_vec()
    } else {
        right_min.to_vec()
    }
}

/// Value stored inside a B+Tree leaf slot: either inline bytes or an out-of-line `BlobExtent` reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeafValue {
    Inline(Vec<u8>),
    BlobRef {
        start_page: u64,
        byte_len: u32,
        blake3: [u8; 32],
    },
}

#[derive(Debug, Clone)]
pub(crate) struct LeafEntry {
    pub(crate) head: u32,
    pub(crate) key: Vec<u8>,
    pub(crate) val: LeafValue,
}

#[derive(Debug)]
pub(crate) struct LeafNode {
    pub(crate) epoch: u64,
    pub(crate) next_leaf: u64,
    pub(crate) hints: [u32; HINT_COUNT],
    pub(crate) entries: Vec<LeafEntry>,
    /// Running encoded byte size so split checks run in `O(1)` instead of rescanning all slots!
    pub(crate) byte_size: usize,
    pub(crate) dirty: bool,
    /// Monotonic access tick for approximate-LRU clean-node unswizzling (updated lock-free on reads).
    pub(crate) last_access: AtomicU64,
}

impl Clone for LeafNode {
    fn clone(&self) -> Self {
        Self {
            epoch: self.epoch,
            next_leaf: self.next_leaf,
            hints: self.hints,
            entries: self.entries.clone(),
            byte_size: self.byte_size,
            dirty: self.dirty,
            last_access: AtomicU64::new(self.last_access.load(Ordering::Relaxed)),
        }
    }
}

impl LeafNode {
    pub(crate) const BASE_HEADER_BYTES: usize = 16;

    pub(crate) fn new(epoch: u64) -> Self {
        Self {
            epoch,
            next_leaf: 0,
            hints: [0; HINT_COUNT],
            entries: Vec::new(),
            byte_size: Self::BASE_HEADER_BYTES,
            dirty: true,
            last_access: AtomicU64::new(0),
        }
    }

    #[inline]
    pub(crate) fn entry_encoded_size(key: &[u8], val: &LeafValue) -> usize {
        // Compact u16 key len (2) + key + tag (1) + (u16 val len + val | 44B blob ref)
        2 + key.len()
            + 1
            + match val {
                LeafValue::Inline(v) => 2 + v.len(),
                LeafValue::BlobRef { .. } => 44,
            }
    }

    pub(crate) fn recompute_meta(&mut self) {
        self.hints.fill(0);
        let n = self.entries.len();
        let mut sz = Self::BASE_HEADER_BYTES;
        for e in &self.entries {
            sz += Self::entry_encoded_size(&e.key, &e.val);
        }
        self.byte_size = sz;
        if n > 0 {
            for (i, slot) in self.hints.iter_mut().enumerate() {
                let idx = (i * n) / HINT_COUNT;
                *slot = self.entries[idx.min(n - 1)].head;
            }
        }
    }

    pub(crate) fn rebuild_hints(&mut self) {
        self.hints.fill(0);
        let n = self.entries.len();
        if n == 0 {
            return;
        }
        for (i, slot) in self.hints.iter_mut().enumerate() {
            let idx = (i * n) / HINT_COUNT;
            *slot = self.entries[idx.min(n - 1)].head;
        }
    }

    /// 2-stage search: 16-entry hints narrow `[lo, hi]`, then 4B-head-first binary search.
    #[inline]
    fn search(&self, key: &[u8]) -> Result<usize, usize> {
        let n = self.entries.len();
        if n == 0 {
            return Err(0);
        }
        let target_head = key_head(key);

        let mut lo = 0usize;
        let mut hi = n;
        if n >= HINT_COUNT * 2 {
            // Branchless 16-lane SIMD hint comparison (`gtfo-hw`: AVX2 / SSE2 / ARMv8 NEON).
            let (lt, le) = dinkydb_hw::search_u32_16(&self.hints, target_head);
            let h_lo = lt.saturating_sub(1);
            let h_hi = le.max(h_lo + 1);
            lo = (h_lo * n) / HINT_COUNT;
            hi = if h_hi >= HINT_COUNT {
                n
            } else {
                ((h_hi * n) / HINT_COUNT + 1).min(n)
            };
        }

        let mut l = lo;
        let mut r = hi;
        while l < r {
            let mid = l + (r - l) / 2;
            let e = &self.entries[mid];
            let ord = match e.head.cmp(&target_head) {
                std::cmp::Ordering::Equal => e.key.as_slice().cmp(key),
                other => other,
            };
            match ord {
                std::cmp::Ordering::Less => l = mid + 1,
                std::cmp::Ordering::Greater => r = mid,
                std::cmp::Ordering::Equal => return Ok(mid),
            }
        }
        Err(l)
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.byte_size);
        out.extend_from_slice(&self.next_leaf.to_le_bytes());
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        for e in &self.entries {
            out.extend_from_slice(&(e.key.len() as u16).to_le_bytes());
            out.extend_from_slice(&e.key);
            match &e.val {
                LeafValue::Inline(v) => {
                    out.push(0);
                    out.extend_from_slice(&(v.len() as u16).to_le_bytes());
                    out.extend_from_slice(v);
                }
                LeafValue::BlobRef {
                    start_page,
                    byte_len,
                    blake3,
                } => {
                    out.push(1);
                    out.extend_from_slice(&start_page.to_le_bytes());
                    out.extend_from_slice(&byte_len.to_le_bytes());
                    out.extend_from_slice(blake3);
                }
            }
        }
        out
    }

    fn decode(epoch: u64, raw: &[u8], access_tick: u64) -> Result<Self, CoreError> {
        if raw.len() < Self::BASE_HEADER_BYTES {
            return Err(CoreError::InvalidSuperblock("corrupt leaf node"));
        }
        let next_leaf = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let count = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
        let mut pos = Self::BASE_HEADER_BYTES;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            if pos + 2 > raw.len() {
                return Err(CoreError::InvalidSuperblock("truncated leaf key len"));
            }
            let klen = u16::from_le_bytes(raw[pos..pos + 2].try_into().unwrap()) as usize;
            pos += 2;
            if pos + klen + 1 > raw.len() {
                return Err(CoreError::InvalidSuperblock("truncated leaf key"));
            }
            let key = raw[pos..pos + klen].to_vec();
            pos += klen;
            let tag = raw[pos];
            pos += 1;
            let val = match tag {
                0 => {
                    if pos + 2 > raw.len() {
                        return Err(CoreError::InvalidSuperblock("truncated inline val len"));
                    }
                    let vlen = u16::from_le_bytes(raw[pos..pos + 2].try_into().unwrap()) as usize;
                    pos += 2;
                    if pos + vlen > raw.len() {
                        return Err(CoreError::InvalidSuperblock("truncated inline val"));
                    }
                    let v = raw[pos..pos + vlen].to_vec();
                    pos += vlen;
                    LeafValue::Inline(v)
                }
                1 => {
                    if pos + 44 > raw.len() {
                        return Err(CoreError::InvalidSuperblock("truncated blob ref"));
                    }
                    let start_page = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
                    let byte_len = u32::from_le_bytes(raw[pos + 8..pos + 12].try_into().unwrap());
                    let mut blake3 = [0u8; 32];
                    blake3.copy_from_slice(&raw[pos + 12..pos + 44]);
                    pos += 44;
                    LeafValue::BlobRef {
                        start_page,
                        byte_len,
                        blake3,
                    }
                }
                _ => return Err(CoreError::InvalidSuperblock("unknown leaf value tag")),
            };
            let head = key_head(&key);
            entries.push(LeafEntry { head, key, val });
        }
        let mut node = Self {
            epoch,
            next_leaf,
            hints: [0; HINT_COUNT],
            entries,
            byte_size: Self::BASE_HEADER_BYTES,
            dirty: false,
            last_access: AtomicU64::new(access_tick),
        };
        node.recompute_meta();
        Ok(node)
    }

    /// Walks raw leaf entry slices in place without allocating per-entry `Vec<u8>`s and clones
    /// only the last key satisfying `accept` (`O(1)` heap allocation for `O(log N)` max-key probes).
    fn decode_last_matching_key<F>(raw: &[u8], accept: &mut F) -> Result<Option<Vec<u8>>, CoreError>
    where
        F: FnMut(&[u8]) -> bool,
    {
        if raw.len() < Self::BASE_HEADER_BYTES {
            return Err(CoreError::InvalidSuperblock("corrupt leaf node"));
        }
        let count = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
        let mut pos = Self::BASE_HEADER_BYTES;
        let mut last_match: Option<&[u8]> = None;
        for _ in 0..count {
            if pos + 2 > raw.len() {
                return Err(CoreError::InvalidSuperblock("truncated leaf key len"));
            }
            let klen = u16::from_le_bytes(raw[pos..pos + 2].try_into().unwrap()) as usize;
            pos += 2;
            if pos + klen + 1 > raw.len() {
                return Err(CoreError::InvalidSuperblock("truncated leaf key"));
            }
            let key_slice = &raw[pos..pos + klen];
            pos += klen;
            let tag = raw[pos];
            pos += 1;
            match tag {
                0 => {
                    if pos + 2 > raw.len() {
                        return Err(CoreError::InvalidSuperblock("truncated inline val len"));
                    }
                    let vlen = u16::from_le_bytes(raw[pos..pos + 2].try_into().unwrap()) as usize;
                    pos += 2;
                    if pos + vlen > raw.len() {
                        return Err(CoreError::InvalidSuperblock("truncated inline val"));
                    }
                    pos += vlen;
                }
                1 => {
                    if pos + 44 > raw.len() {
                        return Err(CoreError::InvalidSuperblock("truncated blob ref"));
                    }
                    pos += 44;
                }
                _ => return Err(CoreError::InvalidSuperblock("unknown leaf value tag")),
            }
            if accept(key_slice) {
                last_match = Some(key_slice);
            }
        }
        Ok(last_match.map(|s| s.to_vec()))
    }
}

#[derive(Debug)]
pub(crate) struct InnerNode {
    pub(crate) epoch: u64,
    pub(crate) heads: Vec<u32>,
    pub(crate) keys: Vec<Vec<u8>>,
    pub(crate) children: Vec<u64>,
    pub(crate) dirty: bool,
    pub(crate) last_access: AtomicU64,
}

impl Clone for InnerNode {
    fn clone(&self) -> Self {
        Self {
            epoch: self.epoch,
            heads: self.heads.clone(),
            keys: self.keys.clone(),
            children: self.children.clone(),
            dirty: self.dirty,
            last_access: AtomicU64::new(self.last_access.load(Ordering::Relaxed)),
        }
    }
}

impl InnerNode {
    pub(crate) fn new(
        epoch: u64,
        heads: Vec<u32>,
        keys: Vec<Vec<u8>>,
        children: Vec<u64>,
        dirty: bool,
        tick: u64,
    ) -> Self {
        Self {
            epoch,
            heads,
            keys,
            children,
            dirty,
            last_access: AtomicU64::new(tick),
        }
    }

    #[inline]
    fn route(&self, key: &[u8]) -> u64 {
        let target_head = key_head(key);
        let mut l = 0usize;
        let mut r = self.keys.len();
        while l < r {
            let mid = l + (r - l) / 2;
            let ord = match self.heads[mid].cmp(&target_head) {
                std::cmp::Ordering::Equal => self.keys[mid].as_slice().cmp(key),
                other => other,
            };
            match ord {
                std::cmp::Ordering::Less | std::cmp::Ordering::Equal => l = mid + 1,
                std::cmp::Ordering::Greater => r = mid,
            }
        }
        self.children[l]
    }

    pub(crate) fn encoded_size(&self) -> usize {
        let mut sz = 8 + self.children.len() * 8;
        for k in &self.keys {
            sz += 2 + k.len();
        }
        sz
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_size());
        out.extend_from_slice(&(self.keys.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        for &c in &self.children {
            out.extend_from_slice(&c.to_le_bytes());
        }
        for k in &self.keys {
            out.extend_from_slice(&(k.len() as u16).to_le_bytes());
            out.extend_from_slice(k);
        }
        out
    }

    fn decode(epoch: u64, raw: &[u8], access_tick: u64) -> Result<Self, CoreError> {
        if raw.len() < 8 {
            return Err(CoreError::InvalidSuperblock("corrupt inner node"));
        }
        let kcount = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize;
        let mut pos = 8usize;
        if pos + (kcount + 1) * 8 > raw.len() {
            return Err(CoreError::InvalidSuperblock("truncated inner children"));
        }
        let mut children = Vec::with_capacity(kcount + 1);
        for _ in 0..=kcount {
            children.push(u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap()));
            pos += 8;
        }
        let mut keys = Vec::with_capacity(kcount);
        let mut heads = Vec::with_capacity(kcount);
        for _ in 0..kcount {
            if pos + 2 > raw.len() {
                return Err(CoreError::InvalidSuperblock("truncated inner key len"));
            }
            let len = u16::from_le_bytes(raw[pos..pos + 2].try_into().unwrap()) as usize;
            pos += 2;
            if pos + len > raw.len() {
                return Err(CoreError::InvalidSuperblock("truncated inner key"));
            }
            let k = raw[pos..pos + len].to_vec();
            pos += len;
            heads.push(key_head(&k));
            keys.push(k);
        }
        Ok(Self {
            epoch,
            heads,
            keys,
            children,
            dirty: false,
            last_access: AtomicU64::new(access_tick),
        })
    }
}

pub(crate) enum CachedNode {
    Leaf(LeafNode),
    Inner(InnerNode),
}

pub(crate) type NodeArc = Arc<RwLock<CachedNode>>;
/// Weak AHI pointer so cached key shortcuts never pin evicted clean leaves in RAM.
type AhiEntry = (Weak<RwLock<CachedNode>>, u64);

/// Shared swizzled node map registered with `BufferPool` / `FrameBudget` so global memory pressure
/// can unswizzle clean nodes from idle or cold B+Trees across all open databases.
pub(crate) struct BTreeSwizzleCache {
    pool: Arc<BufferPool>,
    pub(crate) root_page: AtomicU64,
    pub(crate) nodes: RwLock<HashMap<u64, NodeArc>>,
    pub(crate) ahi: RwLock<HashMap<Vec<u8>, AhiEntry>>,
}

impl BTreeSwizzleCache {
    fn new(pool: Arc<BufferPool>, root_page: u64) -> Arc<Self> {
        let arc = Arc::new(Self {
            pool: Arc::clone(&pool),
            root_page: AtomicU64::new(root_page),
            nodes: RwLock::new(HashMap::new()),
            ahi: RwLock::new(HashMap::new()),
        });
        let trait_weak: Weak<dyn SwizzledNodeCache> = Arc::downgrade(&arc) as _;
        pool.register_swizzled_cache(trait_weak);
        arc
    }

    /// Evicts up to `to_evict` clean non-root nodes (`LeafNode` and `InnerNode`) from `map`,
    /// returning removed `NodeArc`s so deallocation runs outside `self.nodes` write lock.
    fn evict_from_map_locked(
        &self,
        map: &mut HashMap<u64, NodeArc>,
        protected_pid: u64,
        to_evict: usize,
        shrink_cap: usize,
    ) -> Vec<NodeArc> {
        if to_evict == 0 || map.len() <= 1 {
            return Vec::new();
        }
        let root_pid = self.root_page.load(Ordering::Acquire);

        let mut candidates: Vec<(u64, u64)> = Vec::with_capacity(map.len());
        for (&pid, arc) in map.iter() {
            if pid == root_pid || pid == protected_pid {
                continue;
            }
            if Arc::strong_count(arc) > 1 {
                continue;
            }
            let Ok(guard) = arc.try_read() else {
                continue;
            };
            match &*guard {
                CachedNode::Leaf(leaf) if !leaf.dirty => {
                    candidates.push((leaf.last_access.load(Ordering::Relaxed), pid));
                }
                CachedNode::Inner(inner) if !inner.dirty => {
                    candidates.push((inner.last_access.load(Ordering::Relaxed), pid));
                }
                _ => {}
            }
        }
        if candidates.is_empty() {
            return Vec::new();
        }

        let victims: &[(u64, u64)] = if candidates.len() > to_evict {
            candidates.select_nth_unstable_by_key(to_evict, |&(tick, _)| tick);
            &candidates[..to_evict]
        } else {
            &candidates
        };

        let mut evicted = Vec::with_capacity(victims.len());
        for &(_, pid) in victims {
            let can_evict = if let Some(arc) = map.get(&pid) {
                if Arc::strong_count(arc) == 1 {
                    if let Ok(mut guard) = arc.try_write() {
                        match &mut *guard {
                            CachedNode::Leaf(leaf) if !leaf.dirty => {
                                leaf.epoch = u64::MAX;
                                true
                            }
                            CachedNode::Inner(inner) if !inner.dirty => {
                                inner.epoch = u64::MAX;
                                true
                            }
                            _ => false,
                        }
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else {
                false
            };
            if can_evict {
                if let Some(arc) = map.remove(&pid) {
                    evicted.push(arc);
                }
            }
        }

        if !evicted.is_empty() {
            self.pool.sub_swizzled_nodes(evicted.len());
        }
        if map.capacity() > shrink_cap.saturating_mul(4).max(16) {
            map.shrink_to(shrink_cap.max(4));
        }
        evicted
    }

    fn finish_eviction(&self, evicted: Vec<NodeArc>) {
        if evicted.is_empty() {
            return;
        }
        drop(evicted);
        if let Ok(mut ahi) = self.ahi.try_write() {
            if !ahi.is_empty() {
                ahi.retain(|_, (weak, _)| weak.strong_count() > 0);
                if ahi.is_empty() && ahi.capacity() > 64 {
                    *ahi = HashMap::new();
                }
            }
        }
    }
}

impl SwizzledNodeCache for BTreeSwizzleCache {
    fn evict_clean_nodes(&self, max_to_evict: usize) -> usize {
        if max_to_evict == 0 {
            return 0;
        }
        let Ok(mut map) = self.nodes.try_write() else {
            return 0;
        };
        let evicted = self.evict_from_map_locked(&mut map, 0, max_to_evict, 4);
        let count = evicted.len();
        drop(map);
        self.finish_eviction(evicted);
        count
    }
}

impl Drop for BTreeSwizzleCache {
    fn drop(&mut self) {
        if let Ok(mut map) = self.nodes.write() {
            let remaining = map.len();
            map.clear();
            if remaining > 0 {
                self.pool.sub_swizzled_nodes(remaining);
            }
        }
    }
}

/// Persistent page-backed B+Tree with swizzled parsed node cache, 4B heads, 16-entry hints,
/// suffix truncation, 90/10 rightmost-append splitting, `BlobExtent` out-of-line blobs,
/// direct-pointer AHI, and lazy dynamic `MementoFilter` range pruning.
pub struct BTree {
    pub(crate) pool: Arc<BufferPool>,
    epoch: AtomicU64,
    /// Soft per-tree ceiling on swizzled `CachedNode` entries before clean non-root nodes unswizzle.
    max_cached_nodes: usize,
    /// Monotonic access tick for approximate-LRU clean-node eviction.
    access_tick: AtomicU64,
    pub(crate) cache: Arc<BTreeSwizzleCache>,
    /// Lazy dynamic range filter for 8-byte big-endian `u64` keys (`None` until first 8B key insert).
    pub(crate) memento: RwLock<Option<MementoFilter>>,
    pub(crate) u64_keyed: AtomicBool,
}

/// Hard cap on tracked keys inside `MementoFilter` so large `u64`-keyed tables cannot grow an
/// unbounded filter outside `FrameBudget`.
const MEMENTO_MAX_KEYS: usize = 200_000;

enum InsertOutcome {
    Done {
        inserted_new: bool,
    },
    Split {
        sep_key: Vec<u8>,
        right_page: u64,
        inserted_new: bool,
    },
}

type LeafScanPage = (u64, Vec<(Vec<u8>, LeafValue)>, bool);

impl BTree {
    /// Creates a brand-new empty B+Tree allocating its initial root leaf page.
    pub fn create(pool: Arc<BufferPool>) -> Result<Self, CoreError> {
        let max_cached_nodes = derive_max_cached_nodes(&pool);
        let root_id = pool.alloc_page_id();
        let mut leaf = LeafNode::new(1);
        pool.put_page(root_id, 1, PageKind::RowBTreeLeaf, leaf.encode())?;
        leaf.dirty = false;
        leaf.last_access.store(1, Ordering::Relaxed);

        let cache = BTreeSwizzleCache::new(Arc::clone(&pool), root_id);
        cache
            .nodes
            .write()
            .unwrap()
            .insert(root_id, Arc::new(RwLock::new(CachedNode::Leaf(leaf))));
        pool.add_swizzled_nodes(1);

        Ok(Self {
            pool,
            epoch: AtomicU64::new(1),
            max_cached_nodes,
            access_tick: AtomicU64::new(1),
            cache,
            memento: RwLock::new(None),
            u64_keyed: AtomicBool::new(true),
        })
    }

    /// Opens an existing B+Tree rooted at `root_page` with zero eager heap allocations.
    pub fn open(pool: Arc<BufferPool>, root_page: u64, epoch: u64) -> Self {
        let max_cached_nodes = derive_max_cached_nodes(&pool);
        let cache = BTreeSwizzleCache::new(Arc::clone(&pool), root_page);
        Self {
            pool,
            epoch: AtomicU64::new(epoch),
            max_cached_nodes,
            access_tick: AtomicU64::new(1),
            cache,
            memento: RwLock::new(None),
            u64_keyed: AtomicBool::new(false),
        }
    }

    #[inline]
    pub fn root_page(&self) -> u64 {
        self.cache.root_page.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn set_root_page(&self, new_root: u64) {
        self.cache.root_page.store(new_root, Ordering::Release);
    }

    /// Returns the current number of swizzled nodes resident in RAM for this B+Tree.
    #[inline]
    pub fn cached_node_count(&self) -> usize {
        self.cache.nodes.read().unwrap().len()
    }

    /// Returns the per-tree swizzled node ceiling derived from `BufferPool` capacity.
    #[inline]
    pub fn max_cached_nodes(&self) -> usize {
        self.max_cached_nodes
    }

    #[inline]
    pub(crate) fn max_payload_bytes(&self) -> usize {
        self.pool.page_size().saturating_sub(PAGE_HEADER_LEN)
    }

    #[inline]
    pub(crate) fn next_epoch(&self) -> u64 {
        self.epoch.fetch_add(1, Ordering::AcqRel) + 1
    }

    #[inline]
    pub(crate) fn next_access_tick(&self) -> u64 {
        self.access_tick.fetch_add(1, Ordering::Relaxed) + 1
    }

    #[inline]
    fn touch_leaf(&self, leaf: &LeafNode) {
        // Avoid global atomic `fetch_add` cache-line bouncing on repeated hot-leaf reads.
        let cur = self.access_tick.load(Ordering::Relaxed);
        if leaf.last_access.load(Ordering::Relaxed) != cur {
            let next = self.access_tick.fetch_add(1, Ordering::Relaxed) + 1;
            leaf.last_access.store(next, Ordering::Relaxed);
        }
    }

    #[inline]
    fn touch_inner(&self, inner: &InnerNode) {
        let cur = self.access_tick.load(Ordering::Relaxed);
        if inner.last_access.load(Ordering::Relaxed) != cur {
            let next = self.access_tick.fetch_add(1, Ordering::Relaxed) + 1;
            inner.last_access.store(next, Ordering::Relaxed);
        }
    }

    /// Inserts batch of swizzled nodes into `self.cache.nodes` with exact global budget accounting.
    pub(crate) fn insert_swizzled_batch(&self, entries: Vec<(u64, NodeArc)>) {
        if entries.is_empty() {
            return;
        }
        let mut added = 0usize;
        {
            let mut map = self.cache.nodes.write().unwrap();
            for (pid, arc) in entries {
                if map.insert(pid, arc).is_none() {
                    added += 1;
                }
            }
            if added > 0 {
                self.pool.add_swizzled_nodes(added);
            }
        }
    }

    /// Replaces `self.cache.nodes` with `entries` (used by bottom-up bulk load) with exact accounting.
    pub(crate) fn replace_swizzled_nodes(&self, entries: Vec<(u64, NodeArc)>) {
        let mut map = self.cache.nodes.write().unwrap();
        let old_len = map.len();
        map.clear();
        if old_len > 0 {
            self.pool.sub_swizzled_nodes(old_len);
        }
        let mut added = 0usize;
        for (pid, arc) in entries {
            if map.insert(pid, arc).is_none() {
                added += 1;
            }
        }
        if added > 0 {
            self.pool.add_swizzled_nodes(added);
        }
        if map.capacity() > self.max_cached_nodes.saturating_mul(2).max(16) {
            map.shrink_to(self.max_cached_nodes.max(4));
        }
    }

    fn evict_local_if_needed(
        &self,
        map: &mut HashMap<u64, NodeArc>,
        protected_pid: u64,
    ) -> Vec<NodeArc> {
        let over_local = map.len() > self.max_cached_nodes;
        let over_global = self.pool.swizzled_nodes() > self.pool.max_swizzled_nodes();
        if !over_local && !over_global {
            return Vec::new();
        }
        let batch = (self.max_cached_nodes / EVICT_BATCH_DIVISOR).max(MIN_EVICT_BATCH);
        let to_evict = if over_local {
            let target_len = self.max_cached_nodes.saturating_sub(batch);
            map.len().saturating_sub(target_len)
        } else {
            self.pool
                .swizzled_nodes()
                .saturating_sub(self.pool.max_swizzled_nodes())
                .max(batch)
        };
        self.cache
            .evict_from_map_locked(map, protected_pid, to_evict, self.max_cached_nodes)
    }

    /// Loads a swizzled `Arc<RwLock<CachedNode>>` from RAM or decodes once from `BufferPool`.
    pub(crate) fn get_or_load_node(&self, pid: u64) -> Result<Arc<RwLock<CachedNode>>, CoreError> {
        if let Some(n) = self.cache.nodes.read().unwrap().get(&pid) {
            return Ok(Arc::clone(n));
        }
        let pd = self.pool.fetch_page(pid)?;
        let tick = self.next_access_tick();
        let decoded = match pd.kind {
            PageKind::RowBTreeLeaf => {
                CachedNode::Leaf(LeafNode::decode(pd.epoch, &pd.payload, tick)?)
            }
            PageKind::RowBTreeInner => {
                CachedNode::Inner(InnerNode::decode(pd.epoch, &pd.payload, tick)?)
            }
            _ => {
                return Err(CoreError::InvalidSuperblock(
                    "unexpected page kind in btree",
                ))
            }
        };
        let arc = Arc::new(RwLock::new(decoded));
        let (result_arc, evicted) = {
            let mut map = self.cache.nodes.write().unwrap();
            let entry_arc = match map.get(&pid) {
                Some(existing) => Arc::clone(existing),
                None => {
                    map.insert(pid, Arc::clone(&arc));
                    self.pool.add_swizzled_nodes(1);
                    arc
                }
            };
            let evicted = self.evict_local_if_needed(&mut map, pid);
            (entry_arc, evicted)
        };
        self.cache.finish_eviction(evicted);
        if self.pool.swizzled_nodes() > self.pool.max_swizzled_nodes() {
            self.pool.enforce_swizzled_budget();
        }
        Ok(result_arc)
    }

    /// Encodes all dirty cached B+Tree nodes into `BufferPool` pages (called once at checkpoint!).
    pub fn flush_dirty(&self) -> Result<usize, CoreError> {
        let snapshot: Vec<(u64, Arc<RwLock<CachedNode>>)> = self
            .cache
            .nodes
            .read()
            .unwrap()
            .iter()
            .map(|(&pid, arc)| (pid, Arc::clone(arc)))
            .collect();
        let mut flushed = 0usize;
        for (pid, arc) in snapshot {
            let mut guard = arc.write().unwrap();
            match &mut *guard {
                CachedNode::Leaf(leaf) if leaf.dirty => {
                    self.pool
                        .put_page(pid, leaf.epoch, PageKind::RowBTreeLeaf, leaf.encode())?;
                    leaf.dirty = false;
                    flushed += 1;
                }
                CachedNode::Inner(inner) if inner.dirty => {
                    self.pool.put_page(
                        pid,
                        inner.epoch,
                        PageKind::RowBTreeInner,
                        inner.encode(),
                    )?;
                    inner.dirty = false;
                    flushed += 1;
                }
                _ => {}
            }
        }
        // Snapshot Arcs are dropped now; trim excess clean nodes within local & global budgets.
        let evicted = {
            let mut map = self.cache.nodes.write().unwrap();
            self.evict_local_if_needed(&mut map, 0)
        };
        self.cache.finish_eviction(evicted);
        if self.pool.swizzled_nodes() > self.pool.max_swizzled_nodes() {
            self.pool.enforce_swizzled_budget();
        }
        Ok(flushed)
    }

    /// Returns the maximum key present in this B+Tree in `O(log N)` time (reading at most
    /// `tree_height` pages along the rightmost spine without swizzling cold leaves into RAM).
    pub fn rightmost_key(&self) -> Result<Option<Vec<u8>>, CoreError> {
        self.rightmost_key_where(|_| true)
    }

    /// Returns the maximum key in this B+Tree satisfying `accept`, safely backing up from
    /// empty or tombstoned rightmost leaves.
    pub(crate) fn rightmost_key_where<F>(&self, mut accept: F) -> Result<Option<Vec<u8>>, CoreError>
    where
        F: FnMut(&[u8]) -> bool,
    {
        let root_pid = self.root_page();
        if root_pid == 0 {
            return Ok(None);
        }
        self.rightmost_in_subtree(root_pid, &mut accept)
    }

    fn rightmost_in_subtree<F>(
        &self,
        pid: u64,
        accept: &mut F,
    ) -> Result<Option<Vec<u8>>, CoreError>
    where
        F: FnMut(&[u8]) -> bool,
    {
        // 1. Check swizzled nodes first so dirty uncheckpointed mutations are always observed.
        let swizzled = self.cache.nodes.read().unwrap().get(&pid).cloned();
        if let Some(arc) = swizzled {
            let children_rev: Option<Vec<u64>> = {
                let guard = arc.read().unwrap();
                match &*guard {
                    CachedNode::Leaf(leaf) => {
                        return Ok(leaf
                            .entries
                            .iter()
                            .rev()
                            .find(|e| accept(&e.key))
                            .map(|e| e.key.clone()));
                    }
                    CachedNode::Inner(inner) => {
                        Some(inner.children.iter().rev().copied().collect())
                    }
                }
            };
            if let Some(children) = children_rev {
                for child_pid in children {
                    if let Some(found) = self.rightmost_in_subtree(child_pid, accept)? {
                        return Ok(Some(found));
                    }
                }
            }
            return Ok(None);
        }

        // 2. Zero-install ephemeral decode: scans raw slices in place without allocating every
        //    leaf entry or retaining cold table leaves in the BufferPool.
        let pd = self.pool.read_page_ephemeral(pid)?;
        match pd.kind {
            PageKind::RowBTreeLeaf => LeafNode::decode_last_matching_key(&pd.payload, accept),
            PageKind::RowBTreeInner => {
                if pd.payload.len() < 8 {
                    return Err(CoreError::InvalidSuperblock("corrupt inner node"));
                }
                let kcount = u32::from_le_bytes(pd.payload[0..4].try_into().unwrap()) as usize;
                let children_end = 8usize + (kcount + 1) * 8;
                if children_end > pd.payload.len() {
                    return Err(CoreError::InvalidSuperblock("truncated inner children"));
                }
                for idx in (0..=kcount).rev() {
                    let off = 8 + idx * 8;
                    let child_pid =
                        u64::from_le_bytes(pd.payload[off..off + 8].try_into().unwrap());
                    if let Some(found) = self.rightmost_in_subtree(child_pid, accept)? {
                        return Ok(Some(found));
                    }
                }
                Ok(None)
            }
            _ => Err(CoreError::InvalidSuperblock(
                "unexpected page kind in btree",
            )),
        }
    }

    pub(crate) fn write_blob_chain(
        &self,
        value: &[u8],
        epoch: u64,
    ) -> Result<LeafValue, CoreError> {
        let digest = blake3_bytes(value);
        let chunk_cap = self.max_payload_bytes().saturating_sub(8);
        let chunks: Vec<&[u8]> = value.chunks(chunk_cap).collect();
        let page_ids: Vec<u64> = (0..chunks.len())
            .map(|_| self.pool.alloc_page_id())
            .collect();

        for (i, chunk) in chunks.iter().enumerate() {
            let next_pid = page_ids.get(i + 1).copied().unwrap_or(0);
            let mut payload = Vec::with_capacity(8 + chunk.len());
            payload.extend_from_slice(&next_pid.to_le_bytes());
            payload.extend_from_slice(chunk);
            self.pool
                .put_page(page_ids[i], epoch, PageKind::BlobExtent, payload)?;
        }

        Ok(LeafValue::BlobRef {
            start_page: page_ids[0],
            byte_len: value.len() as u32,
            blake3: digest,
        })
    }

    fn read_blob_chain(
        &self,
        start_page: u64,
        byte_len: u32,
        expected_hash: [u8; 32],
        for_scan: bool,
    ) -> Result<Vec<u8>, CoreError> {
        let mut out = Vec::with_capacity(byte_len as usize);
        let mut cur = start_page;
        while cur != 0 && out.len() < byte_len as usize {
            let pd = if for_scan {
                self.pool.fetch_page_unpinned(cur)?
            } else {
                self.pool.fetch_page(cur)?
            };
            if pd.kind != PageKind::BlobExtent || pd.payload.len() < 8 {
                return Err(CoreError::InvalidSuperblock("corrupt blob extent page"));
            }
            let next_pid = u64::from_le_bytes(pd.payload[0..8].try_into().unwrap());
            out.extend_from_slice(&pd.payload[8..]);
            cur = next_pid;
        }
        out.truncate(byte_len as usize);
        if !dinkydb_sec::ct_eq_fixed(&blake3_bytes(&out), &expected_hash) {
            return Err(CoreError::Io(IoError::ChecksumMismatch {
                page_id: start_page,
            }));
        }
        Ok(out)
    }

    #[inline]
    fn materialize_value(&self, val: &LeafValue) -> Result<Vec<u8>, CoreError> {
        match val {
            LeafValue::Inline(v) => Ok(v.clone()),
            LeafValue::BlobRef {
                start_page,
                byte_len,
                blake3,
            } => self.read_blob_chain(*start_page, *byte_len, *blake3, false),
        }
    }

    #[inline]
    fn materialize_value_owned_scan(&self, val: LeafValue) -> Result<Vec<u8>, CoreError> {
        match val {
            LeafValue::Inline(v) => Ok(v),
            LeafValue::BlobRef {
                start_page,
                byte_len,
                blake3,
            } => self.read_blob_chain(start_page, byte_len, blake3, true),
        }
    }

    /// Zero-decode swizzled point lookup accelerated by Direct-Pointer AHI + Memento + 4B heads/16-hints.
    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, CoreError> {
        if self.root_page() == 0 {
            return Ok(None);
        }
        // 1. Dynamic Memento point-prune for 8-byte u64-keyed tables (when filter is populated).
        if key.len() == 8 && self.u64_keyed.load(Ordering::Relaxed) {
            let k_u64 = u64::from_be_bytes(key.try_into().unwrap());
            if let Some(ref mf) = *self.memento.read().unwrap() {
                if !mf.may_contain_point(k_u64) {
                    return Ok(None);
                }
            }
        }

        // 2. Direct-Pointer Adaptive Hash Index shortcut (zero tree descent, zero page decode!).
        let ahi_hit = self
            .cache
            .ahi
            .read()
            .unwrap()
            .get(key)
            .and_then(|(weak, cached_ep)| weak.upgrade().map(|arc| (arc, *cached_ep)));
        if let Some((leaf_arc, cached_ep)) = ahi_hit {
            let guard = leaf_arc.read().unwrap();
            if let CachedNode::Leaf(leaf) = &*guard {
                if leaf.epoch == cached_ep {
                    self.touch_leaf(leaf);
                    if let Ok(idx) = leaf.search(key) {
                        let val_ref = leaf.entries[idx].val.clone();
                        drop(guard);
                        return Ok(Some(self.materialize_value(&val_ref)?));
                    }
                }
            }
        }

        // 3. Swizzled root-to-leaf descent with 4B heads & 16-entry hints.
        let leaf_arc = self.descend_to_leaf(key)?;
        let (found_val, leaf_ep) = {
            let guard = leaf_arc.read().unwrap();
            let CachedNode::Leaf(leaf) = &*guard else {
                return Err(CoreError::InvalidSuperblock("expected leaf node"));
            };
            self.touch_leaf(leaf);
            match leaf.search(key) {
                Ok(idx) => (Some(leaf.entries[idx].val.clone()), leaf.epoch),
                Err(_) => (None, leaf.epoch),
            }
        };

        if let Some(val_ref) = found_val {
            // Populate direct-pointer AHI for skewed hot keys (`Weak` avoids pinning evicted leaves).
            let ahi_cap = (self.max_cached_nodes * 8).clamp(64, AHI_MAX_ENTRIES);
            if let Ok(mut ahi) = self.cache.ahi.try_write() {
                if ahi.len() >= ahi_cap {
                    ahi.retain(|_, (weak, _)| weak.strong_count() > 0);
                    if ahi.len() >= ahi_cap {
                        ahi.clear();
                    }
                }
                ahi.insert(key.to_vec(), (Arc::downgrade(&leaf_arc), leaf_ep));
            }
            Ok(Some(self.materialize_value(&val_ref)?))
        } else {
            Ok(None)
        }
    }

    /// Inserts or updates `(key, value)` in the swizzled node cache (persisted on `flush_dirty()`).
    pub fn put(&self, key: &[u8], value: &[u8]) -> Result<(), CoreError> {
        let max_key = self
            .max_payload_bytes()
            .saturating_sub(LeafNode::BASE_HEADER_BYTES + INLINE_VALUE_THRESHOLD + 16)
            .min(u16::MAX as usize);
        if key.len() > max_key {
            return Err(CoreError::Config(format!(
                "B+Tree key length {} exceeds page maximum ({max_key} bytes)",
                key.len()
            )));
        }

        let ep = self.next_epoch();
        let leaf_val = if value.len() > INLINE_VALUE_THRESHOLD {
            self.write_blob_chain(value, ep)?
        } else {
            LeafValue::Inline(value.to_vec())
        };

        let root_id = self.root_page();
        let outcome = self.insert_recursive(root_id, key, leaf_val, ep)?;
        let inserted_new = match outcome {
            InsertOutcome::Done { inserted_new } => inserted_new,
            InsertOutcome::Split {
                sep_key,
                right_page,
                inserted_new,
            } => {
                let new_root_id = self.pool.alloc_page_id();
                let inner = InnerNode::new(
                    ep,
                    vec![key_head(&sep_key)],
                    vec![sep_key],
                    vec![root_id, right_page],
                    true,
                    self.next_access_tick(),
                );
                self.insert_swizzled_batch(vec![(
                    new_root_id,
                    Arc::new(RwLock::new(CachedNode::Inner(inner))),
                )]);
                self.set_root_page(new_root_id);
                inserted_new
            }
        };

        if key.len() == 8 && self.u64_keyed.load(Ordering::Relaxed) {
            // Only insert newly created keys so overwrites never inflate MementoFilter refcounts,
            // and retire the filter once a table exceeds `MEMENTO_MAX_KEYS` to bound unbudgeted RAM.
            if inserted_new {
                let k_u64 = u64::from_be_bytes(key.try_into().unwrap());
                let mut mf_guard = self.memento.write().unwrap();
                let mf = mf_guard.get_or_insert_with(|| MementoFilter::new(10, 16).unwrap());
                if mf.len() >= MEMENTO_MAX_KEYS {
                    *mf_guard = None;
                    self.u64_keyed.store(false, Ordering::Relaxed);
                } else {
                    mf.insert(k_u64);
                }
            }
        } else if key.len() != 8 {
            self.u64_keyed.store(false, Ordering::Relaxed);
        }

        let mut ahi = self.cache.ahi.write().unwrap();
        if !ahi.is_empty() {
            ahi.remove(key);
        }
        Ok(())
    }

    /// Deletes `key` if present, returning `true` if removed.
    pub fn delete(&self, key: &[u8]) -> Result<bool, CoreError> {
        let ep = self.next_epoch();
        let leaf_arc = self.descend_to_leaf(key)?;
        let removed = {
            let mut guard = leaf_arc.write().unwrap();
            let CachedNode::Leaf(leaf) = &mut *guard else {
                return Err(CoreError::InvalidSuperblock("expected leaf node"));
            };
            self.touch_leaf(leaf);
            match leaf.search(key) {
                Ok(idx) => {
                    let old = leaf.entries.remove(idx);
                    leaf.byte_size = leaf
                        .byte_size
                        .saturating_sub(LeafNode::entry_encoded_size(&old.key, &old.val));
                    leaf.epoch = ep;
                    leaf.dirty = true;
                    leaf.rebuild_hints();
                    true
                }
                Err(_) => false,
            }
        };
        if removed {
            let mut ahi = self.cache.ahi.write().unwrap();
            if !ahi.is_empty() {
                ahi.remove(key);
            }
            drop(ahi);
            if key.len() == 8 && self.u64_keyed.load(Ordering::Relaxed) {
                let k_u64 = u64::from_be_bytes(key.try_into().unwrap());
                if let Some(ref mut mf) = *self.memento.write().unwrap() {
                    mf.remove(k_u64);
                }
            }
        }
        Ok(removed)
    }

    /// Ordered range scan over closed interval `[lo, hi]` using scan-bypass leaf decoding so
    /// sequential scans never pollute the swizzled node cache or `BufferPool` CLOCK hot bits,
    /// while still reading any resident/dirty swizzled leaves directly from RAM.
    pub fn scan_range(&self, lo: &[u8], hi: &[u8]) -> Result<Vec<KvPair>, CoreError> {
        if lo > hi || self.root_page() == 0 {
            return Ok(Vec::new());
        }
        if lo.len() == 8 && hi.len() == 8 && self.u64_keyed.load(Ordering::Relaxed) {
            let u_lo = u64::from_be_bytes(lo.try_into().unwrap());
            let u_hi = u64::from_be_bytes(hi.try_into().unwrap());
            if let Some(ref mf) = *self.memento.read().unwrap() {
                if !mf.may_contain_range(u_lo, u_hi) {
                    return Ok(Vec::new());
                }
            }
        }

        let mut out = Vec::new();
        let mut cur_pid = self.descend_to_leaf_pid_for_scan(lo)?;
        let mut first = true;
        while cur_pid != 0 {
            let (next_pid, chunk_vals, done) =
                self.read_leaf_for_scan(cur_pid, first.then_some(lo), Some(hi))?;
            first = false;
            for (k, vref) in chunk_vals {
                out.push((k, self.materialize_value_owned_scan(vref)?));
            }
            if done {
                break;
            }
            cur_pid = next_pid;
        }
        Ok(out)
    }

    /// Streams up to `limit` ordered `(key, val)` pairs from `[lo, hi]` (when `after_key` is `None`)
    /// or `(after_key, hi]` (when `after_key` is `Some`), decoding leaves transiently via
    /// `fetch_page_unpinned` so full-table scans never retain more than `limit` rows in RAM or
    /// pollute the swizzled node cache.
    ///
    /// Returns `(chunk_rows, next_after_key)`; `next_after_key == None` signals end-of-range.
    pub fn scan_range_chunk(
        &self,
        lo: &[u8],
        after_key: Option<&[u8]>,
        hi: &[u8],
        limit: usize,
    ) -> Result<(Vec<KvPair>, Option<Vec<u8>>), CoreError> {
        let limit = limit.max(1);
        if lo > hi || self.root_page() == 0 {
            return Ok((Vec::new(), None));
        }
        if let Some(ak) = after_key {
            if ak >= hi {
                return Ok((Vec::new(), None));
            }
        }
        if after_key.is_none()
            && lo.len() == 8
            && hi.len() == 8
            && self.u64_keyed.load(Ordering::Relaxed)
        {
            let u_lo = u64::from_be_bytes(lo.try_into().unwrap());
            let u_hi = u64::from_be_bytes(hi.try_into().unwrap());
            if let Some(ref mf) = *self.memento.read().unwrap() {
                if !mf.may_contain_range(u_lo, u_hi) {
                    return Ok((Vec::new(), None));
                }
            }
        }

        // 1. Seek directly to the starting leaf (`after_key` on continuation chunks, `lo` on chunk 0).
        let seek_key = match after_key {
            Some(ak) if ak >= lo => ak,
            _ => lo,
        };
        let mut cur_pid = self.descend_to_leaf_pid_for_scan(seek_key)?;
        let mut out = Vec::with_capacity(limit.min(1024));
        let mut first = true;
        let mut has_more = false;

        // 2. Walk leaf siblings until `limit` entries are collected or `hi` / end-of-tree is reached.
        while cur_pid != 0 {
            let remaining = limit - out.len();
            let (next_pid, chunk_vals, hit_hi, stopped_early) = self.read_leaf_for_scan_chunk(
                cur_pid,
                first.then_some(lo),
                first.then_some(after_key).flatten(),
                Some(hi),
                remaining,
            )?;
            first = false;
            for (k, vref) in chunk_vals {
                out.push((k, self.materialize_value_owned_scan(vref)?));
            }
            if hit_hi {
                has_more = false;
                break;
            }
            if stopped_early {
                has_more = true;
                break;
            }
            if out.len() >= limit {
                has_more = next_pid != 0;
                break;
            }
            cur_pid = next_pid;
        }

        let next_after = if has_more {
            out.last().map(|(k, _)| k.clone())
        } else {
            None
        };
        Ok((out, next_after))
    }

    /// Streams up to `limit` ordered `(key, val)` pairs from the full tree (unbounded upper key)
    /// strictly greater than `after_key` when supplied, without polluting the swizzled cache.
    pub fn scan_all_chunk(
        &self,
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> Result<(Vec<KvPair>, Option<Vec<u8>>), CoreError> {
        let limit = limit.max(1);
        if self.root_page() == 0 {
            return Ok((Vec::new(), None));
        }

        let mut cur_pid = match after_key {
            Some(ak) => self.descend_to_leaf_pid_for_scan(ak)?,
            None => self.leftmost_leaf_pid_for_scan()?,
        };
        let mut out = Vec::with_capacity(limit.min(1024));
        let mut first = true;
        let mut has_more = false;

        while cur_pid != 0 {
            let remaining = limit - out.len();
            let (next_pid, chunk_vals, _hit_hi, stopped_early) = self.read_leaf_for_scan_chunk(
                cur_pid,
                None,
                first.then_some(after_key).flatten(),
                None,
                remaining,
            )?;
            first = false;
            for (k, vref) in chunk_vals {
                out.push((k, self.materialize_value_owned_scan(vref)?));
            }
            if stopped_early {
                has_more = true;
                break;
            }
            if out.len() >= limit {
                has_more = next_pid != 0;
                break;
            }
            cur_pid = next_pid;
        }

        let next_after = if has_more {
            out.last().map(|(k, _)| k.clone())
        } else {
            None
        };
        Ok((out, next_after))
    }

    /// Scans all entries in sorted key order without polluting the swizzled node cache.
    pub fn scan_all(&self) -> Result<Vec<KvPair>, CoreError> {
        if self.root_page() == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let mut cur_pid = self.leftmost_leaf_pid_for_scan()?;
        while cur_pid != 0 {
            let (next_pid, chunk_vals, _) = self.read_leaf_for_scan(cur_pid, None, None)?;
            for (k, vref) in chunk_vals {
                out.push((k, self.materialize_value_owned_scan(vref)?));
            }
            cur_pid = next_pid;
        }
        Ok(out)
    }

    /// Reads matching entries from leaf `pid`: uses `self.cache.nodes` when `pid` is already
    /// swizzled (preserving dirty uncheckpointed mutations), otherwise decodes transiently on
    /// the stack via `BufferPool::fetch_page_unpinned`.
    fn read_leaf_for_scan(
        &self,
        pid: u64,
        lo: Option<&[u8]>,
        hi: Option<&[u8]>,
    ) -> Result<LeafScanPage, CoreError> {
        if let Some(leaf_arc) = self.cache.nodes.read().unwrap().get(&pid).cloned() {
            let guard = leaf_arc.read().unwrap();
            let CachedNode::Leaf(leaf) = &*guard else {
                return Err(CoreError::InvalidSuperblock("expected leaf node"));
            };
            let start_idx = match lo {
                Some(lo_key) => match leaf.search(lo_key) {
                    Ok(i) | Err(i) => i,
                },
                None => 0,
            };
            let mut local = Vec::with_capacity(leaf.entries.len().saturating_sub(start_idx));
            let mut hit_hi = false;
            for e in &leaf.entries[start_idx..] {
                if let Some(hi_key) = hi {
                    if e.key.as_slice() > hi_key {
                        hit_hi = true;
                        break;
                    }
                }
                local.push((e.key.clone(), e.val.clone()));
            }
            return Ok((leaf.next_leaf, local, hit_hi));
        }

        let pd = self.pool.fetch_page_unpinned(pid)?;
        if pd.kind != PageKind::RowBTreeLeaf {
            return Err(CoreError::InvalidSuperblock("expected leaf page in scan"));
        }
        let leaf = LeafNode::decode(pd.epoch, &pd.payload, 0)?;
        let start_idx = match lo {
            Some(lo_key) => match leaf.search(lo_key) {
                Ok(i) | Err(i) => i,
            },
            None => 0,
        };
        let mut local = Vec::with_capacity(leaf.entries.len().saturating_sub(start_idx));
        let mut hit_hi = false;
        for e in leaf.entries.into_iter().skip(start_idx) {
            if let Some(hi_key) = hi {
                if e.key.as_slice() > hi_key {
                    hit_hi = true;
                    break;
                }
            }
            local.push((e.key, e.val));
        }
        Ok((leaf.next_leaf, local, hit_hi))
    }

    /// Bounded variant of [`Self::read_leaf_for_scan`] that takes at most `max_take` entries
    /// strictly greater than `after` (if supplied) and within `[lo, hi]`, avoiding unread
    /// `BlobExtent` overflow materialization past the chunk boundary.
    #[allow(clippy::type_complexity)]
    fn read_leaf_for_scan_chunk(
        &self,
        pid: u64,
        lo: Option<&[u8]>,
        after: Option<&[u8]>,
        hi: Option<&[u8]>,
        max_take: usize,
    ) -> Result<(u64, Vec<(Vec<u8>, LeafValue)>, bool, bool), CoreError> {
        if let Some(leaf_arc) = self.cache.nodes.read().unwrap().get(&pid).cloned() {
            let guard = leaf_arc.read().unwrap();
            let CachedNode::Leaf(leaf) = &*guard else {
                return Err(CoreError::InvalidSuperblock("expected leaf node"));
            };
            let mut start_idx = match lo {
                Some(lo_key) => match leaf.search(lo_key) {
                    Ok(i) | Err(i) => i,
                },
                None => 0,
            };
            if let Some(ak) = after {
                let after_idx = match leaf.search(ak) {
                    Ok(i) => i + 1,
                    Err(i) => i,
                };
                start_idx = start_idx.max(after_idx);
            }
            let cap = leaf.entries.len().saturating_sub(start_idx).min(max_take);
            let mut local = Vec::with_capacity(cap);
            let mut hit_hi = false;
            let mut stopped_early = false;
            for e in &leaf.entries[start_idx..] {
                if let Some(hi_key) = hi {
                    if e.key.as_slice() > hi_key {
                        hit_hi = true;
                        break;
                    }
                }
                if local.len() == max_take {
                    stopped_early = true;
                    break;
                }
                local.push((e.key.clone(), e.val.clone()));
            }
            return Ok((leaf.next_leaf, local, hit_hi, stopped_early));
        }

        let pd = self.pool.fetch_page_unpinned(pid)?;
        if pd.kind != PageKind::RowBTreeLeaf {
            return Err(CoreError::InvalidSuperblock("expected leaf page in scan"));
        }
        let leaf = LeafNode::decode(pd.epoch, &pd.payload, 0)?;
        let mut start_idx = match lo {
            Some(lo_key) => match leaf.search(lo_key) {
                Ok(i) | Err(i) => i,
            },
            None => 0,
        };
        if let Some(ak) = after {
            let after_idx = match leaf.search(ak) {
                Ok(i) => i + 1,
                Err(i) => i,
            };
            start_idx = start_idx.max(after_idx);
        }
        let cap = leaf.entries.len().saturating_sub(start_idx).min(max_take);
        let mut local = Vec::with_capacity(cap);
        let mut hit_hi = false;
        let mut stopped_early = false;
        for e in leaf.entries.into_iter().skip(start_idx) {
            if let Some(hi_key) = hi {
                if e.key.as_slice() > hi_key {
                    hit_hi = true;
                    break;
                }
            }
            if local.len() == max_take {
                stopped_early = true;
                break;
            }
            local.push((e.key, e.val));
        }
        Ok((leaf.next_leaf, local, hit_hi, stopped_early))
    }

    fn leftmost_leaf_pid_for_scan(&self) -> Result<u64, CoreError> {
        let mut pid = self.root_page();
        loop {
            if let Some(node_arc) = self.cache.nodes.read().unwrap().get(&pid).cloned() {
                let guard = node_arc.read().unwrap();
                match &*guard {
                    CachedNode::Leaf(_) => return Ok(pid),
                    CachedNode::Inner(inner) => {
                        pid = inner.children[0];
                        continue;
                    }
                }
            }
            let pd = self.pool.fetch_page_unpinned(pid)?;
            match pd.kind {
                PageKind::RowBTreeLeaf => return Ok(pid),
                PageKind::RowBTreeInner => {
                    let inner = InnerNode::decode(pd.epoch, &pd.payload, 0)?;
                    pid = inner.children[0];
                }
                _ => {
                    return Err(CoreError::InvalidSuperblock(
                        "unexpected page kind in btree",
                    ))
                }
            }
        }
    }

    fn descend_to_leaf_pid_for_scan(&self, key: &[u8]) -> Result<u64, CoreError> {
        let mut pid = self.root_page();
        loop {
            if let Some(node_arc) = self.cache.nodes.read().unwrap().get(&pid).cloned() {
                let guard = node_arc.read().unwrap();
                match &*guard {
                    CachedNode::Leaf(_) => return Ok(pid),
                    CachedNode::Inner(inner) => {
                        pid = inner.route(key);
                        continue;
                    }
                }
            }
            let pd = self.pool.fetch_page_unpinned(pid)?;
            match pd.kind {
                PageKind::RowBTreeLeaf => return Ok(pid),
                PageKind::RowBTreeInner => {
                    let inner = InnerNode::decode(pd.epoch, &pd.payload, 0)?;
                    pid = inner.route(key);
                }
                _ => {
                    return Err(CoreError::InvalidSuperblock(
                        "unexpected page kind in btree",
                    ))
                }
            }
        }
    }

    fn descend_to_leaf(&self, key: &[u8]) -> Result<Arc<RwLock<CachedNode>>, CoreError> {
        let mut pid = self.root_page();
        loop {
            let node_arc = self.get_or_load_node(pid)?;
            let next = {
                let guard = node_arc.read().unwrap();
                match &*guard {
                    CachedNode::Leaf(_) => None,
                    CachedNode::Inner(inner) => {
                        self.touch_inner(inner);
                        Some(inner.route(key))
                    }
                }
            };
            match next {
                None => return Ok(node_arc),
                Some(child) => pid = child,
            }
        }
    }

    fn insert_recursive(
        &self,
        pid: u64,
        key: &[u8],
        val: LeafValue,
        ep: u64,
    ) -> Result<InsertOutcome, CoreError> {
        let node_arc = self.get_or_load_node(pid)?;
        // Check if inner or leaf.
        let child_opt = {
            let guard = node_arc.read().unwrap();
            match &*guard {
                CachedNode::Inner(inner) => {
                    self.touch_inner(inner);
                    Some(inner.route(key))
                }
                CachedNode::Leaf(_) => None,
            }
        };

        if let Some(child_pid) = child_opt {
            return match self.insert_recursive(child_pid, key, val, ep)? {
                InsertOutcome::Done { inserted_new } => Ok(InsertOutcome::Done { inserted_new }),
                InsertOutcome::Split {
                    sep_key,
                    right_page,
                    inserted_new,
                } => {
                    let mut guard = node_arc.write().unwrap();
                    let CachedNode::Inner(inner) = &mut *guard else {
                        return Err(CoreError::InvalidSuperblock("expected inner node"));
                    };
                    let pos = inner
                        .keys
                        .partition_point(|k| k.as_slice() < sep_key.as_slice());
                    inner.heads.insert(pos, key_head(&sep_key));
                    inner.keys.insert(pos, sep_key);
                    inner.children.insert(pos + 1, right_page);
                    inner.epoch = ep;
                    inner.dirty = true;
                    self.touch_inner(inner);

                    if inner.encoded_size() <= self.max_payload_bytes() || inner.keys.len() < 3 {
                        return Ok(InsertOutcome::Done { inserted_new });
                    }

                    // Split inner node, promoting middle separator up.
                    let mid = inner.keys.len() / 2;
                    let promoted = inner.keys[mid].clone();
                    let right_keys = inner.keys.split_off(mid + 1);
                    let right_heads = inner.heads.split_off(mid + 1);
                    inner.keys.pop();
                    inner.heads.pop();
                    let right_children = inner.children.split_off(mid + 1);

                    let right_pid = self.pool.alloc_page_id();
                    let right = InnerNode::new(
                        ep,
                        right_heads,
                        right_keys,
                        right_children,
                        true,
                        self.next_access_tick(),
                    );
                    drop(guard);
                    self.insert_swizzled_batch(vec![(
                        right_pid,
                        Arc::new(RwLock::new(CachedNode::Inner(right))),
                    )]);
                    Ok(InsertOutcome::Split {
                        sep_key: promoted,
                        right_page: right_pid,
                        inserted_new,
                    })
                }
            };
        }

        // Leaf mutation + O(1) split check + 90/10 rightmost-append split!
        let mut guard = node_arc.write().unwrap();
        let CachedNode::Leaf(leaf) = &mut *guard else {
            return Err(CoreError::InvalidSuperblock("expected leaf node"));
        };
        let is_rightmost_append = leaf.next_leaf == 0
            && leaf
                .entries
                .last()
                .is_some_and(|last| key > last.key.as_slice());

        let inserted_new = match leaf.search(key) {
            Ok(idx) => {
                let old_sz =
                    LeafNode::entry_encoded_size(&leaf.entries[idx].key, &leaf.entries[idx].val);
                let new_sz = LeafNode::entry_encoded_size(key, &val);
                leaf.entries[idx].val = val;
                leaf.byte_size = leaf.byte_size.saturating_sub(old_sz) + new_sz;
                false
            }
            Err(idx) => {
                let new_sz = LeafNode::entry_encoded_size(key, &val);
                leaf.entries.insert(
                    idx,
                    LeafEntry {
                        head: key_head(key),
                        key: key.to_vec(),
                        val,
                    },
                );
                leaf.byte_size += new_sz;
                true
            }
        };
        leaf.epoch = ep;
        leaf.dirty = true;
        self.touch_leaf(leaf);

        if leaf.byte_size <= self.max_payload_bytes() || leaf.entries.len() < 2 {
            leaf.rebuild_hints();
            return Ok(InsertOutcome::Done { inserted_new });
        }

        // Rightmost-append split (90/10) doubles leaf fill density on monotonic inserts!
        let split_at = if is_rightmost_append && leaf.entries.len() >= 10 {
            (leaf.entries.len() * 9) / 10
        } else {
            leaf.entries.len() / 2
        };
        let right_entries = leaf.entries.split_off(split_at);
        let sep_key = shortest_separator(&leaf.entries[split_at - 1].key, &right_entries[0].key);

        let right_pid = self.pool.alloc_page_id();
        let mut right = LeafNode {
            epoch: ep,
            next_leaf: leaf.next_leaf,
            hints: [0; HINT_COUNT],
            entries: right_entries,
            byte_size: LeafNode::BASE_HEADER_BYTES,
            dirty: true,
            last_access: AtomicU64::new(self.next_access_tick()),
        };
        leaf.next_leaf = right_pid;
        leaf.recompute_meta();
        right.recompute_meta();
        drop(guard);

        self.insert_swizzled_batch(vec![(
            right_pid,
            Arc::new(RwLock::new(CachedNode::Leaf(right))),
        )]);

        Ok(InsertOutcome::Split {
            sep_key,
            right_page: right_pid,
            inserted_new,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    struct MemStorage {
        page_size: usize,
        pages: Mutex<BTreeMap<u64, Vec<u8>>>,
    }
    impl dinkydb_io::StorageIo for MemStorage {
        fn page_size(&self) -> usize {
            self.page_size
        }
        fn read_page_raw(&self, page_id: u64, buf: &mut [u8]) -> Result<(), IoError> {
            let m = self.pages.lock().unwrap();
            buf.copy_from_slice(m.get(&page_id).ok_or(IoError::OutOfBounds { page_id })?);
            Ok(())
        }
        fn write_page_raw(&self, page_id: u64, buf: &[u8]) -> Result<(), IoError> {
            self.pages.lock().unwrap().insert(page_id, buf.to_vec());
            Ok(())
        }
        fn sync_data(&self) -> Result<(), IoError> {
            Ok(())
        }
        fn file_len(&self) -> Result<u64, IoError> {
            Ok(self
                .pages
                .lock()
                .unwrap()
                .keys()
                .max()
                .map_or(0, |m| (m + 1) * self.page_size as u64))
        }
    }

    #[test]
    fn btree_handles_multi_level_splits_blob_extents_and_range_scans() {
        let io = Arc::new(MemStorage {
            page_size: 4096,
            pages: Mutex::new(BTreeMap::new()),
        });
        let pool = Arc::new(BufferPool::new(io, 64).unwrap());
        let tree = BTree::create(pool.clone()).unwrap();

        for i in 0..1_200u64 {
            let k = (i * 10).to_be_bytes();
            let v = if i == 500 {
                vec![0xAB; 10_000]
            } else {
                format!("row-payload-{i:04}").into_bytes()
            };
            tree.put(&k, &v).unwrap();
        }
        assert_eq!(
            tree.rightmost_key().unwrap(),
            Some(11990u64.to_be_bytes().to_vec())
        );
        tree.flush_dirty().unwrap();

        assert_eq!(
            tree.get(&5000u64.to_be_bytes()).unwrap(),
            Some(vec![0xAB; 10_000])
        );
        assert_eq!(
            tree.get(&11990u64.to_be_bytes()).unwrap(),
            Some(b"row-payload-1199".to_vec())
        );

        assert!(tree
            .scan_range(&999_000u64.to_be_bytes(), &999_500u64.to_be_bytes())
            .unwrap()
            .is_empty());
        let range = tree
            .scan_range(&1000u64.to_be_bytes(), &1090u64.to_be_bytes())
            .unwrap();
        assert_eq!(range.len(), 10);

        // Delete trailing keys to empty the rightmost leaf and confirm `rightmost_key` backs up cleanly!
        for i in 1100..1200u64 {
            assert!(tree.delete(&(i * 10).to_be_bytes()).unwrap());
        }
        assert_eq!(
            tree.rightmost_key().unwrap(),
            Some(10990u64.to_be_bytes().to_vec())
        );
        tree.flush_dirty().unwrap();

        let root = tree.root_page();
        pool.flush_all().unwrap();
        pool.drop_clean_cache();
        let reopened = BTree::open(pool, root, 9999);
        assert_eq!(reopened.cached_node_count(), 0);
        assert_eq!(
            reopened.rightmost_key().unwrap(),
            Some(10990u64.to_be_bytes().to_vec())
        );
        // Probing rightmost_key on cold reopen must NOT pollute the swizzled node cache.
        assert_eq!(reopened.cached_node_count(), 0);
        assert_eq!(
            reopened.get(&5000u64.to_be_bytes()).unwrap(),
            Some(vec![0xAB; 10_000])
        );
        assert_eq!(reopened.scan_all().unwrap().len(), 1_100);
    }

    #[test]
    fn shortest_separator_truncates_unneeded_suffixes() {
        let sep = shortest_separator(
            b"api.service.node-0010.example.net",
            b"api.service.node-0020.example.net",
        );
        assert_eq!(sep, b"api.service.node-002");
    }

    #[test]
    fn btree_bounded_clean_leaf_eviction_on_10k_reads_and_scans() {
        // 4 KiB pages + 10,500 rows (~60B payloads -> ~190 leaves) vs bounded swizzle budget.
        let io = Arc::new(MemStorage {
            page_size: 4096,
            pages: Mutex::new(BTreeMap::new()),
        });
        let pool = Arc::new(BufferPool::new(io, 64).unwrap());
        let tree = BTree::create(pool.clone()).unwrap();
        assert_eq!(tree.max_cached_nodes(), MIN_CACHED_NODES);

        let rows = 10_500u64;
        let kvs: Vec<(Vec<u8>, Vec<u8>)> = (0..rows)
            .map(|i| {
                let k = i.to_be_bytes().to_vec();
                let v = format!("row-{i:06}-payload-abcdefghijklmnopqrstuvwxyz-0123456789")
                    .into_bytes();
                (k, v)
            })
            .collect();
        tree.bulk_load_sorted(&kvs).unwrap();

        assert!(
            tree.cached_node_count() <= tree.max_cached_nodes(),
            "post-bulk cached nodes {} exceeded budget {}",
            tree.cached_node_count(),
            tree.max_cached_nodes()
        );

        let root = tree.root_page();
        pool.flush_all().unwrap();
        pool.drop_clean_cache();

        // Reopen cold and run 5,000 pseudo-random lookups spanning the entire 10.5k key space.
        let reopened = BTree::open(pool.clone(), root, 99_999);
        assert_eq!(reopened.max_cached_nodes(), MIN_CACHED_NODES);

        let mut state = 0x5EED_CAFE_1234_5678u64;
        for step in 0..5_000usize {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let idx = (state >> 16) % rows;
            let expected = &kvs[idx as usize].1;
            let got = reopened.get(&idx.to_be_bytes()).unwrap();
            assert_eq!(got.as_deref(), Some(expected.as_slice()), "step={step}");
            assert!(
                reopened.cached_node_count() <= reopened.max_cached_nodes(),
                "nodes.len() {} exceeded budget {} at random lookup step {step}",
                reopened.cached_node_count(),
                reopened.max_cached_nodes()
            );
        }

        // Verify range scans and full scan_all stay strictly bounded and return exact data.
        for start in [0u64, 1_500, 5_000, 9_500] {
            let end = (start + 499).min(rows - 1);
            let slice = reopened
                .scan_range(&start.to_be_bytes(), &end.to_be_bytes())
                .unwrap();
            assert_eq!(slice.len(), (end - start + 1) as usize);
            assert_eq!(slice[0], kvs[start as usize]);
            assert_eq!(slice.last().unwrap(), &kvs[end as usize]);
            assert!(reopened.cached_node_count() <= reopened.max_cached_nodes());
        }

        let all = reopened.scan_all().unwrap();
        assert_eq!(all.len(), rows as usize);
        assert_eq!(all[0], kvs[0]);
        assert_eq!(all[(rows - 1) as usize], kvs[(rows - 1) as usize]);
        assert!(reopened.cached_node_count() <= reopened.max_cached_nodes());
        assert!(
            reopened.cache.nodes.read().unwrap().contains_key(&root),
            "root_page must never be evicted"
        );
    }

    #[test]
    fn btree_scan_bypass_and_evicted_clean_leaves_reload_with_exact_parity() {
        let io = Arc::new(MemStorage {
            page_size: 4096,
            pages: Mutex::new(BTreeMap::new()),
        });
        let pool = Arc::new(BufferPool::new(io, 512).unwrap());
        let tree = BTree::create(pool.clone()).unwrap();

        let rows = 8_000u64;
        let kvs: Vec<(Vec<u8>, Vec<u8>)> = (0..rows)
            .map(|i| {
                let k = i.to_be_bytes().to_vec();
                let v = if i == 123 || i == 7_777 {
                    vec![(i & 0xFF) as u8; 5_000] // Out-of-line BlobExtent refs on early & late leaves
                } else {
                    format!("val-{i:06}-padding-0123456789abcdef0123456789abcdef").into_bytes()
                };
                (k, v)
            })
            .collect();
        tree.bulk_load_sorted(&kvs).unwrap();

        // 1. Touch early key (loads leftmost leaf), then verify full scan does NOT pollute `nodes`!
        assert_eq!(
            tree.get(&123u64.to_be_bytes()).unwrap(),
            Some(kvs[123].1.clone())
        );
        let nodes_before_scan = tree.cached_node_count();
        let early_leaf_pids: Vec<u64> = tree
            .cache
            .nodes
            .read()
            .unwrap()
            .keys()
            .copied()
            .filter(|&pid| pid != tree.root_page())
            .collect();
        assert!(!early_leaf_pids.is_empty());

        let scanned = tree.scan_all().unwrap();
        assert_eq!(scanned.len(), rows as usize);
        assert_eq!(
            tree.cached_node_count(),
            nodes_before_scan,
            "full scan must bypass swizzled node cache without polluting it"
        );

        // 2. Point-read across > max_cached_nodes later leaves to force eviction of early clean leaf.
        for probe in (500..rows).step_by(45) {
            let got = tree.get(&probe.to_be_bytes()).unwrap();
            assert_eq!(got.as_deref(), Some(kvs[probe as usize].1.as_slice()));
        }
        assert!(tree.cached_node_count() <= tree.max_cached_nodes());

        let still_cached = early_leaf_pids
            .iter()
            .filter(|pid| tree.cache.nodes.read().unwrap().contains_key(pid))
            .count();
        assert!(
            still_cached < early_leaf_pids.len(),
            "expected early clean leaf to be evicted after point-lookup churn"
        );

        // 3. Reload previously evicted keys (including BlobExtent ref) and confirm exact parity.
        for probe in [0u64, 1, 123, 250, 4_000, 7_777, rows - 1] {
            assert_eq!(
                tree.get(&probe.to_be_bytes()).unwrap().as_deref(),
                Some(kvs[probe as usize].1.as_slice()),
                "reload mismatch on key {probe}"
            );
        }
        assert!(tree.cached_node_count() <= tree.max_cached_nodes());
    }

    #[test]
    fn btree_dirty_nodes_are_never_evicted_before_flush_dirty() {
        let io = Arc::new(MemStorage {
            page_size: 4096,
            pages: Mutex::new(BTreeMap::new()),
        });
        let pool = Arc::new(BufferPool::new(io, 64).unwrap());
        let tree = BTree::create(pool.clone()).unwrap();

        // 1. Seed 10,000 rows (~200 clean leaves) and flush to disk/BufferPool.
        let rows = 10_000u64;
        let mut expected: Vec<(Vec<u8>, Vec<u8>)> = (0..rows)
            .map(|i| {
                let k = i.to_be_bytes().to_vec();
                let v = format!("orig-{i:06}-padding-0123456789abcdef0123456789").into_bytes();
                (k, v)
            })
            .collect();
        tree.bulk_load_sorted(&expected).unwrap();
        pool.flush_all().unwrap();

        // 2. Dirty 90 widely spaced leaves (> swizzle budget!) WITHOUT calling flush_dirty().
        let mut mutated_keys = Vec::new();
        for idx in (0..rows).step_by(110).take(90) {
            let new_val = format!("DIRTY-MUTATED-{idx:06}-unflushed-payload").into_bytes();
            tree.put(&idx.to_be_bytes(), &new_val).unwrap();
            expected[idx as usize].1 = new_val;
            mutated_keys.push(idx);
        }
        assert!(
            tree.cached_node_count() >= mutated_keys.len(),
            "all dirty leaves must remain resident before flush_dirty()"
        );

        // 3. Scan every key (reading 90 dirty swizzled leaves + 110 clean leaves transiently).
        let all = tree.scan_all().unwrap();
        assert_eq!(all.len(), rows as usize);
        for &idx in &mutated_keys {
            assert_eq!(
                all[idx as usize].1, expected[idx as usize].1,
                "dirty leaf for key {idx} was lost during scan!"
            );
            assert_eq!(
                tree.get(&idx.to_be_bytes()).unwrap().as_deref(),
                Some(expected[idx as usize].1.as_slice()),
                "dirty leaf point lookup mismatch for key {idx}"
            );
        }
        assert!(
            tree.cache
                .nodes
                .read()
                .unwrap()
                .contains_key(&tree.root_page()),
            "root_page must remain pinned"
        );

        // 4. Flush dirty leaves -> cache immediately trims back <= max_cached_nodes & survives cold reopen.
        let flushed = tree.flush_dirty().unwrap();
        assert!(flushed >= mutated_keys.len());
        assert!(
            tree.cached_node_count() <= tree.max_cached_nodes(),
            "post-flush cached_node_count {} exceeded budget {}",
            tree.cached_node_count(),
            tree.max_cached_nodes()
        );

        let root = tree.root_page();
        pool.flush_all().unwrap();
        pool.drop_clean_cache();
        let reopened = BTree::open(pool, root, 123_456);
        let recovered = reopened.scan_all().unwrap();
        assert_eq!(recovered, expected);
        assert_eq!(reopened.cached_node_count(), 0);
    }

    #[test]
    fn global_swizzled_node_budget_evicts_across_hundreds_of_btrees() {
        let io = Arc::new(MemStorage {
            page_size: 4096,
            pages: Mutex::new(BTreeMap::new()),
        });
        // 128-page pool -> max_swizzled_nodes = 32 across all B+Trees sharing the pool!
        let pool = Arc::new(BufferPool::new(io, 128).unwrap());

        let mut trees = Vec::new();
        for t in 0..40u64 {
            let tree = BTree::create(pool.clone()).unwrap();
            let kvs: Vec<(Vec<u8>, Vec<u8>)> = (0..300u64)
                .map(|i| {
                    (
                        i.to_be_bytes().to_vec(),
                        format!("tbl-{t:02}-row-{i:04}-payload-padding-0123456789").into_bytes(),
                    )
                })
                .collect();
            tree.bulk_load_sorted(&kvs).unwrap();
            trees.push(tree);
        }
        pool.flush_all().unwrap();

        // Point-query multiple leaves across all 40 trees (would be ~240 swizzled nodes unbudgeted;
        // 40 roots remain pinned, and non-root leaves must be actively trimmed back to <= 40 + 4!).
        let reopened: Vec<BTree> = trees
            .iter()
            .map(|t| BTree::open(pool.clone(), t.root_page(), 100))
            .collect();
        drop(trees);
        assert_eq!(pool.swizzled_nodes(), 0);

        for (ti, tree) in reopened.iter().enumerate() {
            for probe in [0u64, 150, 299] {
                let got = tree.get(&probe.to_be_bytes()).unwrap();
                assert_eq!(
                    got.as_deref(),
                    Some(
                        format!("tbl-{ti:02}-row-{probe:04}-payload-padding-0123456789").as_bytes()
                    )
                );
            }
        }
        // At most 40 pinned roots + active working leaf; non-root leaves from earlier trees unswizzled!
        assert!(
            pool.swizzled_nodes() <= 45,
            "expected cross-tree swizzle eviction to keep total nodes <= 45, got {}",
            pool.swizzled_nodes()
        );
    }

    #[test]
    fn scan_range_chunk_matches_full_scan_across_chunk_sizes() {
        let io = Arc::new(MemStorage {
            page_size: 4096,
            pages: Mutex::new(BTreeMap::new()),
        });
        let pool = Arc::new(BufferPool::new(io, 64).unwrap());
        let tree = BTree::create(pool.clone()).unwrap();

        let kvs: Vec<(Vec<u8>, Vec<u8>)> = (0..450u64)
            .map(|i| {
                // Mix inline values and >INLINE_VALUE_THRESHOLD BlobExtent values.
                let val = if i % 37 == 0 {
                    vec![b'X'; INLINE_VALUE_THRESHOLD + 512]
                } else {
                    format!("val-{i:04}").into_bytes()
                };
                (i.to_be_bytes().to_vec(), val)
            })
            .collect();
        tree.bulk_load_sorted(&kvs).unwrap();
        pool.flush_all().unwrap();

        let reopened = BTree::open(pool.clone(), tree.root_page(), kvs.len() as u64);
        drop(tree);

        let lo = 15u64.to_be_bytes();
        let hi = 410u64.to_be_bytes();
        let expected = reopened.scan_range(&lo, &hi).unwrap();
        assert_eq!(expected.len(), 396);

        for chunk_sz in [1usize, 2, 7, 64, 128, 1024] {
            let mut collected = Vec::new();
            let mut after: Option<Vec<u8>> = None;
            loop {
                let (chunk, next) = reopened
                    .scan_range_chunk(&lo, after.as_deref(), &hi, chunk_sz)
                    .unwrap();
                assert!(chunk.len() <= chunk_sz);
                collected.extend(chunk);
                if next.is_none() {
                    break;
                }
                after = next;
            }
            assert_eq!(collected, expected, "mismatch at chunk_sz={chunk_sz}");
        }
        assert_eq!(pool.swizzled_nodes(), 0);
    }
}
