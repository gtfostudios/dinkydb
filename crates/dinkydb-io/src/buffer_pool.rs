//! Explicit user-space `BufferPool` with 64-byte-aligned ARM64-safe `OlcVersion` headers,
//! CLOCK cooling eviction, shared multi-database `FrameBudget` enforcement, and mandatory
//! BLAKE3 page authentication on every disk read/write.
//!
//! Deliberately avoids `mmap` (zero `SIGBUS`, deterministic RAM ceiling, controlled WAL writeback).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};

use crate::{encode_page_frame, verify_page_frame, IoError, OlcVersion, PageKind, StorageIo};

/// Immutable zero-copy snapshot of a verified page payload returned from the buffer pool.
#[derive(Debug, Clone)]
pub struct PageData {
    pub page_id: u64,
    pub epoch: u64,
    pub kind: PageKind,
    pub payload: Arc<Vec<u8>>,
}

/// Telemetry counters for inspecting buffer pool efficiency.
#[derive(Debug, Clone, Copy, Default)]
pub struct BufferPoolStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub flushes: u64,
    pub cached_pages: usize,
    pub capacity_pages: usize,
}

/// Callback implemented by B+Tree swizzled node caches so a shared [`FrameBudget`] can evict
/// cold clean decoded nodes across all open tables and databases when the global swizzled
/// node ceiling is reached.
pub trait SwizzledNodeCache: Send + Sync {
    /// Evicts up to `max_to_evict` clean non-root nodes without blocking on contended locks,
    /// returning the number of nodes actually evicted.
    fn evict_clean_nodes(&self, max_to_evict: usize) -> usize;
}

/// 64-byte cache-line-padded wrapper eliminating cross-core false sharing on hot atomics.
#[repr(align(64))]
struct CachePadded<T>(T);

impl<T> std::ops::Deref for CachePadded<T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Server-wide page frame and swizzled B+Tree node budget shared across one or more [`BufferPool`]
/// instances inside a single daemon process.
///
/// Lock hierarchy invariant: `FrameBudget::pools` and `FrameBudget::swizzled_caches` are leaf
/// mutexes held only to snapshot `Weak` handles; cross-pool eviction never holds one pool's
/// `evict_guard` while locking another pool's `evict_guard`.
pub struct FrameBudget {
    total_capacity_pages: usize,
    cached_pages: CachePadded<AtomicUsize>,
    swizzled_nodes: CachePadded<AtomicUsize>,
    max_swizzled_nodes: usize,
    pools: Mutex<Vec<Weak<BufferPool>>>,
    swizzled_caches: Mutex<Vec<Weak<dyn SwizzledNodeCache>>>,
    evict_rr: CachePadded<AtomicUsize>,
    swizzle_rr: CachePadded<AtomicUsize>,
}

impl FrameBudget {
    /// Creates a frame budget capped to `total_capacity_pages` (minimum 16 pages) and derives
    /// `max_swizzled_nodes = (total_capacity_pages / 4).max(32)`.
    pub fn new(total_capacity_pages: usize) -> Arc<Self> {
        let cap = total_capacity_pages.max(16);
        let max_swizzled_nodes = (cap / 4).max(32);
        Self::with_limits(cap, max_swizzled_nodes)
    }

    /// Creates a frame budget with explicit raw page-frame and decoded swizzled-node ceilings so
    /// multi-database servers keep combined raw + decoded cache heap strictly inside one MiB cap.
    pub fn with_limits(total_capacity_pages: usize, max_swizzled_nodes: usize) -> Arc<Self> {
        let cap = total_capacity_pages.max(16);
        Arc::new(Self {
            total_capacity_pages: cap,
            cached_pages: CachePadded(AtomicUsize::new(0)),
            swizzled_nodes: CachePadded(AtomicUsize::new(0)),
            max_swizzled_nodes: max_swizzled_nodes.max(16),
            pools: Mutex::new(Vec::new()),
            swizzled_caches: Mutex::new(Vec::new()),
            evict_rr: CachePadded(AtomicUsize::new(0)),
            swizzle_rr: CachePadded(AtomicUsize::new(0)),
        })
    }

    #[inline]
    pub fn total_capacity_pages(&self) -> usize {
        self.total_capacity_pages
    }

    #[inline]
    pub fn cached_pages(&self) -> usize {
        self.cached_pages.load(Ordering::Acquire)
    }

    #[inline]
    pub fn swizzled_nodes(&self) -> usize {
        self.swizzled_nodes.load(Ordering::Acquire)
    }

    #[inline]
    pub fn max_swizzled_nodes(&self) -> usize {
        self.max_swizzled_nodes
    }

    fn register_pool(&self, pool: Weak<BufferPool>) {
        let mut guard = self.pools.lock().unwrap();
        guard.retain(|w| w.strong_count() > 0);
        guard.push(pool);
    }

    pub fn register_swizzled_cache(&self, cache: Weak<dyn SwizzledNodeCache>) {
        let mut guard = self.swizzled_caches.lock().unwrap();
        if guard.len() >= 256 && guard.len().is_power_of_two() {
            guard.retain(|w| w.strong_count() > 0);
        }
        guard.push(cache);
    }

    #[inline]
    pub fn add_swizzled_nodes(&self, count: usize) {
        if count > 0 {
            self.swizzled_nodes.fetch_add(count, Ordering::AcqRel);
        }
    }

    #[inline]
    pub fn sub_swizzled_nodes(&self, count: usize) {
        atomic_saturating_sub(&self.swizzled_nodes, count);
    }

    /// Evicts cold clean swizzled nodes round-robin across registered B+Tree caches whenever
    /// global `swizzled_nodes` exceeds `max_swizzled_nodes`. Must be called outside B+Tree locks.
    pub fn enforce_swizzled_budget(&self) {
        if self.swizzled_nodes() <= self.max_swizzled_nodes {
            return;
        }
        let caches: Vec<Arc<dyn SwizzledNodeCache>> = {
            let mut guard = self.swizzled_caches.lock().unwrap();
            let mut live = Vec::with_capacity(guard.len());
            guard.retain(|w| match w.upgrade() {
                Some(arc) => {
                    live.push(arc);
                    true
                }
                None => false,
            });
            live
        };
        if caches.is_empty() {
            return;
        }

        let target = self
            .max_swizzled_nodes
            .saturating_sub((self.max_swizzled_nodes / 8).max(4));
        let n = caches.len();
        let start = self.swizzle_rr.fetch_add(1, Ordering::Relaxed);
        for pass in 0..2 {
            let mut evicted_in_pass = 0usize;
            for offset in 0..n {
                if self.swizzled_nodes() <= target {
                    self.swizzle_rr
                        .store(start.wrapping_add(offset + 1), Ordering::Relaxed);
                    return;
                }
                let need = self.swizzled_nodes().saturating_sub(target).clamp(4, 32);
                let idx = start.wrapping_add(offset) % n;
                evicted_in_pass += caches[idx].evict_clean_nodes(need);
            }
            if evicted_in_pass == 0 || pass == 1 {
                break;
            }
        }
    }

    /// Sheds clean cached frames across all registered pools and unswizzles cold B+Tree nodes
    /// down to 50% of `max_swizzled_nodes`. Invoked by the live memory stabilizer under RSS pressure.
    pub fn shrink_clean_caches(&self) {
        let live_pools: Vec<Arc<BufferPool>> = {
            let mut guard = self.pools.lock().unwrap();
            let mut out = Vec::with_capacity(guard.len());
            guard.retain(|w| match w.upgrade() {
                Some(arc) => {
                    out.push(arc);
                    true
                }
                None => false,
            });
            out
        };
        for pool in &live_pools {
            pool.drop_clean_cache();
        }

        let caches: Vec<Arc<dyn SwizzledNodeCache>> = {
            let mut guard = self.swizzled_caches.lock().unwrap();
            let mut live = Vec::with_capacity(guard.len());
            guard.retain(|w| match w.upgrade() {
                Some(arc) => {
                    live.push(arc);
                    true
                }
                None => false,
            });
            live
        };
        let target = (self.max_swizzled_nodes / 2).max(16);
        for cache in &caches {
            if self.swizzled_nodes() <= target {
                break;
            }
            let need = self.swizzled_nodes().saturating_sub(target).clamp(4, 64);
            let _ = cache.evict_clean_nodes(need);
        }
    }

    /// Reserves 1 page frame slot from the global budget, evicting a CLOCK victim from one of
    /// the registered pools if `cached_pages >= total_capacity_pages`.
    fn acquire_frame_permit(&self) -> Result<(), IoError> {
        loop {
            let cur = self.cached_pages.load(Ordering::Acquire);
            if cur < self.total_capacity_pages {
                if self
                    .cached_pages
                    .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return Ok(());
                }
                continue;
            }

            let live_pools: Vec<Arc<BufferPool>> = {
                let mut guard = self.pools.lock().unwrap();
                let mut out = Vec::with_capacity(guard.len());
                guard.retain(|w| match w.upgrade() {
                    Some(arc) => {
                        out.push(arc);
                        true
                    }
                    None => false,
                });
                out
            };

            if live_pools.is_empty() {
                // Only possible on standalone unregistered pool fallback; allow local cap to govern.
                self.cached_pages.fetch_add(1, Ordering::AcqRel);
                return Ok(());
            }

            let n = live_pools.len();
            let start = self.evict_rr.fetch_add(1, Ordering::Relaxed);
            // Multi-DB fair-share soft floor: protect each tenant's hot root/index pages from
            // being 100% wiped out by a single noisy-neighbor full-table scan.
            let fair_floor = if n > 1 {
                (self.total_capacity_pages / (n * 2).max(4)).max(8)
            } else {
                0
            };

            // Pass 0: non-blocking try_lock preferring pools above their fair-share floor.
            for offset in 0..n {
                let pool = &live_pools[start.wrapping_add(offset) % n];
                if fair_floor > 0 && pool.resident_count() <= fair_floor {
                    continue;
                }
                if pool.evict_one_for_budget(false)? {
                    self.evict_rr
                        .store(start.wrapping_add(offset + 1), Ordering::Relaxed);
                    return Ok(());
                }
            }
            // Pass 1: non-blocking try_lock over any pool (if all pools are at/below floor).
            for offset in 0..n {
                let pool = &live_pools[start.wrapping_add(offset) % n];
                if pool.evict_one_for_budget(false)? {
                    self.evict_rr
                        .store(start.wrapping_add(offset + 1), Ordering::Relaxed);
                    return Ok(());
                }
            }
            // Pass 2: blocking lock guarantee.
            for offset in 0..n {
                let pool = &live_pools[start.wrapping_add(offset) % n];
                if pool.evict_one_for_budget(true)? {
                    self.evict_rr
                        .store(start.wrapping_add(offset + 1), Ordering::Relaxed);
                    return Ok(());
                }
            }

            // Another thread released frames concurrently; retry CAS loop.
            std::hint::spin_loop();
        }
    }

    #[inline]
    fn release_frame_permits(&self, count: usize) {
        atomic_saturating_sub(&self.cached_pages, count);
    }
}

#[inline]
fn atomic_saturating_sub(target: &AtomicUsize, count: usize) {
    if count == 0 {
        return;
    }
    let mut cur = target.load(Ordering::Acquire);
    while let Err(actual) = target.compare_exchange_weak(
        cur,
        cur.saturating_sub(count),
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        cur = actual;
    }
}

/// Single in-memory frame slot protected by a 64B-aligned `OlcVersion` and CLOCK hot bit.
struct FrameSlot {
    olc: OlcVersion,
    hot: AtomicBool,
    dirty: AtomicBool,
    data: RwLock<Option<PageData>>,
}

impl FrameSlot {
    fn new() -> Self {
        Self {
            olc: OlcVersion::new(),
            hot: AtomicBool::new(false),
            dirty: AtomicBool::new(false),
            data: RwLock::new(None),
        }
    }
}

/// Fixed-capacity user-space page cache with CLOCK cooling eviction, optional shared
/// [`FrameBudget`], and BLAKE3 verification.
pub struct BufferPool {
    io: Arc<dyn StorageIo>,
    page_size: usize,
    budget: Arc<FrameBudget>,
    shared_registered: bool,
    frames: Vec<FrameSlot>,
    /// Maps `page_id -> frame_index`.
    page_table: RwLock<HashMap<u64, usize>>,
    /// Reverse map `frame_index -> Option<page_id>` protected alongside eviction hand.
    evict_guard: Mutex<EvictState>,
    next_page_id: CachePadded<AtomicU64>,
    hits: CachePadded<AtomicU64>,
    misses: CachePadded<AtomicU64>,
    evictions: CachePadded<AtomicU64>,
    flushes: CachePadded<AtomicU64>,
    clock_hand: CachePadded<AtomicUsize>,
}

struct EvictState {
    owners: Vec<Option<u64>>,
    free_slots: Vec<usize>,
    free_pages: Vec<u64>,
}

impl BufferPool {
    /// Creates a standalone buffer pool capped to `capacity_frames` (minimum 16 frames).
    pub fn new(io: Arc<dyn StorageIo>, capacity_frames: usize) -> Result<Self, IoError> {
        let cap = capacity_frames.max(16);
        let budget = FrameBudget::new(cap);
        Self::build_inner(io, cap, budget, false)
    }

    /// Creates a buffer pool sharing `budget` with sibling databases in the same server process.
    ///
    /// Total cached pages across all pools sharing `budget` never exceed
    /// `budget.total_capacity_pages()`.
    pub fn with_shared_budget(
        io: Arc<dyn StorageIo>,
        per_pool_capacity_frames: usize,
        budget: Arc<FrameBudget>,
    ) -> Result<Arc<Self>, IoError> {
        let cap = per_pool_capacity_frames
            .max(16)
            .min(budget.total_capacity_pages());
        let pool = Arc::new(Self::build_inner(io, cap, Arc::clone(&budget), true)?);
        budget.register_pool(Arc::downgrade(&pool));
        Ok(pool)
    }

    fn build_inner(
        io: Arc<dyn StorageIo>,
        cap: usize,
        budget: Arc<FrameBudget>,
        shared_registered: bool,
    ) -> Result<Self, IoError> {
        let page_size = io.page_size();
        let file_len = io.file_len()?;
        let existing_pages = file_len.div_ceil(page_size as u64).max(1);

        let frames = (0..cap).map(|_| FrameSlot::new()).collect();
        let free_slots = (0..cap).rev().collect();

        Ok(Self {
            io,
            page_size,
            budget,
            shared_registered,
            frames,
            page_table: RwLock::new(HashMap::new()),
            evict_guard: Mutex::new(EvictState {
                owners: vec![None; cap],
                free_slots,
                free_pages: Vec::new(),
            }),
            next_page_id: CachePadded(AtomicU64::new(existing_pages)),
            hits: CachePadded(AtomicU64::new(0)),
            misses: CachePadded(AtomicU64::new(0)),
            evictions: CachePadded(AtomicU64::new(0)),
            flushes: CachePadded(AtomicU64::new(0)),
            clock_hand: CachePadded(AtomicUsize::new(0)),
        })
    }

    #[inline]
    pub fn page_size(&self) -> usize {
        self.page_size
    }

    #[inline]
    pub fn budget(&self) -> &Arc<FrameBudget> {
        &self.budget
    }

    #[inline]
    pub fn swizzled_nodes(&self) -> usize {
        self.budget.swizzled_nodes()
    }

    #[inline]
    pub fn max_swizzled_nodes(&self) -> usize {
        self.budget.max_swizzled_nodes()
    }

    #[inline]
    pub fn add_swizzled_nodes(&self, count: usize) {
        self.budget.add_swizzled_nodes(count);
    }

    #[inline]
    pub fn sub_swizzled_nodes(&self, count: usize) {
        self.budget.sub_swizzled_nodes(count);
    }

    #[inline]
    pub fn register_swizzled_cache(&self, cache: Weak<dyn SwizzledNodeCache>) {
        self.budget.register_swizzled_cache(cache);
    }

    #[inline]
    pub fn enforce_swizzled_budget(&self) {
        self.budget.enforce_swizzled_budget();
    }

    /// Allocates a fresh page ID (reusing freed page IDs when available).
    pub fn alloc_page_id(&self) -> u64 {
        if let Some(reused) = self.evict_guard.lock().unwrap().free_pages.pop() {
            return reused;
        }
        self.next_page_id.fetch_add(1, Ordering::AcqRel)
    }

    /// Returns the next page ID that will be freshly allocated (excluding reused free-list slots).
    #[inline]
    pub fn next_page_id(&self) -> u64 {
        self.next_page_id.load(Ordering::Acquire)
    }

    /// Drops all cached frames and resets the allocator to `start_page_id` for crash-safe `VACUUM`.
    /// Callers must ensure no active MVCC snapshots hold references to prior pages.
    pub fn reset_for_vacuum(&self, start_page_id: u64) -> Result<(), IoError> {
        let mut ev = self.evict_guard.lock().unwrap();
        self.page_table.write().unwrap().clear();
        let cap = self.frames.len();
        let occupied = cap.saturating_sub(ev.free_slots.len());
        for slot in &self.frames {
            loop {
                if let Some(lv) = slot.olc.try_write_lock() {
                    *slot.data.write().unwrap() = None;
                    slot.dirty.store(false, Ordering::Release);
                    slot.hot.store(false, Ordering::Relaxed);
                    slot.olc.write_unlock(lv);
                    break;
                }
                std::hint::spin_loop();
            }
        }
        ev.owners.fill(None);
        ev.free_slots = (0..cap).rev().collect();
        ev.free_pages.clear();
        self.budget.release_frame_permits(occupied);
        self.next_page_id
            .store(start_page_id.max(1), Ordering::Release);
        Ok(())
    }

    /// Returns a page ID to the pool free list for future reuse.
    pub fn free_page_id(&self, page_id: u64) {
        if page_id == 0 {
            return;
        }
        self.evict_guard.lock().unwrap().free_pages.push(page_id);
    }

    /// Reads a verified page from cache (marking it CLOCK-hot) or disk via BLAKE3 authentication.
    pub fn fetch_page(&self, page_id: u64) -> Result<PageData, IoError> {
        self.fetch_page_inner(page_id, true)
    }

    /// Scan-friendly page fetch: returns resident pages (including dirty pages) without setting
    /// the CLOCK `hot` bit, and installs disk misses with `hot = false` so full-table scans
    /// recycle cold slots instead of evicting hot OLTP point-lookup pages.
    pub fn fetch_page_unpinned(&self, page_id: u64) -> Result<PageData, IoError> {
        self.fetch_page_inner(page_id, false)
    }

    /// One-shot metadata/recovery probe: returns the resident [`PageData`] if `page_id` is already
    /// in the buffer pool (preserving dirty uncheckpointed pages), or reads and BLAKE3-verifies the
    /// page from disk transiently without installing cold pages into the pool.
    pub fn read_page_ephemeral(&self, page_id: u64) -> Result<PageData, IoError> {
        if let Some(&slot_idx) = self.page_table.read().unwrap().get(&page_id) {
            let slot = &self.frames[slot_idx];
            if let Some(pd) = slot.data.read().unwrap().clone() {
                if pd.page_id == page_id {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(pd);
                }
            }
        }
        let mut raw = vec![0u8; self.page_size];
        self.io.read_page_raw(page_id, &mut raw)?;
        let (epoch, kind, payload_slice) = verify_page_frame(page_id, &raw)?;
        Ok(PageData {
            page_id,
            epoch,
            kind,
            payload: Arc::new(payload_slice.to_vec()),
        })
    }

    fn fetch_page_inner(&self, page_id: u64, mark_hot: bool) -> Result<PageData, IoError> {
        // 1. Fast path: optimistic hit check using 64B-aligned ARM64-safe OLC version validation.
        if let Some(&slot_idx) = self.page_table.read().unwrap().get(&page_id) {
            let slot = &self.frames[slot_idx];
            if let Some(ver) = slot.olc.read_begin() {
                let maybe_page = slot.data.read().unwrap().clone();
                if slot.olc.read_validate(ver) {
                    if let Some(pd) = maybe_page {
                        if pd.page_id == page_id {
                            if mark_hot {
                                slot.hot.store(true, Ordering::Relaxed);
                            }
                            self.hits.fetch_add(1, Ordering::Relaxed);
                            return Ok(pd);
                        }
                    }
                }
            }
        }

        // 2. Cache miss: read raw framed page from `StorageIo` and authenticate BLAKE3 tag.
        self.misses.fetch_add(1, Ordering::Relaxed);
        let mut raw = vec![0u8; self.page_size];
        self.io.read_page_raw(page_id, &mut raw)?;
        let (epoch, kind, payload_slice) = verify_page_frame(page_id, &raw)?;
        let pd = PageData {
            page_id,
            epoch,
            kind,
            payload: Arc::new(payload_slice.to_vec()),
        };

        // 3. Install into a free or CLOCK-evicted frame slot.
        self.install_page(pd.clone(), false, mark_hot)?;
        Ok(pd)
    }

    /// Writes/updates a page in the buffer pool (marks dirty for checkpoint or eviction writeback).
    pub fn put_page(
        &self,
        page_id: u64,
        epoch: u64,
        kind: PageKind,
        payload: Vec<u8>,
    ) -> Result<(), IoError> {
        let pd = PageData {
            page_id,
            epoch,
            kind,
            payload: Arc::new(payload),
        };

        // Update in place if resident.
        if let Some(&slot_idx) = self.page_table.read().unwrap().get(&page_id) {
            let slot = &self.frames[slot_idx];
            loop {
                if let Some(lv) = slot.olc.try_write_lock() {
                    let mut guard = slot.data.write().unwrap();
                    if guard.as_ref().is_some_and(|p| p.page_id == page_id) {
                        *guard = Some(pd);
                        slot.dirty.store(true, Ordering::Release);
                        slot.hot.store(true, Ordering::Relaxed);
                        slot.olc.write_unlock(lv);
                        return Ok(());
                    }
                    slot.olc.write_unlock(lv);
                    break;
                }
                std::hint::spin_loop();
            }
        }

        self.install_page(pd, true, true)
    }

    fn install_page(&self, pd: PageData, dirty: bool, mark_hot: bool) -> Result<(), IoError> {
        // Reserve 1 global budget permit outside `self.evict_guard` when sharing a `FrameBudget`.
        if self.shared_registered {
            self.budget.acquire_frame_permit()?;
        }

        let mut ev = self.evict_guard.lock().unwrap();
        let page_id = pd.page_id;

        // Re-check under eviction mutex in case another thread installed `page_id` concurrently.
        if let Some(&existing_idx) = self.page_table.read().unwrap().get(&page_id) {
            let slot = &self.frames[existing_idx];
            loop {
                if let Some(lv) = slot.olc.try_write_lock() {
                    *slot.data.write().unwrap() = Some(pd);
                    if dirty {
                        slot.dirty.store(true, Ordering::Release);
                    }
                    if mark_hot {
                        slot.hot.store(true, Ordering::Relaxed);
                    }
                    slot.olc.write_unlock(lv);
                    if self.shared_registered {
                        self.budget.release_frame_permits(1);
                    }
                    return Ok(());
                }
                std::hint::spin_loop();
            }
        }

        let slot_idx = if let Some(free) = ev.free_slots.pop() {
            if !self.shared_registered {
                self.budget.cached_pages.fetch_add(1, Ordering::AcqRel);
            }
            free
        } else {
            match self.evict_clock_victim(&mut ev) {
                Ok(idx) => {
                    // Local eviction freed 1 resident frame in this pool, so release the extra pre-acquired permit.
                    if self.shared_registered {
                        self.budget.release_frame_permits(1);
                    }
                    idx
                }
                Err(e) => {
                    if self.shared_registered {
                        self.budget.release_frame_permits(1);
                    }
                    return Err(e);
                }
            }
        };

        let slot = &self.frames[slot_idx];
        loop {
            if let Some(lv) = slot.olc.try_write_lock() {
                *slot.data.write().unwrap() = Some(pd);
                slot.dirty.store(dirty, Ordering::Release);
                slot.hot.store(mark_hot, Ordering::Relaxed);
                ev.owners[slot_idx] = Some(page_id);
                self.page_table.write().unwrap().insert(page_id, slot_idx);
                slot.olc.write_unlock(lv);
                break;
            }
            std::hint::spin_loop();
        }
        Ok(())
    }

    /// Evicts one resident CLOCK victim from this pool on behalf of `FrameBudget` and returns its
    /// slot to `free_slots` (transferring the cached-page permit directly to the caller).
    fn evict_one_for_budget(&self, blocking: bool) -> Result<bool, IoError> {
        let mut guard = if blocking {
            self.evict_guard.lock().unwrap()
        } else {
            match self.evict_guard.try_lock() {
                Ok(g) => g,
                Err(_) => return Ok(false),
            }
        };
        if guard.free_slots.len() >= self.frames.len() {
            return Ok(false);
        }
        let idx = self.evict_clock_victim(&mut guard)?;
        let slot = &self.frames[idx];
        loop {
            if let Some(lv) = slot.olc.try_write_lock() {
                *slot.data.write().unwrap() = None;
                slot.hot.store(false, Ordering::Relaxed);
                slot.olc.write_unlock(lv);
                break;
            }
            std::hint::spin_loop();
        }
        guard.free_slots.push(idx);
        Ok(true)
    }

    /// Second-chance CLOCK cooling eviction over occupied frames: cools hot pages on first sweep,
    /// evicts cold victim (flushing to disk if dirty).
    fn evict_clock_victim(&self, ev: &mut EvictState) -> Result<usize, IoError> {
        let cap = self.frames.len();
        debug_assert!(
            ev.free_slots.len() < cap,
            "evict_clock_victim requires at least one occupied slot"
        );
        loop {
            let idx = self.clock_hand.fetch_add(1, Ordering::Relaxed) % cap;
            if ev.owners[idx].is_none() {
                continue;
            }
            let slot = &self.frames[idx];
            if slot.hot.swap(false, Ordering::AcqRel) {
                continue;
            }
            // Victim chosen: flush if dirty before unmapping, validating under `slot.olc` so a
            // concurrent `put_page()` updating this resident slot can never have its dirty write lost.
            let old_pid = ev.owners[idx];
            loop {
                let flushed_snapshot = if slot.dirty.load(Ordering::Acquire) {
                    let snapshot = slot.data.read().unwrap().clone();
                    if let Some(victim) = snapshot {
                        self.write_frame_to_disk(&victim)?;
                        Some(victim)
                    } else {
                        None
                    }
                } else {
                    None
                };

                // Acquire `slot.olc` to atomically verify no newer write landed during disk I/O
                // and unmap the slot before returning it to the caller.
                let mut unmapped = false;
                loop {
                    if let Some(lv) = slot.olc.try_write_lock() {
                        let mut data_guard = slot.data.write().unwrap();
                        let still_same = match (&*data_guard, &flushed_snapshot) {
                            (Some(cur), Some(flushed)) => {
                                cur.page_id == flushed.page_id
                                    && cur.epoch == flushed.epoch
                                    && Arc::ptr_eq(&cur.payload, &flushed.payload)
                            }
                            (_, None) => !slot.dirty.load(Ordering::Acquire),
                            (None, Some(_)) => true,
                        };
                        if still_same {
                            slot.dirty.store(false, Ordering::Release);
                            *data_guard = None;
                            if let Some(pid) = old_pid {
                                self.page_table.write().unwrap().remove(&pid);
                            }
                            ev.owners[idx] = None;
                            slot.olc.write_unlock(lv);
                            unmapped = true;
                        } else {
                            // A concurrent `put_page()` raced while flushing; loop and flush newest version.
                            slot.olc.write_unlock(lv);
                        }
                        break;
                    }
                    std::hint::spin_loop();
                }
                if unmapped {
                    break;
                }
            }
            self.evictions.fetch_add(1, Ordering::Relaxed);
            return Ok(idx);
        }
    }

    fn write_frame_to_disk(&self, page: &PageData) -> Result<(), IoError> {
        let mut raw = vec![0u8; self.page_size];
        encode_page_frame(page.page_id, page.epoch, page.kind, &page.payload, &mut raw)?;
        self.io.write_page_raw(page.page_id, &raw)?;
        self.flushes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Flushes every dirty cached page to `StorageIo` in batched 64-page chunks and calls `sync_data()`.
    pub fn flush_all(&self) -> Result<usize, IoError> {
        let mut dirty_slots: Vec<(usize, PageData)> = Vec::new();
        for (idx, slot) in self.frames.iter().enumerate() {
            if slot.dirty.load(Ordering::Acquire) {
                if let Some(pd) = slot.data.read().unwrap().clone() {
                    dirty_slots.push((idx, pd));
                }
            }
        }
        if dirty_slots.is_empty() {
            return Ok(0);
        }
        let mut flushed = 0usize;
        let mut encoded_bufs: Vec<Vec<u8>> = Vec::with_capacity(dirty_slots.len().min(64));
        for chunk in dirty_slots.chunks(64) {
            encoded_bufs.clear();
            for (_, pd) in chunk {
                let mut raw = vec![0u8; self.page_size];
                encode_page_frame(pd.page_id, pd.epoch, pd.kind, &pd.payload, &mut raw)?;
                encoded_bufs.push(raw);
            }
            let batch: Vec<(u64, &[u8])> = chunk
                .iter()
                .zip(encoded_bufs.iter())
                .map(|((_, pd), raw)| (pd.page_id, raw.as_slice()))
                .collect();
            self.io.write_pages_batch(&batch)?;
            for (idx, flushed_pd) in chunk {
                let slot = &self.frames[*idx];
                // Only clear `dirty` under `slot.olc` if the resident frame still matches the exact
                // payload we wrote; concurrent `put_page()` updates keep `dirty == true`.
                loop {
                    if let Some(lv) = slot.olc.try_write_lock() {
                        let unchanged = slot.data.read().unwrap().as_ref().is_some_and(|cur| {
                            cur.page_id == flushed_pd.page_id
                                && cur.epoch == flushed_pd.epoch
                                && Arc::ptr_eq(&cur.payload, &flushed_pd.payload)
                        });
                        if unchanged {
                            slot.dirty.store(false, Ordering::Release);
                        }
                        slot.olc.write_unlock(lv);
                        break;
                    }
                    std::hint::spin_loop();
                }
            }
            self.flushes
                .fetch_add(chunk.len() as u64, Ordering::Relaxed);
            flushed += chunk.len();
        }
        if flushed > 0 {
            self.io.sync_data()?;
        }
        Ok(flushed)
    }

    /// Drops all clean cached pages (used in crash-recovery & restart simulation tests).
    pub fn drop_clean_cache(&self) {
        let mut ev = self.evict_guard.lock().unwrap();
        let mut pt = self.page_table.write().unwrap();
        let mut released = 0usize;
        for (idx, slot) in self.frames.iter().enumerate() {
            if ev.owners[idx].is_none() || slot.dirty.load(Ordering::Acquire) {
                continue;
            }
            loop {
                if let Some(lv) = slot.olc.try_write_lock() {
                    if !slot.dirty.load(Ordering::Acquire) {
                        if let Some(pid) = ev.owners[idx].take() {
                            pt.remove(&pid);
                            *slot.data.write().unwrap() = None;
                            ev.free_slots.push(idx);
                            released += 1;
                        }
                    }
                    slot.olc.write_unlock(lv);
                    break;
                }
                std::hint::spin_loop();
            }
        }
        self.budget.release_frame_permits(released);
    }

    #[inline]
    fn resident_count(&self) -> usize {
        self.page_table.read().unwrap().len()
    }

    pub fn stats(&self) -> BufferPoolStats {
        BufferPoolStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            flushes: self.flushes.load(Ordering::Relaxed),
            cached_pages: self.page_table.read().unwrap().len(),
            capacity_pages: self.frames.len(),
        }
    }
}

impl Drop for BufferPool {
    fn drop(&mut self) {
        if let Ok(ev) = self.evict_guard.lock() {
            let occupied = self.frames.len().saturating_sub(ev.free_slots.len());
            self.budget.release_frame_permits(occupied);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct MemIo {
        page_size: usize,
        pages: Mutex<BTreeMap<u64, Vec<u8>>>,
    }

    impl MemIo {
        fn new(page_size: usize) -> Self {
            Self {
                page_size,
                pages: Mutex::new(BTreeMap::new()),
            }
        }
    }

    impl StorageIo for MemIo {
        fn page_size(&self) -> usize {
            self.page_size
        }
        fn read_page_raw(&self, page_id: u64, buf: &mut [u8]) -> Result<(), IoError> {
            let map = self.pages.lock().unwrap();
            let src = map.get(&page_id).ok_or(IoError::OutOfBounds { page_id })?;
            buf.copy_from_slice(src);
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
            let map = self.pages.lock().unwrap();
            Ok(map
                .keys()
                .max()
                .map_or(0, |m| (m + 1) * self.page_size as u64))
        }
    }

    #[test]
    fn buffer_pool_clock_evicts_and_recovers_dirty_pages() {
        let io = Arc::new(MemIo::new(4096));
        let pool = BufferPool::new(io, 16).unwrap();

        // Write 40 pages into a 16-frame pool -> forces 24 CLOCK evictions with dirty writeback.
        for i in 1..=40u64 {
            let payload = format!("page-{i}").into_bytes();
            pool.put_page(i, 1, PageKind::RowBTreeLeaf, payload)
                .unwrap();
        }
        assert!(pool.stats().evictions >= 24);
        pool.flush_all().unwrap();

        // Verify every single page reads back with intact BLAKE3 checksum.
        for i in 1..=40u64 {
            let pd = pool.fetch_page(i).unwrap();
            assert_eq!(
                pd.payload.as_slice(),
                format!("page-{i}").into_bytes().as_slice()
            );
        }
    }

    #[test]
    fn shared_frame_budget_caps_total_cached_pages_across_9_pools() {
        let budget = FrameBudget::new(64);
        let pools: Vec<Arc<BufferPool>> = (0..9)
            .map(|_| {
                let io = Arc::new(MemIo::new(4096));
                BufferPool::with_shared_budget(io, 64, Arc::clone(&budget)).unwrap()
            })
            .collect();

        // Write 80 pages into each of the 9 pools (720 pages total vs 64-frame shared budget).
        for (db_idx, pool) in pools.iter().enumerate() {
            for p in 1..=80u64 {
                let payload = format!("db-{db_idx}-page-{p}").into_bytes();
                pool.put_page(p, 1, PageKind::RowBTreeLeaf, payload)
                    .unwrap();
                let sum_cached: usize = pools.iter().map(|pl| pl.stats().cached_pages).sum();
                assert!(
                    sum_cached <= 64,
                    "9 pools exceeded 64-frame budget: sum_cached={sum_cached}"
                );
                assert!(budget.cached_pages() <= 64);
            }
        }

        for pool in &pools {
            pool.flush_all().unwrap();
        }

        // Unpinned sequential scans across all 9 pools stay <= 64 frames and preserve all 720 pages.
        for (db_idx, pool) in pools.iter().enumerate() {
            for p in 1..=80u64 {
                let pd = pool.fetch_page_unpinned(p).unwrap();
                assert_eq!(
                    pd.payload.as_slice(),
                    format!("db-{db_idx}-page-{p}").as_bytes()
                );
            }
            let sum_cached: usize = pools.iter().map(|pl| pl.stats().cached_pages).sum();
            assert!(sum_cached <= 64);
        }
    }
}
