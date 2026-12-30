//! Bottom-up sorted bulk-load and monotonic right-edge batch-append fast paths for [`BTree`]
//! (`#![forbid(unsafe_code)]`).
//!
//! Eliminates per-row root-to-leaf descent, per-row hint rebuilding, and per-row lock acquisition
//! during bulk imports and large checkpoints:
//! - Packs sorted `(key, value)` entries into **92%-full** [`LeafNode`]s in ONE linear pass
//!   (recomputing metadata/hints once per leaf, never per row).
//! - Links sibling `next_leaf` pointers directly during packing.
//! - Builds parent [`InnerNode`] levels **bottom-up** using [`shortest_separator`] in ONE linear
//!   pass per tree level.
//! - Populates `MementoFilter` in bulk under a single lock and flushes dirty pages once via
//!   [`BTree::flush_dirty`].

use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};

use dinkydb_io::PageKind;
use dinkydb_math::MementoFilter;

use crate::btree::{
    key_head, shortest_separator, BTree, CachedNode, InnerNode, LeafEntry, LeafNode, LeafValue,
    NodeArc, HINT_COUNT, INLINE_VALUE_THRESHOLD,
};
use crate::CoreError;

/// Default target fill factor (92%) leaving 8% headroom for subsequent updates before splitting.
pub const BULK_FILL_PERCENT: usize = 92;

/// Minimum batch size at which `StorageEngine::checkpoint` switches from row-by-row inserts
/// to bottom-up `bulk_load_sorted`.
pub const CHECKPOINT_BULK_THRESHOLD: usize = 64;

/// Summary metadata for a single node at a level during bottom-up inner construction.
struct LevelNode {
    page_id: u64,
    min_key: Vec<u8>,
    max_key: Vec<u8>,
}

/// Returns `true` if `kvs` is sorted in non-decreasing key order (`k[i] <= k[i+1]`).
#[inline]
fn is_non_decreasing(kvs: &[(Vec<u8>, Vec<u8>)]) -> bool {
    kvs.windows(2).all(|w| w[0].0 <= w[1].0)
}

/// Computes the byte budget for a 92%-full leaf or inner page.
#[inline]
fn target_fill_bytes(max_payload: usize, min_floor: usize) -> usize {
    ((max_payload * BULK_FILL_PERCENT) / 100)
        .max(min_floor)
        .min(max_payload)
}

impl BTree {
    /// Bottom-up sorted bulk-load fast path.
    ///
    /// - When the B+Tree is empty and `sorted_kvs` is sorted in non-decreasing key order, packs
    ///   92%-full leaves in ONE linear pass, links `next_leaf` pointers, builds parent inner
    ///   levels bottom-up via `shortest_separator`, bulk-populates `MementoFilter`, and writes
    ///   dirty pages once via `flush_dirty()`.
    /// - When the B+Tree is non-empty, delegates to [`Self::apply_sorted_batch`] (which fast-paths
    ///   strictly monotonic right-edge appends and falls back safely for overlapping keys).
    pub fn bulk_load_sorted(&self, sorted_kvs: &[(Vec<u8>, Vec<u8>)]) -> Result<usize, CoreError> {
        if sorted_kvs.is_empty() {
            return Ok(0);
        }
        if self.is_empty()? && is_non_decreasing(sorted_kvs) {
            self.bulk_load_into_empty_owned(sorted_kvs.to_vec())
        } else {
            self.apply_sorted_batch(sorted_kvs)
        }
    }

    /// Zero-copy owned variant of [`Self::bulk_load_sorted`] used by `StorageEngine::bulk_insert_table`
    /// and `StorageEngine::checkpoint` to avoid cloning every key and value Vec.
    pub(crate) fn bulk_load_sorted_owned(
        &self,
        sorted_kvs: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<usize, CoreError> {
        if sorted_kvs.is_empty() {
            return Ok(0);
        }
        if self.is_empty()? && is_non_decreasing(&sorted_kvs) {
            self.bulk_load_into_empty_owned(sorted_kvs)
        } else {
            self.apply_sorted_batch(&sorted_kvs)
        }
    }

    /// Applies a batch of sorted `(key, value)` pairs with a fast path for empty trees AND
    /// monotonic right-edge appends (`sorted_kvs[0].0 > rightmost_max_key`), falling back to
    /// standard `put()` for overlapping or unsorted inputs.
    pub fn apply_sorted_batch(
        &self,
        sorted_kvs: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<usize, CoreError> {
        if sorted_kvs.is_empty() {
            return Ok(0);
        }
        if is_non_decreasing(sorted_kvs) {
            if self.is_empty()? {
                return self.bulk_load_into_empty_owned(sorted_kvs.to_vec());
            }
            if let Some(applied) = self.try_append_sorted_right_edge(sorted_kvs)? {
                return Ok(applied);
            }
        }
        // Fallback for non-monotonic or overlapping batches.
        for (k, v) in sorted_kvs {
            self.put(k, v)?;
        }
        self.flush_dirty()?;
        Ok(sorted_kvs.len())
    }

    /// Returns `true` if this B+Tree has zero entries (single empty root leaf).
    pub fn is_empty(&self) -> Result<bool, CoreError> {
        let root_pid = self.root_page();
        let root_arc = self.get_or_load_node(root_pid)?;
        let guard = root_arc.read().unwrap();
        Ok(matches!(
            &*guard,
            CachedNode::Leaf(leaf) if leaf.entries.is_empty() && leaf.next_leaf == 0
        ))
    }

    /// Core O(N) bottom-up bulk builder for an empty B+Tree (moves owned keys/values with zero clones).
    fn bulk_load_into_empty_owned(
        &self,
        sorted_kvs: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<usize, CoreError> {
        let ep = self.next_epoch();
        let max_payload = self.max_payload_bytes();
        let leaf_target = target_fill_bytes(max_payload, LeafNode::BASE_HEADER_BYTES + 64);

        // 1. Pack sorted entries sequentially into 92%-full LeafNodes, reusing existing empty root_pid.
        let mut cur_pid = self.root_page();
        let mut cur_leaf = LeafNode::new(ep);
        cur_leaf.entries.reserve(256);
        let mut leaves: Vec<(u64, LeafNode)> = Vec::with_capacity((sorted_kvs.len() / 256).max(4));
        let mut all_u64 = true;
        let mut unique_count = 0usize;

        for (key, value) in sorted_kvs {
            if key.len() != 8 {
                all_u64 = false;
            }
            let leaf_val = if value.len() > INLINE_VALUE_THRESHOLD {
                self.write_blob_chain(&value, ep)?
            } else {
                LeafValue::Inline(value)
            };
            let entry_sz = LeafNode::entry_encoded_size(&key, &leaf_val);

            // Last-write-wins deduplication for duplicate adjacent keys in sorted input.
            if let Some(last) = cur_leaf.entries.last_mut() {
                if last.key == key {
                    let old_sz = LeafNode::entry_encoded_size(&last.key, &last.val);
                    last.val = leaf_val;
                    cur_leaf.byte_size = cur_leaf.byte_size.saturating_sub(old_sz) + entry_sz;
                    continue;
                }
            }

            if !cur_leaf.entries.is_empty() && cur_leaf.byte_size + entry_sz > leaf_target {
                let next_pid = self.pool.alloc_page_id();
                cur_leaf.next_leaf = next_pid;
                cur_leaf.rebuild_hints();
                leaves.push((cur_pid, cur_leaf));
                cur_pid = next_pid;
                cur_leaf = LeafNode::new(ep);
                cur_leaf.entries.reserve(256);
            }

            let head = key_head(&key);
            cur_leaf.entries.push(LeafEntry {
                head,
                key,
                val: leaf_val,
            });
            cur_leaf.byte_size += entry_sz;
            unique_count += 1;
        }

        cur_leaf.rebuild_hints();
        leaves.push((cur_pid, cur_leaf));

        // 2. Build bottom-up InnerNode levels using `shortest_separator()` in ONE linear pass per level.
        let level0: Vec<LevelNode> = leaves
            .iter()
            .map(|(pid, leaf)| LevelNode {
                page_id: *pid,
                min_key: leaf.entries.first().unwrap().key.clone(),
                max_key: leaf.entries.last().unwrap().key.clone(),
            })
            .collect();

        let (new_root_pid, inners) = self.build_inner_levels(level0, ep, max_payload);

        // 3. Bulk-populate MementoFilter under a single write lock for 8-byte u64-keyed tables.
        self.u64_keyed.store(all_u64, Ordering::Relaxed);
        {
            let mut mf_guard = self.memento.write().unwrap();
            if all_u64 {
                let mut mf = MementoFilter::new(10, 16).unwrap();
                for (_, leaf) in &leaves {
                    for e in &leaf.entries {
                        let k_u64 = u64::from_be_bytes(e.key.as_slice().try_into().unwrap());
                        mf.insert(k_u64);
                    }
                }
                *mf_guard = Some(mf);
            } else {
                *mf_guard = None;
            }
        }

        // 4. Encode all freshly built pages directly into BufferPool once (avoids RwLock churn),
        //    then keep only `new_root_pid` swizzled so large bulk loads never spike decoded heap!
        let mut root_entry: Option<(u64, NodeArc)> = None;
        for (pid, mut leaf) in leaves {
            self.pool
                .put_page(pid, leaf.epoch, PageKind::RowBTreeLeaf, leaf.encode())?;
            leaf.dirty = false;
            if pid == new_root_pid {
                root_entry = Some((pid, Arc::new(RwLock::new(CachedNode::Leaf(leaf)))));
            }
        }
        for (pid, mut inner) in inners {
            self.pool
                .put_page(pid, inner.epoch, PageKind::RowBTreeInner, inner.encode())?;
            inner.dirty = false;
            if pid == new_root_pid {
                root_entry = Some((pid, Arc::new(RwLock::new(CachedNode::Inner(inner)))));
            }
        }
        self.set_root_page(new_root_pid);
        self.replace_swizzled_nodes(root_entry.into_iter().collect());
        self.cache.ahi.write().unwrap().clear();

        // 5. Ensure zero residual dirty pages remain.
        self.flush_dirty()?;
        Ok(unique_count)
    }

    /// Monotonic right-edge append fast path for non-empty B+Trees (`sorted_kvs[0].0 > max_key`).
    /// Returns `Ok(None)` if the batch overlaps existing keys (caller should fall back).
    fn try_append_sorted_right_edge(
        &self,
        sorted_kvs: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<Option<usize>, CoreError> {
        // 1. Descend along the rightmost spine to locate the rightmost leaf and its parent chain.
        let mut spine: Vec<u64> = Vec::new();
        let mut cur_pid = self.root_page();
        let right_leaf_arc = loop {
            let arc = self.get_or_load_node(cur_pid)?;
            let next_child = {
                let guard = arc.read().unwrap();
                match &*guard {
                    CachedNode::Leaf(_) => None,
                    CachedNode::Inner(inner) => Some(*inner.children.last().unwrap()),
                }
            };
            match next_child {
                None => break arc,
                Some(child) => {
                    spine.push(cur_pid);
                    cur_pid = child;
                }
            }
        };
        let right_leaf_pid = cur_pid;

        // Verify strictly monotonic right-edge condition against the rightmost leaf's max key.
        {
            let guard = right_leaf_arc.read().unwrap();
            let CachedNode::Leaf(leaf) = &*guard else {
                return Err(CoreError::InvalidSuperblock("expected rightmost leaf"));
            };
            if let Some(last) = leaf.entries.last() {
                if sorted_kvs[0].0 <= last.key {
                    return Ok(None);
                }
            }
        }

        let ep = self.next_epoch();
        let max_payload = self.max_payload_bytes();
        let leaf_target = target_fill_bytes(max_payload, LeafNode::BASE_HEADER_BYTES + 64);

        // 2. Materialize entries (deduplicating adjacent identical keys) and pack into existing
        //    rightmost leaf's remaining headroom, then into brand-new 92%-full LeafNodes.
        let mut all_u64 = self.u64_keyed.load(Ordering::Relaxed);
        let mut new_leaves: Vec<(u64, LeafNode)> = Vec::new();
        let mut added_u64_keys: Vec<u64> = Vec::new();
        let mut unique_count = 0usize;

        let prev_leaf_max: Vec<u8>;
        {
            let mut guard = right_leaf_arc.write().unwrap();
            let CachedNode::Leaf(right_leaf) = &mut *guard else {
                return Err(CoreError::InvalidSuperblock("expected rightmost leaf"));
            };

            let mut cur_new: Option<(u64, LeafNode)> = None;
            let mut last_inserted_key: Option<Vec<u8>> = None;

            for (key, value) in sorted_kvs {
                if key.len() != 8 {
                    all_u64 = false;
                }
                let leaf_val = if value.len() > INLINE_VALUE_THRESHOLD {
                    self.write_blob_chain(value, ep)?
                } else {
                    LeafValue::Inline(value.clone())
                };
                let entry_sz = LeafNode::entry_encoded_size(key, &leaf_val);

                // Deduplicate adjacent equal keys within the incoming batch.
                if last_inserted_key.as_deref() == Some(key.as_slice()) {
                    if let Some((_, ref mut nl)) = cur_new {
                        if let Some(last) = nl.entries.last_mut() {
                            let old_sz = LeafNode::entry_encoded_size(&last.key, &last.val);
                            last.val = leaf_val;
                            nl.byte_size = nl.byte_size.saturating_sub(old_sz) + entry_sz;
                        }
                    } else if let Some(last) = right_leaf.entries.last_mut() {
                        let old_sz = LeafNode::entry_encoded_size(&last.key, &last.val);
                        last.val = leaf_val;
                        right_leaf.byte_size =
                            right_leaf.byte_size.saturating_sub(old_sz) + entry_sz;
                    }
                    continue;
                }

                if cur_new.is_none() && right_leaf.byte_size + entry_sz <= leaf_target {
                    right_leaf.entries.push(LeafEntry {
                        head: key_head(key),
                        key: key.clone(),
                        val: leaf_val,
                    });
                    right_leaf.byte_size += entry_sz;
                    right_leaf.epoch = ep;
                    right_leaf.dirty = true;
                } else {
                    let need_fresh = match &cur_new {
                        None => true,
                        Some((_, nl)) => {
                            !nl.entries.is_empty() && nl.byte_size + entry_sz > leaf_target
                        }
                    };
                    if need_fresh {
                        let next_pid = self.pool.alloc_page_id();
                        if let Some((prev_pid, mut prev_nl)) = cur_new.take() {
                            prev_nl.next_leaf = next_pid;
                            prev_nl.recompute_meta();
                            new_leaves.push((prev_pid, prev_nl));
                        } else {
                            right_leaf.next_leaf = next_pid;
                            right_leaf.epoch = ep;
                            right_leaf.dirty = true;
                        }
                        cur_new = Some((next_pid, LeafNode::new(ep)));
                    }
                    let (_, nl) = cur_new.as_mut().unwrap();
                    nl.entries.push(LeafEntry {
                        head: key_head(key),
                        key: key.clone(),
                        val: leaf_val,
                    });
                    nl.byte_size += entry_sz;
                }

                if all_u64 {
                    added_u64_keys.push(u64::from_be_bytes(key.as_slice().try_into().unwrap()));
                }
                last_inserted_key = Some(key.clone());
                unique_count += 1;
            }

            if let Some((pid, mut nl)) = cur_new {
                nl.recompute_meta();
                new_leaves.push((pid, nl));
            }
            right_leaf.recompute_meta();
            prev_leaf_max = right_leaf.entries.last().unwrap().key.clone();
        }

        // 3. Build `(sep_key, new_leaf_pid)` additions and install new leaves into `self.nodes`.
        let mut additions: Vec<(Vec<u8>, u64)> = Vec::with_capacity(new_leaves.len());
        let mut prev_max = prev_leaf_max;
        for (pid, leaf) in &new_leaves {
            let sep = shortest_separator(&prev_max, &leaf.entries[0].key);
            additions.push((sep, *pid));
            prev_max = leaf.entries.last().unwrap().key.clone();
        }
        if !new_leaves.is_empty() {
            let batch: Vec<(u64, NodeArc)> = new_leaves
                .into_iter()
                .map(|(pid, leaf)| (pid, Arc::new(RwLock::new(CachedNode::Leaf(leaf)))))
                .collect();
            self.insert_swizzled_batch(batch);
        }

        // 4. Attach any new leaves onto the right spine of InnerNodes (splitting upward if needed).
        if !additions.is_empty() {
            self.append_right_spine(&spine, right_leaf_pid, additions, ep, max_payload)?;
        }

        // 5. Update MementoFilter in bulk under a single write lock.
        if !all_u64 {
            self.u64_keyed.store(false, Ordering::Relaxed);
        } else if self.u64_keyed.load(Ordering::Relaxed) && !added_u64_keys.is_empty() {
            let mut mf_guard = self.memento.write().unwrap();
            let mf = mf_guard.get_or_insert_with(|| MementoFilter::new(10, 16).unwrap());
            for k in added_u64_keys {
                mf.insert(k);
            }
        }

        // 6. Flush dirty nodes once.
        self.flush_dirty()?;
        Ok(Some(unique_count))
    }

    /// Builds `InnerNode` levels bottom-up from a non-empty level of `(page_id, min_key, max_key)`
    /// entries until a single root page remains.
    fn build_inner_levels(
        &self,
        mut level: Vec<LevelNode>,
        ep: u64,
        max_payload: usize,
    ) -> (u64, Vec<(u64, InnerNode)>) {
        let inner_target = target_fill_bytes(max_payload, 64);
        let mut all_inners: Vec<(u64, InnerNode)> = Vec::new();

        while level.len() > 1 {
            // Compute separators between adjacent nodes at this level.
            let seps: Vec<Vec<u8>> = level
                .windows(2)
                .map(|w| shortest_separator(&w[0].max_key, &w[1].min_key))
                .collect();

            let mut next_level: Vec<LevelNode> = Vec::new();
            let total = level.len();
            let mut i = 0usize;

            while i < total {
                let first_min = level[i].min_key.clone();
                let mut children = vec![level[i].page_id];
                let mut keys: Vec<Vec<u8>> = Vec::new();
                let mut heads: Vec<u32> = Vec::new();
                let mut cur_bytes = 8 + 8; // header(8) + first child(8)
                let mut last_idx = i;
                i += 1;

                while i < total {
                    let sep = &seps[i - 1];
                    let add_bytes = 8 + 2 + sep.len();
                    let remaining_after = total - (i + 1);

                    // Avoid leaving a solitary 1-child orphan at the tail of this level:
                    // if only 1 child remains after this one and it fits in the 8% headroom, keep
                    // packing; otherwise stop one child early so the trailing node has >= 2 children.
                    if cur_bytes + add_bytes > inner_target && children.len() >= 2 {
                        if remaining_after == 0 && cur_bytes + add_bytes <= max_payload {
                            // Absorb final child within headroom.
                        } else {
                            break;
                        }
                    }
                    if remaining_after == 1
                        && children.len() >= 2
                        && cur_bytes + add_bytes + 8 + 2 + seps[i].len() > max_payload
                    {
                        break;
                    }

                    heads.push(key_head(sep));
                    keys.push(sep.clone());
                    children.push(level[i].page_id);
                    cur_bytes += add_bytes;
                    last_idx = i;
                    i += 1;
                }

                let inner_pid = self.pool.alloc_page_id();
                let inner =
                    InnerNode::new(ep, heads, keys, children, true, self.next_access_tick());
                all_inners.push((inner_pid, inner));
                next_level.push(LevelNode {
                    page_id: inner_pid,
                    min_key: first_min,
                    max_key: level[last_idx].max_key.clone(),
                });
            }
            level = next_level;
        }

        (level[0].page_id, all_inners)
    }

    /// Attaches strictly-greater `(sep_key, child_pid)` entries onto the right spine of an
    /// existing tree, splitting right-edge `InnerNode`s upward if they exceed `max_payload`.
    fn append_right_spine(
        &self,
        spine: &[u64],
        leftmost_child_pid: u64,
        additions: Vec<(Vec<u8>, u64)>,
        ep: u64,
        max_payload: usize,
    ) -> Result<(), CoreError> {
        let inner_target = target_fill_bytes(max_payload, 64);

        if spine.is_empty() {
            // We are above the current root: build one or more inner levels over
            // `[leftmost_child_pid, additions...]` using the separators already computed.
            let mut children = Vec::with_capacity(1 + additions.len());
            let mut seps = Vec::with_capacity(additions.len());
            children.push(leftmost_child_pid);
            for (sep, pid) in additions {
                seps.push(sep);
                children.push(pid);
            }
            let new_root = self.build_inner_levels_from_seps(children, seps, ep, max_payload);
            self.set_root_page(new_root);
            return Ok(());
        }

        let parent_pid = *spine.last().unwrap();
        let parent_arc = self.get_or_load_node(parent_pid)?;

        // Combine parent's existing children/keys with the new right-edge additions.
        let mut promoted: Vec<(Vec<u8>, u64)> = Vec::new();
        let mut new_siblings: Vec<(u64, InnerNode)> = Vec::new();

        {
            let mut guard = parent_arc.write().unwrap();
            let CachedNode::Inner(parent) = &mut *guard else {
                return Err(CoreError::InvalidSuperblock("expected inner node on spine"));
            };

            // Fast path: all additions fit directly into `parent`.
            let extra_bytes: usize = additions.iter().map(|(s, _)| 8 + 2 + s.len()).sum();
            if parent.encoded_size() + extra_bytes <= max_payload {
                for (sep, pid) in additions {
                    parent.heads.push(key_head(&sep));
                    parent.keys.push(sep);
                    parent.children.push(pid);
                }
                parent.epoch = ep;
                parent.dirty = true;
                return Ok(());
            }

            // Overflow: pack `parent` up to `inner_target`, then emit right-sibling `InnerNode`s.
            let mut all_children = std::mem::take(&mut parent.children);
            let mut all_seps = std::mem::take(&mut parent.keys);
            parent.heads.clear();

            for (sep, pid) in additions {
                all_seps.push(sep);
                all_children.push(pid);
            }

            let total = all_children.len();
            // Fill `parent` first (keeping at least 2 children).
            let mut idx = 0usize;
            parent.children.push(all_children[0]);
            let mut cur_bytes = 8 + 8;
            idx += 1;
            while idx < total {
                let sep = &all_seps[idx - 1];
                let add = 8 + 2 + sep.len();
                let remaining_after = total - (idx + 1);
                if cur_bytes + add > inner_target && parent.children.len() >= 2 {
                    break;
                }
                // Reserve at least 2 children for the next sibling if we won't finish here.
                if remaining_after == 1 && parent.children.len() >= 2 {
                    let final_add = add + 8 + 2 + all_seps[idx].len();
                    if cur_bytes + final_add > max_payload {
                        break;
                    }
                }
                parent.heads.push(key_head(sep));
                parent.keys.push(sep.clone());
                parent.children.push(all_children[idx]);
                cur_bytes += add;
                idx += 1;
            }
            parent.epoch = ep;
            parent.dirty = true;

            // Emit right-sibling `InnerNode`s for remaining children `all_children[idx..]`.
            while idx < total {
                let promo_sep = all_seps[idx - 1].clone();
                let mut sib_children = vec![all_children[idx]];
                let mut sib_keys: Vec<Vec<u8>> = Vec::new();
                let mut sib_heads: Vec<u32> = Vec::new();
                let mut sib_bytes = 8 + 8;
                idx += 1;

                while idx < total {
                    let sep = &all_seps[idx - 1];
                    let add = 8 + 2 + sep.len();
                    let remaining_after = total - (idx + 1);
                    if sib_bytes + add > inner_target && sib_children.len() >= 2 {
                        if remaining_after == 0 && sib_bytes + add <= max_payload {
                            // Absorb final child in headroom.
                        } else {
                            break;
                        }
                    }
                    if remaining_after == 1
                        && sib_children.len() >= 2
                        && sib_bytes + add + 8 + 2 + all_seps[idx].len() > max_payload
                    {
                        break;
                    }
                    sib_heads.push(key_head(sep));
                    sib_keys.push(sep.clone());
                    sib_children.push(all_children[idx]);
                    sib_bytes += add;
                    idx += 1;
                }

                let sib_pid = self.pool.alloc_page_id();
                new_siblings.push((
                    sib_pid,
                    InnerNode::new(
                        ep,
                        sib_heads,
                        sib_keys,
                        sib_children,
                        true,
                        self.next_access_tick(),
                    ),
                ));
                promoted.push((promo_sep, sib_pid));
            }
        }

        if !new_siblings.is_empty() {
            let batch: Vec<(u64, NodeArc)> = new_siblings
                .into_iter()
                .map(|(pid, sib)| (pid, Arc::new(RwLock::new(CachedNode::Inner(sib)))))
                .collect();
            self.insert_swizzled_batch(batch);
        }

        if !promoted.is_empty() {
            self.append_right_spine(
                &spine[..spine.len() - 1],
                parent_pid,
                promoted,
                ep,
                max_payload,
            )?;
        }
        Ok(())
    }

    /// Builds inner levels upward from explicit `(children, separators)` where
    /// `seps.len() + 1 == children.len()`, installing all created inner nodes into `self.nodes`.
    fn build_inner_levels_from_seps(
        &self,
        mut children: Vec<u64>,
        mut seps: Vec<Vec<u8>>,
        ep: u64,
        max_payload: usize,
    ) -> u64 {
        let inner_target = target_fill_bytes(max_payload, 64);
        let mut created: Vec<(u64, InnerNode)> = Vec::new();

        while children.len() > 1 {
            let total = children.len();
            let mut next_children: Vec<u64> = Vec::new();
            let mut next_seps: Vec<Vec<u8>> = Vec::new();
            let mut idx = 0usize;

            while idx < total {
                if !next_children.is_empty() {
                    next_seps.push(seps[idx - 1].clone());
                }
                let mut node_children = vec![children[idx]];
                let mut node_keys: Vec<Vec<u8>> = Vec::new();
                let mut node_heads: Vec<u32> = Vec::new();
                let mut cur_bytes = 8 + 8;
                idx += 1;

                while idx < total {
                    let sep = &seps[idx - 1];
                    let add = 8 + 2 + sep.len();
                    let remaining_after = total - (idx + 1);
                    if cur_bytes + add > inner_target && node_children.len() >= 2 {
                        if remaining_after == 0 && cur_bytes + add <= max_payload {
                            // Absorb final child within headroom.
                        } else {
                            break;
                        }
                    }
                    if remaining_after == 1
                        && node_children.len() >= 2
                        && cur_bytes + add + 8 + 2 + seps[idx].len() > max_payload
                    {
                        break;
                    }
                    node_heads.push(key_head(sep));
                    node_keys.push(sep.clone());
                    node_children.push(children[idx]);
                    cur_bytes += add;
                    idx += 1;
                }

                let inner_pid = self.pool.alloc_page_id();
                created.push((
                    inner_pid,
                    InnerNode::new(
                        ep,
                        node_heads,
                        node_keys,
                        node_children,
                        true,
                        self.next_access_tick(),
                    ),
                ));
                next_children.push(inner_pid);
            }

            children = next_children;
            seps = next_seps;
        }

        if !created.is_empty() {
            let batch: Vec<(u64, NodeArc)> = created
                .into_iter()
                .map(|(pid, inner)| (pid, Arc::new(RwLock::new(CachedNode::Inner(inner)))))
                .collect();
            self.insert_swizzled_batch(batch);
        }
        children[0]
    }
}

// Keep unused-import lint clean if HINT_COUNT is referenced only for leaf invariants in tests.
#[allow(dead_code)]
const _LEAF_HINT_COUNT_CHECK: usize = HINT_COUNT;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        encode_u64_key, DinkyConfig, DurabilityMode, IsolationMode, NamedProfile, StorageEngine,
    };
    use dinkydb_io::{BufferPool, PosixFileIo, PosixWalIo, DEFAULT_PAGE_SIZE};
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    fn unique_tmp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("dinkydb-bulk-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn bulk_load_sorted_20k_exact_persistent_compact_and_fast() {
        let dir = unique_tmp_dir("20k");
        let db_path = dir.join("bulk20k.dinky");
        let wal_path = dir.join("bulk20k.wal");

        let mut cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
        cfg.durability = DurabilityMode::CheckpointSync;
        cfg.page_size_bytes = DEFAULT_PAGE_SIZE;

        // Build 20,000 sorted rows with 8B keys and 24B payloads (compact time-series/OLTP row).
        let rows = 20_000u64;
        let kvs: Vec<(Vec<u8>, Vec<u8>)> = (1..=rows)
            .map(|i| {
                let mut val = Vec::with_capacity(24);
                val.extend_from_slice(&(1_766_000_000u64 + i * 2).to_le_bytes());
                val.extend_from_slice(&(i % 2).to_le_bytes());
                val.extend_from_slice(&format!("n{:07}", i % 500).into_bytes());
                (encode_u64_key(i).to_vec(), val)
            })
            .collect();

        let io = Arc::new(PosixFileIo::open(&db_path, cfg.page_size_bytes).unwrap());
        let wal = Arc::new(PosixWalIo::open(&wal_path).unwrap());
        let engine = StorageEngine::open(io, wal, cfg.clone()).unwrap();
        engine.create_table("events").unwrap();

        let input_kvs = kvs.clone();
        let t0 = Instant::now();
        let inserted = engine.bulk_insert_table("events", input_kvs).unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(inserted, rows as usize);

        let file_bytes = std::fs::metadata(&db_path).unwrap().len();
        let file_mib = file_bytes as f64 / (1024.0 * 1024.0);
        let elapsed_ms = elapsed.as_secs_f64() * 1000.0;
        eprintln!(
            "[bulk_load_20k] rows={rows} elapsed={elapsed_ms:.2} ms ({:.0} rows/s) size={file_mib:.3} MiB ({file_bytes} B)",
            rows as f64 / elapsed.as_secs_f64()
        );
        assert!(
            file_mib < 0.90,
            "expected < 0.90 MiB footprint for 20k bulk-loaded rows, got {file_mib:.3} MiB ({file_bytes} B)"
        );

        // In release builds, verify fast load+checkpoint latency (60 ms ceiling allows for
        // parallel workspace `fdatasync` contention while still catching real regressions).
        #[cfg(not(debug_assertions))]
        assert!(
            elapsed_ms < 60.0,
            "expected < 60 ms release bulk load+checkpoint, got {elapsed_ms:.2} ms",
        );

        // Verify point lookups, missing-key Memento pruning, and range scans before reopen.
        {
            let mut tx = engine.begin(IsolationMode::Si);
            for probe in [1u64, 2, 1_000, 10_000, 19_999, 20_000] {
                let got = tx.get("events", &encode_u64_key(probe)).unwrap();
                assert_eq!(got.as_deref(), Some(kvs[(probe - 1) as usize].1.as_slice()));
            }
            assert_eq!(tx.get("events", &encode_u64_key(999_999)).unwrap(), None);
            let rng = tx
                .scan_range("events", &encode_u64_key(5_000), &encode_u64_key(5_999))
                .unwrap();
            assert_eq!(rng.len(), 1_000);
            assert_eq!(rng[0].0, encode_u64_key(5_000));
            assert_eq!(rng[999].0, encode_u64_key(5_999));
        }

        // Reopen from cold disk to verify 100% BLAKE3 + Catalog + Superblock persistence.
        drop(engine);
        let io2 = Arc::new(PosixFileIo::open(&db_path, cfg.page_size_bytes).unwrap());
        let wal2 = Arc::new(PosixWalIo::open(&wal_path).unwrap());
        let reopened = StorageEngine::open(io2, wal2, cfg).unwrap();
        let mut tx = reopened.begin(IsolationMode::Si);
        let all = tx
            .scan_range("events", &encode_u64_key(0), &encode_u64_key(u64::MAX))
            .unwrap();
        assert_eq!(all.len(), rows as usize);
        assert_eq!(all[0], kvs[0]);
        assert_eq!(all[19_999], kvs[19_999]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn checkpoint_uses_bulk_load_fast_path_and_right_edge_append() {
        let dir = unique_tmp_dir("ckpt");
        let db_path = dir.join("ckpt.dinky");
        let wal_path = dir.join("ckpt.wal");

        let mut cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
        cfg.durability = DurabilityMode::CheckpointSync;

        let io = Arc::new(PosixFileIo::open(&db_path, cfg.page_size_bytes).unwrap());
        let wal = Arc::new(PosixWalIo::open(&wal_path).unwrap());
        let engine = StorageEngine::open(io, wal, cfg.clone()).unwrap();
        engine.create_table("q").unwrap();

        // Batch 1: 500 rows into empty table via normal MVCC transaction + checkpoint (>= 64).
        {
            let mut tx = engine.begin(IsolationMode::Si);
            for i in 1..=500u64 {
                tx.put("q", &encode_u64_key(i), format!("row-{i:04}").as_bytes())
                    .unwrap();
            }
            tx.commit().unwrap();
        }
        assert_eq!(engine.checkpoint().unwrap(), 500);

        // Batch 2: 500 monotonic right-edge rows via checkpoint (exercises right-edge fast path).
        {
            let mut tx = engine.begin(IsolationMode::Si);
            for i in 501..=1_000u64 {
                tx.put("q", &encode_u64_key(i), format!("row-{i:04}").as_bytes())
                    .unwrap();
            }
            tx.commit().unwrap();
        }
        assert_eq!(engine.checkpoint().unwrap(), 500);

        // Verify all 1,000 rows + cold reopen.
        drop(engine);
        let io2 = Arc::new(PosixFileIo::open(&db_path, cfg.page_size_bytes).unwrap());
        let wal2 = Arc::new(PosixWalIo::open(&wal_path).unwrap());
        let reopened = StorageEngine::open(io2, wal2, cfg).unwrap();
        let mut tx = reopened.begin(IsolationMode::Si);
        let all = tx
            .scan_range("q", &encode_u64_key(1), &encode_u64_key(1_000))
            .unwrap();
        assert_eq!(all.len(), 1_000);
        for i in 1..=1_000u64 {
            assert_eq!(all[(i - 1) as usize].0, encode_u64_key(i));
            assert_eq!(all[(i - 1) as usize].1, format!("row-{i:04}").as_bytes());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bulk_load_multi_level_small_pages_blobs_and_dedup() {
        let dir = unique_tmp_dir("small4k");
        let db_path = dir.join("small4k.dinky");
        let io = Arc::new(PosixFileIo::open(&db_path, 4096).unwrap());
        let pool = Arc::new(BufferPool::new(io, 128).unwrap());
        let tree = BTree::create(pool.clone()).unwrap();

        // 4 KiB pages + 3,000 rows forces a 3-level B+Tree (root -> inner -> inner -> leaf).
        let mut batch: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(3_005);
        for i in 0..3_000u64 {
            let k = encode_u64_key(i).to_vec();
            let v = if i == 1_234 {
                vec![0xCD; 6_000] // BlobExtent out-of-line blob
            } else {
                format!("payload-value-{i:05}").into_bytes()
            };
            batch.push((k.clone(), v));
            if i == 500 {
                // Adjacent duplicate key: last value must win!
                batch.push((k, b"override-500".to_vec()));
            }
        }

        let loaded = tree.bulk_load_sorted(&batch).unwrap();
        assert_eq!(loaded, 3_000);

        // Append another 1,500 monotonic right-edge rows on the multi-level tree.
        let batch2: Vec<(Vec<u8>, Vec<u8>)> = (3_000..4_500u64)
            .map(|i| {
                (
                    encode_u64_key(i).to_vec(),
                    format!("payload-value-{i:05}").into_bytes(),
                )
            })
            .collect();
        let appended = tree.apply_sorted_batch(&batch2).unwrap();
        assert_eq!(appended, 1_500);

        // Persist and reload from cold BufferPool.
        let root = tree.root_page();
        pool.flush_all().unwrap();
        pool.drop_clean_cache();

        let reopened = BTree::open(pool, root, 999);
        assert_eq!(
            reopened.get(&encode_u64_key(500)).unwrap(),
            Some(b"override-500".to_vec())
        );
        assert_eq!(
            reopened.get(&encode_u64_key(1_234)).unwrap(),
            Some(vec![0xCD; 6_000])
        );
        assert_eq!(
            reopened.get(&encode_u64_key(4_499)).unwrap(),
            Some(b"payload-value-04499".to_vec())
        );
        let all = reopened.scan_all().unwrap();
        assert_eq!(all.len(), 4_500);
        for (idx, (k, _)) in all.iter().enumerate() {
            assert_eq!(k.as_slice(), &encode_u64_key(idx as u64));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
