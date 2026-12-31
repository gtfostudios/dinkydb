//! BLAKE3 content-addressed Prolly/Merkle tree providing insertion-order-independent
//! canonical structure, automatic structural sharing, O(diff) subtree-skipping diffs,
//! and compact authenticated delta patches.

use std::collections::{BTreeMap, HashMap};

use dinkydb_sec::{blake3_bytes, ct_eq_fixed, merkle_branch_hash, merkle_leaf_hash};

use crate::{KvEntry, SyncError};

/// Canonical empty-tree root digest.
pub const EMPTY_ROOT: [u8; 32] = [0u8; 32];

/// Default content-defined chunking shift (`2^5 = 32` average fan-out).
pub const DEFAULT_FANOUT_BITS: u32 = 5;

/// Hard upper bound on entries/children per node to prevent unbounded chunks on pathological keys.
pub const MAX_CHUNK_LEN: usize = 256;

/// Domain tag for leaf split predicates (distinct from node hashes).
const LEAF_SPLIT_TAG: u64 = 0x5052_4F4C_4C59_4C01;
/// Domain tag for internal branch split predicates.
const BRANCH_SPLIT_TAG: &[u8] = b"dinkydb:prolly:bsplit:v1\0";
/// Magic header for serialized delta sync patches.
const PATCH_MAGIC: &[u8; 8] = b"DKPATCH1";

/// Child pointer inside an internal [`ProllyNode::Branch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchEntry {
    pub min_key: Vec<u8>,
    pub max_key: Vec<u8>,
    pub hash: [u8; 32],
    pub entry_count: u64,
}

/// Immutable content-addressed Prolly tree node stored in [`ChunkStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProllyNode {
    /// Sorted, deduplicated key-value leaf slice (level 0).
    Leaf { entries: Vec<(Vec<u8>, Vec<u8>)> },
    /// Uniform-height internal branch node (`level >= 1`).
    Branch {
        level: u8,
        children: Vec<BranchEntry>,
    },
}

impl ProllyNode {
    /// Returns this node's tree height (`0` for leaves, `>= 1` for branches).
    #[inline]
    pub fn level(&self) -> u8 {
        match self {
            Self::Leaf { .. } => 0,
            Self::Branch { level, .. } => *level,
        }
    }

    /// Returns total logical `(key, value)` entries reachable under this node.
    pub fn entry_count(&self) -> u64 {
        match self {
            Self::Leaf { entries } => entries.len() as u64,
            Self::Branch { children, .. } => children.iter().map(|c| c.entry_count).sum(),
        }
    }

    /// Returns the smallest key stored under this node (panics only on an invalid empty node).
    pub fn min_key(&self) -> &[u8] {
        match self {
            Self::Leaf { entries } => &entries[0].0,
            Self::Branch { children, .. } => &children[0].min_key,
        }
    }

    /// Returns the largest key stored under this node (panics only on an invalid empty node).
    pub fn max_key(&self) -> &[u8] {
        match self {
            Self::Leaf { entries } => &entries[entries.len() - 1].0,
            Self::Branch { children, .. } => &children[children.len() - 1].max_key,
        }
    }

    /// Computes the canonical domain-separated BLAKE3 Merkle digest for this node.
    pub fn compute_hash(&self) -> [u8; 32] {
        match self {
            Self::Leaf { entries } => {
                let mut buf = Vec::with_capacity(entries.len() * 32);
                buf.extend_from_slice(&(entries.len() as u32).to_le_bytes());
                for (k, v) in entries {
                    buf.extend_from_slice(&(k.len() as u32).to_le_bytes());
                    buf.extend_from_slice(k);
                    buf.extend_from_slice(&(v.len() as u32).to_le_bytes());
                    buf.extend_from_slice(v);
                }
                merkle_leaf_hash(0, &buf)
            }
            Self::Branch { children, .. } => {
                let hashes: Vec<[u8; 32]> = children.iter().map(|c| c.hash).collect();
                merkle_branch_hash(&hashes)
            }
        }
    }

    /// Serializes this content-addressed Prolly node into deterministic binary bytes (`PNOD1`).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"PNOD1");
        match self {
            Self::Leaf { entries } => {
                out.push(0);
                out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
                for (k, v) in entries {
                    out.extend_from_slice(&(k.len() as u32).to_le_bytes());
                    out.extend_from_slice(k);
                    out.extend_from_slice(&(v.len() as u32).to_le_bytes());
                    out.extend_from_slice(v);
                }
            }
            Self::Branch { level, children } => {
                out.push(1);
                out.push(*level);
                out.extend_from_slice(&(children.len() as u32).to_le_bytes());
                for c in children {
                    out.extend_from_slice(&(c.min_key.len() as u32).to_le_bytes());
                    out.extend_from_slice(&c.min_key);
                    out.extend_from_slice(&(c.max_key.len() as u32).to_le_bytes());
                    out.extend_from_slice(&c.max_key);
                    out.extend_from_slice(&c.hash);
                    out.extend_from_slice(&c.entry_count.to_le_bytes());
                }
            }
        }
        out
    }

    /// Decodes a [`ProllyNode`] from bytes produced by [`Self::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, SyncError> {
        if bytes.len() < 6 || &bytes[0..5] != b"PNOD1" {
            return Err(SyncError::CorruptChunk("invalid Prolly node header"));
        }
        let kind = bytes[5];
        let mut pos = 6usize;
        match kind {
            0 => {
                let count = read_u32_le(bytes, &mut pos)? as usize;
                let mut entries = Vec::with_capacity(count.min(MAX_CHUNK_LEN));
                for _ in 0..count {
                    let k = read_lp_bytes(bytes, &mut pos)
                        .map_err(|_| SyncError::CorruptChunk("truncated leaf key"))?;
                    let v = read_lp_bytes(bytes, &mut pos)
                        .map_err(|_| SyncError::CorruptChunk("truncated leaf value"))?;
                    entries.push((k, v));
                }
                if pos != bytes.len() {
                    return Err(SyncError::CorruptChunk("trailing bytes in leaf chunk"));
                }
                Ok(Self::Leaf { entries })
            }
            1 => {
                let level = *bytes
                    .get(pos)
                    .ok_or(SyncError::CorruptChunk("missing branch level"))?;
                pos += 1;
                let count = read_u32_le(bytes, &mut pos)? as usize;
                let mut children = Vec::with_capacity(count.min(MAX_CHUNK_LEN));
                for _ in 0..count {
                    let min_key = read_lp_bytes(bytes, &mut pos)
                        .map_err(|_| SyncError::CorruptChunk("truncated branch min_key"))?;
                    let max_key = read_lp_bytes(bytes, &mut pos)
                        .map_err(|_| SyncError::CorruptChunk("truncated branch max_key"))?;
                    let hash_end = pos
                        .checked_add(32)
                        .ok_or(SyncError::CorruptChunk("branch hash overflow"))?;
                    let hash: [u8; 32] = bytes
                        .get(pos..hash_end)
                        .ok_or(SyncError::CorruptChunk("truncated branch child hash"))?
                        .try_into()
                        .map_err(|_| SyncError::CorruptChunk("invalid branch child hash"))?;
                    pos = hash_end;
                    let cnt_end = pos
                        .checked_add(8)
                        .ok_or(SyncError::CorruptChunk("entry_count overflow"))?;
                    let cnt_bytes: [u8; 8] = bytes
                        .get(pos..cnt_end)
                        .ok_or(SyncError::CorruptChunk("truncated entry_count"))?
                        .try_into()
                        .map_err(|_| SyncError::CorruptChunk("invalid entry_count"))?;
                    let entry_count = u64::from_le_bytes(cnt_bytes);
                    pos = cnt_end;
                    children.push(BranchEntry {
                        min_key,
                        max_key,
                        hash,
                        entry_count,
                    });
                }
                if pos != bytes.len() {
                    return Err(SyncError::CorruptChunk("trailing bytes in branch chunk"));
                }
                Ok(Self::Branch { level, children })
            }
            _ => Err(SyncError::CorruptChunk("unknown Prolly node kind")),
        }
    }
}

fn read_u32_le(buf: &[u8], pos: &mut usize) -> Result<u32, SyncError> {
    let end = pos
        .checked_add(4)
        .ok_or(SyncError::CorruptChunk("length overflow"))?;
    let slice: [u8; 4] = buf
        .get(*pos..end)
        .ok_or(SyncError::CorruptChunk("unexpected EOF reading u32"))?
        .try_into()
        .map_err(|_| SyncError::CorruptChunk("invalid u32 length"))?;
    *pos = end;
    Ok(u32::from_le_bytes(slice))
}

/// Content-addressed chunk store mapping BLAKE3 digests to immutable [`ProllyNode`]s.
/// Identical subtrees across branches or commits share a single stored entry automatically.
#[derive(Debug, Clone, Default)]
pub struct ChunkStore {
    nodes: HashMap<[u8; 32], ProllyNode>,
}

impl ChunkStore {
    #[inline]
    pub fn new() -> Self {
        Self {
            nodes: HashMap::new(),
        }
    }

    /// Inserts `node` under its canonical BLAKE3 digest (deduplicating automatically).
    pub fn put(&mut self, node: ProllyNode) -> [u8; 32] {
        let hash = node.compute_hash();
        self.nodes.entry(hash).or_insert(node);
        hash
    }

    /// Looks up an immutable node by its 32-byte BLAKE3 digest.
    #[inline]
    pub fn get(&self, hash: &[u8; 32]) -> Option<&ProllyNode> {
        self.nodes.get(hash)
    }

    #[inline]
    pub fn contains(&self, hash: &[u8; 32]) -> bool {
        self.nodes.contains_key(hash)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Copies any chunks present in `other` that are missing from `self`, returning the copied count.
    pub fn merge_from(&mut self, other: &ChunkStore) -> usize {
        let mut copied = 0usize;
        for (h, node) in &other.nodes {
            if let std::collections::hash_map::Entry::Vacant(slot) = self.nodes.entry(*h) {
                slot.insert(node.clone());
                copied += 1;
            }
        }
        copied
    }

    /// Counts how many content-addressed chunks are shared between `self` and `other`.
    pub fn shared_chunks(&self, other: &ChunkStore) -> usize {
        self.nodes
            .keys()
            .filter(|h| other.nodes.contains_key(*h))
            .count()
    }

    /// Iterates over all stored `(blake3_hash, node)` entries.
    pub fn iter(&self) -> impl Iterator<Item = (&[u8; 32], &ProllyNode)> {
        self.nodes.iter()
    }

    /// Inserts `node` after verifying its canonical BLAKE3 digest equals `expected_hash`.
    pub fn insert_verified(
        &mut self,
        expected_hash: [u8; 32],
        node: ProllyNode,
    ) -> Result<(), SyncError> {
        let actual = node.compute_hash();
        if !ct_eq_fixed(&actual, &expected_hash) {
            return Err(SyncError::CorruptChunk(
                "Prolly chunk BLAKE3 digest mismatch",
            ));
        }
        self.nodes.insert(expected_hash, node);
        Ok(())
    }
}

/// Single key-level mutation produced by [`ProllyTree::diff`] and serialized in delta patches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffOp {
    Insert { key: Vec<u8>, value: Vec<u8> },
    Update { key: Vec<u8>, value: Vec<u8> },
    Delete { key: Vec<u8> },
}

impl DiffOp {
    /// Returns the mutated key.
    #[inline]
    pub fn key(&self) -> &[u8] {
        match self {
            Self::Insert { key, .. } | Self::Update { key, .. } | Self::Delete { key } => key,
        }
    }
}

/// Output of [`ProllyTree::diff`], pairing key-level operations with subtree-skip telemetry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffResult {
    pub ops: Vec<DiffOp>,
    /// Number of identical-hash child subtrees skipped in O(1) without descending.
    pub subtrees_skipped: usize,
    /// Total leaf entries covered by skipped subtrees.
    pub entries_skipped: u64,
    /// Number of nodes opened from [`ChunkStore`] while computing this diff.
    pub nodes_visited: usize,
}

impl DiffResult {
    /// Fraction of encountered subtrees skipped via hash equality (`0.0..=1.0`).
    pub fn skip_ratio(&self) -> f64 {
        let denom = self.subtrees_skipped + self.nodes_visited;
        if denom == 0 {
            1.0
        } else {
            self.subtrees_skipped as f64 / denom as f64
        }
    }
}

/// Decoded delta sync patch linking a base root hash to a verified target root hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncPatch {
    pub base_root: [u8; 32],
    pub target_root: [u8; 32],
    pub ops: Vec<DiffOp>,
}

/// Stateless operations over BLAKE3 content-addressed Prolly trees stored in a [`ChunkStore`].
pub struct ProllyTree;

impl ProllyTree {
    /// Builds a canonical Prolly tree from sorted `(key, value)` entries using [`DEFAULT_FANOUT_BITS`].
    /// Duplicate keys resolve deterministically to the last entry so output depends solely on map state.
    pub fn from_sorted_entries(store: &mut ChunkStore, entries: &[(Vec<u8>, Vec<u8>)]) -> [u8; 32] {
        Self::from_sorted_entries_with_bits(store, entries, DEFAULT_FANOUT_BITS)
    }

    /// Builds a canonical Prolly tree using a custom content-defined boundary shift (`fanout_bits`).
    /// Average chunk fan-out is `2^fanout_bits` (clamped to `1..=16`).
    pub fn from_sorted_entries_with_bits(
        store: &mut ChunkStore,
        entries: &[(Vec<u8>, Vec<u8>)],
        fanout_bits: u32,
    ) -> [u8; 32] {
        if entries.is_empty() {
            return EMPTY_ROOT;
        }
        let bits = fanout_bits.clamp(1, 16);
        let mask = (1u32 << bits) - 1;

        // 1. Deduplicate sorted keys (last write wins) without reordering already-sorted input.
        let normalized = normalize_sorted(entries);
        if normalized.is_empty() {
            return EMPTY_ROOT;
        }

        // 2. Partition leaf stream using content-defined BLAKE3 boundary predicate over `(key, value)`.
        let mut current_level: Vec<BranchEntry> = Vec::new();
        let mut chunk: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for (k, v) in normalized {
            let split = is_entry_boundary(&k, &v, mask) || chunk.len() + 1 >= MAX_CHUNK_LEN;
            chunk.push((k, v));
            if split {
                current_level.push(store_leaf(store, std::mem::take(&mut chunk)));
            }
        }
        if !chunk.is_empty() {
            current_level.push(store_leaf(store, chunk));
        }

        // 3. Build internal uniform-height branch levels bottom-up until a single root remains.
        let mut level: u8 = 1;
        while current_level.len() > 1 {
            let mut next_level: Vec<BranchEntry> = Vec::new();
            let mut group: Vec<BranchEntry> = Vec::new();
            for child in current_level {
                let split = is_branch_boundary(level, &child.hash, mask)
                    || group.len() + 1 >= MAX_CHUNK_LEN;
                group.push(child);
                if split {
                    next_level.push(store_branch(store, level, std::mem::take(&mut group)));
                }
            }
            if !group.is_empty() {
                next_level.push(store_branch(store, level, group));
            }
            current_level = next_level;
            level = level.saturating_add(1);
        }

        current_level[0].hash
    }

    /// Constant-time root hash equality check (`O(1)`).
    #[inline]
    pub fn root_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
        ct_eq_fixed(a, b)
    }

    /// Point lookup in `O(log N)` traversing content-addressed nodes from `root`.
    pub fn get(store: &ChunkStore, root: &[u8; 32], key: &[u8]) -> Option<Vec<u8>> {
        if *root == EMPTY_ROOT {
            return None;
        }
        let mut cur = *root;
        loop {
            let node = store.get(&cur)?;
            match node {
                ProllyNode::Leaf { entries } => {
                    let idx = entries
                        .binary_search_by(|(k, _)| k.as_slice().cmp(key))
                        .ok()?;
                    return Some(entries[idx].1.clone());
                }
                ProllyNode::Branch { children, .. } => {
                    let idx = children.partition_point(|c| c.max_key.as_slice() < key);
                    let child = children.get(idx)?;
                    if child.min_key.as_slice() > key {
                        return None;
                    }
                    cur = child.hash;
                }
            }
        }
    }

    /// Materializes all `(key, value)` pairs in sorted key order.
    pub fn scan_all(store: &ChunkStore, root: &[u8; 32]) -> Result<Vec<KvEntry>, SyncError> {
        let mut out = Vec::new();
        if *root == EMPTY_ROOT {
            return Ok(out);
        }
        collect_entries(store, root, &mut out)?;
        Ok(out)
    }

    /// Computes total leaf entries stored under `root` in `O(1)` from root metadata.
    pub fn entry_count(store: &ChunkStore, root: &[u8; 32]) -> Result<u64, SyncError> {
        if *root == EMPTY_ROOT {
            return Ok(0);
        }
        Ok(load_node(store, root)?.entry_count())
    }

    /// Counts distinct content-addressed nodes reachable from `root`.
    pub fn node_count(store: &ChunkStore, root: &[u8; 32]) -> Result<usize, SyncError> {
        if *root == EMPTY_ROOT {
            return Ok(0);
        }
        let mut count = 0usize;
        count_nodes_rec(store, root, &mut count)?;
        Ok(count)
    }

    /// Counts leaf nodes reachable from `root`.
    pub fn leaf_count(store: &ChunkStore, root: &[u8; 32]) -> Result<usize, SyncError> {
        if *root == EMPTY_ROOT {
            return Ok(0);
        }
        let mut count = 0usize;
        count_leaves_rec(store, root, &mut count)?;
        Ok(count)
    }

    /// Computes the minimal sorted key diff converting `root_a` into `root_b`.
    /// Identical-hash subtrees are skipped in `O(1)` without descending, even after
    /// local chunk-boundary shifts resync at the next canonical boundary.
    pub fn diff(
        store: &ChunkStore,
        root_a: &[u8; 32],
        root_b: &[u8; 32],
    ) -> Result<DiffResult, SyncError> {
        if Self::root_equal(root_a, root_b) {
            let entries_skipped = if *root_a == EMPTY_ROOT {
                0
            } else {
                load_node(store, root_a)?.entry_count()
            };
            return Ok(DiffResult {
                ops: Vec::new(),
                subtrees_skipped: usize::from(*root_a != EMPTY_ROOT),
                entries_skipped,
                nodes_visited: 0,
            });
        }

        let mut ops = Vec::new();
        let mut subtrees_skipped = 0usize;
        let mut entries_skipped = 0u64;
        let mut nodes_visited = 0usize;

        // Fast paths when one side is empty.
        if *root_a == EMPTY_ROOT {
            let mut entries = Vec::new();
            collect_entries(store, root_b, &mut entries)?;
            for (key, value) in entries {
                ops.push(DiffOp::Insert { key, value });
            }
            return Ok(DiffResult {
                ops,
                subtrees_skipped: 0,
                entries_skipped: 0,
                nodes_visited: 1,
            });
        }
        if *root_b == EMPTY_ROOT {
            let mut entries = Vec::new();
            collect_entries(store, root_a, &mut entries)?;
            for (key, _) in entries {
                ops.push(DiffOp::Delete { key });
            }
            return Ok(DiffResult {
                ops,
                subtrees_skipped: 0,
                entries_skipped: 0,
                nodes_visited: 1,
            });
        }

        // 1. Initialize dual key-ordered tree cursors.
        let mut ca = TreeCursor::new(store, root_a, &mut nodes_visited)?;
        let mut cb = TreeCursor::new(store, root_b, &mut nodes_visited)?;

        // 2. Walk both trees simultaneously, skipping identical-hash subtrees immediately.
        while !ca.is_done() && !cb.is_done() {
            // Exact subtree match at matching height when positioned at node starts.
            if ca.at_node_start()
                && cb.at_node_start()
                && ca.current_level() == cb.current_level()
                && ct_eq_fixed(&ca.current_hash(), &cb.current_hash())
            {
                subtrees_skipped += 1;
                entries_skipped += ca.current_entry_count();
                ca.advance_node();
                cb.advance_node();
                continue;
            }

            let la = ca.current_level();
            let lb = cb.current_level();

            if la > 0 && lb > 0 {
                if ca.current_max_key() < cb.current_min_key() {
                    emit_subtree_deletes(store, &ca.current_hash(), &mut ops, &mut nodes_visited)?;
                    ca.advance_node();
                } else if cb.current_max_key() < ca.current_min_key() {
                    emit_subtree_inserts(store, &cb.current_hash(), &mut ops, &mut nodes_visited)?;
                    cb.advance_node();
                } else if la > lb {
                    ca.descend(store, &mut nodes_visited)?;
                } else if lb > la {
                    cb.descend(store, &mut nodes_visited)?;
                } else if ca.current_min_key() < cb.current_min_key() {
                    ca.descend(store, &mut nodes_visited)?;
                } else if cb.current_min_key() < ca.current_min_key() {
                    cb.descend(store, &mut nodes_visited)?;
                } else {
                    ca.descend(store, &mut nodes_visited)?;
                    cb.descend(store, &mut nodes_visited)?;
                }
            } else if la > 0 && lb == 0 {
                if ca.current_max_key() < cb.current_min_key() {
                    emit_subtree_deletes(store, &ca.current_hash(), &mut ops, &mut nodes_visited)?;
                    ca.advance_node();
                } else if cb.at_node_start() && cb.current_max_key() < ca.current_min_key() {
                    emit_subtree_inserts(store, &cb.current_hash(), &mut ops, &mut nodes_visited)?;
                    cb.advance_node();
                } else if !cb.at_node_start() && cb.current_key() < ca.current_min_key() {
                    let (k, v) = cb.current_entry();
                    ops.push(DiffOp::Insert {
                        key: k.to_vec(),
                        value: v.to_vec(),
                    });
                    cb.advance_entry();
                } else {
                    ca.descend(store, &mut nodes_visited)?;
                }
            } else if lb > 0 && la == 0 {
                if cb.current_max_key() < ca.current_min_key() {
                    emit_subtree_inserts(store, &cb.current_hash(), &mut ops, &mut nodes_visited)?;
                    cb.advance_node();
                } else if ca.at_node_start() && ca.current_max_key() < cb.current_min_key() {
                    emit_subtree_deletes(store, &ca.current_hash(), &mut ops, &mut nodes_visited)?;
                    ca.advance_node();
                } else if !ca.at_node_start() && ca.current_key() < cb.current_min_key() {
                    ops.push(DiffOp::Delete {
                        key: ca.current_key().to_vec(),
                    });
                    ca.advance_entry();
                } else {
                    cb.descend(store, &mut nodes_visited)?;
                }
            } else {
                // Both cursors point at level-0 leaf subtrees with differing hashes.
                // Ensure both leaf bodies are loaded before comparing individual entries.
                if !ca.is_in_leaf() {
                    ca.descend(store, &mut nodes_visited)?;
                }
                if !cb.is_in_leaf() {
                    cb.descend(store, &mut nodes_visited)?;
                }
                let (ka, va) = ca.current_entry();
                let (kb, vb) = cb.current_entry();
                match ka.cmp(kb) {
                    std::cmp::Ordering::Less => {
                        ops.push(DiffOp::Delete { key: ka.to_vec() });
                        ca.advance_entry();
                    }
                    std::cmp::Ordering::Greater => {
                        ops.push(DiffOp::Insert {
                            key: kb.to_vec(),
                            value: vb.to_vec(),
                        });
                        cb.advance_entry();
                    }
                    std::cmp::Ordering::Equal => {
                        if va != vb {
                            ops.push(DiffOp::Update {
                                key: kb.to_vec(),
                                value: vb.to_vec(),
                            });
                        }
                        ca.advance_entry();
                        cb.advance_entry();
                    }
                }
            }
        }

        // 3. Drain any tail remaining exclusively on one side.
        while !ca.is_done() {
            if ca.at_node_start() {
                emit_subtree_deletes(store, &ca.current_hash(), &mut ops, &mut nodes_visited)?;
                ca.advance_node();
            } else {
                ops.push(DiffOp::Delete {
                    key: ca.current_key().to_vec(),
                });
                ca.advance_entry();
            }
        }
        while !cb.is_done() {
            if cb.at_node_start() {
                emit_subtree_inserts(store, &cb.current_hash(), &mut ops, &mut nodes_visited)?;
                cb.advance_node();
            } else {
                let (k, v) = cb.current_entry();
                ops.push(DiffOp::Insert {
                    key: k.to_vec(),
                    value: v.to_vec(),
                });
                cb.advance_entry();
            }
        }

        Ok(DiffResult {
            ops,
            subtrees_skipped,
            entries_skipped,
            nodes_visited,
        })
    }

    /// Applies `ops` onto `base_root` and rebuilds the resulting canonical Prolly tree.
    pub fn apply_diff(
        store: &mut ChunkStore,
        base_root: &[u8; 32],
        ops: &[DiffOp],
    ) -> Result<[u8; 32], SyncError> {
        Self::apply_diff_with_bits(store, base_root, ops, DEFAULT_FANOUT_BITS)
    }

    /// Applies `ops` onto `base_root` using a custom `fanout_bits` shift.
    pub fn apply_diff_with_bits(
        store: &mut ChunkStore,
        base_root: &[u8; 32],
        ops: &[DiffOp],
        fanout_bits: u32,
    ) -> Result<[u8; 32], SyncError> {
        if ops.is_empty() {
            return Ok(*base_root);
        }
        let mut map: BTreeMap<Vec<u8>, Vec<u8>> =
            Self::scan_all(store, base_root)?.into_iter().collect();
        for op in ops {
            match op {
                DiffOp::Insert { key, value } | DiffOp::Update { key, value } => {
                    map.insert(key.clone(), value.clone());
                }
                DiffOp::Delete { key } => {
                    map.remove(key);
                }
            }
        }
        let entries: Vec<(Vec<u8>, Vec<u8>)> = map.into_iter().collect();
        Ok(Self::from_sorted_entries_with_bits(
            store,
            &entries,
            fanout_bits,
        ))
    }

    /// Decodes, verifies base root, applies `patch_bytes`, and verifies the resulting target root.
    pub fn apply_patch(
        store: &mut ChunkStore,
        base_root: &[u8; 32],
        patch_bytes: &[u8],
    ) -> Result<[u8; 32], SyncError> {
        Self::apply_patch_with_bits(store, base_root, patch_bytes, DEFAULT_FANOUT_BITS)
    }

    /// Same as [`Self::apply_patch`] with a custom `fanout_bits` shift.
    pub fn apply_patch_with_bits(
        store: &mut ChunkStore,
        base_root: &[u8; 32],
        patch_bytes: &[u8],
        fanout_bits: u32,
    ) -> Result<[u8; 32], SyncError> {
        let patch = decode_patch(patch_bytes)?;
        if !ct_eq_fixed(&patch.base_root, base_root) {
            return Err(SyncError::PatchBaseMismatch);
        }
        let new_root = Self::apply_diff_with_bits(store, base_root, &patch.ops, fanout_bits)?;
        if !ct_eq_fixed(&new_root, &patch.target_root) {
            return Err(SyncError::PatchRootMismatch);
        }
        Ok(new_root)
    }
}

/// Encodes a delta sync patch with a trailing BLAKE3 integrity digest.
///
/// Format: `[DKPATCH1: 8B][base_root: 32B][target_root: 32B][op_count: u32][ops...][blake3: 32B]`.
pub fn encode_patch(base_root: &[u8; 32], target_root: &[u8; 32], ops: &[DiffOp]) -> Vec<u8> {
    let est = 8 + 32 + 32 + 4 + ops.len() * 24 + 32;
    let mut out = Vec::with_capacity(est);
    out.extend_from_slice(PATCH_MAGIC);
    out.extend_from_slice(base_root);
    out.extend_from_slice(target_root);
    out.extend_from_slice(&(ops.len() as u32).to_le_bytes());

    for op in ops {
        match op {
            DiffOp::Insert { key, value } => {
                out.push(1);
                out.extend_from_slice(&(key.len() as u32).to_le_bytes());
                out.extend_from_slice(key);
                out.extend_from_slice(&(value.len() as u32).to_le_bytes());
                out.extend_from_slice(value);
            }
            DiffOp::Update { key, value } => {
                out.push(2);
                out.extend_from_slice(&(key.len() as u32).to_le_bytes());
                out.extend_from_slice(key);
                out.extend_from_slice(&(value.len() as u32).to_le_bytes());
                out.extend_from_slice(value);
            }
            DiffOp::Delete { key } => {
                out.push(3);
                out.extend_from_slice(&(key.len() as u32).to_le_bytes());
                out.extend_from_slice(key);
            }
        }
    }

    let digest = blake3_bytes(&out);
    out.extend_from_slice(&digest);
    out
}

/// Decodes and authenticates a binary delta sync patch produced by [`encode_patch`].
pub fn decode_patch(bytes: &[u8]) -> Result<SyncPatch, SyncError> {
    const HEADER_LEN: usize = 8 + 32 + 32 + 4;
    const TRAILER_LEN: usize = 32;
    if bytes.len() < HEADER_LEN + TRAILER_LEN {
        return Err(SyncError::InvalidPatch("patch buffer truncated"));
    }
    if &bytes[0..8] != PATCH_MAGIC {
        return Err(SyncError::InvalidPatch("invalid patch magic header"));
    }

    // Verify trailing BLAKE3 digest in constant time before trusting any field length.
    let body = &bytes[..bytes.len() - TRAILER_LEN];
    let stored_tag: [u8; 32] = bytes[bytes.len() - TRAILER_LEN..].try_into().unwrap();
    let expected_tag = blake3_bytes(body);
    if !ct_eq_fixed(&stored_tag, &expected_tag) {
        return Err(SyncError::InvalidPatch("patch BLAKE3 checksum mismatch"));
    }

    let base_root: [u8; 32] = body[8..40].try_into().unwrap();
    let target_root: [u8; 32] = body[40..72].try_into().unwrap();
    let op_count = u32::from_le_bytes(body[72..76].try_into().unwrap()) as usize;

    let mut pos = HEADER_LEN;
    let mut ops = Vec::with_capacity(op_count.min(1024));
    for _ in 0..op_count {
        let tag = *body
            .get(pos)
            .ok_or(SyncError::InvalidPatch("unexpected EOF reading op tag"))?;
        pos += 1;
        let key = read_lp_bytes(body, &mut pos)?;
        let op = match tag {
            1 => {
                let value = read_lp_bytes(body, &mut pos)?;
                DiffOp::Insert { key, value }
            }
            2 => {
                let value = read_lp_bytes(body, &mut pos)?;
                DiffOp::Update { key, value }
            }
            3 => DiffOp::Delete { key },
            _ => return Err(SyncError::InvalidPatch("unknown diff op tag")),
        };
        ops.push(op);
    }

    if pos != body.len() {
        return Err(SyncError::InvalidPatch(
            "trailing unexpected bytes in patch",
        ));
    }
    Ok(SyncPatch {
        base_root,
        target_root,
        ops,
    })
}

fn read_lp_bytes(buf: &[u8], pos: &mut usize) -> Result<Vec<u8>, SyncError> {
    let end_len = pos
        .checked_add(4)
        .ok_or(SyncError::InvalidPatch("length overflow"))?;
    let len_slice = buf
        .get(*pos..end_len)
        .ok_or(SyncError::InvalidPatch("unexpected EOF reading length"))?;
    let len = u32::from_le_bytes(len_slice.try_into().unwrap()) as usize;
    *pos = end_len;

    let end_data = pos
        .checked_add(len)
        .ok_or(SyncError::InvalidPatch("payload overflow"))?;
    let data = buf
        .get(*pos..end_data)
        .ok_or(SyncError::InvalidPatch("unexpected EOF reading payload"))?;
    *pos = end_data;
    Ok(data.to_vec())
}

/// Content-defined leaf chunk boundary using domain-separated BLAKE3 digest of `(key, value)`.
fn is_entry_boundary(key: &[u8], value: &[u8], mask: u32) -> bool {
    let mut buf = Vec::with_capacity(8 + key.len() + value.len());
    buf.extend_from_slice(&(key.len() as u32).to_le_bytes());
    buf.extend_from_slice(key);
    buf.extend_from_slice(&(value.len() as u32).to_le_bytes());
    buf.extend_from_slice(value);
    let digest = merkle_leaf_hash(LEAF_SPLIT_TAG, &buf);
    (u32::from_le_bytes(digest[0..4].try_into().unwrap()) & mask) == 0
}

/// Content-defined internal branch boundary using BLAKE3 over `(level, child_hash)` (zero heap alloc).
fn is_branch_boundary(level: u8, child_hash: &[u8; 32], mask: u32) -> bool {
    let mut stack = [0u8; 64];
    let tag_len = BRANCH_SPLIT_TAG.len();
    let total = tag_len + 1 + 32;
    debug_assert!(total <= stack.len());
    stack[..tag_len].copy_from_slice(BRANCH_SPLIT_TAG);
    stack[tag_len] = level;
    stack[tag_len + 1..total].copy_from_slice(child_hash);
    let digest = blake3_bytes(&stack[..total]);
    (u32::from_le_bytes(digest[0..4].try_into().unwrap()) & mask) == 0
}

fn normalize_sorted(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let is_sorted = entries.windows(2).all(|w| w[0].0 <= w[1].0);
    let mut owned = if is_sorted {
        entries.to_vec()
    } else {
        let mut sorted = entries.to_vec();
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        sorted
    };
    let mut out: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(owned.len());
    for (k, v) in owned.drain(..) {
        if let Some(last) = out.last_mut() {
            if last.0 == k {
                last.1 = v;
                continue;
            }
        }
        out.push((k, v));
    }
    out
}

fn store_leaf(store: &mut ChunkStore, entries: Vec<(Vec<u8>, Vec<u8>)>) -> BranchEntry {
    let min_key = entries[0].0.clone();
    let max_key = entries[entries.len() - 1].0.clone();
    let entry_count = entries.len() as u64;
    let hash = store.put(ProllyNode::Leaf { entries });
    BranchEntry {
        min_key,
        max_key,
        hash,
        entry_count,
    }
}

fn store_branch(store: &mut ChunkStore, level: u8, children: Vec<BranchEntry>) -> BranchEntry {
    let min_key = children[0].min_key.clone();
    let max_key = children[children.len() - 1].max_key.clone();
    let entry_count = children.iter().map(|c| c.entry_count).sum();
    let hash = store.put(ProllyNode::Branch { level, children });
    BranchEntry {
        min_key,
        max_key,
        hash,
        entry_count,
    }
}

fn load_node<'a>(store: &'a ChunkStore, hash: &[u8; 32]) -> Result<&'a ProllyNode, SyncError> {
    store.get(hash).ok_or_else(|| SyncError::MissingChunk {
        hash_hex: crate::hex_32(hash),
    })
}

fn collect_entries(
    store: &ChunkStore,
    hash: &[u8; 32],
    out: &mut Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<(), SyncError> {
    match load_node(store, hash)? {
        ProllyNode::Leaf { entries } => {
            out.extend(entries.iter().cloned());
        }
        ProllyNode::Branch { children, .. } => {
            for child in children {
                collect_entries(store, &child.hash, out)?;
            }
        }
    }
    Ok(())
}

fn emit_subtree_deletes(
    store: &ChunkStore,
    hash: &[u8; 32],
    ops: &mut Vec<DiffOp>,
    visited: &mut usize,
) -> Result<(), SyncError> {
    *visited += 1;
    match load_node(store, hash)? {
        ProllyNode::Leaf { entries } => {
            for (k, _) in entries {
                ops.push(DiffOp::Delete { key: k.clone() });
            }
        }
        ProllyNode::Branch { children, .. } => {
            for child in children {
                emit_subtree_deletes(store, &child.hash, ops, visited)?;
            }
        }
    }
    Ok(())
}

fn emit_subtree_inserts(
    store: &ChunkStore,
    hash: &[u8; 32],
    ops: &mut Vec<DiffOp>,
    visited: &mut usize,
) -> Result<(), SyncError> {
    *visited += 1;
    match load_node(store, hash)? {
        ProllyNode::Leaf { entries } => {
            for (k, v) in entries {
                ops.push(DiffOp::Insert {
                    key: k.clone(),
                    value: v.clone(),
                });
            }
        }
        ProllyNode::Branch { children, .. } => {
            for child in children {
                emit_subtree_inserts(store, &child.hash, ops, visited)?;
            }
        }
    }
    Ok(())
}

fn count_nodes_rec(
    store: &ChunkStore,
    hash: &[u8; 32],
    count: &mut usize,
) -> Result<(), SyncError> {
    *count += 1;
    if let ProllyNode::Branch { children, .. } = load_node(store, hash)? {
        for child in children {
            count_nodes_rec(store, &child.hash, count)?;
        }
    }
    Ok(())
}

fn count_leaves_rec(
    store: &ChunkStore,
    hash: &[u8; 32],
    count: &mut usize,
) -> Result<(), SyncError> {
    match load_node(store, hash)? {
        ProllyNode::Leaf { .. } => *count += 1,
        ProllyNode::Branch { children, .. } => {
            for child in children {
                count_leaves_rec(store, &child.hash, count)?;
            }
        }
    }
    Ok(())
}

struct CursorFrame<'a> {
    hash: [u8; 32],
    node: &'a ProllyNode,
    idx: usize,
}

/// Stack cursor positioned either at an un-descended child subtree of a `Branch`,
/// or at an entry inside a `Leaf`.
struct TreeCursor<'a> {
    frames: Vec<CursorFrame<'a>>,
}

impl<'a> TreeCursor<'a> {
    fn new(store: &'a ChunkStore, root: &[u8; 32], visited: &mut usize) -> Result<Self, SyncError> {
        *visited += 1;
        let node = load_node(store, root)?;
        Ok(Self {
            frames: vec![CursorFrame {
                hash: *root,
                node,
                idx: 0,
            }],
        })
    }

    #[inline]
    fn is_done(&self) -> bool {
        self.frames.is_empty()
    }

    /// True when the top stack frame is a loaded `Leaf` node.
    #[inline]
    fn is_in_leaf(&self) -> bool {
        matches!(self.frames.last(), Some(top) if matches!(top.node, ProllyNode::Leaf { .. }))
    }

    /// True whenever the cursor sits at the exact start of a whole node (branch child or leaf[0]).
    #[inline]
    fn at_node_start(&self) -> bool {
        let top = self.frames.last().unwrap();
        match top.node {
            ProllyNode::Branch { .. } => true,
            ProllyNode::Leaf { .. } => top.idx == 0,
        }
    }

    #[inline]
    fn current_level(&self) -> u8 {
        let top = self.frames.last().unwrap();
        match top.node {
            ProllyNode::Branch { level, .. } => level - 1,
            ProllyNode::Leaf { .. } => 0,
        }
    }

    #[inline]
    fn current_hash(&self) -> [u8; 32] {
        let top = self.frames.last().unwrap();
        match top.node {
            ProllyNode::Branch { children, .. } => children[top.idx].hash,
            ProllyNode::Leaf { .. } => top.hash,
        }
    }

    #[inline]
    fn current_entry_count(&self) -> u64 {
        let top = self.frames.last().unwrap();
        match top.node {
            ProllyNode::Branch { children, .. } => children[top.idx].entry_count,
            ProllyNode::Leaf { entries } => entries.len() as u64,
        }
    }

    #[inline]
    fn current_min_key(&self) -> &[u8] {
        let top = self.frames.last().unwrap();
        match top.node {
            ProllyNode::Branch { children, .. } => &children[top.idx].min_key,
            ProllyNode::Leaf { entries } => &entries[top.idx].0,
        }
    }

    #[inline]
    fn current_max_key(&self) -> &[u8] {
        let top = self.frames.last().unwrap();
        match top.node {
            ProllyNode::Branch { children, .. } => &children[top.idx].max_key,
            ProllyNode::Leaf { entries } => &entries[entries.len() - 1].0,
        }
    }

    #[inline]
    fn current_key(&self) -> &[u8] {
        let top = self.frames.last().unwrap();
        match top.node {
            ProllyNode::Leaf { entries } => &entries[top.idx].0,
            ProllyNode::Branch { children, .. } => &children[top.idx].min_key,
        }
    }

    #[inline]
    fn current_entry(&self) -> (&[u8], &[u8]) {
        let top = self.frames.last().unwrap();
        match top.node {
            ProllyNode::Leaf { entries } => (&entries[top.idx].0, &entries[top.idx].1),
            ProllyNode::Branch { .. } => unreachable!("current_entry called on branch frame"),
        }
    }

    fn descend(&mut self, store: &'a ChunkStore, visited: &mut usize) -> Result<(), SyncError> {
        let child_hash = match self.frames.last().unwrap().node {
            ProllyNode::Branch { children, .. } => {
                let top = self.frames.last().unwrap();
                children[top.idx].hash
            }
            ProllyNode::Leaf { .. } => return Ok(()),
        };
        *visited += 1;
        let child_node = load_node(store, &child_hash)?;
        self.frames.push(CursorFrame {
            hash: child_hash,
            node: child_node,
            idx: 0,
        });
        Ok(())
    }

    /// Advances past the current un-descended branch child or leaf.
    fn advance_node(&mut self) {
        if let Some(top) = self.frames.last() {
            if matches!(top.node, ProllyNode::Leaf { .. }) {
                self.frames.pop();
            }
        }
        while let Some(top) = self.frames.last_mut() {
            if let ProllyNode::Branch { children, .. } = top.node {
                top.idx += 1;
                if top.idx < children.len() {
                    return;
                }
            }
            self.frames.pop();
        }
    }

    /// Advances past the current leaf entry, popping up when the leaf ends.
    fn advance_entry(&mut self) {
        let leaf_done = if let Some(top) = self.frames.last_mut() {
            if let ProllyNode::Leaf { entries } = top.node {
                top.idx += 1;
                top.idx >= entries.len()
            } else {
                false
            }
        } else {
            false
        };
        if leaf_done {
            self.advance_node();
        }
    }
}
