//! Single-layer Vamana proximity graph index using RaBitQ 1-bit fast routing,
//! exact `f32` reranking, tombstone deletion with lazy compaction, and binary persistence.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
use std::sync::Mutex;

use crate::rabitq::{exact_l2_sq, RaBitQCode, RaBitQCodebook, RotatedQuery};
use crate::{ScoredDoc, SearchError};

const VAMANA_MAGIC: &[u8; 4] = b"DVAM";
const VAMANA_VERSION: u16 = 1;
const DEFAULT_SEED: u64 = 0x51A7_9E37_79B9_7F4A;
const COMPACT_MIN_TOMBSTONES: usize = 64;
const PARALLEL_BATCH_SIZE: usize = 128;
const PARALLEL_MIN_ITEMS: usize = 16;
/// During parallel mini-batch waves, allow reverse-edge lists to absorb moderate
/// slack before pruning to avoid re-pruning hot hubs on every single wave; a final
/// parallel prune enforces the strict `max_degree_r` bound before returning.
const WAVE_DEGREE_SLACK: usize = 8;

/// Runtime-dispatched SIMD squared Euclidean distance (`gtfo-hw`: 4-acc AVX2+FMA / SSE2 / NEON).
#[inline]
fn l2_sq_fast(a: &[f32], b: &[f32]) -> f32 {
    debug_assert_eq!(a.len(), b.len());
    dinkydb_hw::l2_sq_f32(a, b)
}

#[inline]
fn resolve_threads(threads: usize) -> usize {
    if threads == 0 {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
    } else {
        threads
    }
}

/// Reusable per-thread buffers with epoch-stamped `visited` flags to eliminate
/// heap allocations across repeated greedy searches and occlusion pruning passes.
struct SearchScratch {
    visited: Vec<u32>,
    epoch: u32,
    frontier: BinaryHeap<MinCandidate>,
    results: BinaryHeap<MaxCandidate>,
    visited_live: Vec<u32>,
    prune_candidates: Vec<u32>,
    prune_scored: Vec<(f32, u32)>,
    prune_active: Vec<bool>,
    approx_out: Vec<u32>,
}

impl SearchScratch {
    fn new() -> Self {
        Self {
            visited: Vec::new(),
            epoch: 0,
            frontier: BinaryHeap::new(),
            results: BinaryHeap::new(),
            visited_live: Vec::new(),
            prune_candidates: Vec::new(),
            prune_scored: Vec::new(),
            prune_active: Vec::new(),
            approx_out: Vec::new(),
        }
    }

    #[inline]
    fn begin_visit(&mut self, node_count: usize) {
        if self.visited.len() < node_count {
            self.visited.resize(node_count, 0);
        }
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.visited.fill(0);
            self.epoch = 1;
        }
        self.frontier.clear();
        self.results.clear();
        self.visited_live.clear();
    }

    #[inline]
    fn mark_visited(&mut self, idx: usize) -> bool {
        if self.visited[idx] == self.epoch {
            return false;
        }
        self.visited[idx] = self.epoch;
        true
    }
}

thread_local! {
    static SEARCH_SCRATCH: RefCell<SearchScratch> = RefCell::new(SearchScratch::new());
}

#[inline]
fn node_or_wave_vec<'a>(
    nodes: &'a [VamanaNode],
    wave: &'a [(u64, &'a [f32])],
    base_len: usize,
    idx: u32,
) -> &'a [f32] {
    let i = idx as usize;
    if i < base_len {
        &nodes[i].vector
    } else {
        wave[i - base_len].1
    }
}

/// Total-ordered wrapper around finite `f32` distances (NaN treated as `+inf`).
#[derive(Debug, Clone, Copy)]
struct OrdDist(f32);

impl OrdDist {
    #[inline]
    fn key(self) -> f32 {
        if self.0.is_nan() {
            f32::INFINITY
        } else {
            self.0
        }
    }
}

impl PartialEq for OrdDist {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.key().to_bits() == other.key().to_bits()
    }
}

impl Eq for OrdDist {}

impl PartialOrd for OrdDist {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for OrdDist {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.key().total_cmp(&other.key())
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct MinCandidate {
    dist: OrdDist,
    idx: u32,
}

impl Ord for MinCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .dist
            .cmp(&self.dist)
            .then_with(|| other.idx.cmp(&self.idx))
    }
}

impl PartialOrd for MinCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct MaxCandidate {
    dist: OrdDist,
    idx: u32,
}

impl Ord for MaxCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        self.dist
            .cmp(&other.dist)
            .then_with(|| self.idx.cmp(&other.idx))
    }
}

impl PartialOrd for MaxCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone)]
struct VamanaNode {
    doc_id: u64,
    vector: Vec<f32>,
    code: RaBitQCode,
    neighbors: Vec<u32>,
    deleted: bool,
}

/// Single-layer navigable Vamana graph index with RaBitQ 1-bit routing and exact `f32` reranking.
///
/// Returned [`ScoredDoc::score`] values from [`Self::search`] are exact squared L2 distances
/// sorted ascending (smaller = closer).
#[derive(Debug, Clone)]
pub struct VamanaIndex {
    dim: usize,
    max_degree_r: usize,
    search_list_l: usize,
    alpha: f32,
    codebook: RaBitQCodebook,
    nodes: Vec<VamanaNode>,
    doc_to_node: HashMap<u64, u32>,
    medoid: Option<u32>,
    live_count: usize,
    tombstone_count: usize,
}

impl VamanaIndex {
    /// Creates an empty Vamana index using the default deterministic projection seed.
    pub fn new(dim: usize, max_degree_r: usize, search_list_l: usize, alpha: f32) -> Self {
        Self::with_seed(dim, max_degree_r, search_list_l, alpha, DEFAULT_SEED)
    }

    /// Creates an empty Vamana index with an explicit projection seed.
    pub fn with_seed(
        dim: usize,
        max_degree_r: usize,
        search_list_l: usize,
        alpha: f32,
        seed: u64,
    ) -> Self {
        assert!(dim > 0, "VamanaIndex dimension must be > 0");
        let r = max_degree_r.max(4);
        let l = search_list_l.max(r);
        let a = if alpha.is_finite() && alpha >= 1.0 {
            alpha
        } else {
            1.2
        };
        Self {
            dim,
            max_degree_r: r,
            search_list_l: l,
            alpha: a,
            codebook: RaBitQCodebook::new(dim, seed),
            nodes: Vec::new(),
            doc_to_node: HashMap::new(),
            medoid: None,
            live_count: 0,
            tombstone_count: 0,
        }
    }

    /// Vector dimensionality.
    #[inline]
    pub fn dim(&self) -> usize {
        self.dim
    }

    /// Number of live (non-deleted) vectors in the index.
    #[inline]
    pub fn len(&self) -> usize {
        self.live_count
    }

    /// Returns `true` when there are no live vectors.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.live_count == 0
    }

    /// Number of tombstoned entries awaiting lazy compaction.
    #[inline]
    pub fn tombstone_count(&self) -> usize {
        self.tombstone_count
    }

    /// Returns `true` if a live vector is indexed under `doc_id`.
    #[inline]
    pub fn contains_doc(&self, doc_id: u64) -> bool {
        self.doc_to_node.contains_key(&doc_id)
    }

    #[inline]
    fn validate_vector(&self, vector: &[f32]) -> Result<(), SearchError> {
        if vector.len() != self.dim {
            return Err(SearchError::DimensionMismatch {
                expected: self.dim,
                got: vector.len(),
            });
        }
        if vector.iter().any(|v| !v.is_finite()) {
            return Err(SearchError::InvalidParameter(
                "vector contains NaN or infinite coordinate".into(),
            ));
        }
        Ok(())
    }

    /// Inserts or replaces `doc_id` with `vector`.
    pub fn insert(&mut self, doc_id: u64, vector: &[f32]) -> Result<(), SearchError> {
        self.validate_vector(vector)?;

        // Replace existing doc cleanly via tombstone so unique doc_ids are preserved.
        if self.doc_to_node.contains_key(&doc_id) {
            self.delete(doc_id);
        }

        let code = self.codebook.quantize(vector);
        SEARCH_SCRATCH.with(|cell| {
            let mut scratch = cell.borrow_mut();
            self.insert_prevalidated_with_scratch(doc_id, vector, code, &mut scratch);
        });
        Ok(())
    }

    /// Inserts a batch of `(doc_id, vector)` pairs using parallel multi-threaded graph
    /// construction (`std::thread::scope`).
    ///
    /// Passing `threads == 0` uses all available CPU cores. All vectors are validated
    /// before mutating the index; intra-batch duplicate `doc_id`s keep the last entry,
    /// matching sequential [`Self::insert`] replacement semantics.
    pub fn insert_batch_parallel(
        &mut self,
        docs: &[(u64, &[f32])],
        threads: usize,
    ) -> Result<(), SearchError> {
        if docs.is_empty() {
            return Ok(());
        }
        let workers = resolve_threads(threads);

        // 1. Validate every vector upfront so the batch fails atomically on bad input.
        for &(_, vector) in docs {
            self.validate_vector(vector)?;
        }

        // 2. Deduplicate intra-batch doc_ids keeping the last occurrence.
        let mut last_pos: HashMap<u64, usize> = HashMap::with_capacity(docs.len());
        for (i, &(doc_id, _)) in docs.iter().enumerate() {
            last_pos.insert(doc_id, i);
        }
        let unique_docs: Vec<(u64, &[f32])> = if last_pos.len() == docs.len() {
            docs.to_vec()
        } else {
            docs.iter()
                .enumerate()
                .filter(|(i, &(doc_id, _))| last_pos.get(&doc_id) == Some(i))
                .map(|(_, &item)| item)
                .collect()
        };

        // 3. Remove pre-existing docs replaced by this batch before assigning node indices.
        for &(doc_id, _) in &unique_docs {
            if self.doc_to_node.contains_key(&doc_id) {
                self.delete(doc_id);
            }
        }

        // 4. Quantize all incoming vectors with RaBitQ in parallel.
        let mut codes_iter = self
            .quantize_batch_parallel(&unique_docs, workers)
            .into_iter();

        self.nodes.reserve(unique_docs.len());
        self.doc_to_node.reserve(unique_docs.len());

        // 5. Seed initial prefix sequentially so the graph is connected with a solid medoid.
        let seed_target = self.max_degree_r.max(32);
        let mut cursor = 0usize;
        let seeded_from_empty = self.live_count == 0;
        let scratch_pool: Mutex<Vec<SearchScratch>> = Mutex::new(Vec::new());

        if self.live_count < seed_target {
            let need = (seed_target - self.live_count).min(unique_docs.len());
            let mut scratch = SearchScratch::new();
            for &(doc_id, vec) in &unique_docs[..need] {
                let code = codes_iter.next().unwrap();
                self.insert_prevalidated_with_scratch(doc_id, vec, code, &mut scratch);
            }
            cursor = need;
            if seeded_from_empty {
                self.recompute_medoid();
            }
            scratch_pool.lock().unwrap().push(scratch);
        }

        // 6. Process remaining vectors in parallel mini-batch waves.
        let mut dirty_mark: Vec<u32> = Vec::new();
        let mut dirty_epoch: u32 = 0;
        let mut dirty_nodes: Vec<u32> = Vec::new();
        let mut ran_waves = false;

        while cursor < unique_docs.len() {
            ran_waves = true;
            let end = (cursor + PARALLEL_BATCH_SIZE).min(unique_docs.len());
            let wave = &unique_docs[cursor..end];
            let base_len = self.nodes.len();

            // 6a. Parallel forward search + RobustPrune (read-only on base graph + intra-batch candidates).
            let forward_edges =
                self.compute_wave_forward_edges(wave, base_len, workers, &scratch_pool);

            // 6b. Sequential commit of new nodes, forward edges, and reverse-edge collection.
            dirty_epoch = dirty_epoch.wrapping_add(1);
            if dirty_epoch == 0 {
                dirty_mark.fill(0);
                dirty_epoch = 1;
            }
            let total_len = base_len + wave.len();
            if dirty_mark.len() < total_len {
                dirty_mark.resize(total_len, 0);
            }
            dirty_nodes.clear();

            for (&(doc_id, vec), neighbors) in wave.iter().zip(forward_edges) {
                let new_idx = self.nodes.len() as u32;
                let code = codes_iter.next().unwrap();
                self.nodes.push(VamanaNode {
                    doc_id,
                    vector: vec.to_vec(),
                    code,
                    neighbors,
                    deleted: false,
                });
                self.doc_to_node.insert(doc_id, new_idx);
                self.live_count += 1;
            }

            for li in 0..wave.len() {
                let new_idx = (base_len + li) as u32;
                let edge_count = self.nodes[new_idx as usize].neighbors.len();
                for ei in 0..edge_count {
                    let nb = self.nodes[new_idx as usize].neighbors[ei];
                    if nb == new_idx {
                        continue;
                    }
                    let nb_usize = nb as usize;
                    // Base-graph nodes cannot already hold an edge to a brand-new node id;
                    // intra-batch nodes may already point back via their own forward edges.
                    if nb_usize < base_len || !self.nodes[nb_usize].neighbors.contains(&new_idx) {
                        self.nodes[nb_usize].neighbors.push(new_idx);
                    }
                    let nb_len = self.nodes[nb_usize].neighbors.len();
                    if nb_len > self.max_degree_r + WAVE_DEGREE_SLACK
                        && dirty_mark[nb_usize] != dirty_epoch
                    {
                        dirty_mark[nb_usize] = dirty_epoch;
                        dirty_nodes.push(nb);
                    }
                }
            }

            // 6c. Batch-prune overflowed reverse-edge targets ONCE per wave in parallel.
            if !dirty_nodes.is_empty() {
                let pruned_rev =
                    self.prune_dirty_reverse_edges(&dirty_nodes, workers, &scratch_pool);
                for (nb, new_neighbors) in pruned_rev {
                    self.nodes[nb as usize].neighbors = new_neighbors;
                }
            }

            cursor = end;
        }

        // 7. Enforce the strict `max_degree_r` bound across any node carrying wave slack.
        if ran_waves {
            let final_dirty: Vec<u32> = self
                .nodes
                .iter()
                .enumerate()
                .filter_map(|(i, n)| {
                    if !n.deleted && n.neighbors.len() > self.max_degree_r {
                        Some(i as u32)
                    } else {
                        None
                    }
                })
                .collect();
            if !final_dirty.is_empty() {
                let pruned_final =
                    self.prune_dirty_reverse_edges(&final_dirty, workers, &scratch_pool);
                for (nb, new_neighbors) in pruned_final {
                    self.nodes[nb as usize].neighbors = new_neighbors;
                }
            }
        }

        // 8. Refresh the medoid once the batch finishes so entry routing stays centered.
        if ran_waves || seeded_from_empty {
            self.recompute_medoid();
        }
        Ok(())
    }

    /// Owned-vector convenience wrapper around [`Self::insert_batch_parallel`].
    pub fn insert_batch_parallel_owned(
        &mut self,
        docs: &[(u64, Vec<f32>)],
        threads: usize,
    ) -> Result<(), SearchError> {
        let refs: Vec<(u64, &[f32])> = docs
            .iter()
            .map(|(doc_id, vec)| (*doc_id, vec.as_slice()))
            .collect();
        self.insert_batch_parallel(&refs, threads)
    }

    /// Inserts a pre-validated, non-duplicate vector using caller-owned scratch buffers.
    fn insert_prevalidated_with_scratch(
        &mut self,
        doc_id: u64,
        vector: &[f32],
        code: RaBitQCode,
        scratch: &mut SearchScratch,
    ) {
        let new_idx = self.nodes.len() as u32;
        self.nodes.push(VamanaNode {
            doc_id,
            vector: vector.to_vec(),
            code,
            neighbors: Vec::with_capacity(self.max_degree_r),
            deleted: false,
        });
        self.doc_to_node.insert(doc_id, new_idx);
        self.live_count += 1;

        if self.medoid.is_none() {
            self.medoid = Some(new_idx);
            return;
        }

        // 1. Gather candidate neighbors using exact beam search for high graph quality.
        self.greedy_search_exact_with_scratch(vector, self.search_list_l, Some(new_idx), scratch);
        let candidates = std::mem::take(&mut scratch.visited_live);
        let pruned = self.robust_prune_with_scratch(new_idx, &candidates, scratch);
        scratch.visited_live = candidates;

        // 2. Wire bidirectional edges and prune any neighbor that exceeds R.
        self.nodes[new_idx as usize].neighbors = pruned.clone();
        for nb in pruned {
            if nb == new_idx {
                continue;
            }
            let nb_node = &mut self.nodes[nb as usize];
            if !nb_node.neighbors.contains(&new_idx) {
                nb_node.neighbors.push(new_idx);
            }
            if nb_node.neighbors.len() > self.max_degree_r {
                let mut pool = std::mem::take(&mut scratch.prune_candidates);
                pool.clear();
                pool.extend_from_slice(&self.nodes[nb as usize].neighbors);
                let new_nb = self.robust_prune_with_scratch(nb, &pool, scratch);
                scratch.prune_candidates = pool;
                self.nodes[nb as usize].neighbors = new_nb;
            }
        }
    }

    fn quantize_batch_parallel(&self, docs: &[(u64, &[f32])], workers: usize) -> Vec<RaBitQCode> {
        if workers <= 1 || docs.len() < PARALLEL_MIN_ITEMS {
            return docs
                .iter()
                .map(|&(_, v)| self.codebook.quantize(v))
                .collect();
        }
        let chunk_size = docs.len().div_ceil(workers);
        let chunks: Vec<&[(u64, &[f32])]> = docs.chunks(chunk_size).collect();
        let mut results: Vec<Vec<RaBitQCode>> = vec![Vec::new(); chunks.len()];
        let codebook = &self.codebook;

        std::thread::scope(|scope| {
            let (first_res, rest_res) = results.split_at_mut(1);
            let mut handles = Vec::with_capacity(chunks.len() - 1);
            for (chunk, out_slot) in chunks[1..].iter().zip(rest_res.iter_mut()) {
                handles.push(scope.spawn(move || {
                    *out_slot = chunk.iter().map(|&(_, v)| codebook.quantize(v)).collect();
                }));
            }
            first_res[0] = chunks[0]
                .iter()
                .map(|&(_, v)| codebook.quantize(v))
                .collect();
            for h in handles {
                h.join().expect("quantize worker panicked");
            }
        });

        let mut flat = Vec::with_capacity(docs.len());
        for mut part in results {
            flat.append(&mut part);
        }
        flat
    }

    fn compute_wave_forward_edges(
        &self,
        wave: &[(u64, &[f32])],
        base_len: usize,
        workers: usize,
        scratch_pool: &Mutex<Vec<SearchScratch>>,
    ) -> Vec<Vec<u32>> {
        let explore_l = self.search_list_l.saturating_mul(2).min(base_len);
        let max_prune_cands = self.search_list_l.max(self.max_degree_r * 2);

        let compute_item = |li: usize, vec: &[f32], scratch: &mut SearchScratch| -> Vec<u32> {
            // Use RaBitQ 1-bit popcount routing (8 B/node in L1/L2) to gather candidates
            // quickly, then rerank and RobustPrune with exact f32 L2^2 distances.
            let mut approx_cands = std::mem::take(&mut scratch.approx_out);
            approx_cands.clear();
            if let Ok(q_rot) = self.codebook.prepare_query(vec) {
                self.greedy_search_approx_into(&q_rot, explore_l, scratch, &mut approx_cands);
            } else {
                self.greedy_search_exact_with_scratch(vec, self.search_list_l, None, scratch);
                approx_cands.extend_from_slice(&scratch.visited_live);
            }

            let mut scored = std::mem::take(&mut scratch.prune_scored);
            scored.clear();
            scored.reserve(approx_cands.len() + wave.len());
            for &c in &approx_cands {
                let ci = c as usize;
                if ci < base_len && !self.nodes[ci].deleted {
                    scored.push((l2_sq_fast(vec, &self.nodes[ci].vector), c));
                }
            }
            for (oi, &(_, other_vec)) in wave.iter().enumerate() {
                if oi != li {
                    scored.push((l2_sq_fast(vec, other_vec), (base_len + oi) as u32));
                }
            }

            let pruned = self.robust_prune_scored_wave(
                base_len,
                wave,
                &mut scored,
                max_prune_cands,
                scratch,
            );
            scratch.prune_scored = scored;
            scratch.approx_out = approx_cands;
            pruned
        };

        if workers <= 1 || wave.len() < PARALLEL_MIN_ITEMS {
            let mut scratch = scratch_pool
                .lock()
                .unwrap()
                .pop()
                .unwrap_or_else(SearchScratch::new);
            let out = wave
                .iter()
                .enumerate()
                .map(|(li, &(_, vec))| compute_item(li, vec, &mut scratch))
                .collect();
            scratch_pool.lock().unwrap().push(scratch);
            return out;
        }

        let chunk_size = wave.len().div_ceil(workers);
        let chunk_ranges: Vec<(usize, usize)> = (0..wave.len())
            .step_by(chunk_size)
            .map(|s| (s, (s + chunk_size).min(wave.len())))
            .collect();
        let mut results: Vec<Vec<Vec<u32>>> = vec![Vec::new(); chunk_ranges.len()];

        std::thread::scope(|scope| {
            let (first_res, rest_res) = results.split_at_mut(1);
            let mut handles = Vec::with_capacity(chunk_ranges.len() - 1);
            for (&(start, end), out_slot) in chunk_ranges[1..].iter().zip(rest_res.iter_mut()) {
                handles.push(scope.spawn(move || {
                    let mut scratch = scratch_pool
                        .lock()
                        .unwrap()
                        .pop()
                        .unwrap_or_else(SearchScratch::new);
                    let mut local = Vec::with_capacity(end - start);
                    for (li, &(_, vec)) in wave.iter().enumerate().take(end).skip(start) {
                        local.push(compute_item(li, vec, &mut scratch));
                    }
                    *out_slot = local;
                    scratch_pool.lock().unwrap().push(scratch);
                }));
            }
            let (s0, e0) = chunk_ranges[0];
            let mut scratch = scratch_pool
                .lock()
                .unwrap()
                .pop()
                .unwrap_or_else(SearchScratch::new);
            let mut local0 = Vec::with_capacity(e0 - s0);
            for (li, &(_, vec)) in wave.iter().enumerate().take(e0).skip(s0) {
                local0.push(compute_item(li, vec, &mut scratch));
            }
            first_res[0] = local0;
            scratch_pool.lock().unwrap().push(scratch);

            for h in handles {
                h.join().expect("vamana forward wave worker panicked");
            }
        });

        let mut flat = Vec::with_capacity(wave.len());
        for mut part in results {
            flat.append(&mut part);
        }
        flat
    }

    fn prune_dirty_reverse_edges(
        &self,
        dirty_nodes: &[u32],
        workers: usize,
        scratch_pool: &Mutex<Vec<SearchScratch>>,
    ) -> Vec<(u32, Vec<u32>)> {
        let prune_one = |nb: u32, scratch: &mut SearchScratch| -> (u32, Vec<u32>) {
            let mut pool = std::mem::take(&mut scratch.prune_candidates);
            pool.clear();
            pool.extend_from_slice(&self.nodes[nb as usize].neighbors);
            let pruned = self.robust_prune_with_scratch(nb, &pool, scratch);
            scratch.prune_candidates = pool;
            (nb, pruned)
        };

        if workers <= 1 || dirty_nodes.len() < PARALLEL_MIN_ITEMS {
            let mut scratch = scratch_pool
                .lock()
                .unwrap()
                .pop()
                .unwrap_or_else(SearchScratch::new);
            let out = dirty_nodes
                .iter()
                .map(|&nb| prune_one(nb, &mut scratch))
                .collect();
            scratch_pool.lock().unwrap().push(scratch);
            return out;
        }

        let chunk_size = dirty_nodes.len().div_ceil(workers);
        let chunks: Vec<&[u32]> = dirty_nodes.chunks(chunk_size).collect();
        let mut results: Vec<Vec<(u32, Vec<u32>)>> = vec![Vec::new(); chunks.len()];

        std::thread::scope(|scope| {
            let (first_res, rest_res) = results.split_at_mut(1);
            let mut handles = Vec::with_capacity(chunks.len() - 1);
            for (chunk, out_slot) in chunks[1..].iter().zip(rest_res.iter_mut()) {
                handles.push(scope.spawn(move || {
                    let mut scratch = scratch_pool
                        .lock()
                        .unwrap()
                        .pop()
                        .unwrap_or_else(SearchScratch::new);
                    *out_slot = chunk
                        .iter()
                        .map(|&nb| prune_one(nb, &mut scratch))
                        .collect();
                    scratch_pool.lock().unwrap().push(scratch);
                }));
            }
            let mut scratch = scratch_pool
                .lock()
                .unwrap()
                .pop()
                .unwrap_or_else(SearchScratch::new);
            first_res[0] = chunks[0]
                .iter()
                .map(|&nb| prune_one(nb, &mut scratch))
                .collect();
            scratch_pool.lock().unwrap().push(scratch);

            for h in handles {
                h.join().expect("vamana reverse prune worker panicked");
            }
        });

        let mut flat = Vec::with_capacity(dirty_nodes.len());
        for mut part in results {
            flat.append(&mut part);
        }
        flat
    }

    /// Marks `doc_id` as deleted using a tombstone and triggers lazy compaction when warranted.
    pub fn delete(&mut self, doc_id: u64) -> bool {
        let Some(idx) = self.doc_to_node.remove(&doc_id) else {
            return false;
        };
        let node = &mut self.nodes[idx as usize];
        if node.deleted {
            return false;
        }
        node.deleted = true;
        self.live_count = self.live_count.saturating_sub(1);
        self.tombstone_count += 1;

        if self.live_count == 0 {
            self.nodes.clear();
            self.medoid = None;
            self.tombstone_count = 0;
        } else if self.tombstone_count >= COMPACT_MIN_TOMBSTONES
            && self.tombstone_count * 2 >= self.live_count
        {
            self.compact();
        }
        true
    }

    /// Physically removes tombstones, rebuilds graph connectivity, and refreshes the medoid.
    pub fn compact(&mut self) {
        if self.tombstone_count == 0 {
            return;
        }
        let live: Vec<(u64, Vec<f32>)> = self
            .nodes
            .iter()
            .filter(|n| !n.deleted)
            .map(|n| (n.doc_id, n.vector.clone()))
            .collect();

        self.nodes.clear();
        self.doc_to_node.clear();
        self.medoid = None;
        self.live_count = 0;
        self.tombstone_count = 0;

        let mut scratch = SearchScratch::new();
        for (doc_id, vec) in live {
            let code = self.codebook.quantize(&vec);
            self.insert_prevalidated_with_scratch(doc_id, &vec, code, &mut scratch);
        }
        self.recompute_medoid();
    }

    /// Re-centers the graph entry point to the live node closest to the dataset centroid.
    pub fn recompute_medoid(&mut self) {
        if self.live_count == 0 {
            self.medoid = None;
            return;
        }
        let mut centroid = vec![0.0_f64; self.dim];
        for n in &self.nodes {
            if n.deleted {
                continue;
            }
            for (c, &v) in centroid.iter_mut().zip(n.vector.iter()) {
                *c += v as f64;
            }
        }
        let inv = 1.0 / (self.live_count as f64);
        let centroid_f32: Vec<f32> = centroid.into_iter().map(|c| (c * inv) as f32).collect();

        let mut best_idx = None;
        let mut best_dist = f32::INFINITY;
        for (i, n) in self.nodes.iter().enumerate() {
            if n.deleted {
                continue;
            }
            let d = l2_sq_fast(&centroid_f32, &n.vector);
            if d < best_dist {
                best_dist = d;
                best_idx = Some(i as u32);
            }
        }
        self.medoid = best_idx;
    }

    /// Searches for the `k` nearest live vectors using RaBitQ 1-bit fast routing followed by
    /// exact `f32` L2 squared reranking over the top `k * rerank_factor` candidates.
    ///
    /// Results are sorted ascending by exact squared L2 distance (`ScoredDoc::score`).
    pub fn search(
        &self,
        query: &[f32],
        k: usize,
        rerank_factor: usize,
    ) -> Result<Vec<ScoredDoc>, SearchError> {
        if query.len() != self.dim {
            return Err(SearchError::DimensionMismatch {
                expected: self.dim,
                got: query.len(),
            });
        }
        if k == 0 || self.live_count == 0 {
            return Ok(Vec::new());
        }
        let factor = rerank_factor.max(1);
        let rerank_k = k.saturating_mul(factor).min(self.live_count);
        let beam_l = self.search_list_l.max(rerank_k);

        // 1. Prepare rotated bit-plane query for popcount distance estimation.
        let q_rot = self.codebook.prepare_query(query)?;

        // 2. Fast RaBitQ 1-bit greedy beam search across the Vamana graph.
        // Traverse with a slightly wider popcount frontier to absorb 1-bit quantization jitter
        // before exact f32 reranking over strictly the top `rerank_k` candidates.
        let explore_l = beam_l.saturating_mul(2).min(self.nodes.len());
        let approx_candidates = self.greedy_search_approx(&q_rot, explore_l);

        // 3. Exact f32 L2^2 reranking over top rerank_k live candidates.
        let mut scored: Vec<ScoredDoc> = approx_candidates
            .into_iter()
            .take(rerank_k)
            .map(|idx| {
                let node = &self.nodes[idx as usize];
                ScoredDoc {
                    doc_id: node.doc_id,
                    score: exact_l2_sq(query, &node.vector),
                }
            })
            .collect();

        scored.sort_by(|a, b| {
            a.score
                .total_cmp(&b.score)
                .then_with(|| a.doc_id.cmp(&b.doc_id))
        });
        scored.truncate(k);
        Ok(scored)
    }

    /// Serializes the index into a compact binary buffer suitable for `.dinky` pages.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(32 + self.nodes.len() * (14 + self.dim * 4 + self.max_degree_r * 4));
        out.extend_from_slice(VAMANA_MAGIC);
        out.extend_from_slice(&VAMANA_VERSION.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // reserved flags
        out.extend_from_slice(&(self.dim as u32).to_le_bytes());
        out.extend_from_slice(&(self.max_degree_r as u32).to_le_bytes());
        out.extend_from_slice(&(self.search_list_l as u32).to_le_bytes());
        out.extend_from_slice(&self.alpha.to_le_bytes());
        out.extend_from_slice(&self.codebook.seed().to_le_bytes());
        out.extend_from_slice(&self.medoid.unwrap_or(u32::MAX).to_le_bytes());
        out.extend_from_slice(&(self.nodes.len() as u32).to_le_bytes());

        for node in &self.nodes {
            out.extend_from_slice(&node.doc_id.to_le_bytes());
            out.push(u8::from(node.deleted));
            for &v in &node.vector {
                out.extend_from_slice(&v.to_le_bytes());
            }
            out.extend_from_slice(&(node.neighbors.len() as u32).to_le_bytes());
            for &nb in &node.neighbors {
                out.extend_from_slice(&nb.to_le_bytes());
            }
        }
        out
    }

    /// Restores a [`VamanaIndex`] from bytes produced by [`Self::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SearchError> {
        let mut pos = 0usize;
        let read_slice = |p: &mut usize, len: usize| -> Result<&[u8], SearchError> {
            let end = p
                .checked_add(len)
                .ok_or_else(|| SearchError::Serialization("length overflow".into()))?;
            if end > bytes.len() {
                return Err(SearchError::Serialization("truncated buffer".into()));
            }
            let s = &bytes[*p..end];
            *p = end;
            Ok(s)
        };
        let read_u16 = |p: &mut usize| -> Result<u16, SearchError> {
            Ok(u16::from_le_bytes(read_slice(p, 2)?.try_into().unwrap()))
        };
        let read_u32 = |p: &mut usize| -> Result<u32, SearchError> {
            Ok(u32::from_le_bytes(read_slice(p, 4)?.try_into().unwrap()))
        };
        let read_u64 = |p: &mut usize| -> Result<u64, SearchError> {
            Ok(u64::from_le_bytes(read_slice(p, 8)?.try_into().unwrap()))
        };
        let read_f32 = |p: &mut usize| -> Result<f32, SearchError> {
            Ok(f32::from_le_bytes(read_slice(p, 4)?.try_into().unwrap()))
        };

        let magic = read_slice(&mut pos, 4)?;
        if magic != VAMANA_MAGIC {
            return Err(SearchError::Serialization("invalid Vamana magic".into()));
        }
        let version = read_u16(&mut pos)?;
        if version != VAMANA_VERSION {
            return Err(SearchError::Serialization(format!(
                "unsupported Vamana version {version}"
            )));
        }
        let _flags = read_u16(&mut pos)?;
        let dim = read_u32(&mut pos)? as usize;
        if dim == 0 {
            return Err(SearchError::Serialization("dimension must be > 0".into()));
        }
        let max_degree_r = (read_u32(&mut pos)? as usize).max(1);
        let search_list_l = (read_u32(&mut pos)? as usize).max(1);
        let alpha = read_f32(&mut pos)?;
        if !alpha.is_finite() || alpha < 1.0 {
            return Err(SearchError::Serialization("invalid alpha parameter".into()));
        }
        let seed = read_u64(&mut pos)?;
        let raw_medoid = read_u32(&mut pos)?;
        let node_count = read_u32(&mut pos)? as usize;

        // Guard allocation against forged node_count headers.
        let min_node_bytes = 8 + 1 + dim.saturating_mul(4) + 4;
        let remaining = bytes.len().saturating_sub(pos);
        if node_count.saturating_mul(min_node_bytes) > remaining {
            return Err(SearchError::Serialization(
                "node count exceeds remaining bytes".into(),
            ));
        }

        let codebook = RaBitQCodebook::new(dim, seed);
        let mut nodes = Vec::with_capacity(node_count);
        let mut doc_to_node = HashMap::with_capacity(node_count);
        let mut live_count = 0usize;
        let mut tombstone_count = 0usize;

        for idx in 0..node_count {
            let doc_id = read_u64(&mut pos)?;
            let deleted_byte = read_slice(&mut pos, 1)?[0];
            if deleted_byte > 1 {
                return Err(SearchError::Serialization("invalid deleted flag".into()));
            }
            let deleted = deleted_byte == 1;

            let mut vector = Vec::with_capacity(dim);
            for _ in 0..dim {
                let v = read_f32(&mut pos)?;
                if !v.is_finite() {
                    return Err(SearchError::Serialization(
                        "non-finite vector coordinate".into(),
                    ));
                }
                vector.push(v);
            }

            let nb_count = read_u32(&mut pos)? as usize;
            if nb_count.saturating_mul(4) > bytes.len().saturating_sub(pos) {
                return Err(SearchError::Serialization(
                    "neighbor count exceeds remaining bytes".into(),
                ));
            }
            let mut neighbors = Vec::with_capacity(nb_count);
            for _ in 0..nb_count {
                let nb = read_u32(&mut pos)?;
                if (nb as usize) >= node_count {
                    return Err(SearchError::Serialization(
                        "neighbor index out of bounds".into(),
                    ));
                }
                neighbors.push(nb);
            }

            let code = codebook.quantize(&vector);
            if deleted {
                tombstone_count += 1;
            } else {
                live_count += 1;
                doc_to_node.insert(doc_id, idx as u32);
            }
            nodes.push(VamanaNode {
                doc_id,
                vector,
                code,
                neighbors,
                deleted,
            });
        }

        let medoid = if raw_medoid == u32::MAX {
            None
        } else if (raw_medoid as usize) < node_count {
            Some(raw_medoid)
        } else {
            return Err(SearchError::Serialization(
                "medoid index out of bounds".into(),
            ));
        };

        Ok(Self {
            dim,
            max_degree_r,
            search_list_l,
            alpha,
            codebook,
            nodes,
            doc_to_node,
            medoid,
            live_count,
            tombstone_count,
        })
    }

    /// Greedy beam search using fast RaBitQ 1-bit popcount distances.
    ///
    /// Traverses through tombstoned bridge nodes so graph connectivity stays intact,
    /// returning live node indices sorted ascending by approximate distance.
    fn greedy_search_approx(&self, q_rot: &RotatedQuery, beam_l: usize) -> Vec<u32> {
        SEARCH_SCRATCH.with(|cell| {
            let mut scratch = cell.borrow_mut();
            let mut out = Vec::with_capacity(beam_l);
            self.greedy_search_approx_into(q_rot, beam_l, &mut scratch, &mut out);
            out
        })
    }

    /// Popcount-based greedy beam search writing live node indices into `out` (ascending).
    fn greedy_search_approx_into(
        &self,
        q_rot: &RotatedQuery,
        beam_l: usize,
        scratch: &mut SearchScratch,
        out: &mut Vec<u32>,
    ) {
        out.clear();
        let Some(entry) = self.medoid else {
            return;
        };

        scratch.begin_visit(self.nodes.len());
        let entry_dist = OrdDist(
            self.codebook
                .approx_l2_sq(q_rot, &self.nodes[entry as usize].code),
        );
        scratch.mark_visited(entry as usize);
        scratch.frontier.push(MinCandidate {
            dist: entry_dist,
            idx: entry,
        });
        scratch.results.push(MaxCandidate {
            dist: entry_dist,
            idx: entry,
        });

        while let Some(curr) = scratch.frontier.pop() {
            if scratch.results.len() >= beam_l {
                if let Some(worst) = scratch.results.peek() {
                    if curr.dist > worst.dist {
                        break;
                    }
                }
            }

            let neighbors = &self.nodes[curr.idx as usize].neighbors;
            for (ni, &nb) in neighbors.iter().enumerate() {
                if let Some(&next_nb) = neighbors.get(ni + 1) {
                    dinkydb_hw::prefetch_read(&self.nodes, next_nb as usize);
                }
                let nb_usize = nb as usize;
                if !scratch.mark_visited(nb_usize) {
                    continue;
                }
                let d = OrdDist(
                    self.codebook
                        .approx_l2_sq(q_rot, &self.nodes[nb_usize].code),
                );
                if scratch.results.len() < beam_l || d < scratch.results.peek().unwrap().dist {
                    scratch.frontier.push(MinCandidate { dist: d, idx: nb });
                    scratch.results.push(MaxCandidate { dist: d, idx: nb });
                    if scratch.results.len() > beam_l {
                        scratch.results.pop();
                    }
                }
            }
        }

        let mut live: Vec<MaxCandidate> = scratch
            .results
            .iter()
            .copied()
            .filter(|c| !self.nodes[c.idx as usize].deleted)
            .collect();
        live.sort_by(|a, b| a.dist.cmp(&b.dist).then_with(|| a.idx.cmp(&b.idx)));

        // Fallback scan if tombstone-heavy graph prevented beam from surfacing live nodes.
        if live.is_empty() && self.live_count > 0 {
            live = self
                .nodes
                .iter()
                .enumerate()
                .filter(|(_, n)| !n.deleted)
                .map(|(i, n)| MaxCandidate {
                    dist: OrdDist(self.codebook.approx_l2_sq(q_rot, &n.code)),
                    idx: i as u32,
                })
                .collect();
            live.sort_by(|a, b| a.dist.cmp(&b.dist).then_with(|| a.idx.cmp(&b.idx)));
            live.truncate(beam_l);
        }

        out.extend(live.into_iter().map(|c| c.idx));
    }

    /// Greedy beam search using fast exact `f32` L2² distances with reusable epoch buffers.
    fn greedy_search_exact_with_scratch(
        &self,
        query: &[f32],
        beam_l: usize,
        exclude: Option<u32>,
        scratch: &mut SearchScratch,
    ) {
        scratch.begin_visit(self.nodes.len());
        let Some(entry) = self.medoid else {
            return;
        };

        let entry_dist = OrdDist(l2_sq_fast(query, &self.nodes[entry as usize].vector));
        scratch.mark_visited(entry as usize);
        scratch.frontier.push(MinCandidate {
            dist: entry_dist,
            idx: entry,
        });
        scratch.results.push(MaxCandidate {
            dist: entry_dist,
            idx: entry,
        });
        if !self.nodes[entry as usize].deleted && Some(entry) != exclude {
            scratch.visited_live.push(entry);
        }

        while let Some(curr) = scratch.frontier.pop() {
            if scratch.results.len() >= beam_l {
                if let Some(worst) = scratch.results.peek() {
                    if curr.dist > worst.dist {
                        break;
                    }
                }
            }

            let neighbors = &self.nodes[curr.idx as usize].neighbors;
            for (ni, &nb) in neighbors.iter().enumerate() {
                if let Some(&next_nb) = neighbors.get(ni + 1) {
                    let next_idx = next_nb as usize;
                    dinkydb_hw::prefetch_read(&self.nodes, next_idx);
                    if let Some(next_node) = self.nodes.get(next_idx) {
                        dinkydb_hw::prefetch_read(&next_node.vector, 0);
                    }
                }
                let nb_usize = nb as usize;
                if !scratch.mark_visited(nb_usize) {
                    continue;
                }
                let d = OrdDist(l2_sq_fast(query, &self.nodes[nb_usize].vector));
                if scratch.results.len() < beam_l || d < scratch.results.peek().unwrap().dist {
                    scratch.frontier.push(MinCandidate { dist: d, idx: nb });
                    scratch.results.push(MaxCandidate { dist: d, idx: nb });
                    if scratch.results.len() > beam_l {
                        scratch.results.pop();
                    }
                    if !self.nodes[nb_usize].deleted && Some(nb) != exclude {
                        scratch.visited_live.push(nb);
                    }
                }
            }
        }
    }

    /// Diversity-aware Vamana neighbor pruning with occlusion factor `alpha`.
    fn robust_prune_with_scratch(
        &self,
        node_idx: u32,
        candidates: &[u32],
        scratch: &mut SearchScratch,
    ) -> Vec<u32> {
        let base_vec = &self.nodes[node_idx as usize].vector;
        let scored = &mut scratch.prune_scored;
        scored.clear();
        for &c in candidates {
            if c != node_idx && !self.nodes[c as usize].deleted {
                scored.push((l2_sq_fast(base_vec, &self.nodes[c as usize].vector), c));
            }
        }
        scored.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        scored.dedup_by_key(|entry| entry.1);

        let alpha_sq = self.alpha * self.alpha;
        let mut out = Vec::with_capacity(self.max_degree_r);
        let active = &mut scratch.prune_active;
        active.clear();
        active.resize(scored.len(), true);
        let mut cursor = 0usize;

        while out.len() < self.max_degree_r {
            while cursor < scored.len() && !active[cursor] {
                cursor += 1;
            }
            if cursor >= scored.len() {
                break;
            }
            let p_star = scored[cursor].1;
            active[cursor] = false;
            out.push(p_star);
            if out.len() == self.max_degree_r {
                break;
            }
            let p_star_vec = &self.nodes[p_star as usize].vector;
            for i in (cursor + 1)..scored.len() {
                if !active[i] {
                    continue;
                }
                let (dist_base_p, p_prime) = scored[i];
                let dist_star_p = l2_sq_fast(p_star_vec, &self.nodes[p_prime as usize].vector);
                // Keep p' only if p* does not occlude it under scaled L2: alpha^2 * d^2(p*, p') > d^2(base, p').
                if alpha_sq * dist_star_p <= dist_base_p {
                    active[i] = false;
                }
            }
        }

        out
    }

    /// Diversity-aware pruning over pre-scored base-graph (`idx < base_len`) and
    /// intra-batch wave candidates (`idx >= base_len`), capping the pool to `max_cands`
    /// closest entries before running `alpha`-occlusion checks.
    fn robust_prune_scored_wave(
        &self,
        base_len: usize,
        wave: &[(u64, &[f32])],
        scored: &mut Vec<(f32, u32)>,
        max_cands: usize,
        scratch: &mut SearchScratch,
    ) -> Vec<u32> {
        scored.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        scored.dedup_by_key(|entry| entry.1);
        if scored.len() > max_cands {
            scored.truncate(max_cands);
        }

        let alpha_sq = self.alpha * self.alpha;
        let mut out = Vec::with_capacity(self.max_degree_r);
        let active = &mut scratch.prune_active;
        active.clear();
        active.resize(scored.len(), true);
        let mut cursor = 0usize;

        while out.len() < self.max_degree_r {
            while cursor < scored.len() && !active[cursor] {
                cursor += 1;
            }
            if cursor >= scored.len() {
                break;
            }
            let p_star = scored[cursor].1;
            active[cursor] = false;
            out.push(p_star);
            if out.len() == self.max_degree_r {
                break;
            }
            let p_star_vec = node_or_wave_vec(&self.nodes, wave, base_len, p_star);
            for i in (cursor + 1)..scored.len() {
                if !active[i] {
                    continue;
                }
                let (dist_base_p, p_prime) = scored[i];
                let p_prime_vec = node_or_wave_vec(&self.nodes, wave, base_len, p_prime);
                let dist_star_p = l2_sq_fast(p_star_vec, p_prime_vec);
                if alpha_sq * dist_star_p <= dist_base_p {
                    active[i] = false;
                }
            }
        }

        out
    }
}
