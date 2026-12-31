//! Git-like branching, immutable commit DAG, time-travel checkout, 3-way merge,
//! and snapshot/restore helpers bridging `BranchStore` with `dinkydb_core::StorageEngine`.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use dinkydb_core::{IsolationMode, StorageEngine};
use dinkydb_sec::blake3_bytes;

use crate::{hex_32, KvEntry, SyncError};

use crate::prolly::{ChunkStore, DiffOp, DiffResult, ProllyTree, EMPTY_ROOT};

/// Maximum key bound used when snapshotting an entire table from `StorageEngine`.
const FULL_SCAN_HI_LEN: usize = 512;

/// Internal `StorageEngine` table storing branch pointers, commit DAG nodes, and clock metadata.
pub const BRANCH_META_TABLE: &str = "_dinky_branch_meta";
/// Internal `StorageEngine` table storing content-addressed BLAKE3 Prolly tree chunks.
pub const BRANCH_CHUNKS_TABLE: &str = "_dinky_branch_chunks";

/// Immutable commit node in the branch DAG referencing canonical Prolly roots per table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitNode {
    pub id: [u8; 32],
    pub parent: Option<[u8; 32]>,
    pub second_parent: Option<[u8; 32]>,
    pub table_roots: BTreeMap<String, [u8; 32]>,
    pub timestamp: u64,
    pub message: String,
}

impl CommitNode {
    fn compute_id(
        parent: Option<[u8; 32]>,
        second_parent: Option<[u8; 32]>,
        table_roots: &BTreeMap<String, [u8; 32]>,
        timestamp: u64,
        message: &str,
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(128 + message.len() + table_roots.len() * 48);
        buf.extend_from_slice(b"dinkydb:commit:v1\0");
        match parent {
            Some(p) => {
                buf.push(1);
                buf.extend_from_slice(&p);
            }
            None => buf.push(0),
        }
        match second_parent {
            Some(p) => {
                buf.push(1);
                buf.extend_from_slice(&p);
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(&(table_roots.len() as u32).to_le_bytes());
        for (table, root) in table_roots {
            buf.extend_from_slice(&(table.len() as u32).to_le_bytes());
            buf.extend_from_slice(table.as_bytes());
            buf.extend_from_slice(root);
        }
        buf.extend_from_slice(&timestamp.to_le_bytes());
        buf.extend_from_slice(&(message.len() as u32).to_le_bytes());
        buf.extend_from_slice(message.as_bytes());
        blake3_bytes(&buf)
    }
}

/// Concurrent modification conflict detected during 3-way merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeConflict {
    pub table: String,
    pub key: Vec<u8>,
    pub base: Option<Vec<u8>>,
    pub ours: Option<Vec<u8>>,
    pub theirs: Option<Vec<u8>>,
}

/// Outcome of a successful [`BranchStore::merge_3way`] operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeReport {
    pub commit_id: [u8; 32],
    pub base_commit: Option<[u8; 32]>,
    pub target_branch: String,
    pub source_branch: String,
    pub table: String,
    pub fast_forward: bool,
    pub merged_root: [u8; 32],
    pub applied_ops: usize,
    pub subtrees_skipped: usize,
}

/// Content-addressed Git-like branching and time-travel store backed by a shared [`ChunkStore`].
#[derive(Debug, Clone, Default)]
pub struct BranchStore {
    chunks: ChunkStore,
    commits: HashMap<[u8; 32], CommitNode>,
    branches: BTreeMap<String, [u8; 32]>,
    seq_clock: u64,
}

impl BranchStore {
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_chunks(chunks: ChunkStore) -> Self {
        Self {
            chunks,
            commits: HashMap::new(),
            branches: BTreeMap::new(),
            seq_clock: 0,
        }
    }

    #[inline]
    pub fn chunks(&self) -> &ChunkStore {
        &self.chunks
    }

    #[inline]
    pub fn chunks_mut(&mut self) -> &mut ChunkStore {
        &mut self.chunks
    }

    #[inline]
    pub fn branches(&self) -> &BTreeMap<String, [u8; 32]> {
        &self.branches
    }

    #[inline]
    pub fn branch_head(&self, branch: &str) -> Option<[u8; 32]> {
        self.branches.get(branch).copied()
    }

    #[inline]
    pub fn commit(&self, id: &[u8; 32]) -> Option<&CommitNode> {
        self.commits.get(id)
    }

    #[inline]
    pub fn commits(&self) -> &HashMap<[u8; 32], CommitNode> {
        &self.commits
    }

    /// Commits a multi-table snapshot atomically onto `branch` (creating `branch` if new).
    pub fn commit_multi_table_snapshot(
        &mut self,
        branch: &str,
        tables: &BTreeMap<String, Vec<KvEntry>>,
        message: &str,
    ) -> Result<[u8; 32], SyncError> {
        let parent = self.branches.get(branch).copied();
        let mut table_roots = parent
            .and_then(|pid| self.commits.get(&pid))
            .map(|c| c.table_roots.clone())
            .unwrap_or_default();
        for (table, entries) in tables {
            let root = ProllyTree::from_sorted_entries(&mut self.chunks, entries);
            table_roots.insert(table.clone(), root);
        }
        let commit_id = self.insert_commit(parent, None, table_roots, message);
        self.branches.insert(branch.to_string(), commit_id);
        Ok(commit_id)
    }

    /// Persists all Prolly chunks, commit nodes, and branch heads into `engine` inside internal
    /// `_dinky_branch_chunks` and `_dinky_branch_meta` tables.
    pub fn save_to_engine(&self, engine: &Arc<StorageEngine>) -> Result<(), SyncError> {
        engine.create_table(BRANCH_CHUNKS_TABLE)?;
        engine.create_table(BRANCH_META_TABLE)?;

        engine.run_tx_with_retry(IsolationMode::Si, 8, |tx| {
            // 1. Write only missing content-addressed chunks (idempotent by BLAKE3 hash).
            for (hash, node) in self.chunks.iter() {
                if tx.get(BRANCH_CHUNKS_TABLE, hash)?.is_none() {
                    tx.put(BRANCH_CHUNKS_TABLE, hash, &node.encode())?;
                }
            }

            // 2. Write commit DAG nodes keyed by `c:<32B commit_id>`.
            for (id, node) in &self.commits {
                let mut key = Vec::with_capacity(34);
                key.extend_from_slice(b"c:");
                key.extend_from_slice(id);
                if tx.get(BRANCH_META_TABLE, &key)?.is_none() {
                    tx.put(BRANCH_META_TABLE, &key, &encode_commit_node(node))?;
                }
            }

            // 3. Synchronize branch pointers (`b:<name>` -> 32B commit_id) and monotonic clock.
            let hi = vec![0xFFu8; FULL_SCAN_HI_LEN];
            for (k, _) in tx.scan_range(BRANCH_META_TABLE, b"b:", &hi)? {
                if let Some(name_bytes) = k.strip_prefix(b"b:") {
                    if let Ok(name) = std::str::from_utf8(name_bytes) {
                        if !self.branches.contains_key(name) {
                            tx.delete(BRANCH_META_TABLE, &k)?;
                        }
                    }
                } else {
                    break;
                }
            }
            for (name, head) in &self.branches {
                let mut key = Vec::with_capacity(2 + name.len());
                key.extend_from_slice(b"b:");
                key.extend_from_slice(name.as_bytes());
                tx.put(BRANCH_META_TABLE, &key, head)?;
            }
            tx.put(
                BRANCH_META_TABLE,
                b"meta:seq_clock",
                &self.seq_clock.to_le_bytes(),
            )?;
            Ok(())
        })?;
        Ok(())
    }

    /// Loads a persisted [`BranchStore`] from `engine`, verifying every Prolly chunk's BLAKE3 hash.
    /// Returns an empty [`BranchStore`] if no branch metadata has been saved yet.
    pub fn load_from_engine(engine: &Arc<StorageEngine>) -> Result<Self, SyncError> {
        let tables: HashSet<String> = engine.table_names().into_iter().collect();
        if !tables.contains(BRANCH_META_TABLE) {
            return Ok(Self::new());
        }
        let mut store = Self::new();
        let hi = vec![0xFFu8; FULL_SCAN_HI_LEN];
        let mut tx = engine.begin(IsolationMode::Si);

        if tables.contains(BRANCH_CHUNKS_TABLE) {
            for (k, v) in tx.scan_range(BRANCH_CHUNKS_TABLE, &[], &hi)? {
                let hash: [u8; 32] = k
                    .as_slice()
                    .try_into()
                    .map_err(|_| SyncError::CorruptChunk("invalid chunk hash key length"))?;
                let node = crate::prolly::ProllyNode::decode(&v)?;
                store.chunks.insert_verified(hash, node)?;
            }
        }

        for (k, v) in tx.scan_range(BRANCH_META_TABLE, &[], &hi)? {
            if k == b"meta:seq_clock" {
                if let Ok(arr) = <[u8; 8]>::try_from(v.as_slice()) {
                    store.seq_clock = u64::from_le_bytes(arr);
                }
            } else if let Some(rest) = k.strip_prefix(b"c:") {
                if rest.len() != 32 {
                    return Err(SyncError::CorruptChunk("invalid commit key length"));
                }
                let node = decode_commit_node(&v)?;
                store.commits.insert(node.id, node);
            } else if let Some(rest) = k.strip_prefix(b"b:") {
                let name = std::str::from_utf8(rest)
                    .map_err(|_| SyncError::CorruptChunk("invalid UTF-8 branch name"))?;
                let head: [u8; 32] = v
                    .as_slice()
                    .try_into()
                    .map_err(|_| SyncError::CorruptChunk("invalid branch head hash"))?;
                store.branches.insert(name.to_string(), head);
            }
        }
        tx.rollback();
        Ok(store)
    }

    /// Commits a table snapshot onto `branch` (creating `branch` at root if it does not yet exist).
    /// Entries are canonicalized into a history-independent Prolly tree sharing unchanged chunks.
    pub fn commit_table_snapshot(
        &mut self,
        branch: &str,
        table: &str,
        entries: &[(Vec<u8>, Vec<u8>)],
        message: &str,
    ) -> Result<[u8; 32], SyncError> {
        let root = ProllyTree::from_sorted_entries(&mut self.chunks, entries);
        let parent = self.branches.get(branch).copied();
        let mut table_roots = parent
            .and_then(|pid| self.commits.get(&pid))
            .map(|c| c.table_roots.clone())
            .unwrap_or_default();
        table_roots.insert(table.to_string(), root);

        let commit_id = self.insert_commit(parent, None, table_roots, message);
        self.branches.insert(branch.to_string(), commit_id);
        Ok(commit_id)
    }

    /// Creates a new branch pointing at the current head of `from_branch`.
    pub fn create_branch(
        &mut self,
        new_name: &str,
        from_branch: &str,
    ) -> Result<[u8; 32], SyncError> {
        if self.branches.contains_key(new_name) {
            return Err(SyncError::BranchAlreadyExists(new_name.to_string()));
        }
        let target = self
            .branches
            .get(from_branch)
            .copied()
            .ok_or_else(|| SyncError::BranchNotFound(from_branch.to_string()))?;
        self.branches.insert(new_name.to_string(), target);
        Ok(target)
    }

    /// Resolves either a branch name or a 64-char lowercase/uppercase hex commit ID.
    pub fn resolve_ref(&self, branch_or_commit: &str) -> Result<[u8; 32], SyncError> {
        if let Some(id) = self.branches.get(branch_or_commit) {
            return Ok(*id);
        }
        if let Some(id) = decode_hex_32(branch_or_commit) {
            if self.commits.contains_key(&id) {
                return Ok(id);
            }
        }
        Err(SyncError::RefNotFound(branch_or_commit.to_string()))
    }

    /// Returns the Prolly root digest for `table` at `branch_or_commit` (if present).
    pub fn table_root(
        &self,
        branch_or_commit: &str,
        table: &str,
    ) -> Result<Option<[u8; 32]>, SyncError> {
        let id = self.resolve_ref(branch_or_commit)?;
        let commit = self
            .commits
            .get(&id)
            .ok_or_else(|| SyncError::RefNotFound(hex_32(&id)))?;
        Ok(commit.table_roots.get(table).copied())
    }

    /// Checks out all `(key, value)` rows of `table` as of `branch_or_commit`.
    pub fn checkout_table(
        &self,
        branch_or_commit: &str,
        table: &str,
    ) -> Result<Vec<KvEntry>, SyncError> {
        let root = self
            .table_root(branch_or_commit, table)?
            .unwrap_or(EMPTY_ROOT);
        ProllyTree::scan_all(&self.chunks, &root)
    }

    /// Computes an O(diff) subtree-skipping diff for `table` between two branches or commit IDs.
    pub fn diff_branches(&self, a: &str, b: &str, table: &str) -> Result<DiffResult, SyncError> {
        let root_a = self.table_root(a, table)?.unwrap_or(EMPTY_ROOT);
        let root_b = self.table_root(b, table)?.unwrap_or(EMPTY_ROOT);
        ProllyTree::diff(&self.chunks, &root_a, &root_b)
    }

    /// Walks first-parent commit history starting at `branch_or_commit` (newest first).
    pub fn history(&self, branch_or_commit: &str) -> Result<Vec<CommitNode>, SyncError> {
        let mut cur = Some(self.resolve_ref(branch_or_commit)?);
        let mut out = Vec::new();
        while let Some(id) = cur {
            let node = self
                .commits
                .get(&id)
                .ok_or_else(|| SyncError::RefNotFound(hex_32(&id)))?;
            out.push(node.clone());
            cur = node.parent;
        }
        Ok(out)
    }

    /// Finds a lowest common ancestor in the commit DAG across both `parent` and `second_parent`.
    pub fn lowest_common_ancestor(&self, a: [u8; 32], b: [u8; 32]) -> Option<[u8; 32]> {
        let mut ancestors_a: HashSet<[u8; 32]> = HashSet::new();
        let mut queue_a: VecDeque<[u8; 32]> = VecDeque::new();
        queue_a.push_back(a);
        while let Some(id) = queue_a.pop_front() {
            if !ancestors_a.insert(id) {
                continue;
            }
            if let Some(c) = self.commits.get(&id) {
                if let Some(p) = c.parent {
                    queue_a.push_back(p);
                }
                if let Some(p2) = c.second_parent {
                    queue_a.push_back(p2);
                }
            }
        }

        let mut visited_b: HashSet<[u8; 32]> = HashSet::new();
        let mut queue_b: VecDeque<[u8; 32]> = VecDeque::new();
        queue_b.push_back(b);
        while let Some(id) = queue_b.pop_front() {
            if !visited_b.insert(id) {
                continue;
            }
            if ancestors_a.contains(&id) {
                return Some(id);
            }
            if let Some(c) = self.commits.get(&id) {
                if let Some(p) = c.parent {
                    queue_b.push_back(p);
                }
                if let Some(p2) = c.second_parent {
                    queue_b.push_back(p2);
                }
            }
        }
        None
    }

    /// Performs a 3-way merge of `source_branch` into `target_branch` for `table`.
    /// Disjoint key edits (and convergent identical edits) auto-merge cleanly;
    /// divergent edits to the same key return [`SyncError::MergeConflict`] without moving `target_branch`.
    pub fn merge_3way(
        &mut self,
        target_branch: &str,
        source_branch: &str,
        table: &str,
    ) -> Result<MergeReport, SyncError> {
        let target_id = self
            .branches
            .get(target_branch)
            .copied()
            .ok_or_else(|| SyncError::BranchNotFound(target_branch.to_string()))?;
        let source_id = self
            .branches
            .get(source_branch)
            .copied()
            .ok_or_else(|| SyncError::BranchNotFound(source_branch.to_string()))?;

        // 1. Trivial no-op when both branches already point at the same commit.
        if target_id == source_id {
            let root = self
                .commits
                .get(&target_id)
                .and_then(|c| c.table_roots.get(table))
                .copied()
                .unwrap_or(EMPTY_ROOT);
            return Ok(MergeReport {
                commit_id: target_id,
                base_commit: Some(target_id),
                target_branch: target_branch.to_string(),
                source_branch: source_branch.to_string(),
                table: table.to_string(),
                fast_forward: true,
                merged_root: root,
                applied_ops: 0,
                subtrees_skipped: 0,
            });
        }

        let base_commit = self.lowest_common_ancestor(target_id, source_id);

        // 2. Already up-to-date when source is an ancestor of target.
        if base_commit == Some(source_id) {
            let root = self
                .commits
                .get(&target_id)
                .and_then(|c| c.table_roots.get(table))
                .copied()
                .unwrap_or(EMPTY_ROOT);
            return Ok(MergeReport {
                commit_id: target_id,
                base_commit,
                target_branch: target_branch.to_string(),
                source_branch: source_branch.to_string(),
                table: table.to_string(),
                fast_forward: true,
                merged_root: root,
                applied_ops: 0,
                subtrees_skipped: 0,
            });
        }

        // 3. Fast-forward when target is an ancestor of source.
        if base_commit == Some(target_id) {
            let root = self
                .commits
                .get(&source_id)
                .and_then(|c| c.table_roots.get(table))
                .copied()
                .unwrap_or(EMPTY_ROOT);
            self.branches.insert(target_branch.to_string(), source_id);
            return Ok(MergeReport {
                commit_id: source_id,
                base_commit,
                target_branch: target_branch.to_string(),
                source_branch: source_branch.to_string(),
                table: table.to_string(),
                fast_forward: true,
                merged_root: root,
                applied_ops: 0,
                subtrees_skipped: 0,
            });
        }

        // 4. Full 3-way diff from lowest common ancestor (`base`) to `ours` and `theirs`.
        let base_root = base_commit
            .and_then(|id| self.commits.get(&id))
            .and_then(|c| c.table_roots.get(table))
            .copied()
            .unwrap_or(EMPTY_ROOT);
        let ours_root = self
            .commits
            .get(&target_id)
            .and_then(|c| c.table_roots.get(table))
            .copied()
            .unwrap_or(EMPTY_ROOT);
        let theirs_root = self
            .commits
            .get(&source_id)
            .and_then(|c| c.table_roots.get(table))
            .copied()
            .unwrap_or(EMPTY_ROOT);

        let ours_diff = ProllyTree::diff(&self.chunks, &base_root, &ours_root)?;
        let theirs_diff = ProllyTree::diff(&self.chunks, &base_root, &theirs_root)?;
        let subtrees_skipped = ours_diff.subtrees_skipped + theirs_diff.subtrees_skipped;

        let ours_map: BTreeMap<Vec<u8>, DiffOp> = ours_diff
            .ops
            .into_iter()
            .map(|op| (op.key().to_vec(), op))
            .collect();

        let mut to_apply: Vec<DiffOp> = Vec::new();
        let mut conflicts: Vec<MergeConflict> = Vec::new();

        for their_op in theirs_diff.ops {
            let key = their_op.key();
            if let Some(our_op) = ours_map.get(key) {
                // Convergent identical change auto-resolves without duplicate work.
                if same_resulting_value(our_op, &their_op) {
                    continue;
                }
                conflicts.push(MergeConflict {
                    table: table.to_string(),
                    key: key.to_vec(),
                    base: ProllyTree::get(&self.chunks, &base_root, key),
                    ours: resulting_value(our_op),
                    theirs: resulting_value(&their_op),
                });
            } else {
                to_apply.push(their_op);
            }
        }

        if !conflicts.is_empty() {
            return Err(SyncError::MergeConflict { conflicts });
        }

        // 5. Apply disjoint `theirs` ops onto `ours_root` and record a 2-parent merge commit.
        let applied_ops = to_apply.len();
        let merged_root = ProllyTree::apply_diff(&mut self.chunks, &ours_root, &to_apply)?;

        let mut merged_tables = self
            .commits
            .get(&target_id)
            .map(|c| c.table_roots.clone())
            .unwrap_or_default();
        if let Some(src_commit) = self.commits.get(&source_id) {
            for (t, r) in &src_commit.table_roots {
                if t != table {
                    merged_tables.entry(t.clone()).or_insert(*r);
                }
            }
        }
        merged_tables.insert(table.to_string(), merged_root);

        let message = format!("merge '{source_branch}' into '{target_branch}' ({table})");
        let commit_id =
            self.insert_commit(Some(target_id), Some(source_id), merged_tables, &message);
        self.branches.insert(target_branch.to_string(), commit_id);

        Ok(MergeReport {
            commit_id,
            base_commit,
            target_branch: target_branch.to_string(),
            source_branch: source_branch.to_string(),
            table: table.to_string(),
            fast_forward: false,
            merged_root,
            applied_ops,
            subtrees_skipped,
        })
    }

    fn insert_commit(
        &mut self,
        parent: Option<[u8; 32]>,
        second_parent: Option<[u8; 32]>,
        table_roots: BTreeMap<String, [u8; 32]>,
        message: &str,
    ) -> [u8; 32] {
        // Monotonic tie-breaker guarantees distinct commit IDs even for rapid back-to-back commits.
        self.seq_clock = self.seq_clock.saturating_add(1);
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let timestamp = wall.max(self.seq_clock);

        let id = CommitNode::compute_id(parent, second_parent, &table_roots, timestamp, message);
        let node = CommitNode {
            id,
            parent,
            second_parent,
            table_roots,
            timestamp,
            message: message.to_string(),
        };
        self.commits.insert(id, node);
        id
    }
}

/// Exports all live key-value pairs from a `dinkydb_core::StorageEngine` table in sorted order.
pub fn snapshot_engine_table(
    engine: &Arc<StorageEngine>,
    table: &str,
) -> Result<Vec<KvEntry>, SyncError> {
    let hi = vec![0xFFu8; FULL_SCAN_HI_LEN];
    let mut tx = engine.begin(IsolationMode::Si);
    let rows = tx.scan_range(table, &[], &hi)?;
    tx.rollback();
    Ok(rows)
}

/// Replaces the contents of `table` in `engine` with `entries` inside a single MVCC transaction.
/// Returns the number of rows written/deleted.
pub fn restore_engine_table(
    engine: &Arc<StorageEngine>,
    table: &str,
    entries: &[(Vec<u8>, Vec<u8>)],
) -> Result<usize, SyncError> {
    engine.create_table(table)?;
    let hi = vec![0xFFu8; FULL_SCAN_HI_LEN];
    let desired: BTreeMap<Vec<u8>, Vec<u8>> = entries.iter().cloned().collect();

    let changes = engine.run_tx_with_retry(IsolationMode::Si, 8, |tx| {
        let existing: BTreeMap<Vec<u8>, Vec<u8>> =
            tx.scan_range(table, &[], &hi)?.into_iter().collect();
        let mut ops = 0usize;

        for k in existing.keys() {
            if !desired.contains_key(k) {
                tx.delete(table, k)?;
                ops += 1;
            }
        }
        for (k, v) in &desired {
            if existing.get(k) != Some(v) {
                tx.put(table, k, v)?;
                ops += 1;
            }
        }
        Ok(ops)
    })?;
    Ok(changes)
}

/// Snapshots `table` directly from `engine` and commits it onto `branch` in `store`.
pub fn commit_engine_table(
    store: &mut BranchStore,
    branch: &str,
    engine: &Arc<StorageEngine>,
    table: &str,
    message: &str,
) -> Result<[u8; 32], SyncError> {
    let snapshot = snapshot_engine_table(engine, table)?;
    store.commit_table_snapshot(branch, table, &snapshot, message)
}

/// Checks out `table` at `branch_or_commit` from `store` and restores it into `engine`.
pub fn checkout_into_engine(
    store: &BranchStore,
    branch_or_commit: &str,
    engine: &Arc<StorageEngine>,
    table: &str,
) -> Result<usize, SyncError> {
    let entries = store.checkout_table(branch_or_commit, table)?;
    restore_engine_table(engine, table, &entries)
}

fn resulting_value(op: &DiffOp) -> Option<Vec<u8>> {
    match op {
        DiffOp::Insert { value, .. } | DiffOp::Update { value, .. } => Some(value.clone()),
        DiffOp::Delete { .. } => None,
    }
}

fn same_resulting_value(a: &DiffOp, b: &DiffOp) -> bool {
    match (a, b) {
        (DiffOp::Delete { .. }, DiffOp::Delete { .. }) => true,
        (
            DiffOp::Insert { value: va, .. } | DiffOp::Update { value: va, .. },
            DiffOp::Insert { value: vb, .. } | DiffOp::Update { value: vb, .. },
        ) => va == vb,
        _ => false,
    }
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_val(bytes[i * 2])?;
        let lo = hex_val(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_commit_node(node: &CommitNode) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + node.message.len() + node.table_roots.len() * 48);
    out.extend_from_slice(b"DCMT1");
    out.extend_from_slice(&node.id);
    match node.parent {
        Some(p) => {
            out.push(1);
            out.extend_from_slice(&p);
        }
        None => out.push(0),
    }
    match node.second_parent {
        Some(p) => {
            out.push(1);
            out.extend_from_slice(&p);
        }
        None => out.push(0),
    }
    out.extend_from_slice(&node.timestamp.to_le_bytes());
    out.extend_from_slice(&(node.message.len() as u32).to_le_bytes());
    out.extend_from_slice(node.message.as_bytes());
    out.extend_from_slice(&(node.table_roots.len() as u32).to_le_bytes());
    for (table, root) in &node.table_roots {
        out.extend_from_slice(&(table.len() as u32).to_le_bytes());
        out.extend_from_slice(table.as_bytes());
        out.extend_from_slice(root);
    }
    out
}

fn decode_commit_node(bytes: &[u8]) -> Result<CommitNode, SyncError> {
    if bytes.len() < 5 + 32 || &bytes[0..5] != b"DCMT1" {
        return Err(SyncError::CorruptChunk("invalid commit node header"));
    }
    let mut pos = 5usize;
    let id: [u8; 32] = bytes[pos..pos + 32]
        .try_into()
        .map_err(|_| SyncError::CorruptChunk("truncated commit ID"))?;
    pos += 32;

    let read_opt_hash = |pos: &mut usize| -> Result<Option<[u8; 32]>, SyncError> {
        let tag = *bytes
            .get(*pos)
            .ok_or(SyncError::CorruptChunk("truncated commit parent tag"))?;
        *pos += 1;
        match tag {
            0 => Ok(None),
            1 => {
                let end = pos
                    .checked_add(32)
                    .ok_or(SyncError::CorruptChunk("commit parent overflow"))?;
                let h: [u8; 32] = bytes
                    .get(*pos..end)
                    .ok_or(SyncError::CorruptChunk("truncated commit parent hash"))?
                    .try_into()
                    .map_err(|_| SyncError::CorruptChunk("invalid commit parent hash"))?;
                *pos = end;
                Ok(Some(h))
            }
            _ => Err(SyncError::CorruptChunk("invalid commit parent tag")),
        }
    };

    let parent = read_opt_hash(&mut pos)?;
    let second_parent = read_opt_hash(&mut pos)?;

    let ts_end = pos
        .checked_add(8)
        .ok_or(SyncError::CorruptChunk("commit timestamp overflow"))?;
    let ts_bytes: [u8; 8] = bytes
        .get(pos..ts_end)
        .ok_or(SyncError::CorruptChunk("truncated commit timestamp"))?
        .try_into()
        .map_err(|_| SyncError::CorruptChunk("invalid commit timestamp"))?;
    let timestamp = u64::from_le_bytes(ts_bytes);
    pos = ts_end;

    let msg_len_end = pos
        .checked_add(4)
        .ok_or(SyncError::CorruptChunk("commit msg len overflow"))?;
    let msg_len_bytes: [u8; 4] = bytes
        .get(pos..msg_len_end)
        .ok_or(SyncError::CorruptChunk("truncated commit msg len"))?
        .try_into()
        .map_err(|_| SyncError::CorruptChunk("invalid commit msg len"))?;
    let msg_len = u32::from_le_bytes(msg_len_bytes) as usize;
    pos = msg_len_end;

    let msg_end = pos
        .checked_add(msg_len)
        .ok_or(SyncError::CorruptChunk("commit msg overflow"))?;
    let message = std::str::from_utf8(
        bytes
            .get(pos..msg_end)
            .ok_or(SyncError::CorruptChunk("truncated commit message"))?,
    )
    .map_err(|_| SyncError::CorruptChunk("invalid UTF-8 commit message"))?
    .to_string();
    pos = msg_end;

    let tbl_cnt_end = pos
        .checked_add(4)
        .ok_or(SyncError::CorruptChunk("commit table count overflow"))?;
    let tbl_cnt_bytes: [u8; 4] = bytes
        .get(pos..tbl_cnt_end)
        .ok_or(SyncError::CorruptChunk("truncated commit table count"))?
        .try_into()
        .map_err(|_| SyncError::CorruptChunk("invalid commit table count"))?;
    let tbl_cnt = u32::from_le_bytes(tbl_cnt_bytes) as usize;
    pos = tbl_cnt_end;

    let mut table_roots = BTreeMap::new();
    for _ in 0..tbl_cnt {
        let tlen_end = pos
            .checked_add(4)
            .ok_or(SyncError::CorruptChunk("commit table len overflow"))?;
        let tlen_bytes: [u8; 4] = bytes
            .get(pos..tlen_end)
            .ok_or(SyncError::CorruptChunk("truncated commit table len"))?
            .try_into()
            .map_err(|_| SyncError::CorruptChunk("invalid commit table len"))?;
        let tlen = u32::from_le_bytes(tlen_bytes) as usize;
        pos = tlen_end;

        let t_end = pos
            .checked_add(tlen)
            .ok_or(SyncError::CorruptChunk("commit table name overflow"))?;
        let table = std::str::from_utf8(
            bytes
                .get(pos..t_end)
                .ok_or(SyncError::CorruptChunk("truncated commit table name"))?,
        )
        .map_err(|_| SyncError::CorruptChunk("invalid UTF-8 commit table name"))?
        .to_string();
        pos = t_end;

        let r_end = pos
            .checked_add(32)
            .ok_or(SyncError::CorruptChunk("commit root overflow"))?;
        let root: [u8; 32] = bytes
            .get(pos..r_end)
            .ok_or(SyncError::CorruptChunk("truncated commit table root"))?
            .try_into()
            .map_err(|_| SyncError::CorruptChunk("invalid commit table root"))?;
        pos = r_end;
        table_roots.insert(table, root);
    }

    if pos != bytes.len() {
        return Err(SyncError::CorruptChunk("trailing bytes in commit node"));
    }

    // Recompute and verify commit ID integrity.
    let expected = CommitNode::compute_id(parent, second_parent, &table_roots, timestamp, &message);
    if !dinkydb_sec::ct_eq_fixed(&id, &expected) {
        return Err(SyncError::CorruptChunk("commit node BLAKE3 ID mismatch"));
    }

    Ok(CommitNode {
        id,
        parent,
        second_parent,
        table_roots,
        timestamp,
        message,
    })
}
