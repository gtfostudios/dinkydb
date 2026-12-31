//! True Multi-Writer MVCC Engine (`#![forbid(unsafe_code)]`) with:
//! - **In-place latest committed version + per-key undo chain** (fast reads without version-chain chasing).
//! - **Snapshot Isolation (SI)** default + **opt-in Serializable Snapshot Isolation (SSI)** blocking write skew.
//! - **Group-Committed BLAKE3 WAL** (disjoint concurrent writers coalesce into 1 `fdatasync` without holding table locks!).
//! - **Persistent B+Tree + Catalog + Superblock Checkpointing** and **exact atomic crash recovery**.
//! - **Active-snapshot watermark GC** pruning obsolete undo versions automatically.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ops::Bound;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use dinkydb_io::{BufferPool, FrameBudget, PageKind, StorageIo, WalIo, PAGE_HEADER_LEN};
use dinkydb_sec::{merkle_leaf_hash, merkle_root};
use thiserror::Error;

use crate::btree::{BTree, KvPair};
use crate::bulk::CHECKPOINT_BULK_THRESHOLD;
use crate::wal::{GroupCommitWal, WalOp, WalStats};
use crate::{CoreError, DinkyConfig, IsolationMode, Superblock};

#[derive(Debug, Error)]
pub enum TxError {
    #[error("core storage error: {0}")]
    Core(#[from] CoreError),
    #[error("table '{0}' does not exist")]
    TableNotFound(String),
    #[error("MVCC write-write conflict on table '{table}' (concurrent commit modified same key)")]
    WriteConflict { table: String },
    #[error(
        "SSI serialization failure (read-write antidependency conflict / write skew prevented)"
    )]
    SerializationFailure,
    #[error("transaction already finalized (committed or rolled back)")]
    AlreadyFinalized,
    #[error("row lock conflict on table '{table}' ({reason})")]
    LockConflict { table: String, reason: String },
}

impl TxError {
    /// Returns `true` if the error is a transient concurrency conflict safe to retry.
    #[inline]
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::WriteConflict { .. } | Self::SerializationFailure | Self::LockConflict { .. }
        )
    }
}

/// Pessimistic row-lock strength acquired by `SELECT ... FOR SHARE | FOR UPDATE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowLockKind {
    Shared,
    Exclusive,
}

/// Waiting strategy when a requested row lock conflicts with another active transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowLockWait {
    Wait(Duration),
    NoWait,
    SkipLocked,
}

#[derive(Debug, Default)]
struct RowLockEntry {
    exclusive: Option<u64>,
    shared: HashSet<u64>,
}

impl RowLockEntry {
    fn is_empty(&self) -> bool {
        self.exclusive.is_none() && self.shared.is_empty()
    }

    fn can_acquire(&self, tx_id: u64, kind: RowLockKind) -> bool {
        match kind {
            RowLockKind::Shared => match self.exclusive {
                None => true,
                Some(holder) => holder == tx_id,
            },
            RowLockKind::Exclusive => {
                let excl_ok = match self.exclusive {
                    None => true,
                    Some(holder) => holder == tx_id,
                };
                let shared_ok = self.shared.is_empty()
                    || (self.shared.len() == 1 && self.shared.contains(&tx_id));
                excl_ok && shared_ok
            }
        }
    }

    fn acquire(&mut self, tx_id: u64, kind: RowLockKind) {
        match kind {
            RowLockKind::Shared => {
                if self.exclusive != Some(tx_id) {
                    self.shared.insert(tx_id);
                }
            }
            RowLockKind::Exclusive => {
                self.shared.remove(&tx_id);
                self.exclusive = Some(tx_id);
            }
        }
    }

    fn release(&mut self, tx_id: u64) {
        if self.exclusive == Some(tx_id) {
            self.exclusive = None;
        }
        self.shared.remove(&tx_id);
    }
}

/// Historical before-image retained only while an older snapshot remains active.
#[derive(Debug, Clone)]
struct UndoVersion {
    commit_ts: u64,
    value: Option<Vec<u8>>,
}

/// In-place latest committed value + backward undo chain for a single key.
#[derive(Debug, Clone)]
struct VersionSlot {
    latest_ts: u64,
    latest: Option<Vec<u8>>,
    /// Sorted descending by `commit_ts` (most recent historical image first; `VecDeque` gives O(1) push_front).
    undo: VecDeque<UndoVersion>,
}

impl VersionSlot {
    fn new(commit_ts: u64, value: Option<Vec<u8>>) -> Self {
        Self {
            latest_ts: commit_ts,
            latest: value,
            undo: VecDeque::new(),
        }
    }

    fn apply_new_version(
        &mut self,
        commit_ts: u64,
        new_val: Option<Vec<u8>>,
        min_active_snap: u64,
    ) {
        let prev = UndoVersion {
            commit_ts: self.latest_ts,
            value: self.latest.take(),
        };
        self.latest_ts = commit_ts;
        self.latest = new_val;
        // Retain previous image only if some active reader may need a snapshot older than `commit_ts`.
        if min_active_snap < commit_ts {
            self.undo.push_front(prev);
            // Prune undo entries strictly older than the first version visible to `min_active_snap`.
            if let Some(pos) = self
                .undo
                .iter()
                .position(|u| u.commit_ts <= min_active_snap)
            {
                self.undo.truncate(pos + 1);
            }
        } else {
            self.undo.clear();
        }
    }

    /// Reads the version visible at `snapshot_ts`. Returns `Some(val_opt)` if this overlay slot
    /// has a version at or before `snapshot_ts`, or `None` if the reader must fall through to the
    /// checkpointed B-tree baseline.
    fn read_at(&self, snapshot_ts: u64) -> Option<Option<Vec<u8>>> {
        if self.latest_ts <= snapshot_ts {
            return Some(self.latest.clone());
        }
        for u in &self.undo {
            if u.commit_ts <= snapshot_ts {
                return Some(u.value.clone());
            }
        }
        None
    }
}

/// One table's durable checkpointed B+Tree + hot MVCC version overlay.
struct TableState {
    btree: BTree,
    /// Hot committed versions newer than the last checkpoint (and undo chains for active snapshots).
    overlay: RwLock<BTreeMap<Vec<u8>, VersionSlot>>,
    /// Timestamp of the last checkpoint persisted into `btree`.
    checkpoint_ts: AtomicU64,
}

impl TableState {
    fn new(btree: BTree, checkpoint_ts: u64) -> Self {
        Self {
            btree,
            overlay: RwLock::new(BTreeMap::new()),
            checkpoint_ts: AtomicU64::new(checkpoint_ts),
        }
    }

    fn get_at(&self, key: &[u8], snapshot_ts: u64) -> Result<Option<Vec<u8>>, CoreError> {
        {
            let ov = self.overlay.read().unwrap();
            if let Some(slot) = ov.get(key) {
                if let Some(visible) = slot.read_at(snapshot_ts) {
                    return Ok(visible);
                }
            }
        }
        self.btree.get(key)
    }

    fn scan_range_at(
        &self,
        lo: &[u8],
        hi: &[u8],
        snapshot_ts: u64,
    ) -> Result<Vec<KvPair>, CoreError> {
        if lo > hi {
            return Ok(Vec::new());
        }
        // Snapshot any visible MVCC overlay updates/tombstones in `[lo, hi]`.
        let ov_ops: Vec<(Vec<u8>, Option<Vec<u8>>)> = {
            let ov = self.overlay.read().unwrap();
            if ov.is_empty() {
                Vec::new()
            } else {
                ov.range::<[u8], _>((Bound::Included(lo), Bound::Included(hi)))
                    .filter_map(|(k, slot)| slot.read_at(snapshot_ts).map(|v| (k.clone(), v)))
                    .collect()
            }
        };
        let base = self.btree.scan_range(lo, hi)?;
        if ov_ops.is_empty() {
            return Ok(base);
        }
        Ok(merge_sorted_kv_ops(base, ov_ops))
    }

    fn scan_all_at(&self, snapshot_ts: u64) -> Result<Vec<KvPair>, CoreError> {
        let ov_ops: Vec<(Vec<u8>, Option<Vec<u8>>)> = {
            let ov = self.overlay.read().unwrap();
            if ov.is_empty() {
                Vec::new()
            } else {
                ov.iter()
                    .filter_map(|(k, slot)| slot.read_at(snapshot_ts).map(|v| (k.clone(), v)))
                    .collect()
            }
        };
        let base = self.btree.scan_all()?;
        if ov_ops.is_empty() {
            return Ok(base);
        }
        Ok(merge_sorted_kv_ops(base, ov_ops))
    }
}

/// Linear `O(N + M)` 2-way sorted merge of sorted `base` pairs with sorted `(key, Option<val>)`
/// overlay/write-set mutations (`None` = tombstone delete), avoiding temporary `BTreeMap` copies.
fn merge_sorted_kv_ops(base: Vec<KvPair>, ops: Vec<(Vec<u8>, Option<Vec<u8>>)>) -> Vec<KvPair> {
    let mut out = Vec::with_capacity(base.len() + ops.len());
    let mut b_iter = base.into_iter().peekable();
    let mut o_iter = ops.into_iter().peekable();
    loop {
        match (b_iter.peek(), o_iter.peek()) {
            (Some((bk, _)), Some((ok, _))) => match bk.cmp(ok) {
                std::cmp::Ordering::Less => {
                    out.push(b_iter.next().unwrap());
                }
                std::cmp::Ordering::Equal => {
                    let _ = b_iter.next();
                    let (k, v_opt) = o_iter.next().unwrap();
                    if let Some(v) = v_opt {
                        out.push((k, v));
                    }
                }
                std::cmp::Ordering::Greater => {
                    let (k, v_opt) = o_iter.next().unwrap();
                    if let Some(v) = v_opt {
                        out.push((k, v));
                    }
                }
            },
            (Some(_), None) => {
                out.extend(b_iter);
                break;
            }
            (None, Some(_)) => {
                for (k, v_opt) in o_iter {
                    if let Some(v) = v_opt {
                        out.push((k, v));
                    }
                }
                break;
            }
            (None, None) => break,
        }
    }
    out
}

/// Summary of committed writes retained briefly for SI/SSI conflict validation.
struct CommitLogEntry {
    commit_ts: u64,
    keys: Vec<(String, Vec<u8>)>,
}

/// Coordinates conflict detection, in-flight write reservations, and commit visibility watermarks.
struct CommitCoordinator {
    /// Keys currently validated and flushing through `GroupCommitWal` (not yet visible to new snapshots).
    in_flight_keys: HashSet<(String, Vec<u8>)>,
    /// Recent committed write-sets used for SI write-write and SSI read-write validation.
    recent_commits: VecDeque<CommitLogEntry>,
    /// Multiset of currently open transaction snapshot timestamps (for undo GC & commit-log pruning).
    active_snapshots: BTreeMap<u64, usize>,
    /// Highest commit timestamp whose WAL flush is complete AND whose versions are installed.
    visible_ts: u64,
    /// Next commit timestamp to assign.
    next_commit_ts: u64,
    /// Pending commits that completed WAL out of timestamp order, waiting to advance `visible_ts`.
    pending_publish: BTreeMap<u64, Vec<WalOp>>,
    /// True while `vacuum()` holds exclusive structural ownership (blocks new `begin()` calls).
    vacuum_active: bool,
}

impl CommitCoordinator {
    fn new(initial_ts: u64) -> Self {
        Self {
            in_flight_keys: HashSet::new(),
            recent_commits: VecDeque::new(),
            active_snapshots: BTreeMap::new(),
            visible_ts: initial_ts,
            next_commit_ts: initial_ts + 1,
            pending_publish: BTreeMap::new(),
            vacuum_active: false,
        }
    }

    fn min_active_snapshot(&self) -> u64 {
        self.active_snapshots
            .keys()
            .next()
            .copied()
            .unwrap_or(self.visible_ts)
    }

    fn prune_history(&mut self) {
        let min_snap = self.min_active_snapshot();
        while let Some(front) = self.recent_commits.front() {
            if front.commit_ts <= min_snap {
                self.recent_commits.pop_front();
            } else {
                break;
            }
        }
    }
}

/// Core multi-writer MVCC + B+Tree + Group-Committed WAL storage engine.
pub struct StorageEngine {
    io: Arc<dyn StorageIo>,
    pool: Arc<BufferPool>,
    wal: Arc<GroupCommitWal>,
    config: DinkyConfig,
    superblock: RwLock<Superblock>,
    tables: RwLock<HashMap<String, Arc<TableState>>>,
    coordinator: Mutex<CommitCoordinator>,
    /// Signals waiting out-of-order group-commit followers once `visible_ts` advances past their `commit_ts`
    /// so `commit()` strictly guarantees Read-Your-Own-Writes linearizability before returning.
    publish_cv: Condvar,
    /// Monotonic identifier for active transactions holding pessimistic row locks.
    next_tx_id: AtomicU64,
    /// Shared row-level pessimistic lock table (never locked while holding `coordinator`).
    row_locks: Mutex<HashMap<(String, Vec<u8>), RowLockEntry>>,
    row_lock_cv: Condvar,
    /// Serializes background and explicit `checkpoint()` calls on this storage engine.
    checkpoint_lock: Mutex<()>,
}

impl StorageEngine {
    /// Opens an existing `.dinky` database (recovering any uncheckpointed WAL frames atomically)
    /// or initializes a brand-new database with page-0 superblock.
    pub fn open(
        io: Arc<dyn StorageIo>,
        wal_io: Arc<dyn WalIo>,
        config: DinkyConfig,
    ) -> Result<Arc<Self>, CoreError> {
        Self::open_with_budget(io, wal_io, config, None)
    }

    /// Opens an existing `.dinky` database or initializes a new one, optionally sharing a
    /// server-wide [`FrameBudget`] across multiple databases in the same daemon process.
    pub fn open_with_budget(
        io: Arc<dyn StorageIo>,
        wal_io: Arc<dyn WalIo>,
        config: DinkyConfig,
        shared_budget: Option<Arc<FrameBudget>>,
    ) -> Result<Arc<Self>, CoreError> {
        let cap_frames =
            ((config.buffer_pool_mib * 1024 * 1024) / config.page_size_bytes.max(4096)).max(32);
        let pool = match shared_budget {
            Some(budget) => BufferPool::with_shared_budget(io.clone(), cap_frames, budget)?,
            None => Arc::new(BufferPool::new(io.clone(), cap_frames)?),
        };

        let superblock = if io.file_len()? == 0 {
            let sb = Superblock::new(config.page_size_bytes as u32, config.isolation);
            sb.write_to(io.as_ref())?;
            sb
        } else {
            Superblock::read_from(io.as_ref())?
        };

        // 1. Load checkpointed table catalog from `superblock.catalog_root_page` (if present).
        let mut tables_map: HashMap<String, Arc<TableState>> = HashMap::new();
        if superblock.catalog_root_page != 0 {
            for (name, root_pid) in read_catalog(&pool, superblock.catalog_root_page)? {
                let btree = BTree::open(pool.clone(), root_pid, superblock.epoch);
                tables_map.insert(name, Arc::new(TableState::new(btree, superblock.epoch)));
            }
        }

        // 2. Recover any BLAKE3-verified committed WAL batches written since the last checkpoint.
        //    CRITICAL crash-recovery invariant (caught by DST Seed #1!): if a prior power cut left
        //    a torn/corrupted tail in the WAL, we MUST truncate the WAL back to `valid_end_offset`
        //    before any new transactions append frames behind it!
        let report = GroupCommitWal::recover(wal_io.as_ref())?;
        if report.truncated_tail_bytes > 0 {
            wal_io.truncate_to(report.valid_end_offset as u64)?;
        }
        let mut max_ts = superblock.epoch;
        for batch in &report.batches {
            max_ts = max_ts.max(batch.commit_ts);
            for op in &batch.ops {
                match op {
                    WalOp::CreateTable { table } => {
                        if !tables_map.contains_key(table) {
                            let bt = BTree::create(pool.clone())?;
                            tables_map.insert(table.clone(), Arc::new(TableState::new(bt, 0)));
                        }
                    }
                    WalOp::DropTable { table } => {
                        tables_map.remove(table);
                    }
                    WalOp::Put { table, key, value } => {
                        let ts = tables_map
                            .entry(table.clone())
                            .or_insert_with(|| {
                                let bt = BTree::create(pool.clone()).expect("alloc recovery btree");
                                Arc::new(TableState::new(bt, 0))
                            })
                            .clone();
                        let mut ov = ts.overlay.write().unwrap();
                        ov.insert(
                            key.clone(),
                            VersionSlot::new(batch.commit_ts, Some(value.clone())),
                        );
                    }
                    WalOp::Delete { table, key } => {
                        if let Some(ts) = tables_map.get(table) {
                            let mut ov = ts.overlay.write().unwrap();
                            ov.insert(key.clone(), VersionSlot::new(batch.commit_ts, None));
                        }
                    }
                }
            }
        }

        let wal = Arc::new(GroupCommitWal::with_window(
            wal_io,
            config.durability,
            report.max_lsn,
            config.group_commit_window_us,
        ));

        Ok(Arc::new(Self {
            io,
            pool,
            wal,
            config,
            superblock: RwLock::new(superblock),
            tables: RwLock::new(tables_map),
            coordinator: Mutex::new(CommitCoordinator::new(max_ts)),
            publish_cv: Condvar::new(),
            next_tx_id: AtomicU64::new(1),
            row_locks: Mutex::new(HashMap::new()),
            row_lock_cv: Condvar::new(),
            checkpoint_lock: Mutex::new(()),
        }))
    }

    /// Opens an existing `.dinky` database strictly read-only: reads the BLAKE3-verified
    /// superblock, catalog, and any committed WAL frames into memory without writing,
    /// creating, or truncating any file on disk (safe under `ReadOnlyPaths=` / `0440` mounts).
    /// Opens an existing `.dinky` database strictly read-only, optionally sharing a server-wide
    /// [`FrameBudget`].
    pub fn open_read_only_with_budget(
        io: Arc<dyn StorageIo>,
        wal_io: Arc<dyn WalIo>,
        config: DinkyConfig,
        shared_budget: Option<Arc<FrameBudget>>,
    ) -> Result<Arc<Self>, CoreError> {
        let cap_frames =
            ((config.buffer_pool_mib * 1024 * 1024) / config.page_size_bytes.max(4096)).max(32);
        let pool = match shared_budget {
            Some(budget) => BufferPool::with_shared_budget(io.clone(), cap_frames, budget)?,
            None => Arc::new(BufferPool::new(io.clone(), cap_frames)?),
        };

        if io.file_len()? == 0 {
            return Err(CoreError::InvalidSuperblock(
                "cannot open empty database in read-only mode",
            ));
        }
        let superblock = Superblock::read_from(io.as_ref())?;

        // 1. Load checkpointed table catalog from `superblock.catalog_root_page` (if present).
        let mut tables_map: HashMap<String, Arc<TableState>> = HashMap::new();
        if superblock.catalog_root_page != 0 {
            for (name, root_pid) in read_catalog(&pool, superblock.catalog_root_page)? {
                let btree = BTree::open(pool.clone(), root_pid, superblock.epoch);
                tables_map.insert(name, Arc::new(TableState::new(btree, superblock.epoch)));
            }
        }

        // 2. Replay committed WAL frames strictly in memory (never truncating or writing disk).
        let report = GroupCommitWal::recover(wal_io.as_ref())?;
        let mut max_ts = superblock.epoch;
        for batch in &report.batches {
            max_ts = max_ts.max(batch.commit_ts);
            for op in &batch.ops {
                match op {
                    WalOp::CreateTable { table } => {
                        tables_map.entry(table.clone()).or_insert_with(|| {
                            Arc::new(TableState::new(BTree::open(pool.clone(), 0, 0), 0))
                        });
                    }
                    WalOp::DropTable { table } => {
                        tables_map.remove(table);
                    }
                    WalOp::Put { table, key, value } => {
                        let ts = tables_map
                            .entry(table.clone())
                            .or_insert_with(|| {
                                Arc::new(TableState::new(BTree::open(pool.clone(), 0, 0), 0))
                            })
                            .clone();
                        let mut ov = ts.overlay.write().unwrap();
                        ov.insert(
                            key.clone(),
                            VersionSlot::new(batch.commit_ts, Some(value.clone())),
                        );
                    }
                    WalOp::Delete { table, key } => {
                        if let Some(ts) = tables_map.get(table) {
                            let mut ov = ts.overlay.write().unwrap();
                            ov.insert(key.clone(), VersionSlot::new(batch.commit_ts, None));
                        }
                    }
                }
            }
        }

        let wal = Arc::new(GroupCommitWal::with_window(
            wal_io,
            config.durability,
            report.max_lsn,
            config.group_commit_window_us,
        ));

        Ok(Arc::new(Self {
            io,
            pool,
            wal,
            config,
            superblock: RwLock::new(superblock),
            tables: RwLock::new(tables_map),
            coordinator: Mutex::new(CommitCoordinator::new(max_ts)),
            publish_cv: Condvar::new(),
            next_tx_id: AtomicU64::new(1),
            row_locks: Mutex::new(HashMap::new()),
            row_lock_cv: Condvar::new(),
            checkpoint_lock: Mutex::new(()),
        }))
    }

    pub fn open_read_only(
        io: Arc<dyn StorageIo>,
        wal_io: Arc<dyn WalIo>,
        config: DinkyConfig,
    ) -> Result<Arc<Self>, CoreError> {
        Self::open_read_only_with_budget(io, wal_io, config, None)
    }

    pub fn config(&self) -> &DinkyConfig {
        &self.config
    }

    /// Number of currently open MVCC transaction snapshots pinned on this storage engine.
    pub fn active_snapshot_count(&self) -> usize {
        self.coordinator
            .lock()
            .unwrap()
            .active_snapshots
            .values()
            .sum()
    }

    /// Drops clean cached pages in this engine's buffer pool (used by the live memory stabilizer).
    pub fn drop_clean_cache(&self) {
        self.pool.drop_clean_cache();
    }

    pub fn superblock(&self) -> Superblock {
        self.superblock.read().unwrap().clone()
    }

    pub fn wal_stats(&self) -> WalStats {
        self.wal.stats()
    }

    pub fn buffer_pool_stats(&self) -> dinkydb_io::BufferPoolStats {
        self.pool.stats()
    }

    pub fn table_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.tables.read().unwrap().keys().cloned().collect();
        names.sort();
        names
    }

    /// Returns `true` if any table holds uncheckpointed MVCC overlay mutations in memory.
    pub fn has_uncheckpointed_data(&self) -> bool {
        self.tables
            .read()
            .unwrap()
            .values()
            .any(|tbl| !tbl.overlay.read().unwrap().is_empty())
    }

    /// Returns the maximum live key in `table` at the latest visible MVCC snapshot in `O(log N)`
    /// time (combining `BTree::rightmost_key` with any uncheckpointed `TableState::overlay` keys
    /// and delete tombstones without scanning table rows).
    pub fn max_key(&self, table: &str) -> Result<Option<Vec<u8>>, CoreError> {
        let Some(tbl) = self.tables.read().unwrap().get(table).cloned() else {
            return Ok(None);
        };
        let visible_ts = self.coordinator.lock().unwrap().visible_ts;
        let ov = tbl.overlay.read().unwrap();
        if ov.is_empty() {
            drop(ov);
            return tbl.btree.rightmost_key();
        }
        let ov_max = ov.iter().rev().find_map(|(k, slot)| {
            matches!(slot.read_at(visible_ts), Some(Some(_))).then(|| k.clone())
        });
        let bt_max = tbl.btree.rightmost_key_where(|k| {
            !matches!(ov.get(k).and_then(|s| s.read_at(visible_ts)), Some(None))
        })?;
        drop(ov);
        Ok(match (ov_max, bt_max) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        })
    }

    /// Ensures a named table exists (durably recorded in the WAL).
    pub fn create_table(self: &Arc<Self>, name: &str) -> Result<(), TxError> {
        if self.tables.read().unwrap().contains_key(name) {
            return Ok(());
        }
        let mut tx = self.begin(IsolationMode::Si);
        tx.create_table(name);
        tx.commit()
    }

    /// Starts a new MVCC transaction pinned to the latest durable committed snapshot.
    pub fn begin(self: &Arc<Self>, isolation: IsolationMode) -> Transaction {
        let mut coord = self.coordinator.lock().unwrap();
        while coord.vacuum_active {
            coord = self.publish_cv.wait(coord).unwrap();
        }
        let snap = coord.visible_ts;
        *coord.active_snapshots.entry(snap).or_insert(0) += 1;
        drop(coord);

        let tx_id = self.next_tx_id.fetch_add(1, Ordering::Relaxed);
        Transaction {
            engine: Arc::clone(self),
            tx_id,
            snapshot_ts: snap,
            isolation,
            write_set: BTreeMap::new(),
            created_tables: Vec::new(),
            dropped_tables: Vec::new(),
            read_keys: HashSet::new(),
            read_ranges: Vec::new(),
            held_locks: HashSet::new(),
            finalized: false,
        }
    }

    fn release_row_locks(&self, tx_id: u64, keys: &mut HashSet<(String, Vec<u8>)>) {
        if keys.is_empty() {
            return;
        }
        let mut guard = self.row_locks.lock().unwrap();
        for lk in keys.drain() {
            if let Some(entry) = guard.get_mut(&lk) {
                entry.release(tx_id);
                if entry.is_empty() {
                    guard.remove(&lk);
                }
            }
        }
        drop(guard);
        self.row_lock_cv.notify_all();
    }

    /// Executes `f` inside a transaction, automatically retrying transient MVCC conflicts up to `max_retries`.
    pub fn run_tx_with_retry<T, F>(
        self: &Arc<Self>,
        isolation: IsolationMode,
        max_retries: usize,
        mut f: F,
    ) -> Result<T, TxError>
    where
        F: FnMut(&mut Transaction) -> Result<T, TxError>,
    {
        for attempt in 0..=max_retries {
            let mut tx = self.begin(isolation);
            match f(&mut tx) {
                Ok(val) => match tx.commit() {
                    Ok(()) => return Ok(val),
                    Err(e) if e.is_retryable() && attempt < max_retries => {
                        std::thread::yield_now();
                        continue;
                    }
                    Err(e) => return Err(e),
                },
                Err(e) => {
                    tx.rollback();
                    if e.is_retryable() && attempt < max_retries {
                        std::thread::yield_now();
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        Err(TxError::SerializationFailure)
    }

    /// Bulk-loads `kvs` directly into `table` using the bottom-up sorted B+Tree builder
    /// (`92%` leaf packing, bottom-up `InnerNode`s, bulk `MementoFilter`, single `flush_dirty()`),
    /// then persists the updated catalog and superblock durably.
    ///
    /// Automatically creates `table` if it does not yet exist and sorts `kvs` if not already in
    /// ascending key order.
    pub fn bulk_insert_table(
        &self,
        table: &str,
        mut kvs: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<usize, CoreError> {
        if kvs.is_empty() {
            return Ok(0);
        }

        // Serialize against checkpoints/vacuums so B+Tree roots, catalog, and superblock never race.
        let _ckpt_guard = self.checkpoint_lock.lock().unwrap();

        // 1. Ensure target table exists.
        let tbl = {
            if let Some(existing) = self.tables.read().unwrap().get(table).cloned() {
                existing
            } else {
                let mut guard = self.tables.write().unwrap();
                if let Some(existing) = guard.get(table).cloned() {
                    existing
                } else {
                    let bt = BTree::create(self.pool.clone())?;
                    let state = Arc::new(TableState::new(bt, 0));
                    guard.insert(table.to_string(), Arc::clone(&state));
                    state
                }
            }
        };

        // 2. Sort input only if not already in non-decreasing key order.
        if !kvs.windows(2).all(|w| w[0].0 <= w[1].0) {
            kvs.sort_by(|a, b| a.0.cmp(&b.0));
        }

        // 3. Wait for any in-flight commits to publish so `visible_ts` remains strictly contiguous
        //    with `pending_publish` (otherwise a concurrent tx could be skipped and permanently block
        //    WAL truncation).
        let (safe_ts, min_snap) = {
            let mut coord = self.coordinator.lock().unwrap();
            while !coord.in_flight_keys.is_empty() || !coord.pending_publish.is_empty() {
                let (next_coord, _) = self
                    .publish_cv
                    .wait_timeout(coord, std::time::Duration::from_millis(5))
                    .unwrap();
                coord = next_coord;
            }
            let ts = coord.next_commit_ts;
            coord.next_commit_ts += 1;
            coord.visible_ts = ts;
            self.publish_cv.notify_all();
            (coord.visible_ts, coord.min_active_snapshot())
        };
        let pending_overlay: Vec<(Vec<u8>, Option<Vec<u8>>)> = {
            let ov = tbl.overlay.read().unwrap();
            ov.iter()
                .filter_map(|(k, slot)| slot.read_at(safe_ts).map(|v| (k.clone(), v)))
                .collect()
        };
        if !pending_overlay.is_empty() {
            for (k, v_opt) in pending_overlay {
                match v_opt {
                    Some(v) => tbl.btree.put(&k, &v)?,
                    None => {
                        let _ = tbl.btree.delete(&k)?;
                    }
                }
            }
            if min_snap >= safe_ts {
                let mut ov = tbl.overlay.write().unwrap();
                ov.retain(|_, slot| slot.latest_ts > safe_ts);
            }
        }

        // 4. Run bottom-up sorted bulk load (or monotonic right-edge append on non-empty tables).
        let inserted = tbl.btree.bulk_load_sorted_owned(kvs)?;
        tbl.checkpoint_ts.store(safe_ts, Ordering::Release);

        // 5. Persist updated catalog + BufferPool + Superblock so bulk data is immediately durable.
        let tables_snapshot: Vec<(String, Arc<TableState>)> = self
            .tables
            .read()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), Arc::clone(v)))
            .collect();
        let mut catalog_entries: Vec<(String, u64)> = Vec::with_capacity(tables_snapshot.len());
        let mut leaf_hashes: Vec<[u8; 32]> = Vec::with_capacity(tables_snapshot.len());
        for (name, t) in &tables_snapshot {
            let root_pid = t.btree.root_page();
            catalog_entries.push((name.clone(), root_pid));
            leaf_hashes.push(merkle_leaf_hash(root_pid, name.as_bytes()));
        }

        let cat_pid = write_catalog(&self.pool, &catalog_entries, safe_ts.max(1))?;
        self.pool.flush_all()?;

        let new_merkle = merkle_root(&leaf_hashes);
        let mut sb = self.superblock.write().unwrap();
        sb.epoch = safe_ts.max(sb.epoch + 1);
        sb.catalog_root_page = cat_pid;
        sb.merkle_root = new_merkle;
        sb.write_to(self.io.as_ref())?;

        Ok(inserted)
    }

    /// Flushes all committed MVCC overlay state into persistent B+Tree pages, updates the Catalog
    /// & Superblock (with BLAKE3 Merkle root over all table roots), syncs the `.dinky` file, and
    /// truncates the WAL cleanly.
    pub fn checkpoint(&self) -> Result<usize, CoreError> {
        let _ckpt_guard = self.checkpoint_lock.lock().unwrap();
        self.checkpoint_locked()
    }

    fn checkpoint_locked(&self) -> Result<usize, CoreError> {
        let (safe_ts, min_snap) = {
            let coord = self.coordinator.lock().unwrap();
            (coord.visible_ts, coord.min_active_snapshot())
        };

        let tables_snapshot: Vec<(String, Arc<TableState>)> = self
            .tables
            .read()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), Arc::clone(v)))
            .collect();

        let mut rows_applied = 0usize;
        let mut catalog_entries: Vec<(String, u64)> = Vec::with_capacity(tables_snapshot.len());
        let mut leaf_hashes: Vec<[u8; 32]> = Vec::with_capacity(tables_snapshot.len());

        for (name, tbl) in &tables_snapshot {
            let to_apply: Vec<(Vec<u8>, Option<Vec<u8>>)> = {
                let ov = tbl.overlay.read().unwrap();
                ov.iter()
                    .filter_map(|(k, slot)| slot.read_at(safe_ts).map(|v| (k.clone(), v)))
                    .collect()
            };

            let batch_len = to_apply.len();
            if batch_len >= CHECKPOINT_BULK_THRESHOLD && tbl.btree.is_empty()? {
                // `overlay` is a `BTreeMap`, so `to_apply` is strictly sorted; deletes on an
                // empty B+Tree are no-ops, letting us pack all live rows bottom-up in O(N).
                let live_puts: Vec<(Vec<u8>, Vec<u8>)> = to_apply
                    .into_iter()
                    .filter_map(|(k, v_opt)| v_opt.map(|v| (k, v)))
                    .collect();
                if live_puts.len() >= CHECKPOINT_BULK_THRESHOLD {
                    tbl.btree.bulk_load_sorted_owned(live_puts)?;
                } else {
                    for (k, v) in live_puts {
                        tbl.btree.put(&k, &v)?;
                    }
                }
                rows_applied += batch_len;
            } else if batch_len >= CHECKPOINT_BULK_THRESHOLD
                && to_apply.iter().all(|(_, v)| v.is_some())
            {
                // Sorted put-only checkpoint on a non-empty table: fast-paths monotonic right-edge
                // appends while falling back cleanly for overlapping keys.
                let live_puts: Vec<(Vec<u8>, Vec<u8>)> = to_apply
                    .into_iter()
                    .filter_map(|(k, v_opt)| v_opt.map(|v| (k, v)))
                    .collect();
                tbl.btree.apply_sorted_batch(&live_puts)?;
                rows_applied += batch_len;
            } else {
                for (k, v_opt) in to_apply {
                    match v_opt {
                        Some(v) => tbl.btree.put(&k, &v)?,
                        None => {
                            let _ = tbl.btree.delete(&k)?;
                        }
                    }
                    rows_applied += 1;
                }
            }
            // Encode all dirty swizzled B+Tree nodes into BufferPool pages once per checkpoint!
            tbl.btree.flush_dirty()?;
            tbl.checkpoint_ts.store(safe_ts, Ordering::Release);

            // Prune overlay entries fully covered by the checkpoint when no older snapshot needs them.
            if min_snap >= safe_ts {
                let mut ov = tbl.overlay.write().unwrap();
                ov.retain(|_, slot| slot.latest_ts > safe_ts);
            }

            let root_pid = tbl.btree.root_page();
            catalog_entries.push((name.clone(), root_pid));
            leaf_hashes.push(merkle_leaf_hash(root_pid, name.as_bytes()));
        }

        // Persist updated table catalog page + superblock with new Merkle root.
        let cat_pid = write_catalog(&self.pool, &catalog_entries, safe_ts.max(1))?;
        self.pool.flush_all()?;

        let new_merkle = merkle_root(&leaf_hashes);
        let mut sb = self.superblock.write().unwrap();
        sb.epoch = safe_ts.max(sb.epoch + 1);
        sb.catalog_root_page = cat_pid;
        sb.merkle_root = new_merkle;
        sb.write_to(self.io.as_ref())?;
        drop(sb);

        // Safe to truncate WAL only after B-trees, catalog, AND superblock are durably synced,
        // and only when no newer transaction entered or published after `safe_ts`.
        if min_snap >= safe_ts {
            let coord = self.coordinator.lock().unwrap();
            if coord.min_active_snapshot() >= safe_ts
                && coord.visible_ts == safe_ts
                && coord.in_flight_keys.is_empty()
                && coord.pending_publish.is_empty()
            {
                self.wal.truncate_after_checkpoint()?;
            }
        }
        Ok(rows_applied)
    }

    /// Rebuilds every table's B+Tree and the catalog into a freshly compacted, 92%-packed layout
    /// using a two-phase crash-safe copy so a power cut mid-vacuum never corrupts the live epoch.
    ///
    /// Returns `(bytes_before, bytes_after)`. Fails with [`CoreError::Busy`] if any MVCC snapshot
    /// is currently open.
    pub fn vacuum(&self) -> Result<(u64, u64), CoreError> {
        // Hold `checkpoint_lock` and set `vacuum_active` under `coordinator` so no concurrent
        // transactions, commits, or checkpoints can race with the two-phase rewrite and WAL reset.
        let _ckpt_guard = self.checkpoint_lock.lock().unwrap();
        {
            let mut coord = self.coordinator.lock().unwrap();
            if !coord.active_snapshots.is_empty()
                || !coord.in_flight_keys.is_empty()
                || !coord.pending_publish.is_empty()
            {
                return Err(CoreError::Busy(
                    "VACUUM cannot run while MVCC snapshots or commits are active".into(),
                ));
            }
            coord.vacuum_active = true;
        }
        struct VacuumReset<'a>(&'a StorageEngine);
        impl Drop for VacuumReset<'_> {
            fn drop(&mut self) {
                let mut coord = self.0.coordinator.lock().unwrap();
                coord.vacuum_active = false;
                self.0.publish_cv.notify_all();
            }
        }
        let _vacuum_guard = VacuumReset(self);

        // 2. Flush committed overlays and truncate WAL before snapshotting live B+Trees.
        self.checkpoint_locked()?;
        let before_bytes = self.io.file_len()?;
        let old_next_page = self.pool.next_page_id();
        let safe_ts = self.coordinator.lock().unwrap().visible_ts;

        // 3. Snapshot all live sorted rows deterministically by table name (unbounded upper key).
        let mut table_entries: Vec<(String, Arc<TableState>)> = self
            .tables
            .read()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), Arc::clone(v)))
            .collect();
        table_entries.sort_by(|a, b| a.0.cmp(&b.0));

        type TableSnapshot = (String, Vec<(Vec<u8>, Vec<u8>)>);
        let mut snapshot: Vec<TableSnapshot> = Vec::with_capacity(table_entries.len());
        let mut total_kv_bytes = 0usize;
        for (name, tbl) in &table_entries {
            let kvs = tbl.btree.scan_all()?;
            for (k, v) in &kvs {
                total_kv_bytes = total_kv_bytes.saturating_add(k.len() + v.len() + 16);
            }
            snapshot.push((name.clone(), kvs));
        }

        let write_compacted_pass =
            |start_pid: u64| -> Result<(Vec<(String, BTree)>, u64), CoreError> {
                self.pool.reset_for_vacuum(start_pid)?;
                let mut built = Vec::with_capacity(snapshot.len());
                let mut catalog_entries = Vec::with_capacity(snapshot.len());
                let mut leaf_hashes = Vec::with_capacity(snapshot.len());
                for (name, kvs) in &snapshot {
                    let bt = BTree::create(self.pool.clone())?;
                    if !kvs.is_empty() {
                        bt.bulk_load_sorted_owned(kvs.clone())?;
                    }
                    bt.flush_dirty()?;
                    let root_pid = bt.root_page();
                    catalog_entries.push((name.clone(), root_pid));
                    leaf_hashes.push(merkle_leaf_hash(root_pid, name.as_bytes()));
                    built.push((name.clone(), bt));
                }
                let cat_pid = write_catalog(&self.pool, &catalog_entries, safe_ts.max(1))?;
                self.pool.flush_all()?;

                let new_merkle = merkle_root(&leaf_hashes);
                let mut sb = self.superblock.write().unwrap();
                sb.epoch = safe_ts.max(sb.epoch + 1);
                sb.catalog_root_page = cat_pid;
                sb.merkle_root = new_merkle;
                sb.write_to(self.io.as_ref())?;
                drop(sb);
                Ok((built, self.pool.next_page_id()))
            };

        // 4. Phase 1: write compacted copy strictly above both old live pages and Phase 2's range.
        let divisor = (self.pool.page_size() / 3).max(512);
        let k_est = (total_kv_bytes / divisor) as u64 + (snapshot.len() as u64) * 4 + 32;
        let mut p1_start = old_next_page.max(1 + k_est);
        let (_, p1_end) = write_compacted_pass(p1_start)?;
        let actual_k = p1_end.saturating_sub(p1_start);
        if 1 + actual_k > p1_start {
            // Guarantee Phase 2 `[1 .. 1 + actual_k)` is strictly disjoint from Phase 1's synced image.
            p1_start = p1_end.max(1 + actual_k);
            let _ = write_compacted_pass(p1_start)?;
        }

        // 5. Phase 2: rewrite compacted image starting at page 1, switch superblock, and truncate tail.
        let (final_tables, p2_end) = write_compacted_pass(1)?;
        self.io.truncate_pages(p2_end)?;

        // 6. Swap in-memory table handles and clear WAL cleanly.
        {
            let mut guard = self.tables.write().unwrap();
            guard.clear();
            for (name, bt) in final_tables {
                guard.insert(name, Arc::new(TableState::new(bt, safe_ts)));
            }
        }
        self.wal.truncate_after_checkpoint()?;
        Ok((before_bytes, self.io.file_len()?))
    }

    fn release_snapshot(&self, snap_ts: u64) {
        let mut coord = self.coordinator.lock().unwrap();
        if let Some(cnt) = coord.active_snapshots.get_mut(&snap_ts) {
            if *cnt > 1 {
                *cnt -= 1;
            } else {
                coord.active_snapshots.remove(&snap_ts);
            }
        }
        coord.prune_history();
    }

    fn apply_committed_ops_to_memory(&self, commit_ts: u64, ops: &[WalOp], min_active_snap: u64) {
        for op in ops {
            match op {
                WalOp::CreateTable { table } => {
                    let mut guard = self.tables.write().unwrap();
                    if !guard.contains_key(table) {
                        if let Ok(bt) = BTree::create(self.pool.clone()) {
                            guard.insert(table.clone(), Arc::new(TableState::new(bt, 0)));
                        }
                    }
                }
                WalOp::DropTable { table } => {
                    self.tables.write().unwrap().remove(table);
                }
                WalOp::Put { table, key, value } => {
                    let tbl = self.tables.read().unwrap().get(table).cloned();
                    if let Some(t) = tbl {
                        let mut ov = t.overlay.write().unwrap();
                        match ov.get_mut(key) {
                            Some(slot) => slot.apply_new_version(
                                commit_ts,
                                Some(value.clone()),
                                min_active_snap,
                            ),
                            None => {
                                ov.insert(
                                    key.clone(),
                                    VersionSlot::new(commit_ts, Some(value.clone())),
                                );
                            }
                        }
                    }
                }
                WalOp::Delete { table, key } => {
                    let tbl = self.tables.read().unwrap().get(table).cloned();
                    if let Some(t) = tbl {
                        let mut ov = t.overlay.write().unwrap();
                        match ov.get_mut(key) {
                            Some(slot) => slot.apply_new_version(commit_ts, None, min_active_snap),
                            None => {
                                ov.insert(key.clone(), VersionSlot::new(commit_ts, None));
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Active MVCC transaction providing snapshot reads, buffered writes, SI/SSI validation, and atomic commit.
pub struct Transaction {
    engine: Arc<StorageEngine>,
    tx_id: u64,
    snapshot_ts: u64,
    isolation: IsolationMode,
    /// Uncommitted buffered mutations: `(table, key) -> Option<value>` (`None` = delete).
    write_set: BTreeMap<(String, Vec<u8>), Option<Vec<u8>>>,
    created_tables: Vec<String>,
    dropped_tables: Vec<String>,
    /// SSI read tracking: point keys and inclusive key ranges observed by this transaction.
    read_keys: HashSet<(String, Vec<u8>)>,
    read_ranges: Vec<(String, Vec<u8>, Vec<u8>)>,
    /// Pessimistic row locks held until commit, rollback, or drop.
    held_locks: HashSet<(String, Vec<u8>)>,
    finalized: bool,
}

impl Transaction {
    #[inline]
    pub fn tx_id(&self) -> u64 {
        self.tx_id
    }

    #[inline]
    pub fn snapshot_ts(&self) -> u64 {
        self.snapshot_ts
    }

    #[inline]
    pub fn isolation(&self) -> IsolationMode {
        self.isolation
    }

    /// Acquires a pessimistic row lock (`Shared` or `Exclusive`) on `(table, key)` until this
    /// transaction finishes. Returns `Ok(true)` when acquired, or `Ok(false)` under `SkipLocked`
    /// when another transaction currently holds a conflicting lock.
    pub fn lock_row(
        &mut self,
        table: &str,
        key: &[u8],
        kind: RowLockKind,
        wait: RowLockWait,
    ) -> Result<bool, TxError> {
        if self.finalized {
            return Err(TxError::AlreadyFinalized);
        }
        let lock_key = (table.to_string(), key.to_vec());
        let deadline = match wait {
            RowLockWait::Wait(dur) => Some(Instant::now() + dur),
            RowLockWait::NoWait | RowLockWait::SkipLocked => None,
        };
        let mut guard = self.engine.row_locks.lock().unwrap();
        loop {
            let can_take = guard
                .get(&lock_key)
                .is_none_or(|entry| entry.can_acquire(self.tx_id, kind));
            if can_take {
                guard
                    .entry(lock_key.clone())
                    .or_default()
                    .acquire(self.tx_id, kind);
                drop(guard);
                self.held_locks.insert(lock_key);
                return Ok(true);
            }
            match wait {
                RowLockWait::SkipLocked => return Ok(false),
                RowLockWait::NoWait => {
                    return Err(TxError::LockConflict {
                        table: table.to_string(),
                        reason: "NOWAIT lock already held".to_string(),
                    });
                }
                RowLockWait::Wait(_) => {
                    let rem = deadline
                        .expect("deadline for Wait")
                        .saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(TxError::LockConflict {
                            table: table.to_string(),
                            reason: "lock wait timeout".to_string(),
                        });
                    }
                    let (next_guard, _) = self.engine.row_lock_cv.wait_timeout(guard, rem).unwrap();
                    guard = next_guard;
                }
            }
        }
    }

    /// Reads the latest committed value of `(table, key)` (seeing own buffered writes),
    /// used to refresh a row immediately after blocking on `SELECT ... FOR UPDATE`.
    pub fn get_latest(&mut self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, TxError> {
        if self.finalized {
            return Err(TxError::AlreadyFinalized);
        }
        if !self.write_set.is_empty() {
            let owned_key = (table.to_string(), key.to_vec());
            if let Some(pending) = self.write_set.get(&owned_key) {
                return Ok(pending.clone());
            }
        }
        let latest_ts = self.engine.coordinator.lock().unwrap().visible_ts;
        let tbl = self
            .engine
            .tables
            .read()
            .unwrap()
            .get(table)
            .cloned()
            .ok_or_else(|| TxError::TableNotFound(table.to_string()))?;
        Ok(tbl.get_at(key, latest_ts)?)
    }

    /// Schedules table creation as part of this transaction.
    pub fn create_table(&mut self, table: impl Into<String>) {
        self.created_tables.push(table.into());
    }

    /// Schedules table drop as part of this transaction.
    pub fn drop_table(&mut self, table: impl Into<String>) {
        self.dropped_tables.push(table.into());
    }

    /// Reads `key` from `table` at this transaction's MVCC snapshot (seeing own uncommitted writes).
    pub fn get(&mut self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, TxError> {
        if self.finalized {
            return Err(TxError::AlreadyFinalized);
        }
        if self.isolation == IsolationMode::Ssi {
            self.read_keys.insert((table.to_string(), key.to_vec()));
        }
        if !self.write_set.is_empty() {
            if let Some(buffered) = self.write_set.get(&(table.to_string(), key.to_vec())) {
                return Ok(buffered.clone());
            }
        }
        let tbl = self
            .engine
            .tables
            .read()
            .unwrap()
            .get(table)
            .cloned()
            .ok_or_else(|| TxError::TableNotFound(table.to_string()))?;
        Ok(tbl.get_at(key, self.snapshot_ts)?)
    }

    /// Scans keys in inclusive range `[lo, hi]` at this transaction's MVCC snapshot.
    pub fn scan_range(
        &mut self,
        table: &str,
        lo: &[u8],
        hi: &[u8],
    ) -> Result<Vec<KvPair>, TxError> {
        if self.finalized {
            return Err(TxError::AlreadyFinalized);
        }
        if self.isolation == IsolationMode::Ssi {
            self.read_ranges
                .push((table.to_string(), lo.to_vec(), hi.to_vec()));
        }
        let tbl = self
            .engine
            .tables
            .read()
            .unwrap()
            .get(table)
            .cloned()
            .ok_or_else(|| TxError::TableNotFound(table.to_string()))?;

        let base = tbl.scan_range_at(lo, hi, self.snapshot_ts)?;
        if self.write_set.is_empty() {
            return Ok(base);
        }

        // Overlay this transaction's own buffered uncommitted writes in O(N + W) with zero BTreeMap copy.
        let tx_ops: Vec<(Vec<u8>, Option<Vec<u8>>)> = self
            .write_set
            .range((table.to_string(), lo.to_vec())..=(table.to_string(), hi.to_vec()))
            .filter(|((t, k), _)| t == table && k.as_slice() >= lo && k.as_slice() <= hi)
            .map(|((_, k), v_opt)| (k.clone(), v_opt.clone()))
            .collect();
        if tx_ops.is_empty() {
            return Ok(base);
        }
        Ok(merge_sorted_kv_ops(base, tx_ops))
    }

    /// Scans all keys in `table` (with no artificial upper-key byte cap) at this transaction's snapshot.
    pub fn scan_all(&mut self, table: &str) -> Result<Vec<KvPair>, TxError> {
        if self.finalized {
            return Err(TxError::AlreadyFinalized);
        }
        if self.isolation == IsolationMode::Ssi {
            self.read_ranges
                .push((table.to_string(), Vec::new(), vec![0xFFu8; 1024]));
        }
        let tbl = self
            .engine
            .tables
            .read()
            .unwrap()
            .get(table)
            .cloned()
            .ok_or_else(|| TxError::TableNotFound(table.to_string()))?;

        let base = tbl.scan_all_at(self.snapshot_ts)?;
        if self.write_set.is_empty() {
            return Ok(base);
        }
        let tx_ops: Vec<(Vec<u8>, Option<Vec<u8>>)> = self
            .write_set
            .iter()
            .filter(|((t, _), _)| t == table)
            .map(|((_, k), v_opt)| (k.clone(), v_opt.clone()))
            .collect();
        if tx_ops.is_empty() {
            return Ok(base);
        }
        Ok(merge_sorted_kv_ops(base, tx_ops))
    }

    /// Streams up to `limit` ordered `(key, val)` pairs from the entire table (unbounded upper key)
    /// strictly greater than `after_key` when supplied.
    pub fn scan_all_chunk(
        &mut self,
        table: &str,
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> Result<(Vec<KvPair>, Option<Vec<u8>>), TxError> {
        if self.finalized {
            return Err(TxError::AlreadyFinalized);
        }
        let limit = limit.max(1);
        if after_key.is_none() && self.isolation == IsolationMode::Ssi {
            self.read_ranges
                .push((table.to_string(), Vec::new(), vec![0xFFu8; 1024]));
        }
        let tbl = self
            .engine
            .tables
            .read()
            .unwrap()
            .get(table)
            .cloned()
            .ok_or_else(|| TxError::TableNotFound(table.to_string()))?;

        let mut cur_after: Option<Vec<u8>> = after_key.map(|k| k.to_vec());
        loop {
            let (base, next_base_after) = tbl.btree.scan_all_chunk(cur_after.as_deref(), limit)?;
            let ov_ops: Vec<(Vec<u8>, Option<Vec<u8>>)> = {
                let ov = tbl.overlay.read().unwrap();
                if ov.is_empty() {
                    Vec::new()
                } else {
                    let lb = match cur_after.as_deref() {
                        Some(ak) => Bound::Excluded(ak),
                        None => Bound::Unbounded,
                    };
                    let ub = match next_base_after.as_deref() {
                        Some(u) => Bound::Included(u),
                        None => Bound::Unbounded,
                    };
                    ov.range::<[u8], _>((lb, ub))
                        .filter_map(|(k, slot)| {
                            slot.read_at(self.snapshot_ts).map(|v| (k.clone(), v))
                        })
                        .collect()
                }
            };
            let mut merged = if ov_ops.is_empty() {
                base
            } else {
                merge_sorted_kv_ops(base, ov_ops)
            };

            if !self.write_set.is_empty() {
                let tx_ops: Vec<(Vec<u8>, Option<Vec<u8>>)> = self
                    .write_set
                    .iter()
                    .filter(|((t, k), _)| {
                        t == table
                            && cur_after.as_deref().is_none_or(|ak| k.as_slice() > ak)
                            && next_base_after.as_deref().is_none_or(|u| k.as_slice() <= u)
                    })
                    .map(|((_, k), v_opt)| (k.clone(), v_opt.clone()))
                    .collect();
                if !tx_ops.is_empty() {
                    merged = merge_sorted_kv_ops(merged, tx_ops);
                }
            }

            if merged.len() > limit {
                merged.truncate(limit);
                let resume = merged.last().map(|(k, _)| k.clone());
                return Ok((merged, resume));
            }
            if merged.is_empty() {
                if let Some(next_ak) = next_base_after {
                    cur_after = Some(next_ak);
                    continue;
                }
                return Ok((Vec::new(), None));
            }
            return Ok((merged, next_base_after));
        }
    }

    /// Streams up to `limit` ordered `(key, val)` pairs from `[lo, hi]` (when `after_key` is `None`)
    /// or `(after_key, hi]` (when `after_key` is `Some`) at this transaction's MVCC snapshot,
    /// merging committed MVCC overlays and this transaction's own uncommitted `write_set` per chunk.
    pub fn scan_range_chunk(
        &mut self,
        table: &str,
        lo: &[u8],
        after_key: Option<&[u8]>,
        hi: &[u8],
        limit: usize,
    ) -> Result<(Vec<KvPair>, Option<Vec<u8>>), TxError> {
        if self.finalized {
            return Err(TxError::AlreadyFinalized);
        }
        let limit = limit.max(1);
        if lo > hi {
            return Ok((Vec::new(), None));
        }
        if let Some(ak) = after_key {
            if ak >= hi {
                return Ok((Vec::new(), None));
            }
        }
        if after_key.is_none() && self.isolation == IsolationMode::Ssi {
            self.read_ranges
                .push((table.to_string(), lo.to_vec(), hi.to_vec()));
        }
        let tbl = self
            .engine
            .tables
            .read()
            .unwrap()
            .get(table)
            .cloned()
            .ok_or_else(|| TxError::TableNotFound(table.to_string()))?;

        let mut cur_after: Option<Vec<u8>> = after_key.map(|k| k.to_vec());
        loop {
            // 1. Fetch next `<= limit` base keys from the underlying B+Tree.
            let (base, next_base_after) =
                tbl.btree
                    .scan_range_chunk(lo, cur_after.as_deref(), hi, limit)?;
            let upper_key: &[u8] = match next_base_after.as_deref() {
                Some(last_base) => last_base,
                None => hi,
            };
            let lower_excluded = cur_after.as_deref().filter(|ak| *ak >= lo);
            match lower_excluded {
                Some(ak) if ak >= upper_key => return Ok((Vec::new(), None)),
                None if lo > upper_key => return Ok((Vec::new(), None)),
                _ => {}
            }

            // 2. Merge visible committed MVCC overlay mutations within `(cur_after / lo ..= upper_key]`.
            let ov_ops: Vec<(Vec<u8>, Option<Vec<u8>>)> = {
                let ov = tbl.overlay.read().unwrap();
                if ov.is_empty() {
                    Vec::new()
                } else {
                    let lb = match lower_excluded {
                        Some(ak) => Bound::Excluded(ak),
                        None => Bound::Included(lo),
                    };
                    ov.range::<[u8], _>((lb, Bound::Included(upper_key)))
                        .filter_map(|(k, slot)| {
                            slot.read_at(self.snapshot_ts).map(|v| (k.clone(), v))
                        })
                        .collect()
                }
            };
            let mut merged = if ov_ops.is_empty() {
                base
            } else {
                merge_sorted_kv_ops(base, ov_ops)
            };

            // 3. Overlay this transaction's uncommitted `write_set` within the exact same key window.
            if !self.write_set.is_empty() {
                let start_key = match lower_excluded {
                    Some(ak) => ak.to_vec(),
                    None => lo.to_vec(),
                };
                let tx_ops: Vec<(Vec<u8>, Option<Vec<u8>>)> = self
                    .write_set
                    .range((table.to_string(), start_key)..=(table.to_string(), upper_key.to_vec()))
                    .filter(|((t, k), _)| {
                        t == table
                            && k.as_slice() <= upper_key
                            && match lower_excluded {
                                Some(ak) => k.as_slice() > ak,
                                None => k.as_slice() >= lo,
                            }
                    })
                    .map(|((_, k), v_opt)| (k.clone(), v_opt.clone()))
                    .collect();
                if !tx_ops.is_empty() {
                    merged = merge_sorted_kv_ops(merged, tx_ops);
                }
            }

            // 4. Enforce `limit` cap on overlay-inflated chunks and skip completely tombstoned windows.
            if merged.len() > limit {
                merged.truncate(limit);
                let resume = merged.last().map(|(k, _)| k.clone());
                return Ok((merged, resume));
            }
            if merged.is_empty() {
                if let Some(next_ak) = next_base_after {
                    cur_after = Some(next_ak);
                    continue;
                }
                return Ok((Vec::new(), None));
            }
            return Ok((merged, next_base_after));
        }
    }

    /// Buffers an insert/update for `(table, key)`.
    pub fn put(&mut self, table: &str, key: &[u8], value: &[u8]) -> Result<(), TxError> {
        if self.finalized {
            return Err(TxError::AlreadyFinalized);
        }
        self.write_set
            .insert((table.to_string(), key.to_vec()), Some(value.to_vec()));
        Ok(())
    }

    /// Buffers a delete for `(table, key)`.
    pub fn delete(&mut self, table: &str, key: &[u8]) -> Result<(), TxError> {
        if self.finalized {
            return Err(TxError::AlreadyFinalized);
        }
        self.write_set
            .insert((table.to_string(), key.to_vec()), None);
        Ok(())
    }

    /// Validates MVCC SI/SSI invariants, flushes atomically through `GroupCommitWal`, and publishes
    /// the new committed version. Disjoint writers coalesce into a single `fdatasync`!
    pub fn commit(mut self) -> Result<(), TxError> {
        if self.finalized {
            return Err(TxError::AlreadyFinalized);
        }
        self.finalized = true;

        // Read-only transaction fast path: zero WAL write, zero coordinator contention!
        if self.write_set.is_empty()
            && self.created_tables.is_empty()
            && self.dropped_tables.is_empty()
        {
            self.engine.release_snapshot(self.snapshot_ts);
            return Ok(());
        }

        // Build WAL operation list.
        let mut ops = Vec::with_capacity(
            self.created_tables.len() + self.dropped_tables.len() + self.write_set.len(),
        );
        for t in &self.created_tables {
            ops.push(WalOp::CreateTable { table: t.clone() });
        }
        for t in &self.dropped_tables {
            ops.push(WalOp::DropTable { table: t.clone() });
        }
        let mut write_keys: Vec<(String, Vec<u8>)> = Vec::with_capacity(self.write_set.len());
        for ((table, key), val_opt) in &self.write_set {
            write_keys.push((table.clone(), key.clone()));
            match val_opt {
                Some(v) => ops.push(WalOp::Put {
                    table: table.clone(),
                    key: key.clone(),
                    value: v.clone(),
                }),
                None => ops.push(WalOp::Delete {
                    table: table.clone(),
                    key: key.clone(),
                }),
            }
        }

        // Phase 1: Atomic SI/SSI conflict validation + reserve keys in `in_flight_keys`.
        let commit_ts = {
            let mut coord = self.engine.coordinator.lock().unwrap();

            // 1a. SI Write-Write check against in-flight commits AND commits with `ts > snapshot_ts`.
            for wk in &write_keys {
                if coord.in_flight_keys.contains(wk) {
                    self.release_under_lock(&mut coord);
                    return Err(TxError::WriteConflict {
                        table: wk.0.clone(),
                    });
                }
                for entry in &coord.recent_commits {
                    if entry.commit_ts > self.snapshot_ts && entry.keys.iter().any(|k| k == wk) {
                        self.release_under_lock(&mut coord);
                        return Err(TxError::WriteConflict {
                            table: wk.0.clone(),
                        });
                    }
                }
            }

            // 1b. SSI Read-Write antidependency check (prevents write skew & phantom range skew!).
            if self.isolation == IsolationMode::Ssi {
                let conflicts_key = |k: &(String, Vec<u8>)| -> bool {
                    if self.read_keys.contains(k) {
                        return true;
                    }
                    self.read_ranges.iter().any(|(rt, lo, hi)| {
                        rt == &k.0
                            && k.1.as_slice() >= lo.as_slice()
                            && k.1.as_slice() <= hi.as_slice()
                    })
                };

                if coord.in_flight_keys.iter().any(conflicts_key) {
                    self.release_under_lock(&mut coord);
                    return Err(TxError::SerializationFailure);
                }
                for entry in &coord.recent_commits {
                    if entry.commit_ts > self.snapshot_ts && entry.keys.iter().any(conflicts_key) {
                        self.release_under_lock(&mut coord);
                        return Err(TxError::SerializationFailure);
                    }
                }
            }

            // Reserve keys and allocate monotonic `commit_ts` before releasing lock for group-commit WAL!
            for wk in &write_keys {
                coord.in_flight_keys.insert(wk.clone());
            }
            let ts = coord.next_commit_ts;
            coord.next_commit_ts += 1;
            ts
        };

        // Phase 2: Flush atomically through GroupCommitWal OUTSIDE the coordinator lock!
        let wal_res = self.engine.wal.append_commit_batch(commit_ts, &ops);

        // Phase 3: Publish durable writes in strict `commit_ts` order & release in-flight reservations.
        let mut coord = self.engine.coordinator.lock().unwrap();
        for wk in &write_keys {
            coord.in_flight_keys.remove(wk);
        }

        match wal_res {
            Ok(_lsn) => {
                coord.recent_commits.push_back(CommitLogEntry {
                    commit_ts,
                    keys: write_keys,
                });
                coord.pending_publish.insert(commit_ts, ops);

                // Advance `visible_ts` contiguously so snapshots never observe gaps.
                let min_snap = coord.min_active_snapshot();
                let mut advanced = false;
                loop {
                    let pub_ts = coord.visible_ts + 1;
                    let Some(next_ops) = coord.pending_publish.remove(&pub_ts) else {
                        break;
                    };
                    self.engine
                        .apply_committed_ops_to_memory(pub_ts, &next_ops, min_snap);
                    coord.visible_ts = pub_ts;
                    advanced = true;
                }
                if advanced {
                    self.engine.publish_cv.notify_all();
                }
                self.release_under_lock(&mut coord);

                // Linearizability barrier: wait until earlier `commit_ts` peers have published so
                // immediate Read-Your-Own-Writes calls after `commit()` always observe `commit_ts`.
                while coord.visible_ts < commit_ts {
                    coord = self.engine.publish_cv.wait(coord).unwrap();
                }
                drop(coord);
                self.engine
                    .release_row_locks(self.tx_id, &mut self.held_locks);
                Ok(())
            }
            Err(e) => {
                // WAL failed: discard without making writes visible, advance gap cleanly if needed.
                coord.pending_publish.insert(commit_ts, Vec::new());
                let mut advanced = false;
                loop {
                    let pub_ts = coord.visible_ts + 1;
                    let Some(next_ops) = coord.pending_publish.remove(&pub_ts) else {
                        break;
                    };
                    if !next_ops.is_empty() {
                        let min_snap = coord.min_active_snapshot();
                        self.engine
                            .apply_committed_ops_to_memory(pub_ts, &next_ops, min_snap);
                    }
                    coord.visible_ts = pub_ts;
                    advanced = true;
                }
                if advanced {
                    self.engine.publish_cv.notify_all();
                }
                self.release_under_lock(&mut coord);
                drop(coord);
                self.engine
                    .release_row_locks(self.tx_id, &mut self.held_locks);
                Err(TxError::Core(e))
            }
        }
    }

    fn release_under_lock(&self, coord: &mut CommitCoordinator) {
        if let Some(cnt) = coord.active_snapshots.get_mut(&self.snapshot_ts) {
            if *cnt > 1 {
                *cnt -= 1;
            } else {
                coord.active_snapshots.remove(&self.snapshot_ts);
            }
        }
        coord.prune_history();
    }

    /// Explicitly discards all buffered writes and releases the MVCC snapshot watermark.
    pub fn rollback(mut self) {
        if !self.finalized {
            self.finalized = true;
            self.engine.release_snapshot(self.snapshot_ts);
            self.engine
                .release_row_locks(self.tx_id, &mut self.held_locks);
        }
    }
}

impl Drop for Transaction {
    fn drop(&mut self) {
        if !self.finalized {
            self.finalized = true;
            self.engine.release_snapshot(self.snapshot_ts);
            self.engine
                .release_row_locks(self.tx_id, &mut self.held_locks);
        }
    }
}

/// Writes the table catalog to `pool`, using a single `RowBTreeLeaf` page when it fits (preserving
/// backward compatibility with existing `.dinky` files) and spilling cleanly into a linked
/// `PageKind::BlobExtent` chain (`[next_pid: u64][chunk...]`) when the catalog exceeds one page
/// (e.g. databases with hundreds of tables and secondary indexes).
fn write_catalog(
    pool: &BufferPool,
    entries: &[(String, u64)],
    epoch: u64,
) -> Result<u64, CoreError> {
    let payload = encode_catalog(entries);
    let max_payload = pool.page_size().saturating_sub(PAGE_HEADER_LEN);
    if payload.len() <= max_payload {
        let cat_pid = pool.alloc_page_id();
        pool.put_page(cat_pid, epoch, PageKind::RowBTreeLeaf, payload)?;
        return Ok(cat_pid);
    }

    let chunk_cap = max_payload.saturating_sub(8);
    if chunk_cap == 0 {
        return Err(CoreError::InvalidSuperblock(
            "page size too small for multi-page catalog",
        ));
    }
    let chunks: Vec<&[u8]> = payload.chunks(chunk_cap).collect();
    let page_ids: Vec<u64> = (0..chunks.len()).map(|_| pool.alloc_page_id()).collect();
    for (i, chunk) in chunks.iter().enumerate() {
        let next_pid = page_ids.get(i + 1).copied().unwrap_or(0);
        let mut page_payload = Vec::with_capacity(8 + chunk.len());
        page_payload.extend_from_slice(&next_pid.to_le_bytes());
        page_payload.extend_from_slice(chunk);
        pool.put_page(page_ids[i], epoch, PageKind::BlobExtent, page_payload)?;
    }
    Ok(page_ids[0])
}

/// Reads the table catalog starting at `root_pid`, supporting both single-page
/// (`PageKind::RowBTreeLeaf`) and multi-page chained (`PageKind::BlobExtent`) catalogs.
fn read_catalog(pool: &BufferPool, root_pid: u64) -> Result<Vec<(String, u64)>, CoreError> {
    let first = pool.fetch_page(root_pid)?;
    match first.kind {
        PageKind::RowBTreeLeaf => decode_catalog(&first.payload),
        PageKind::BlobExtent => {
            let mut combined = Vec::new();
            let mut visited = HashSet::new();
            let mut cur_pid = root_pid;
            let mut cur_page = first;
            loop {
                if !visited.insert(cur_pid) {
                    return Err(CoreError::InvalidSuperblock(
                        "cycle in catalog extent chain",
                    ));
                }
                if cur_page.kind != PageKind::BlobExtent {
                    return Err(CoreError::InvalidSuperblock("corrupt catalog extent page"));
                }
                let header: [u8; 8] = cur_page
                    .payload
                    .get(..8)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(CoreError::InvalidSuperblock("corrupt catalog extent page"))?;
                let next_pid = u64::from_le_bytes(header);
                combined.extend_from_slice(&cur_page.payload[8..]);
                if next_pid == 0 {
                    break;
                }
                cur_pid = next_pid;
                cur_page = pool.fetch_page(cur_pid)?;
            }
            decode_catalog(&combined)
        }
        _ => Err(CoreError::InvalidSuperblock("unexpected catalog page kind")),
    }
}

fn encode_catalog(entries: &[(String, u64)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (name, root) in entries {
        let nb = name.as_bytes();
        out.extend_from_slice(&(nb.len() as u32).to_le_bytes());
        out.extend_from_slice(nb);
        out.extend_from_slice(&root.to_le_bytes());
    }
    out
}

fn decode_catalog(bytes: &[u8]) -> Result<Vec<(String, u64)>, CoreError> {
    if bytes.len() < 4 {
        return Err(CoreError::InvalidSuperblock("truncated catalog"));
    }
    let count = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
    let mut pos = 4usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 4 > bytes.len() {
            return Err(CoreError::InvalidSuperblock("truncated catalog name len"));
        }
        let nlen = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos + nlen + 8 > bytes.len() {
            return Err(CoreError::InvalidSuperblock("truncated catalog entry"));
        }
        let name = String::from_utf8(bytes[pos..pos + nlen].to_vec())
            .map_err(|_| CoreError::InvalidSuperblock("invalid utf-8 table name"))?;
        pos += nlen;
        let root = u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap());
        pos += 8;
        out.push((name, root));
    }
    Ok(out)
}

#[cfg(test)]
mod catalog_tests {
    use super::*;
    use dinkydb_io::{PosixFileIo, PosixWalIo};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    #[test]
    fn multipage_catalog_survives_checkpoint_reopen_readonly_and_vacuum() {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "dinkydb_multipage_cat_{}_{}",
            std::process::id(),
            id
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("many_tables.dinky");
        let wal_path = dir.join("many_tables.dinky.wal");

        let cfg = DinkyConfig::for_profile(crate::NamedProfile::HtapFast);
        let table_count = 600usize;
        let table_names: Vec<String> = (0..table_count)
            .map(|i| format!("idx_long_namespace_entity_table_{i:04}_secondary_key"))
            .collect();
        // Ensure encoded catalog exceeds one 16 KiB page (each entry is ~62 bytes => ~37 KiB).
        let sample_entries: Vec<(String, u64)> = table_names
            .iter()
            .enumerate()
            .map(|(i, n)| (n.clone(), (i + 1) as u64))
            .collect();
        assert!(
            encode_catalog(&sample_entries).len() > cfg.page_size_bytes,
            "test fixture must exceed a single page"
        );

        // 1. Create 600 tables with one row each and checkpoint.
        {
            let io = Arc::new(PosixFileIo::open(&db_path, cfg.page_size_bytes).unwrap());
            let wal_io = Arc::new(PosixWalIo::open(&wal_path).unwrap());
            let eng = StorageEngine::open(io, wal_io, cfg.clone()).unwrap();
            let mut tx = eng.begin(IsolationMode::Si);
            for (i, name) in table_names.iter().enumerate() {
                tx.create_table(name);
                tx.put(name, b"k", format!("v-{i}").as_bytes()).unwrap();
            }
            tx.commit().unwrap();
            eng.checkpoint().unwrap();

            // Verify catalog spilled into a multi-page BlobExtent chain.
            let cat_pid = eng.superblock().catalog_root_page;
            assert_ne!(cat_pid, 0);
            assert_eq!(
                eng.pool.fetch_page(cat_pid).unwrap().kind,
                PageKind::BlobExtent
            );
        }

        // 2. Reopen read-only and verify all 600 tables and sample values.
        {
            let io = Arc::new(PosixFileIo::open_read_only(&db_path, cfg.page_size_bytes).unwrap());
            let wal_io = Arc::new(PosixWalIo::open_read_only(&wal_path).unwrap());
            let eng = StorageEngine::open_read_only(io, wal_io, cfg.clone()).unwrap();
            assert_eq!(eng.table_names().len(), table_count);
            let mut tx = eng.begin(IsolationMode::Si);
            assert_eq!(
                tx.get(&table_names[0], b"k").unwrap(),
                Some(b"v-0".to_vec())
            );
            assert_eq!(
                tx.get(&table_names[599], b"k").unwrap(),
                Some(b"v-599".to_vec())
            );
        }

        // 3. Reopen read-write, run two-phase VACUUM, and verify reopen after VACUUM.
        {
            let io = Arc::new(PosixFileIo::open(&db_path, cfg.page_size_bytes).unwrap());
            let wal_io = Arc::new(PosixWalIo::open(&wal_path).unwrap());
            let eng = StorageEngine::open(io, wal_io, cfg.clone()).unwrap();
            eng.vacuum().unwrap();
        }
        {
            let io = Arc::new(PosixFileIo::open(&db_path, cfg.page_size_bytes).unwrap());
            let wal_io = Arc::new(PosixWalIo::open(&wal_path).unwrap());
            let eng = StorageEngine::open(io, wal_io, cfg).unwrap();
            assert_eq!(eng.table_names().len(), table_count);
            let mut tx = eng.begin(IsolationMode::Si);
            assert_eq!(
                tx.get(&table_names[300], b"k").unwrap(),
                Some(b"v-300".to_vec())
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mvcc_scan_range_chunk_handles_overlays_tombstones_and_write_set() {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("dinkydb_mvcc_chunk_{}_{}", std::process::id(), id));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("chunk.dinky");
        let wal_path = dir.join("chunk.dinky.wal");

        let cfg = DinkyConfig::for_profile(crate::NamedProfile::HtapFast);
        let io = Arc::new(PosixFileIo::open(&db_path, cfg.page_size_bytes).unwrap());
        let wal_io = Arc::new(PosixWalIo::open(&wal_path).unwrap());
        let eng = StorageEngine::open(io, wal_io, cfg).unwrap();

        // 1. Seed 120 rows and checkpoint so they live in the base B+Tree.
        {
            let mut tx = eng.begin(IsolationMode::Si);
            tx.create_table("items");
            for i in (0..240u32).step_by(2) {
                tx.put("items", &i.to_be_bytes(), format!("base-{i}").as_bytes())
                    .unwrap();
            }
            tx.commit().unwrap();
        }
        eng.checkpoint().unwrap();

        // 2. Commit MVCC overlay updates, odd-key inserts, and a contiguous run of tombstones.
        {
            let mut tx = eng.begin(IsolationMode::Si);
            for i in (20..60u32).step_by(2) {
                tx.delete("items", &i.to_be_bytes()).unwrap();
            }
            for i in [1u32, 3, 5, 101, 250] {
                tx.put("items", &i.to_be_bytes(), format!("ov-{i}").as_bytes())
                    .unwrap();
            }
            tx.put("items", &10u32.to_be_bytes(), b"ov-updated-10")
                .unwrap();
            tx.commit().unwrap();
        }

        // 3. Open transaction with additional uncommitted writes + deletes and verify chunked parity.
        let mut tx = eng.begin(IsolationMode::Ssi);
        tx.put("items", &7u32.to_be_bytes(), b"ws-7").unwrap();
        tx.put("items", &260u32.to_be_bytes(), b"ws-260").unwrap();
        tx.delete("items", &100u32.to_be_bytes()).unwrap();

        let lo = 0u32.to_be_bytes();
        let hi = 300u32.to_be_bytes();
        let expected = tx.scan_range("items", &lo, &hi).unwrap();

        for chunk_sz in [1usize, 2, 5, 16, 64, 1024] {
            let mut got = Vec::new();
            let mut after: Option<Vec<u8>> = None;
            loop {
                let (chunk, next) = tx
                    .scan_range_chunk("items", &lo, after.as_deref(), &hi, chunk_sz)
                    .unwrap();
                assert!(chunk.len() <= chunk_sz);
                assert!(
                    !chunk.is_empty() || next.is_none(),
                    "unexpected empty chunk with active continuation cursor"
                );
                got.extend(chunk);
                if next.is_none() {
                    break;
                }
                after = next;
            }
            assert_eq!(got, expected, "MVCC chunk mismatch at chunk_sz={chunk_sz}");
        }
        tx.rollback();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
