//! Stateful [`QueryEngine`] (`SqlSession`) executing DDL, DML, OLTP fast-path point lookups,
//! 1024-row vectorized queries, cold PAX BRIN/Grafite/FSST+ scans, incremental live views, RPT joins,
//! CTEs, window functions, set operations, and MVCC SI/SSI transactions with savepoints.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use dinkydb_core::{
    decimal_add, decimal_div, decode_i64_key, decode_row, decode_u64_key, encode_i64_key,
    encode_row, encode_u64_key, IsolationMode, RowLockKind, RowLockWait, StorageEngine,
    Transaction, TxError, Value,
};
use dinkydb_io::{PosixFileIo, PosixWalIo, StorageIo, WalIo};
use dinkydb_ivm::{AggSpec, GroupKey, LiveViewDef, LiveViewEngine, OrderedValue, RowFilter};
use dinkydb_pax::{
    compact_table_to_pax, ColumnSchema as PaxColumnSchema, ColumnType, PaxTableSegment,
    PAX_BLOCK_ROWS,
};
use dinkydb_search::{
    bm25::tokenize as bm25_tokenize, Bm25Index, VamanaIndex, DEFAULT_B, DEFAULT_K1,
    DEFAULT_RERANK_FACTOR, DEFAULT_VAMANA_ALPHA, DEFAULT_VAMANA_L, DEFAULT_VAMANA_R,
};
use dinkydb_sql::{
    parse_sql, parse_sql_with_source, AlterTableAction, AlterTableStmt, BeginMode, BinaryOp,
    ColumnDef, ColumnRef, ConflictAction, CreateIndexStmt, CreateTableStmt, CreateTriggerStmt,
    CreateViewStmt, CreateVirtualTableStmt, DataType, DeleteStmt, DropIndexStmt, DropTableStmt,
    DropTriggerStmt, DropViewStmt, Expr, ForeignKeyAction, FunctionArg, IndexMethod, InsertSource,
    InsertStmt, JoinType, Literal, NullsOrder, OrderByExpr, Query, RollbackStmt, RowLockMode,
    SchemaCatalog, SelectItem, SelectStmt, SetExpr, SetOperator, SortOrder, Statement,
    TableConstraint, TableFactor, TableSchema, TriggerEvent, TriggerTiming, UpdateStmt,
    WindowFrame, WindowFrameBound, WindowFrameUnits, WindowSpec,
};
use dinkydb_math::BinaryFuse8;

use crate::batch::{ColumnBinding, RowSchema, VectorBatch};
use crate::collation::{
    normalize_index_text, supports_index_normalization, CollationFn, CollationRegistry,
};
use crate::error::ExecError;
use crate::expr::{
    as_f64, bind_statement_params, compare_values_for_sort, default_expr_name, eval_binary,
    eval_cast, eval_expr_batch_collated, eval_expr_row, eval_expr_row_collated,
    eval_predicate_batch_collated, eval_predicate_row, eval_predicate_row_collated, fold_constants,
    infer_expr_collation, is_truthy, sql_compare_collated, value_to_literal, SubqueryEval,
};
use crate::index_key::{
    build_index_scan_bounds, encode_index_entry_key, encode_index_prefix, index_table_name,
    INDEX_TABLE_PREFIX,
};
use crate::multimodal::{
    eval_bm25_match, eval_vec_cosine, eval_vec_distance_cosine, eval_vec_l2, eval_vec_l2_sq,
    parse_vector_arg,
};
use crate::optimizer::{
    derive_projection_schema, explain, optimize_query, ColumnStats, IndexInfo, OptimizerContext,
    PhysicalPlan, TableStats, VectorMetric,
};
use crate::rtree::{BBox, RTreeIndex};
use crate::spill::{
    estimate_row_bytes, external_merge_sort, grace_hash_join, DEFAULT_WORK_MEM_BYTES,
};

/// Hard recursion guard preventing infinite nested trigger execution loops.
pub const MAX_TRIGGER_DEPTH: usize = 16;

/// Reserved internal `StorageEngine` table persisting SQL DDL definitions and `next_rowid` state.
pub const CATALOG_TABLE: &str = "_dinky_catalog";

/// Reserved internal `StorageEngine` table persisting `ANALYZE` table and column statistics.
pub const STATS_TABLE: &str = "_dinky_stats";

const CATALOG_SEQ_KEY: &[u8] = b"meta:catalog_seq";

/// Result returned by executing a SQL statement through [`QueryEngine`].
#[derive(Debug, Clone, PartialEq)]
pub enum ExecResult {
    Rows {
        columns: Vec<String>,
        rows: Vec<Vec<Value>>,
    },
    Affected {
        count: usize,
        returning: Option<(Vec<String>, Vec<Vec<Value>>)>,
    },
    Explain(String),
    Ok(String),
}

/// Alias matching session-oriented callers.
pub type SqlSession = QueryEngine;

#[derive(Debug, Clone)]
enum LiveViewOutputCol {
    GroupKey(usize),
    Agg(usize),
}

#[derive(Debug, Clone)]
struct LiveViewMeta {
    canonical_name: String,
    source_table: String,
    output_columns: Vec<String>,
    layout: Vec<LiveViewOutputCol>,
}

#[derive(Debug, Clone)]
struct IndexMeta {
    name: String,
    table: String,
    unique: bool,
    method: IndexMethod,
    columns: Vec<String>,
    orders: Vec<SortOrder>,
    collations: Vec<Option<String>>,
    where_clause: Option<Expr>,
}

/// In-memory Vamana vector search state maintained incrementally for a `USING vamana` SQL index.
/// Keeps both a raw L2 graph (`vec_l2` / `vec_l2_sq`) and a unit-normalized graph (`vec_cosine`)
/// so cosine and Euclidean top-K queries both preserve exact ranking even on unnormalized vectors.
#[derive(Debug, Clone)]
struct VamanaIndexMeta {
    #[allow(dead_code)]
    table: String,
    col_idx: usize,
    dim: Option<usize>,
    l2_index: Option<VamanaIndex>,
    cosine_index: Option<VamanaIndex>,
    next_doc_id: u64,
    pk_to_doc: HashMap<Vec<u8>, u64>,
    doc_to_pk: HashMap<u64, Vec<u8>>,
    null_pks: HashSet<Vec<u8>>,
}

impl VamanaIndexMeta {
    fn new(table: String, col_idx: usize, dim: Option<usize>) -> Self {
        let (l2_index, cosine_index) = match dim {
            Some(d) if d > 0 => (
                Some(VamanaIndex::new(
                    d,
                    DEFAULT_VAMANA_R,
                    DEFAULT_VAMANA_L,
                    DEFAULT_VAMANA_ALPHA,
                )),
                Some(VamanaIndex::new(
                    d,
                    DEFAULT_VAMANA_R,
                    DEFAULT_VAMANA_L,
                    DEFAULT_VAMANA_ALPHA,
                )),
            ),
            _ => (None, None),
        };
        Self {
            table,
            col_idx,
            dim,
            l2_index,
            cosine_index,
            next_doc_id: 1,
            pk_to_doc: HashMap::new(),
            doc_to_pk: HashMap::new(),
            null_pks: HashSet::new(),
        }
    }

    fn delete_pk(&mut self, pk: &[u8]) {
        self.null_pks.remove(pk);
        if let Some(doc_id) = self.pk_to_doc.remove(pk) {
            self.doc_to_pk.remove(&doc_id);
            if let Some(idx) = self.l2_index.as_mut() {
                idx.delete(doc_id);
            }
            if let Some(idx) = self.cosine_index.as_mut() {
                idx.delete(doc_id);
            }
        }
    }

    fn validate_value(&self, val: &Value) -> Result<(), ExecError> {
        if matches!(val, Value::Null) {
            return Ok(());
        }
        let vec = parse_vector_arg(val)?;
        if vec.is_empty() {
            return Err(ExecError::TypeError(
                "Vamana index vector must have dimension > 0".into(),
            ));
        }
        if let Some(expected) = self.dim {
            if vec.len() != expected {
                return Err(ExecError::TypeError(format!(
                    "Vamana index dimension mismatch: expected {expected}, got {}",
                    vec.len()
                )));
            }
        }
        Ok(())
    }

    fn upsert_row(&mut self, pk: &[u8], val: &Value) -> Result<(), ExecError> {
        self.delete_pk(pk);
        if matches!(val, Value::Null) {
            self.null_pks.insert(pk.to_vec());
            return Ok(());
        }
        let vec = parse_vector_arg(val)?;
        if vec.is_empty() {
            return Err(ExecError::TypeError(
                "Vamana index vector must have dimension > 0".into(),
            ));
        }
        let dim = match self.dim {
            Some(d) => {
                if vec.len() != d {
                    return Err(ExecError::TypeError(format!(
                        "Vamana index dimension mismatch: expected {d}, got {}",
                        vec.len()
                    )));
                }
                d
            }
            None => {
                let d = vec.len();
                self.dim = Some(d);
                self.l2_index = Some(VamanaIndex::new(
                    d,
                    DEFAULT_VAMANA_R,
                    DEFAULT_VAMANA_L,
                    DEFAULT_VAMANA_ALPHA,
                ));
                self.cosine_index = Some(VamanaIndex::new(
                    d,
                    DEFAULT_VAMANA_R,
                    DEFAULT_VAMANA_L,
                    DEFAULT_VAMANA_ALPHA,
                ));
                d
            }
        };
        let norm_vec = normalize_vector(&vec);
        debug_assert_eq!(norm_vec.len(), dim);
        let doc_id = self.next_doc_id;
        self.next_doc_id = self.next_doc_id.saturating_add(1);
        self.l2_index
            .as_mut()
            .unwrap()
            .insert(doc_id, &vec)
            .map_err(|e| ExecError::TypeError(format!("Vamana insert error: {e}")))?;
        self.cosine_index
            .as_mut()
            .unwrap()
            .insert(doc_id, &norm_vec)
            .map_err(|e| ExecError::TypeError(format!("Vamana cosine insert error: {e}")))?;
        self.pk_to_doc.insert(pk.to_vec(), doc_id);
        self.doc_to_pk.insert(doc_id, pk.to_vec());
        Ok(())
    }
}

/// In-memory Block-Max WAND BM25 index maintained incrementally for a `USING bm25` SQL index.
#[derive(Debug, Clone)]
struct Bm25IndexMeta {
    #[allow(dead_code)]
    table: String,
    col_idx: usize,
    index: Bm25Index,
    next_doc_id: u64,
    pk_to_doc: HashMap<Vec<u8>, u64>,
    doc_to_pk: HashMap<u64, Vec<u8>>,
    null_pks: HashSet<Vec<u8>>,
}

impl Bm25IndexMeta {
    fn new(table: String, col_idx: usize) -> Self {
        Self {
            table,
            col_idx,
            // Match `eval_bm25_match` stopword filtering so positive-hit sets are identical.
            index: Bm25Index::with_options(DEFAULT_K1, DEFAULT_B, true),
            next_doc_id: 1,
            pk_to_doc: HashMap::new(),
            doc_to_pk: HashMap::new(),
            null_pks: HashSet::new(),
        }
    }

    fn delete_pk(&mut self, pk: &[u8]) {
        self.null_pks.remove(pk);
        if let Some(doc_id) = self.pk_to_doc.remove(pk) {
            self.doc_to_pk.remove(&doc_id);
            self.index.remove_doc(doc_id);
        }
    }

    fn upsert_row(&mut self, pk: &[u8], val: &Value) -> Result<(), ExecError> {
        self.delete_pk(pk);
        match val {
            Value::Null => {
                self.null_pks.insert(pk.to_vec());
                Ok(())
            }
            Value::Text(s) => {
                let doc_id = self.next_doc_id;
                self.next_doc_id = self.next_doc_id.saturating_add(1);
                self.index.index_doc(doc_id, s);
                self.pk_to_doc.insert(pk.to_vec(), doc_id);
                self.doc_to_pk.insert(doc_id, pk.to_vec());
                Ok(())
            }
            other => Err(ExecError::TypeError(format!(
                "BM25 index requires TEXT value, got {other:?}"
            ))),
        }
    }
}

fn normalize_vector(v: &[f32]) -> Vec<f32> {
    let norm_sq: f64 = v.iter().map(|&x| (x as f64) * (x as f64)).sum();
    if norm_sq > 0.0 {
        let inv = (1.0 / norm_sq.sqrt()) as f32;
        v.iter().map(|&x| x * inv).collect()
    } else {
        vec![0.0_f32; v.len()]
    }
}

enum SearchIndexOp {
    Delete(Vec<u8>),
    Upsert(Vec<u8>, Vec<Value>),
}

#[derive(Debug, Clone)]
struct TriggerMeta {
    seq: u64,
    #[allow(dead_code)]
    name: String,
    timing: TriggerTiming,
    event: TriggerEvent,
    table: String,
    when: Option<Expr>,
    body: Vec<Statement>,
}

#[derive(Debug, Clone)]
struct RTreeMeta {
    id_col: String,
    dim_cols: Vec<(String, String)>,
    index: RTreeIndex,
}

type RTreeOp = (Option<i64>, Option<(i64, BBox)>);
type RowDeltaMap = BTreeMap<String, (Vec<Vec<Value>>, Vec<Vec<Value>>)>;
type ConflictHit = (Vec<u8>, Vec<Value>, Vec<String>);
type KvRows = Vec<(Vec<u8>, Vec<u8>)>;

#[derive(Clone)]
struct SavepointSnapshot {
    overlay: BTreeMap<(String, Vec<u8>), Option<Vec<u8>>>,
    created_tables: Vec<String>,
    dropped_tables: Vec<String>,
    pending_ivm: RowDeltaMap,
    catalog: Arc<SchemaCatalog>,
    temp_catalog: SchemaCatalog,
    temp_rows: HashMap<String, BTreeMap<Vec<u8>, Vec<u8>>>,
    temp_seq_ids: HashMap<String, u64>,
    indexes: Arc<HashMap<String, IndexMeta>>,
    vamana_indexes: Arc<HashMap<String, Arc<RwLock<VamanaIndexMeta>>>>,
    bm25_indexes: Arc<HashMap<String, Arc<RwLock<Bm25IndexMeta>>>>,
    triggers: Arc<HashMap<String, TriggerMeta>>,
    rtrees: Arc<HashMap<String, Arc<RwLock<RTreeMeta>>>>,
    live_view_meta: Arc<HashMap<String, LiveViewMeta>>,
    next_trigger_seq: u64,
    mutated_shared_meta: bool,
    deferred_constraints_override: Option<bool>,
    pending_deferred_fks: Vec<DeferredFkCheck>,
}

struct ActiveTx {
    tx: Option<Transaction>,
    overlay: BTreeMap<(String, Vec<u8>), Option<Vec<u8>>>,
    created_tables: Vec<String>,
    dropped_tables: Vec<String>,
    pending_ivm: RowDeltaMap,
    initial_catalog: Arc<SchemaCatalog>,
    initial_temp_catalog: SchemaCatalog,
    initial_temp_rows: HashMap<String, BTreeMap<Vec<u8>, Vec<u8>>>,
    initial_temp_seq_ids: HashMap<String, u64>,
    initial_indexes: Arc<HashMap<String, IndexMeta>>,
    initial_vamana_indexes: Arc<HashMap<String, Arc<RwLock<VamanaIndexMeta>>>>,
    initial_bm25_indexes: Arc<HashMap<String, Arc<RwLock<Bm25IndexMeta>>>>,
    initial_triggers: Arc<HashMap<String, TriggerMeta>>,
    initial_rtrees: Arc<HashMap<String, Arc<RwLock<RTreeMeta>>>>,
    initial_live_view_meta: Arc<HashMap<String, LiveViewMeta>>,
    initial_trigger_seq: u64,
    mutated_shared_meta: bool,
    savepoints: Vec<(String, SavepointSnapshot)>,
    deferred_constraints_override: Option<bool>,
    pending_deferred_fks: Vec<DeferredFkCheck>,
}

#[derive(Clone)]
struct SharedCatalogData {
    epoch: u64,
    catalog: Arc<SchemaCatalog>,
    live_view_meta: Arc<HashMap<String, LiveViewMeta>>,
    pax_segments: Arc<HashMap<String, Arc<PaxTableSegment>>>,
    table_stats: Arc<HashMap<String, TableStats>>,
    indexes: Arc<HashMap<String, IndexMeta>>,
    vamana_indexes: Arc<HashMap<String, Arc<RwLock<VamanaIndexMeta>>>>,
    bm25_indexes: Arc<HashMap<String, Arc<RwLock<Bm25IndexMeta>>>>,
    triggers: Arc<HashMap<String, TriggerMeta>>,
    next_trigger_seq: u64,
    rtrees: Arc<HashMap<String, Arc<RwLock<RTreeMeta>>>>,
    catalog_table_ready: bool,
}

/// Database-wide shared catalog, secondary index metadata, rowid/sequence allocators, and
/// incremental live-view engine shared across concurrent [`QueryEngine`] sessions on one `Database`.
pub struct SharedCatalog {
    epoch: AtomicU64,
    sessions: AtomicUsize,
    data: RwLock<SharedCatalogData>,
    next_seq_ids: Arc<Mutex<HashMap<String, u64>>>,
    next_catalog_seq: Arc<AtomicU64>,
    collations: Arc<CollationRegistry>,
    live_views: Arc<RwLock<LiveViewEngine>>,
}

impl SharedCatalog {
    /// Recovers persisted DDL, `O(log N)` `next_rowid` counters, `_dinky_stats`, and any
    /// in-memory R-Tree / Vamana / BM25 / LIVE VIEW structures once for `storage`.
    pub fn recover(storage: &Arc<StorageEngine>) -> Arc<Self> {
        let collations = Arc::new(CollationRegistry::new());
        let next_seq_ids = Arc::new(Mutex::new(HashMap::new()));
        let next_catalog_seq = Arc::new(AtomicU64::new(1));
        let live_views = Arc::new(RwLock::new(LiveViewEngine::new()));
        let mut state = EngineState::new_with_shared_primitives(
            Arc::clone(&collations),
            Arc::clone(&next_seq_ids),
            Arc::clone(&next_catalog_seq),
            Arc::clone(&live_views),
        );
        let _ = recover_catalog_into_state(storage, &mut state);
        let data = SharedCatalogData {
            epoch: 1,
            catalog: Arc::clone(&state.catalog),
            live_view_meta: Arc::clone(&state.live_view_meta),
            pax_segments: Arc::clone(&state.pax_segments),
            table_stats: Arc::clone(&state.table_stats),
            indexes: Arc::clone(&state.indexes),
            vamana_indexes: Arc::clone(&state.vamana_indexes),
            bm25_indexes: Arc::clone(&state.bm25_indexes),
            triggers: Arc::clone(&state.triggers),
            next_trigger_seq: state.next_trigger_seq,
            rtrees: Arc::clone(&state.rtrees),
            catalog_table_ready: state.catalog_table_ready,
        };
        Arc::new(Self {
            epoch: AtomicU64::new(1),
            sessions: AtomicUsize::new(0),
            data: RwLock::new(data),
            next_seq_ids,
            next_catalog_seq,
            collations,
            live_views,
        })
    }

    /// Invalidates all cached cold PAX segments across sessions (used by `Database::vacuum`).
    pub fn clear_pax_segments(&self) {
        let mut guard = self.data.write().unwrap();
        if !guard.pax_segments.is_empty() {
            guard.pax_segments = Arc::new(HashMap::new());
            let next = guard.epoch.saturating_add(1);
            guard.epoch = next;
            self.epoch.store(next, AtomicOrdering::Release);
        }
    }

    /// Returns a zero-copy `O(1)` snapshot of the latest committed [`SchemaCatalog`].
    pub fn catalog_snapshot(&self) -> Arc<SchemaCatalog> {
        Arc::clone(&self.data.read().unwrap().catalog)
    }

    fn invalidate_pax_table(&self, table_key: &str) {
        if !self
            .data
            .read()
            .unwrap()
            .pax_segments
            .contains_key(table_key)
        {
            return;
        }
        let mut guard = self.data.write().unwrap();
        if guard.pax_segments.contains_key(table_key) {
            Arc::make_mut(&mut guard.pax_segments).remove(table_key);
            let next = guard.epoch.saturating_add(1);
            guard.epoch = next;
            self.epoch.store(next, AtomicOrdering::Release);
        }
    }
}

struct EngineState {
    synced_epoch: u64,
    catalog: Arc<SchemaCatalog>,
    temp_catalog: SchemaCatalog,
    temp_rows: HashMap<String, BTreeMap<Vec<u8>, Vec<u8>>>,
    temp_seq_ids: HashMap<String, u64>,
    allow_attach: bool,
    attached_dbs: HashMap<String, Arc<QueryEngine>>,
    collations: Arc<CollationRegistry>,
    live_views: Arc<RwLock<LiveViewEngine>>,
    live_view_meta: Arc<HashMap<String, LiveViewMeta>>,
    pax_segments: Arc<HashMap<String, Arc<PaxTableSegment>>>,
    table_stats: Arc<HashMap<String, TableStats>>,
    indexes: Arc<HashMap<String, IndexMeta>>,
    vamana_indexes: Arc<HashMap<String, Arc<RwLock<VamanaIndexMeta>>>>,
    bm25_indexes: Arc<HashMap<String, Arc<RwLock<Bm25IndexMeta>>>>,
    triggers: Arc<HashMap<String, TriggerMeta>>,
    next_trigger_seq: u64,
    shared_catalog_seq: Arc<AtomicU64>,
    catalog_table_ready: bool,
    trigger_depth: usize,
    rtrees: Arc<HashMap<String, Arc<RwLock<RTreeMeta>>>>,
    shared_seq_ids: Arc<Mutex<HashMap<String, u64>>>,
    last_insert_id: u64,
    db_settings: HashMap<String, Value>,
    work_mem_bytes: usize,
    spill_sort_runs: u64,
    spill_hash_partitions: u64,
    active_tx: Option<ActiveTx>,
}

impl EngineState {
    fn new_with_shared_primitives(
        collations: Arc<CollationRegistry>,
        shared_seq_ids: Arc<Mutex<HashMap<String, u64>>>,
        shared_catalog_seq: Arc<AtomicU64>,
        live_views: Arc<RwLock<LiveViewEngine>>,
    ) -> Self {
        Self {
            synced_epoch: 0,
            catalog: Arc::new(SchemaCatalog::new()),
            temp_catalog: SchemaCatalog::new(),
            temp_rows: HashMap::new(),
            temp_seq_ids: HashMap::new(),
            allow_attach: true,
            attached_dbs: HashMap::new(),
            collations,
            live_views,
            live_view_meta: Arc::new(HashMap::new()),
            pax_segments: Arc::new(HashMap::new()),
            table_stats: Arc::new(HashMap::new()),
            indexes: Arc::new(HashMap::new()),
            vamana_indexes: Arc::new(HashMap::new()),
            bm25_indexes: Arc::new(HashMap::new()),
            triggers: Arc::new(HashMap::new()),
            next_trigger_seq: 0,
            shared_catalog_seq,
            catalog_table_ready: false,
            trigger_depth: 0,
            rtrees: Arc::new(HashMap::new()),
            shared_seq_ids,
            last_insert_id: 0,
            db_settings: HashMap::new(),
            work_mem_bytes: DEFAULT_WORK_MEM_BYTES,
            spill_sort_runs: 0,
            spill_hash_partitions: 0,
            active_tx: None,
        }
    }

    #[inline]
    fn alloc_catalog_seq(&self) -> u64 {
        self.shared_catalog_seq.fetch_add(1, AtomicOrdering::AcqRel)
    }

    #[inline]
    fn current_catalog_seq(&self) -> u64 {
        self.shared_catalog_seq.load(AtomicOrdering::Acquire)
    }

    #[inline]
    fn alloc_shared_seq_id(&self, table_key: &str) -> u64 {
        let mut guard = self.shared_seq_ids.lock().unwrap();
        let counter = guard.entry(table_key.to_string()).or_insert(0);
        *counter += 1;
        *counter
    }

    #[inline]
    fn observe_shared_rowid(&self, table_key: &str, explicit: u64) {
        let mut guard = self.shared_seq_ids.lock().unwrap();
        let counter = guard.entry(table_key.to_string()).or_insert(0);
        *counter = (*counter).max(explicit);
    }

    #[inline]
    fn get_shared_rowid(&self, table_key: &str) -> Option<u64> {
        self.shared_seq_ids.lock().unwrap().get(table_key).copied()
    }

    #[inline]
    fn set_shared_rowid(&self, table_key: &str, val: u64) {
        self.shared_seq_ids
            .lock()
            .unwrap()
            .insert(table_key.to_string(), val);
    }

    #[inline]
    fn remove_shared_rowid(&self, table_key: &str) -> Option<u64> {
        self.shared_seq_ids.lock().unwrap().remove(table_key)
    }

    #[inline]
    fn sync_from_shared(&mut self, shared: &SharedCatalog) {
        if self.active_tx.is_some() {
            return;
        }
        let target_ep = shared.epoch.load(AtomicOrdering::Acquire);
        if self.synced_epoch == target_ep {
            return;
        }
        let data = shared.data.read().unwrap();
        self.catalog = Arc::clone(&data.catalog);
        self.live_view_meta = Arc::clone(&data.live_view_meta);
        self.pax_segments = Arc::clone(&data.pax_segments);
        self.table_stats = Arc::clone(&data.table_stats);
        self.indexes = Arc::clone(&data.indexes);
        self.vamana_indexes = Arc::clone(&data.vamana_indexes);
        self.bm25_indexes = Arc::clone(&data.bm25_indexes);
        self.triggers = Arc::clone(&data.triggers);
        self.next_trigger_seq = data.next_trigger_seq;
        self.rtrees = Arc::clone(&data.rtrees);
        self.catalog_table_ready = data.catalog_table_ready;
        self.synced_epoch = data.epoch;
    }

    fn mark_or_publish_shared(&mut self, shared: &SharedCatalog) {
        if let Some(atx) = self.active_tx.as_mut() {
            atx.mutated_shared_meta = true;
            return;
        }
        self.publish_to_shared(shared);
    }

    fn publish_to_shared(&mut self, shared: &SharedCatalog) {
        let mut data = shared.data.write().unwrap();
        let next_ep = data.epoch.saturating_add(1);
        data.epoch = next_ep;
        data.catalog = Arc::clone(&self.catalog);
        data.live_view_meta = Arc::clone(&self.live_view_meta);
        data.pax_segments = Arc::clone(&self.pax_segments);
        data.table_stats = Arc::clone(&self.table_stats);
        data.indexes = Arc::clone(&self.indexes);
        data.vamana_indexes = Arc::clone(&self.vamana_indexes);
        data.bm25_indexes = Arc::clone(&self.bm25_indexes);
        data.triggers = Arc::clone(&self.triggers);
        data.next_trigger_seq = self.next_trigger_seq;
        data.rtrees = Arc::clone(&self.rtrees);
        data.catalog_table_ready |= self.catalog_table_ready;
        shared.epoch.store(next_ep, AtomicOrdering::Release);
        self.synced_epoch = next_ep;
    }
}

/// Replays persisted DDL definitions, `O(log N)` sequence/rowid floors, `_dinky_stats`, and
/// any in-memory R-Tree / Vamana / BM25 / LIVE VIEW structures from `"_dinky_catalog"`.
///
/// Memory invariant: NEVER scans table rows to compute `next_rowid` or `TableStats`! Only
/// streams one table at a time if that specific table is referenced by a persisted `USING rtree`,
/// `USING vamana`, `USING bm25`, or `CREATE LIVE VIEW`, dropping its decoded rows immediately.
fn recover_catalog_into_state(
    storage: &Arc<StorageEngine>,
    state: &mut EngineState,
) -> Result<(), ExecError> {
    let existing_tables: HashSet<String> = storage.table_names().into_iter().collect();
    if !existing_tables.contains(CATALOG_TABLE) {
        return Ok(());
    }
    state.catalog_table_ready = true;

    // 1. Scan all persisted catalog DDL entries under a brief read-only SI snapshot.
    let mut ro_tx = storage.begin(IsolationMode::Si);
    let entries = ro_tx.scan_all(CATALOG_TABLE)?;
    ro_tx.rollback();

    let mut tables_ddl: Vec<(i64, bool, String, String)> = Vec::new();
    let mut indexes_ddl: Vec<(i64, String, String)> = Vec::new();
    let mut views_ddl: Vec<(i64, String, String)> = Vec::new();
    let mut triggers_ddl: Vec<(i64, String, String)> = Vec::new();
    let mut persisted_rowids: HashMap<String, u64> = HashMap::new();
    let mut max_seq: u64 = 0;

    for (k, v) in entries {
        if k == CATALOG_SEQ_KEY {
            if let Some(seq) = decode_u64_key(&v) {
                max_seq = max_seq.max(seq);
            }
            continue;
        }
        let Ok(key_str) = std::str::from_utf8(&k) else {
            continue;
        };
        if let Some(tbl) = key_str.strip_prefix("rowid:") {
            if let Some(rid) = decode_u64_key(&v) {
                persisted_rowids.insert(tbl.to_string(), rid);
            }
            continue;
        }
        let Ok(vals) = decode_row(&v) else {
            continue;
        };
        if vals.len() < 2 {
            continue;
        }
        let (Value::Int(seq), Value::Text(ddl)) = (&vals[0], &vals[1]) else {
            continue;
        };
        if *seq >= 0 {
            max_seq = max_seq.max((*seq as u64).saturating_add(1));
        }
        if let Some(tbl) = key_str.strip_prefix("table:") {
            tables_ddl.push((*seq, false, tbl.to_string(), ddl.clone()));
        } else if let Some(tbl) = key_str.strip_prefix("vtable:") {
            tables_ddl.push((*seq, true, tbl.to_string(), ddl.clone()));
        } else if let Some(idx) = key_str.strip_prefix("index:") {
            indexes_ddl.push((*seq, idx.to_string(), ddl.clone()));
        } else if let Some(view) = key_str.strip_prefix("view:") {
            views_ddl.push((*seq, view.to_string(), ddl.clone()));
        } else if let Some(trig) = key_str.strip_prefix("trigger:") {
            triggers_ddl.push((*seq, trig.to_string(), ddl.clone()));
        }
    }

    tables_ddl.sort_by_key(|(seq, _, _, _)| *seq);
    indexes_ddl.sort_by_key(|(seq, _, _)| *seq);
    views_ddl.sort_by_key(|(seq, _, _)| *seq);
    triggers_ddl.sort_by_key(|(seq, _, _)| *seq);
    state
        .shared_catalog_seq
        .store(max_seq.max(1), AtomicOrdering::Release);

    // 2. Replay base tables and R-Tree virtual tables in creation order.
    for (_, is_virtual, _, ddl) in &tables_ddl {
        let Ok(stmts) = parse_sql(ddl) else {
            continue;
        };
        let Some(stmt) = stmts.into_iter().next() else {
            continue;
        };
        if *is_virtual {
            if let Statement::CreateVirtualTable(cvt) = stmt {
                let _ = register_virtual_table_in_state(state, &cvt);
            }
        } else if let Statement::CreateTable(ct) = stmt {
            let _ = Arc::make_mut(&mut state.catalog).create_table(&ct);
        }
    }

    // 3. Restore `next_rowid` in O(tables * log N) via `StorageEngine::max_key` (ZERO row scans!).
    let table_names: Vec<String> = state
        .catalog
        .table_names()
        .into_iter()
        .map(|n| n.to_ascii_lowercase())
        .collect();

    for table_key in &table_names {
        let Some(schema) = state.catalog.get_table(table_key) else {
            continue;
        };
        let pk_indices = table_pk_indices(schema);
        let mut next_rid = persisted_rowids.get(table_key).copied().unwrap_or(0);

        if existing_tables.contains(table_key) {
            if pk_indices.is_empty() {
                if let Ok(Some(max_pk)) = storage.max_key(table_key) {
                    if let Some(rid) = decode_u64_key(&max_pk) {
                        next_rid = next_rid.max(rid);
                    }
                }
            } else if pk_indices.len() == 1
                && schema.columns[pk_indices[0]].data_type == DataType::Int
            {
                if let Ok(Some(max_pk)) = storage.max_key(table_key) {
                    if let Some(id) = decode_i64_key(&max_pk) {
                        if id > 0 {
                            next_rid = next_rid.max(id as u64);
                        }
                    }
                }
            }
        }

        if next_rid > 0 {
            state.set_shared_rowid(table_key, next_rid);
        }
    }

    // 4. Parse secondary indexes & views upfront; identify the exact subset of tables (if any)
    //    that back an in-memory R-Tree, Vamana index, BM25 index, or incremental LIVE VIEW.
    struct PendingSearchIdx {
        idx_key: String,
        ci: CreateIndexStmt,
        table: TableSchema,
        table_key: String,
        cidx: usize,
    }
    struct PendingLiveView {
        view_key: String,
        cv: CreateViewStmt,
        def: LiveViewDef,
        meta: LiveViewMeta,
    }

    let mut tables_needing_seed: HashSet<String> = state.rtrees.keys().cloned().collect();
    let mut pending_search: Vec<PendingSearchIdx> = Vec::new();
    let mut pending_live_views: Vec<PendingLiveView> = Vec::new();

    for (_, idx_key, ddl) in &indexes_ddl {
        let Ok(stmts) = parse_sql(ddl) else {
            continue;
        };
        let Some(Statement::CreateIndex(ci)) = stmts.into_iter().next() else {
            continue;
        };
        let Some(table) = state.catalog.get_table(&ci.table).cloned() else {
            continue;
        };
        let table_key = table.name.to_ascii_lowercase();

        let mut col_names = Vec::with_capacity(ci.columns.len());
        let mut col_indices = Vec::with_capacity(ci.columns.len());
        let mut orders = Vec::with_capacity(ci.columns.len());
        let mut collations = Vec::with_capacity(ci.columns.len());
        let mut valid = true;
        for ic in &ci.columns {
            if let Some(cidx) = table.column_index(&ic.name) {
                col_names.push(table.columns[cidx].name.clone());
                col_indices.push(cidx);
                orders.push(ic.order.unwrap_or(SortOrder::Asc));
                collations.push(
                    ic.collation
                        .clone()
                        .or_else(|| table.columns[cidx].collation.clone()),
                );
            } else {
                valid = false;
                break;
            }
        }
        if !valid || col_indices.is_empty() {
            continue;
        }

        if matches!(ci.using, IndexMethod::Vamana | IndexMethod::Bm25) {
            tables_needing_seed.insert(table_key.clone());
            pending_search.push(PendingSearchIdx {
                idx_key: idx_key.clone(),
                ci: ci.clone(),
                table,
                table_key: table_key.clone(),
                cidx: col_indices[0],
            });
        }

        Arc::make_mut(&mut state.indexes).insert(
            idx_key.clone(),
            IndexMeta {
                name: ci.name.clone(),
                table: table_key,
                unique: ci.unique,
                method: ci.using,
                columns: col_names,
                orders,
                collations,
                where_clause: ci.where_clause.clone(),
            },
        );
    }

    for (_, view_key, ddl) in &views_ddl {
        let Ok(stmts) = parse_sql(ddl) else {
            continue;
        };
        let Some(Statement::CreateView(cv)) = stmts.into_iter().next() else {
            continue;
        };
        if cv.live {
            if let Ok((def, meta)) = compile_live_view(&state.catalog, &cv) {
                tables_needing_seed.insert(meta.source_table.clone());
                pending_live_views.push(PendingLiveView {
                    view_key: view_key.clone(),
                    cv,
                    def,
                    meta,
                });
            }
        } else {
            let _ = Arc::make_mut(&mut state.catalog).register_view(&cv);
        }
    }

    // 5. Stream & seed ONLY the specific tables referenced by R-Tree / Vamana / BM25 / LIVE VIEW
    //    one table at a time, dropping decoded rows immediately (0 tables scanned for normal OLTP!).
    if !tables_needing_seed.is_empty() {
        let mut sorted_seed_tables: Vec<String> = tables_needing_seed.into_iter().collect();
        sorted_seed_tables.sort();

        for seed_table in sorted_seed_tables {
            let mut decoded_rows: Vec<(Vec<u8>, Vec<Value>)> = Vec::new();
            if existing_tables.contains(&seed_table) {
                if let Some(schema) = state.catalog.get_table(&seed_table).cloned() {
                    let mut ro_seed = storage.begin(IsolationMode::Si);
                    if let Ok(kvs) = ro_seed.scan_all(&seed_table) {
                        decoded_rows.reserve(kvs.len());
                        for (pk_bytes, raw) in kvs {
                            if let Ok(mut row) = decode_row(&raw) {
                                let _ = materialize_virtual_columns(&schema, &mut row, &[]);
                                decoded_rows.push((pk_bytes, row));
                            }
                        }
                    }
                    ro_seed.rollback();

                    if let Some(rm_lock) = state.rtrees.get(&seed_table) {
                        let mut rm = rm_lock.write().unwrap();
                        let cols = RTreeCols {
                            id_col: rm.id_col.clone(),
                            dim_cols: rm.dim_cols.clone(),
                        };
                        for (_, row) in &decoded_rows {
                            if let Ok((id, bbox)) = extract_rtree_entry(&cols, &schema, row) {
                                rm.index.insert(id, bbox);
                            }
                        }
                    }
                }
            }

            for ps in pending_search.iter().filter(|p| p.table_key == seed_table) {
                let row_schema = table_row_schema(&ps.table, None);
                match ps.ci.using {
                    IndexMethod::BTree => {}
                    IndexMethod::Vamana => {
                        let dim = match ps.table.columns[ps.cidx].data_type {
                            DataType::Vector(d) => Some(d),
                            _ => None,
                        };
                        let mut vm = VamanaIndexMeta::new(ps.table_key.clone(), ps.cidx, dim);
                        for (pk, row) in &decoded_rows {
                            if let Some(ref pred) = ps.ci.where_clause {
                                if !eval_predicate_row(pred, &row_schema, row, &[], None)
                                    .unwrap_or(false)
                                {
                                    continue;
                                }
                            }
                            let _ = vm.upsert_row(pk, &row[ps.cidx]);
                        }
                        Arc::make_mut(&mut state.vamana_indexes)
                            .insert(ps.idx_key.clone(), Arc::new(RwLock::new(vm)));
                    }
                    IndexMethod::Bm25 => {
                        let mut bm = Bm25IndexMeta::new(ps.table_key.clone(), ps.cidx);
                        for (pk, row) in &decoded_rows {
                            if let Some(ref pred) = ps.ci.where_clause {
                                if !eval_predicate_row(pred, &row_schema, row, &[], None)
                                    .unwrap_or(false)
                                {
                                    continue;
                                }
                            }
                            let _ = bm.upsert_row(pk, &row[ps.cidx]);
                        }
                        Arc::make_mut(&mut state.bm25_indexes)
                            .insert(ps.idx_key.clone(), Arc::new(RwLock::new(bm)));
                    }
                }
            }

            let matches_lv = pending_live_views
                .iter()
                .any(|lv| lv.meta.source_table == seed_table);
            if matches_lv {
                let plain_rows: Vec<Vec<Value>> =
                    decoded_rows.iter().map(|(_, r)| r.clone()).collect();
                for lv in pending_live_views
                    .iter()
                    .filter(|lv| lv.meta.source_table == seed_table)
                {
                    if state
                        .live_views
                        .write()
                        .unwrap()
                        .register_view(lv.def.clone(), &plain_rows)
                        .is_ok()
                        && Arc::make_mut(&mut state.catalog)
                            .register_view(&lv.cv)
                            .is_ok()
                    {
                        Arc::make_mut(&mut state.live_view_meta)
                            .insert(lv.view_key.clone(), lv.meta.clone());
                    }
                }
            }
        }
    }

    // 6. Restore triggers in exact creation order.
    for (_, trig_key, ddl) in &triggers_ddl {
        let Ok(stmts) = parse_sql(ddl) else {
            continue;
        };
        let Some(Statement::CreateTrigger(ct)) = stmts.into_iter().next() else {
            continue;
        };
        let Some(table) = state.catalog.get_table(&ct.table) else {
            continue;
        };
        let seq = state.next_trigger_seq;
        state.next_trigger_seq = state.next_trigger_seq.saturating_add(1);
        Arc::make_mut(&mut state.triggers).insert(
            trig_key.clone(),
            TriggerMeta {
                seq,
                name: ct.name.clone(),
                timing: ct.timing,
                event: ct.event,
                table: table.name.to_ascii_lowercase(),
                when: ct.when.clone(),
                body: ct.body.clone(),
            },
        );
    }

    // 7. Load persisted `ANALYZE` statistics strictly from `"_dinky_stats"` (`STATS_TABLE`).
    if existing_tables.contains(STATS_TABLE) {
        let mut ro_stats = storage.begin(IsolationMode::Si);
        if let Ok(entries) = ro_stats.scan_all(STATS_TABLE) {
            let stats_map = Arc::make_mut(&mut state.table_stats);
            for (k, v) in entries {
                let Ok(key_str) = std::str::from_utf8(&k) else {
                    continue;
                };
                let Ok(vals) = decode_row(&v) else {
                    continue;
                };
                if let Some(tbl) = key_str.strip_prefix("table:") {
                    if let Some(Value::Int(rc)) = vals.first() {
                        if *rc >= 0 {
                            stats_map.entry(tbl.to_string()).or_default().row_count = *rc as usize;
                        }
                    }
                } else if let Some(rest) = key_str.strip_prefix("col:") {
                    if let Some((tbl, col)) = rest.split_once(':') {
                        if vals.len() >= 4 {
                            let null_count = match vals[0] {
                                Value::Int(n) if n >= 0 => n as usize,
                                _ => 0,
                            };
                            let ndv = match vals[1] {
                                Value::Float(f) => f.max(0.0),
                                Value::Int(i) => i.max(0) as f64,
                                _ => 0.0,
                            };
                            let min_val =
                                (!matches!(vals[2], Value::Null)).then(|| vals[2].clone());
                            let max_val =
                                (!matches!(vals[3], Value::Null)).then(|| vals[3].clone());
                            stats_map
                                .entry(tbl.to_string())
                                .or_default()
                                .col_stats
                                .insert(
                                    col.to_string(),
                                    ColumnStats {
                                        null_count,
                                        ndv,
                                        min_val,
                                        max_val,
                                    },
                                );
                        }
                    }
                }
            }
        }
        ro_stats.rollback();
    }

    Ok(())
}

/// Unified HTAP SQL query engine wrapping MVCC storage, strict schema catalog,
/// incremental live views, cold PAX columnar segments, and the rule/cost RPT optimizer.
pub struct QueryEngine {
    storage: Arc<StorageEngine>,
    shared: Arc<SharedCatalog>,
    collations: Arc<CollationRegistry>,
    state: Mutex<EngineState>,
}

impl Drop for QueryEngine {
    fn drop(&mut self) {
        self.shared.sessions.fetch_sub(1, AtomicOrdering::AcqRel);
    }
}

impl QueryEngine {
    /// Creates a new SQL query engine bound to `storage`, recovering persisted schema definitions,
    /// `O(log N)` `next_rowid` counters, triggers, `_dinky_stats`, live views, and Vamana/BM25/R-Tree
    /// indexes from `"_dinky_catalog"` without full-table row scans.
    pub fn new(storage: Arc<StorageEngine>) -> Self {
        let shared = SharedCatalog::recover(&storage);
        Self::with_shared_catalog(storage, shared)
    }

    /// Creates a lightweight SQL session sharing `shared` catalog state with sibling connections
    /// on the same `Database` (< 256 B per session, zero disk recovery on connect).
    pub fn with_shared_catalog(storage: Arc<StorageEngine>, shared: Arc<SharedCatalog>) -> Self {
        shared.sessions.fetch_add(1, AtomicOrdering::AcqRel);
        let collations = Arc::clone(&shared.collations);
        let mut state = EngineState::new_with_shared_primitives(
            Arc::clone(&collations),
            Arc::clone(&shared.next_seq_ids),
            Arc::clone(&shared.next_catalog_seq),
            Arc::clone(&shared.live_views),
        );
        state.sync_from_shared(&shared);
        Self {
            storage,
            shared,
            collations,
            state: Mutex::new(state),
        }
    }

    /// Spawns a sibling SQL session sharing this engine's `StorageEngine` and [`SharedCatalog`]
    /// while isolating per-connection transactions, `TEMP` tables, and `LAST_INSERT_ID()`.
    pub fn new_session(&self) -> Self {
        Self::with_shared_catalog(Arc::clone(&self.storage), Arc::clone(&self.shared))
    }

    /// Enables or disables `ATTACH DATABASE` / `DETACH DATABASE` on this connection.
    /// Wire-protocol servers (`dinky serve`) disable `ATTACH` to prevent arbitrary local file reads.
    pub fn set_allow_attach(&self, allowed: bool) {
        self.state.lock().unwrap().allow_attach = allowed;
    }

    /// Registers a custom thread-safe string collation callable from SQL (`COLLATE <name>`).
    pub fn register_collation(&self, name: &str, cmp: CollationFn) {
        self.collations.register(name, cmp);
    }

    /// Configures the per-operator memory budget before sort and hash-join spill to temp files.
    pub fn set_work_mem_bytes(&self, bytes: usize) {
        self.state.lock().unwrap().work_mem_bytes = bytes.max(1024);
    }

    /// Returns cumulative `(external_sort_runs, grace_hash_partitions)` spilled on this engine.
    pub fn spill_stats(&self) -> (u64, u64) {
        let g = self.state.lock().unwrap();
        (g.spill_sort_runs, g.spill_hash_partitions)
    }

    /// Returns a cloned snapshot of optimizer statistics for `table` (case-insensitive).
    pub fn table_stats(&self, table: &str) -> Option<TableStats> {
        let mut guard = self.state.lock().unwrap();
        guard.sync_from_shared(&self.shared);
        guard.table_stats.get(&table.to_ascii_lowercase()).cloned()
    }

    /// Returns a zero-copy `O(1)` snapshot of this session's active [`SchemaCatalog`]
    /// (syncing any newly committed DDL from [`SharedCatalog`] when outside an active transaction).
    pub fn catalog_snapshot(&self) -> Arc<SchemaCatalog> {
        let mut guard = self.state.lock().unwrap();
        guard.sync_from_shared(&self.shared);
        Arc::clone(&guard.catalog)
    }

    /// Atomically persists DDL table creations/drops, `"_dinky_catalog"` mutations, and optional
    /// secondary-index entries inside the active transaction or a single autocommit WAL batch.
    fn commit_catalog_and_ddl(
        &self,
        state: &mut EngineState,
        created_tables: &[String],
        dropped_tables: &[String],
        catalog_puts: &[(Vec<u8>, Vec<u8>)],
        catalog_deletes: &[Vec<u8>],
        extra_puts: &[(&str, Vec<u8>, Vec<u8>)],
    ) -> Result<(), ExecError> {
        let catalog_exists = state.catalog_table_ready
            || self
                .storage
                .table_names()
                .iter()
                .any(|t| t == CATALOG_TABLE);
        if catalog_exists {
            state.catalog_table_ready = true;
        }
        let seq_now = state.current_catalog_seq();

        if let Some(atx) = state.active_tx.as_mut() {
            let catalog_in_tx =
                catalog_exists || atx.created_tables.iter().any(|t| t == CATALOG_TABLE);
            if !catalog_in_tx && !catalog_puts.is_empty() {
                atx.created_tables.push(CATALOG_TABLE.to_string());
            }
            for t in created_tables {
                if !atx.created_tables.iter().any(|existing| existing == t) {
                    atx.created_tables.push(t.clone());
                }
            }
            for t in dropped_tables {
                atx.dropped_tables.push(t.clone());
                atx.overlay.retain(|(tbl, _), _| tbl != t);
            }
            for (k, v) in catalog_puts {
                atx.overlay
                    .insert((CATALOG_TABLE.to_string(), k.clone()), Some(v.clone()));
            }
            if !catalog_puts.is_empty() {
                atx.overlay.insert(
                    (CATALOG_TABLE.to_string(), CATALOG_SEQ_KEY.to_vec()),
                    Some(encode_u64_key(seq_now).to_vec()),
                );
            }
            if catalog_in_tx || !catalog_puts.is_empty() {
                for k in catalog_deletes {
                    atx.overlay
                        .insert((CATALOG_TABLE.to_string(), k.clone()), None);
                }
            }
            for (tbl, k, v) in extra_puts {
                atx.overlay
                    .insert(((*tbl).to_string(), k.clone()), Some(v.clone()));
            }
            return Ok(());
        }

        let mut tx = self.storage.begin(self.storage.config().isolation);
        if !catalog_exists && !catalog_puts.is_empty() {
            tx.create_table(CATALOG_TABLE);
        }
        for t in created_tables {
            tx.create_table(t.clone());
        }
        for t in dropped_tables {
            tx.drop_table(t.clone());
        }
        for (k, v) in catalog_puts {
            tx.put(CATALOG_TABLE, k, v)?;
        }
        if !catalog_puts.is_empty() {
            tx.put(CATALOG_TABLE, CATALOG_SEQ_KEY, &encode_u64_key(seq_now))?;
        }
        if catalog_exists {
            for k in catalog_deletes {
                tx.delete(CATALOG_TABLE, k)?;
            }
        }
        for (tbl, k, v) in extra_puts {
            tx.put(tbl, k, v)?;
        }
        tx.commit()?;
        if !catalog_puts.is_empty() {
            state.catalog_table_ready = true;
        }
        Ok(())
    }

    /// Borrows the underlying MVCC [`StorageEngine`].
    #[inline]
    pub fn storage(&self) -> &Arc<StorageEngine> {
        &self.storage
    }

    /// Returns the most recently assigned `AUTO_INCREMENT` or synthetic rowid value.
    pub fn last_insert_id(&self) -> u64 {
        self.state.lock().unwrap().last_insert_id
    }

    /// Parses, optimizes, and executes one or more semicolon-separated SQL statements.
    pub fn execute_sql(&self, sql: &str) -> Result<ExecResult, ExecError> {
        self.execute_sql_with_params(sql, &[])
    }

    /// Parses, optimizes, and executes SQL with bound positional (`?`) or indexed (`$1`) parameters.
    pub fn execute_sql_with_params(
        &self,
        sql: &str,
        params: &[Value],
    ) -> Result<ExecResult, ExecError> {
        let mut stmts = parse_sql_with_source(sql)?;
        if stmts.is_empty() {
            return Err(ExecError::Runtime("empty SQL statement".into()));
        }
        let mut guard = self.state.lock().unwrap();
        guard.sync_from_shared(&self.shared);
        let mut last_res = ExecResult::Ok("OK".into());
        for (stmt, raw_sql) in &mut stmts {
            bind_statement_params(stmt);
            last_res = self.exec_statement(&mut guard, stmt, raw_sql, params)?;
        }
        Ok(last_res)
    }

    /// Plans and optimizes a single `SELECT` query without executing it.
    pub fn plan_query(&self, sql: &str) -> Result<PhysicalPlan, ExecError> {
        let mut stmts = parse_sql(sql)?;
        if stmts.len() != 1 {
            return Err(ExecError::Runtime(
                "plan_query expects a single SELECT statement".into(),
            ));
        }
        bind_statement_params(&mut stmts[0]);
        let Statement::Query(q) = &stmts[0] else {
            return Err(ExecError::Runtime(
                "plan_query expects a SELECT query".into(),
            ));
        };
        let mut guard = self.state.lock().unwrap();
        guard.sync_from_shared(&self.shared);
        let cte_schemas = derive_cte_schemas(&guard, q)?;
        let owner = OptimizerCtxOwner::from_state(&guard);
        let ctx = owner.as_ctx(&guard, &cte_schemas);
        optimize_query(q, &ctx)
    }

    /// Compacts hot MVCC/B+Tree rows of `table` into a cold [`PaxTableSegment`] with BRIN,
    /// Grafite range filters, DICT-FSST+ text blocks, and refreshed `HyperLogLog` statistics.
    pub fn compact_table(&self, table: &str) -> Result<usize, ExecError> {
        let mut guard = self.state.lock().unwrap();
        guard.sync_from_shared(&self.shared);
        let schema = guard
            .catalog
            .get_table(table)
            .ok_or_else(|| ExecError::TableNotFound(table.to_string()))?
            .clone();
        let key = schema.name.to_ascii_lowercase();

        // 1. Scan current snapshot to inspect any JSONB columns and build HLL stats.
        let mut tx = self.storage.begin(IsolationMode::Si);
        let kvs = tx.scan_all(&key)?;
        tx.rollback();

        let mut rows = Vec::with_capacity(kvs.len());
        for (_, raw) in kvs {
            rows.push(decode_row(&raw)?);
        }

        // 2. Map SQL column types to PAX column types.
        let pax_schema: Vec<PaxColumnSchema> = schema
            .columns
            .iter()
            .enumerate()
            .map(|(ci, col)| {
                let ct = match col.data_type {
                    DataType::Int => ColumnType::Int,
                    DataType::Float => ColumnType::Float,
                    DataType::Decimal(_, _) => ColumnType::Decimal,
                    DataType::Bool => ColumnType::Bool,
                    DataType::Text => ColumnType::Text,
                    DataType::Blob | DataType::Vector(_) => ColumnType::Blob,
                    DataType::Timestamp => ColumnType::Timestamp,
                    DataType::Uuid => ColumnType::Uuid,
                    DataType::Ip => ColumnType::Ip,
                    DataType::Jsonb => {
                        let has_text = rows
                            .iter()
                            .any(|r| matches!(r.get(ci), Some(Value::Text(_))));
                        if has_text {
                            ColumnType::Text
                        } else {
                            ColumnType::Blob
                        }
                    }
                };
                PaxColumnSchema::new(col.name.clone(), ct)
            })
            .collect();

        // 3. Compact hot MVCC rows via `dinkydb_pax::compact_table_to_pax`.
        let segment = compact_table_to_pax(&self.storage, &key, pax_schema)?;
        let row_count = segment.row_count();
        Arc::make_mut(&mut guard.pax_segments).insert(key.clone(), Arc::new(segment));

        // 4. Refresh exact row count and HyperLogLog NDV sketches.
        Arc::make_mut(&mut guard.table_stats)
            .entry(key)
            .or_default()
            .rebuild_from_rows(&schema, &rows, true);
        guard.mark_or_publish_shared(&self.shared);

        Ok(row_count)
    }

    // ------------------------------------------------------------------
    // Top-level Statement Dispatch
    // ------------------------------------------------------------------

    fn exec_statement(
        &self,
        state: &mut EngineState,
        stmt: &Statement,
        raw_sql: &str,
        params: &[Value],
    ) -> Result<ExecResult, ExecError> {
        match stmt {
            Statement::CreateTable(ct) => self.exec_create_table(state, ct, raw_sql),
            Statement::CreateVirtualTable(cvt) => {
                self.exec_create_virtual_table(state, cvt, raw_sql)
            }
            Statement::DropTable(dt) => self.exec_drop_table(state, dt),
            Statement::CreateIndex(ci) => self.exec_create_index(state, ci, raw_sql),
            Statement::DropIndex(di) => self.exec_drop_index(state, di),
            Statement::CreateView(cv) => self.exec_create_view(state, cv, raw_sql),
            Statement::DropView(dv) => self.exec_drop_view(state, dv),
            Statement::CreateTrigger(ct) => self.exec_create_trigger(state, ct, raw_sql),
            Statement::DropTrigger(dt) => self.exec_drop_trigger(state, dt),
            Statement::AlterTable(at) => self.exec_alter_table(state, at),
            Statement::AlterDatabase(ad) => {
                let val = eval_expr_row(&ad.value, &RowSchema::default(), &[], params, None)?;
                if ad.key.eq_ignore_ascii_case("work_mem_bytes") {
                    if let Value::Int(n) = val {
                        if n < 1024 {
                            return Err(ExecError::Constraint(
                                "work_mem_bytes must be at least 1024".into(),
                            ));
                        }
                        state.work_mem_bytes = n as usize;
                    } else {
                        return Err(ExecError::TypeError(
                            "work_mem_bytes must be an integer".into(),
                        ));
                    }
                }
                state.db_settings.insert(ad.key.clone(), val);
                Ok(ExecResult::Ok(format!("ALTER DATABASE SET {}", ad.key)))
            }
            Statement::Insert(ins) => self.exec_insert(state, ins, params),
            Statement::Update(upd) => self.exec_update(state, upd, params),
            Statement::Delete(del) => self.exec_delete(state, del, params),
            Statement::Query(q) => {
                let (columns, rows) =
                    self.exec_query_with_ctes(state, q, params, &HashMap::new())?;
                Ok(ExecResult::Rows { columns, rows })
            }
            Statement::Begin(b) => self.exec_begin(state, b.mode),
            Statement::Commit => self.exec_commit(state),
            Statement::Rollback(rb) => self.exec_rollback(state, rb),
            Statement::Savepoint(name) => self.exec_savepoint(state, name),
            Statement::ReleaseSavepoint(name) => self.exec_release_savepoint(state, name),
            Statement::SetConstraints { deferred } => self.exec_set_constraints(state, *deferred),
            Statement::AttachDatabase { path, alias } => {
                self.exec_attach_database(state, path, alias, params)
            }
            Statement::DetachDatabase { alias } => self.exec_detach_database(state, alias),
            Statement::Vacuum { into } => self.exec_vacuum(state, into.as_ref(), params),
            Statement::Analyze { table } => self.exec_analyze(state, table.as_deref()),
            Statement::Explain(inner) => self.exec_explain(state, inner),
        }
    }

    fn exec_attach_database(
        &self,
        state: &mut EngineState,
        path_expr: &Expr,
        alias: &str,
        params: &[Value],
    ) -> Result<ExecResult, ExecError> {
        if !state.allow_attach {
            return Err(ExecError::Unsupported(
                "ATTACH DATABASE is disabled on this connection".into(),
            ));
        }
        if state.active_tx.is_some() {
            return Err(ExecError::TxState(
                "ATTACH DATABASE cannot run inside an active transaction".into(),
            ));
        }
        let alias_key = alias.trim().to_ascii_lowercase();
        if alias_key.is_empty() || alias_key == "main" || alias_key == "temp" {
            return Err(ExecError::Constraint(format!(
                "invalid ATTACH database alias '{alias}'"
            )));
        }
        if state.attached_dbs.contains_key(&alias_key) {
            return Err(ExecError::Constraint(format!(
                "database alias '{alias}' is already attached"
            )));
        }
        let path_val = eval_expr_row_collated(
            path_expr,
            &RowSchema::default(),
            &[],
            params,
            None,
            Some(&state.collations),
        )?;
        let Value::Text(path_str) = path_val else {
            return Err(ExecError::TypeError(
                "ATTACH DATABASE path must evaluate to TEXT".into(),
            ));
        };
        if path_str.is_empty() || path_str == ":memory:" {
            return Err(ExecError::Unsupported(
                "ATTACH DATABASE requires a file path".into(),
            ));
        }
        let db_path = Path::new(&path_str);
        let mut wal_os = db_path.as_os_str().to_os_string();
        wal_os.push(".wal");
        let wal_path = PathBuf::from(wal_os);
        let cfg = self.storage.config().clone();
        let io: Arc<dyn StorageIo> = Arc::new(
            PosixFileIo::open(db_path, cfg.page_size_bytes)
                .map_err(|e| ExecError::Runtime(format!("ATTACH open '{path_str}' failed: {e}")))?,
        );
        let wal_io: Arc<dyn WalIo> = Arc::new(PosixWalIo::open(&wal_path).map_err(|e| {
            ExecError::Runtime(format!("ATTACH WAL open '{path_str}' failed: {e}"))
        })?);
        let storage = StorageEngine::open(io, wal_io, cfg)?;
        let attached_engine = Arc::new(QueryEngine::new(storage));
        state.attached_dbs.insert(alias_key, attached_engine);
        Ok(ExecResult::Ok(format!("ATTACH DATABASE {alias}")))
    }

    fn exec_detach_database(
        &self,
        state: &mut EngineState,
        alias: &str,
    ) -> Result<ExecResult, ExecError> {
        if !state.allow_attach {
            return Err(ExecError::Unsupported(
                "DETACH DATABASE is disabled on this connection".into(),
            ));
        }
        if state.active_tx.is_some() {
            return Err(ExecError::TxState(
                "DETACH DATABASE cannot run inside an active transaction".into(),
            ));
        }
        let alias_key = alias.trim().to_ascii_lowercase();
        if alias_key == "main" || alias_key == "temp" {
            return Err(ExecError::Constraint(format!(
                "cannot detach reserved database '{alias}'"
            )));
        }
        let Some(attached) = state.attached_dbs.remove(&alias_key) else {
            return Err(ExecError::Runtime(format!(
                "no such attached database '{alias}'"
            )));
        };
        let _ = attached.storage().checkpoint();
        Ok(ExecResult::Ok(format!("DETACH DATABASE {alias}")))
    }

    fn exec_vacuum(
        &self,
        state: &mut EngineState,
        into: Option<&Expr>,
        params: &[Value],
    ) -> Result<ExecResult, ExecError> {
        if state.active_tx.is_some() {
            return Err(ExecError::TxState(
                "VACUUM cannot run inside an active transaction".into(),
            ));
        }
        if let Some(path_expr) = into {
            if !state.allow_attach {
                return Err(ExecError::Unsupported(
                    "VACUUM INTO is disabled on this connection".into(),
                ));
            }
            let val = eval_expr_row_collated(
                path_expr,
                &RowSchema::default(),
                &[],
                params,
                None,
                Some(&state.collations),
            )?;
            let Value::Text(dst_str) = val else {
                return Err(ExecError::TypeError(
                    "VACUUM INTO path must evaluate to TEXT".into(),
                ));
            };
            if dst_str.is_empty() {
                return Err(ExecError::Constraint(
                    "VACUUM INTO path cannot be empty".into(),
                ));
            }
            let dst_path = Path::new(&dst_str);
            if dst_path.exists() {
                return Err(ExecError::Constraint(format!(
                    "VACUUM INTO target '{dst_str}' already exists"
                )));
            }
            self.storage.checkpoint()?;
            let mut wal_os = dst_path.as_os_str().to_os_string();
            wal_os.push(".wal");
            let dst_wal_path = PathBuf::from(wal_os);
            let cfg = self.storage.config().clone();
            let io: Arc<dyn StorageIo> = Arc::new(
                PosixFileIo::open(dst_path, cfg.page_size_bytes)
                    .map_err(|e| ExecError::Runtime(format!("VACUUM INTO open failed: {e}")))?,
            );
            let wal_io: Arc<dyn WalIo> =
                Arc::new(PosixWalIo::open(&dst_wal_path).map_err(|e| {
                    ExecError::Runtime(format!("VACUUM INTO WAL open failed: {e}"))
                })?);
            let dst = StorageEngine::open(io, wal_io, cfg)?;
            let mut ro_tx = self.storage.begin(IsolationMode::Si);
            for tbl in self.storage.table_names() {
                let kvs = ro_tx.scan_all(&tbl)?;
                dst.create_table(&tbl)?;
                if !kvs.is_empty() {
                    dst.bulk_insert_table(&tbl, kvs)?;
                }
            }
            ro_tx.rollback();
            dst.checkpoint()?;
            return Ok(ExecResult::Ok(format!("VACUUM INTO {dst_str}")));
        }

        if !state.pax_segments.is_empty() {
            state.pax_segments = Arc::new(HashMap::new());
            state.publish_to_shared(&self.shared);
        }
        let (before, after) = self.storage.vacuum()?;
        Ok(ExecResult::Ok(format!(
            "VACUUM ({before} -> {after} bytes)"
        )))
    }

    fn exec_analyze(
        &self,
        state: &mut EngineState,
        target: Option<&str>,
    ) -> Result<ExecResult, ExecError> {
        if state.active_tx.is_some() {
            return Err(ExecError::TxState(
                "ANALYZE cannot run inside an active transaction".into(),
            ));
        }
        let targets: Vec<TableSchema> = match target {
            Some(name) => {
                let schema = state
                    .catalog
                    .get_table(name)
                    .ok_or_else(|| ExecError::TableNotFound(name.to_string()))?
                    .clone();
                vec![schema]
            }
            None => state
                .catalog
                .table_names()
                .into_iter()
                .filter_map(|n| state.catalog.get_table(n).cloned())
                .collect(),
        };

        let existing_tables: HashSet<String> = self.storage.table_names().into_iter().collect();
        let stats_exists = existing_tables.contains(STATS_TABLE);
        let mut stale_keys: Vec<Vec<u8>> = Vec::new();
        if stats_exists {
            let mut ro = self.storage.begin(IsolationMode::Si);
            for (k, _) in ro.scan_all(STATS_TABLE)? {
                if let Ok(ks) = std::str::from_utf8(&k) {
                    let matches_target = targets.iter().any(|t| {
                        let tk = t.name.to_ascii_lowercase();
                        ks == format!("table:{tk}") || ks.starts_with(&format!("col:{tk}:"))
                    });
                    if matches_target {
                        stale_keys.push(k);
                    }
                }
            }
            ro.rollback();
        }

        let mut puts: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for schema in &targets {
            let table_key = schema.name.to_ascii_lowercase();
            let kvs = self.scan_table_kv(state, &table_key)?;
            let mut rows = Vec::with_capacity(kvs.len());
            for (_, raw) in kvs {
                let mut row = decode_row(&raw)?;
                materialize_virtual_columns(schema, &mut row, &[])?;
                rows.push(row);
            }
            let has_pax = state.pax_segments.contains_key(&table_key);
            let stats = Arc::make_mut(&mut state.table_stats)
                .entry(table_key.clone())
                .or_default();
            stats.rebuild_from_rows(schema, &rows, has_pax);
            puts.push((
                format!("table:{table_key}").into_bytes(),
                encode_row(&[Value::Int(stats.row_count as i64)]),
            ));
            for (col_key, cs) in &stats.col_stats {
                puts.push((
                    format!("col:{table_key}:{col_key}").into_bytes(),
                    encode_row(&[
                        Value::Int(cs.null_count as i64),
                        Value::Float(cs.ndv),
                        cs.min_val.clone().unwrap_or(Value::Null),
                        cs.max_val.clone().unwrap_or(Value::Null),
                    ]),
                ));
            }
        }

        let mut tx = self.storage.begin(self.storage.config().isolation);
        if !stats_exists {
            tx.create_table(STATS_TABLE);
        }
        for k in stale_keys {
            tx.delete(STATS_TABLE, &k)?;
        }
        for (k, v) in puts {
            tx.put(STATS_TABLE, &k, &v)?;
        }
        tx.commit()?;
        state.publish_to_shared(&self.shared);
        Ok(ExecResult::Ok(format!(
            "ANALYZE ({} tables)",
            targets.len()
        )))
    }

    // ------------------------------------------------------------------
    // Transactions & Savepoints
    // ------------------------------------------------------------------

    fn exec_begin(
        &self,
        state: &mut EngineState,
        mode: BeginMode,
    ) -> Result<ExecResult, ExecError> {
        if state.active_tx.is_some() {
            return Err(ExecError::TxState("transaction already active".into()));
        }
        state.sync_from_shared(&self.shared);
        let isolation = match mode {
            BeginMode::Default => self.storage.config().isolation,
            BeginMode::Si => IsolationMode::Si,
            BeginMode::Ssi => IsolationMode::Ssi,
        };
        let tx = self.storage.begin(isolation);
        state.active_tx = Some(ActiveTx {
            tx: Some(tx),
            overlay: BTreeMap::new(),
            created_tables: Vec::new(),
            dropped_tables: Vec::new(),
            pending_ivm: BTreeMap::new(),
            initial_catalog: Arc::clone(&state.catalog),
            initial_temp_catalog: state.temp_catalog.clone(),
            initial_temp_rows: state.temp_rows.clone(),
            initial_temp_seq_ids: state.temp_seq_ids.clone(),
            initial_indexes: Arc::clone(&state.indexes),
            initial_vamana_indexes: Arc::clone(&state.vamana_indexes),
            initial_bm25_indexes: Arc::clone(&state.bm25_indexes),
            initial_triggers: Arc::clone(&state.triggers),
            initial_rtrees: Arc::clone(&state.rtrees),
            initial_live_view_meta: Arc::clone(&state.live_view_meta),
            initial_trigger_seq: state.next_trigger_seq,
            mutated_shared_meta: false,
            savepoints: Vec::new(),
            deferred_constraints_override: None,
            pending_deferred_fks: Vec::new(),
        });
        Ok(ExecResult::Ok(format!("BEGIN {isolation:?}")))
    }

    fn exec_set_constraints(
        &self,
        state: &mut EngineState,
        deferred: bool,
    ) -> Result<ExecResult, ExecError> {
        let Some(atx) = state.active_tx.as_mut() else {
            return Err(ExecError::TxState(
                "SET CONSTRAINTS requires an active transaction".into(),
            ));
        };
        atx.deferred_constraints_override = Some(deferred);
        if !deferred {
            let pending = std::mem::take(&mut atx.pending_deferred_fks);
            self.validate_deferred_fks(state, &pending)?;
        }
        let label = if deferred { "DEFERRED" } else { "IMMEDIATE" };
        Ok(ExecResult::Ok(format!("SET CONSTRAINTS ALL {label}")))
    }

    fn exec_commit(&self, state: &mut EngineState) -> Result<ExecResult, ExecError> {
        if let Some(atx) = state.active_tx.as_mut() {
            let pending = std::mem::take(&mut atx.pending_deferred_fks);
            if !pending.is_empty() {
                if let Err(e) = self.validate_deferred_fks(state, &pending) {
                    if let Some(atx_back) = state.active_tx.as_mut() {
                        atx_back.pending_deferred_fks = pending;
                    }
                    return Err(e);
                }
            }
        }
        let Some(mut atx) = state.active_tx.take() else {
            return Err(ExecError::TxState("no active transaction to COMMIT".into()));
        };
        let mut tx = atx
            .tx
            .take()
            .ok_or_else(|| ExecError::TxState("transaction already finalized".into()))?;

        // 1. Replay staged DDL/DML onto the underlying MVCC transaction.
        let created_catalog = atx.created_tables.iter().any(|t| t == CATALOG_TABLE);
        for t in &atx.created_tables {
            tx.create_table(t.clone());
        }
        for t in &atx.dropped_tables {
            tx.drop_table(t.clone());
        }
        for ((table, key), val_opt) in &atx.overlay {
            match val_opt {
                Some(v) => tx.put(table, key, v)?,
                None => tx.delete(table, key)?,
            }
        }

        // 2. Validate SI/SSI and commit durably via GroupCommitWal.
        if let Err(e) = tx.commit() {
            // Roll back catalog, indexes, triggers, & R-Trees via O(1) Arc restores on SSI/SI conflict!
            state.catalog = atx.initial_catalog;
            state.temp_catalog = atx.initial_temp_catalog;
            state.temp_rows = atx.initial_temp_rows;
            state.temp_seq_ids = atx.initial_temp_seq_ids;
            state.indexes = atx.initial_indexes;
            state.vamana_indexes = atx.initial_vamana_indexes;
            state.bm25_indexes = atx.initial_bm25_indexes;
            state.triggers = atx.initial_triggers;
            state.rtrees = atx.initial_rtrees;
            state.live_view_meta = atx.initial_live_view_meta;
            state.next_trigger_seq = atx.initial_trigger_seq;
            return Err(ExecError::Tx(e));
        }
        if created_catalog {
            state.catalog_table_ready = true;
        }

        // 3. Commit succeeded: apply deferred incremental live-view deltas, stats updates, and PAX invalidations.
        let single_session = self.shared.sessions.load(AtomicOrdering::Acquire) <= 1;
        let mut invalidated_pax = false;
        for (table, (inserts, deletes)) in atx.pending_ivm {
            if !inserts.is_empty() || !deletes.is_empty() {
                if state.pax_segments.contains_key(&table) {
                    Arc::make_mut(&mut state.pax_segments).remove(&table);
                    self.shared.invalidate_pax_table(&table);
                    invalidated_pax = true;
                }
                if single_session && state.table_stats.contains_key(&table) {
                    if let Some(st) = Arc::make_mut(&mut state.table_stats).get_mut(&table) {
                        st.has_pax = false;
                        if let Some(schema) = state.catalog.get_table(&table) {
                            for row in &inserts {
                                st.record_insert(schema, row);
                            }
                            for _ in &deletes {
                                st.record_delete();
                            }
                        }
                    }
                }
                if !state.live_view_meta.is_empty() {
                    state
                        .live_views
                        .write()
                        .unwrap()
                        .apply_delta(&table, &inserts, &deletes)?;
                }
            }
        }
        for t in &atx.dropped_tables {
            if state.pax_segments.contains_key(t) {
                Arc::make_mut(&mut state.pax_segments).remove(t);
                invalidated_pax = true;
            }
            if state.table_stats.contains_key(t) {
                Arc::make_mut(&mut state.table_stats).remove(t);
            }
        }
        if atx.mutated_shared_meta || invalidated_pax {
            state.publish_to_shared(&self.shared);
        }

        Ok(ExecResult::Ok("COMMIT".into()))
    }

    fn exec_rollback(
        &self,
        state: &mut EngineState,
        rb: &RollbackStmt,
    ) -> Result<ExecResult, ExecError> {
        if let Some(sp_name) = &rb.to_savepoint {
            let Some(atx) = state.active_tx.as_mut() else {
                return Err(ExecError::TxState(
                    "no active transaction for ROLLBACK TO SAVEPOINT".into(),
                ));
            };
            let pos = atx
                .savepoints
                .iter()
                .rposition(|(n, _)| n.eq_ignore_ascii_case(sp_name))
                .ok_or_else(|| ExecError::TxState(format!("savepoint '{sp_name}' not found")))?;
            let snap = atx.savepoints[pos].1.clone();
            atx.savepoints.truncate(pos + 1);
            atx.overlay = snap.overlay;
            atx.created_tables = snap.created_tables;
            atx.dropped_tables = snap.dropped_tables;
            atx.pending_ivm = snap.pending_ivm;
            state.catalog = snap.catalog;
            state.temp_catalog = snap.temp_catalog;
            state.temp_rows = snap.temp_rows;
            state.temp_seq_ids = snap.temp_seq_ids;
            state.indexes = snap.indexes;
            state.vamana_indexes = snap.vamana_indexes;
            state.bm25_indexes = snap.bm25_indexes;
            state.triggers = snap.triggers;
            state.rtrees = snap.rtrees;
            state.live_view_meta = snap.live_view_meta;
            state.next_trigger_seq = snap.next_trigger_seq;
            atx.mutated_shared_meta = snap.mutated_shared_meta;
            atx.deferred_constraints_override = snap.deferred_constraints_override;
            atx.pending_deferred_fks = snap.pending_deferred_fks;
            return Ok(ExecResult::Ok(format!("ROLLBACK TO SAVEPOINT {sp_name}")));
        }

        let Some(mut atx) = state.active_tx.take() else {
            return Err(ExecError::TxState(
                "no active transaction to ROLLBACK".into(),
            ));
        };
        if let Some(tx) = atx.tx.take() {
            tx.rollback();
        }
        state.catalog = atx.initial_catalog;
        state.temp_catalog = atx.initial_temp_catalog;
        state.temp_rows = atx.initial_temp_rows;
        state.temp_seq_ids = atx.initial_temp_seq_ids;
        state.indexes = atx.initial_indexes;
        state.vamana_indexes = atx.initial_vamana_indexes;
        state.bm25_indexes = atx.initial_bm25_indexes;
        state.triggers = atx.initial_triggers;
        state.rtrees = atx.initial_rtrees;
        state.live_view_meta = atx.initial_live_view_meta;
        state.next_trigger_seq = atx.initial_trigger_seq;
        Ok(ExecResult::Ok("ROLLBACK".into()))
    }

    fn exec_savepoint(&self, state: &mut EngineState, name: &str) -> Result<ExecResult, ExecError> {
        let Some(atx) = state.active_tx.as_mut() else {
            return Err(ExecError::TxState(
                "SAVEPOINT requires an active transaction".into(),
            ));
        };
        let snap = SavepointSnapshot {
            overlay: atx.overlay.clone(),
            created_tables: atx.created_tables.clone(),
            dropped_tables: atx.dropped_tables.clone(),
            pending_ivm: atx.pending_ivm.clone(),
            catalog: Arc::clone(&state.catalog),
            temp_catalog: state.temp_catalog.clone(),
            temp_rows: state.temp_rows.clone(),
            temp_seq_ids: state.temp_seq_ids.clone(),
            indexes: Arc::clone(&state.indexes),
            vamana_indexes: Arc::clone(&state.vamana_indexes),
            bm25_indexes: Arc::clone(&state.bm25_indexes),
            triggers: Arc::clone(&state.triggers),
            rtrees: Arc::clone(&state.rtrees),
            live_view_meta: Arc::clone(&state.live_view_meta),
            next_trigger_seq: state.next_trigger_seq,
            mutated_shared_meta: atx.mutated_shared_meta,
            deferred_constraints_override: atx.deferred_constraints_override,
            pending_deferred_fks: atx.pending_deferred_fks.clone(),
        };
        atx.savepoints.push((name.to_string(), snap));
        Ok(ExecResult::Ok(format!("SAVEPOINT {name}")))
    }

    fn exec_release_savepoint(
        &self,
        state: &mut EngineState,
        name: &str,
    ) -> Result<ExecResult, ExecError> {
        let Some(atx) = state.active_tx.as_mut() else {
            return Err(ExecError::TxState(
                "RELEASE SAVEPOINT requires an active transaction".into(),
            ));
        };
        let pos = atx
            .savepoints
            .iter()
            .rposition(|(n, _)| n.eq_ignore_ascii_case(name))
            .ok_or_else(|| ExecError::TxState(format!("savepoint '{name}' not found")))?;
        atx.savepoints.truncate(pos);
        Ok(ExecResult::Ok(format!("RELEASE SAVEPOINT {name}")))
    }

    // ------------------------------------------------------------------
    // DDL
    // ------------------------------------------------------------------

    fn exec_create_table(
        &self,
        state: &mut EngineState,
        ct: &CreateTableStmt,
        ddl_sql: &str,
    ) -> Result<ExecResult, ExecError> {
        let key = ct.name.to_ascii_lowercase();
        if key == CATALOG_TABLE || key == STATS_TABLE || key.starts_with(INDEX_TABLE_PREFIX) {
            return Err(ExecError::Constraint(format!(
                "cannot create reserved internal table '{}'",
                ct.name
            )));
        }
        for col in &ct.columns {
            if let Some(ref coll) = col.collation {
                state.collations.validate(coll)?;
            }
        }
        if ct.temporary {
            let existed = state.temp_catalog.get_table(&key).is_some();
            state.temp_catalog.create_table(ct)?;
            if !existed {
                state.temp_rows.insert(key.clone(), BTreeMap::new());
                if let Some(start) = ct.auto_increment_start {
                    if start > 1 {
                        state.temp_seq_ids.insert(key, start - 1);
                    }
                }
            }
            return Ok(ExecResult::Ok(format!("CREATE TEMP TABLE {}", ct.name)));
        }
        let existed = state.catalog.get_table(&key).is_some();
        Arc::make_mut(&mut state.catalog).create_table(ct)?;
        if !existed {
            let seq = state.alloc_catalog_seq();
            let entry = encode_row(&[Value::Int(seq as i64), Value::Text(ddl_sql.to_string())]);
            let mut cat_puts = vec![(format!("table:{key}").into_bytes(), entry)];
            if let Some(start) = ct.auto_increment_start {
                if start > 1 {
                    let seed = start - 1;
                    state.set_shared_rowid(&key, seed);
                    cat_puts.push((
                        format!("rowid:{key}").into_bytes(),
                        encode_u64_key(seed).to_vec(),
                    ));
                }
            }
            self.commit_catalog_and_ddl(
                state,
                std::slice::from_ref(&key),
                &[],
                &cat_puts,
                &[],
                &[],
            )?;
            if self.shared.sessions.load(AtomicOrdering::Acquire) <= 1 {
                Arc::make_mut(&mut state.table_stats)
                    .entry(key.clone())
                    .or_default();
            }

            // Materialize inline `KEY`/`INDEX`/`UNIQUE KEY` declarations.
            for (pos, idx_def) in ct.inline_indexes.iter().enumerate() {
                let raw_name = idx_def
                    .name
                    .clone()
                    .unwrap_or_else(|| format!("idx_{key}_{pos}"));
                let idx_name = if state.indexes.contains_key(&raw_name.to_ascii_lowercase()) {
                    format!("{key}_{raw_name}")
                } else {
                    raw_name
                };
                let cols_sql = idx_def
                    .columns
                    .iter()
                    .map(|c| {
                        let ord = match c.order {
                            Some(SortOrder::Asc) => " ASC",
                            Some(SortOrder::Desc) => " DESC",
                            None => "",
                        };
                        format!("`{}`{ord}", c.name.replace('`', "``"))
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                let uq = if idx_def.unique { "UNIQUE " } else { "" };
                let idx_sql = format!(
                    "CREATE {uq}INDEX `{}` ON `{}` ({cols_sql})",
                    idx_name.replace('`', "``"),
                    ct.name.replace('`', "``")
                );
                let ci = CreateIndexStmt {
                    unique: idx_def.unique,
                    if_not_exists: true,
                    name: idx_name,
                    table: ct.name.clone(),
                    columns: idx_def.columns.clone(),
                    using: IndexMethod::BTree,
                    where_clause: None,
                };
                self.exec_create_index(state, &ci, &idx_sql)?;
            }
            state.mark_or_publish_shared(&self.shared);
        }
        Ok(ExecResult::Ok(format!("CREATE TABLE {}", ct.name)))
    }

    fn exec_alter_table(
        &self,
        state: &mut EngineState,
        at: &AlterTableStmt,
    ) -> Result<ExecResult, ExecError> {
        let table_key = at.table.to_ascii_lowercase();
        if table_key == CATALOG_TABLE
            || table_key == STATS_TABLE
            || table_key.starts_with(INDEX_TABLE_PREFIX)
        {
            return Err(ExecError::Constraint(format!(
                "cannot alter reserved internal table '{}'",
                at.table
            )));
        }
        let mut schema = state
            .catalog
            .get_table(&table_key)
            .ok_or_else(|| ExecError::TableNotFound(at.table.clone()))?
            .clone();

        match &at.action {
            AlterTableAction::AddColumn(col_def) => {
                let col_def = col_def.as_ref();
                let col_schema = schema.build_added_column(col_def)?;
                let default_val = if let Some(v) = &col_schema.default_value {
                    coerce_for_column(&col_schema, false, v.clone())?
                } else if let Some(expr) = &col_schema.default {
                    let v = eval_expr_row(expr, &RowSchema::default(), &[], &[], None)?;
                    coerce_for_column(&col_schema, false, v)?
                } else {
                    Value::Null
                };

                let kvs = self.scan_table_kv(state, &table_key)?;
                if !kvs.is_empty() && col_schema.not_null && matches!(default_val, Value::Null) {
                    return Err(ExecError::Constraint(format!(
                        "cannot add NOT NULL column '{}' without DEFAULT to non-empty table '{}'",
                        col_schema.name, schema.name
                    )));
                }
                schema.columns.push(col_schema.clone());
                let new_ddl = schema.to_create_table_sql();
                let seq = state.alloc_catalog_seq();
                let cat_entry = encode_row(&[Value::Int(seq as i64), Value::Text(new_ddl)]);

                let mut extra_puts: Vec<(&str, Vec<u8>, Vec<Value>)> =
                    Vec::with_capacity(kvs.len());
                for (pk, raw) in kvs {
                    let mut row = decode_row(&raw)?;
                    row.push(default_val.clone());
                    extra_puts.push((table_key.as_str(), pk, row));
                }
                let encoded_puts: Vec<(&str, Vec<u8>, Vec<u8>)> = extra_puts
                    .into_iter()
                    .map(|(t, pk, r)| (t, pk, encode_row(&r)))
                    .collect();

                self.commit_catalog_and_ddl(
                    state,
                    &[],
                    &[],
                    &[(format!("table:{table_key}").into_bytes(), cat_entry)],
                    &[],
                    &encoded_puts,
                )?;
                Arc::make_mut(&mut state.catalog).replace_table(schema);
                if state.pax_segments.contains_key(&table_key) {
                    Arc::make_mut(&mut state.pax_segments).remove(&table_key);
                }
                state.mark_or_publish_shared(&self.shared);
                Ok(ExecResult::Ok(format!(
                    "ALTER TABLE {} ADD COLUMN {}",
                    at.table, col_def.name
                )))
            }
            AlterTableAction::DropColumn { name, if_exists } => {
                let Some(drop_idx) = schema.column_index(name) else {
                    if *if_exists {
                        return Ok(ExecResult::Ok(format!(
                            "ALTER TABLE {} DROP COLUMN {name}",
                            at.table
                        )));
                    }
                    return Err(ExecError::ColumnNotFound(name.clone()));
                };
                if schema.columns.len() <= 1 {
                    return Err(ExecError::Constraint(format!(
                        "cannot drop the last column '{}' of table '{}'",
                        name, schema.name
                    )));
                }
                let dropped_name = schema.columns[drop_idx].name.clone();
                if schema.columns[drop_idx].primary_key {
                    return Err(ExecError::Constraint(format!(
                        "cannot drop PRIMARY KEY column '{}' from table '{}'",
                        dropped_name, schema.name
                    )));
                }

                // Remove indexes referencing the dropped column.
                let dead_indexes: Vec<(String, IndexMethod)> = state
                    .indexes
                    .iter()
                    .filter(|(_, m)| {
                        m.table == table_key
                            && m.columns
                                .iter()
                                .any(|c| c.eq_ignore_ascii_case(&dropped_name))
                    })
                    .map(|(k, m)| (k.clone(), m.method))
                    .collect();
                let mut dropped_storage_tables = Vec::new();
                let mut catalog_deletes = Vec::new();
                for (ik, method) in &dead_indexes {
                    catalog_deletes.push(format!("index:{ik}").into_bytes());
                    if *method == IndexMethod::BTree {
                        dropped_storage_tables.push(index_table_name(ik));
                    }
                }

                schema.columns.remove(drop_idx);
                schema.constraints.retain(|c| match c {
                    TableConstraint::Unique { columns, .. } => !columns
                        .iter()
                        .any(|col| col.eq_ignore_ascii_case(&dropped_name)),
                    TableConstraint::ForeignKey { columns, .. } => !columns
                        .iter()
                        .any(|col| col.eq_ignore_ascii_case(&dropped_name)),
                    _ => true,
                });

                let new_ddl = schema.to_create_table_sql();
                let seq = state.alloc_catalog_seq();
                let cat_entry = encode_row(&[Value::Int(seq as i64), Value::Text(new_ddl)]);

                let kvs = self.scan_table_kv(state, &table_key)?;
                let mut encoded_puts = Vec::with_capacity(kvs.len());
                for (pk, raw) in kvs {
                    let mut row = decode_row(&raw)?;
                    if drop_idx < row.len() {
                        row.remove(drop_idx);
                    }
                    encoded_puts.push((table_key.as_str(), pk, encode_row(&row)));
                }

                self.commit_catalog_and_ddl(
                    state,
                    &[],
                    &dropped_storage_tables,
                    &[(format!("table:{table_key}").into_bytes(), cat_entry)],
                    &catalog_deletes,
                    &encoded_puts,
                )?;
                for (ik, _) in dead_indexes {
                    Arc::make_mut(&mut state.indexes).remove(&ik);
                    if state.vamana_indexes.contains_key(&ik) {
                        Arc::make_mut(&mut state.vamana_indexes).remove(&ik);
                    }
                    if state.bm25_indexes.contains_key(&ik) {
                        Arc::make_mut(&mut state.bm25_indexes).remove(&ik);
                    }
                }
                Arc::make_mut(&mut state.catalog).replace_table(schema);
                if state.pax_segments.contains_key(&table_key) {
                    Arc::make_mut(&mut state.pax_segments).remove(&table_key);
                }
                state.mark_or_publish_shared(&self.shared);
                Ok(ExecResult::Ok(format!(
                    "ALTER TABLE {} DROP COLUMN {dropped_name}",
                    at.table
                )))
            }
            AlterTableAction::RenameColumn { old_name, new_name } => {
                let col_idx = schema
                    .column_index(old_name)
                    .ok_or_else(|| ExecError::ColumnNotFound(old_name.clone()))?;
                if !old_name.eq_ignore_ascii_case(new_name)
                    && schema.column_index(new_name).is_some()
                {
                    return Err(ExecError::Constraint(format!(
                        "column '{new_name}' already exists in table '{}'",
                        schema.name
                    )));
                }
                let actual_old = schema.columns[col_idx].name.clone();
                schema.columns[col_idx].name = new_name.clone();
                for c in &mut schema.constraints {
                    match c {
                        TableConstraint::PrimaryKey { columns, .. }
                        | TableConstraint::Unique { columns, .. }
                        | TableConstraint::ForeignKey { columns, .. } => {
                            for col in columns.iter_mut() {
                                if col.eq_ignore_ascii_case(&actual_old) {
                                    *col = new_name.clone();
                                }
                            }
                        }
                        TableConstraint::Check { expr, .. } => {
                            rename_col_in_expr(expr, &actual_old, new_name);
                        }
                    }
                }
                for col in &mut schema.columns {
                    if let Some(ref mut chk) = col.check {
                        rename_col_in_expr(chk, &actual_old, new_name);
                    }
                }

                let new_ddl = schema.to_create_table_sql();
                let seq = state.alloc_catalog_seq();
                let mut cat_puts = vec![(
                    format!("table:{table_key}").into_bytes(),
                    encode_row(&[Value::Int(seq as i64), Value::Text(new_ddl)]),
                )];

                // Update index metadata and persisted index DDL referencing the renamed column.
                let updated_indexes: Vec<(String, IndexMeta)> = state
                    .indexes
                    .iter()
                    .filter_map(|(ik, meta)| {
                        if meta.table == table_key
                            && meta
                                .columns
                                .iter()
                                .any(|c| c.eq_ignore_ascii_case(&actual_old))
                        {
                            let mut nm = meta.clone();
                            for c in &mut nm.columns {
                                if c.eq_ignore_ascii_case(&actual_old) {
                                    *c = new_name.clone();
                                }
                            }
                            Some((ik.clone(), nm))
                        } else {
                            None
                        }
                    })
                    .collect();
                for (ik, nm) in &updated_indexes {
                    let iseq = state.alloc_catalog_seq();
                    let iddl = format_index_ddl(nm, &schema.name);
                    cat_puts.push((
                        format!("index:{ik}").into_bytes(),
                        encode_row(&[
                            Value::Int(iseq as i64),
                            Value::Text(iddl),
                            Value::Text(table_key.clone()),
                        ]),
                    ));
                }

                self.commit_catalog_and_ddl(state, &[], &[], &cat_puts, &[], &[])?;
                for (ik, nm) in updated_indexes {
                    Arc::make_mut(&mut state.indexes).insert(ik, nm);
                }
                Arc::make_mut(&mut state.catalog).replace_table(schema);
                if state.pax_segments.contains_key(&table_key) {
                    Arc::make_mut(&mut state.pax_segments).remove(&table_key);
                }
                state.mark_or_publish_shared(&self.shared);
                Ok(ExecResult::Ok(format!(
                    "ALTER TABLE {} RENAME COLUMN {old_name} TO {new_name}",
                    at.table
                )))
            }
            AlterTableAction::AlterColumnDefault { column, default } => {
                schema.set_column_default(column, default.clone())?;
                let new_ddl = schema.to_create_table_sql();
                let seq = state.alloc_catalog_seq();
                let cat_puts = vec![(
                    format!("table:{table_key}").into_bytes(),
                    encode_row(&[Value::Int(seq as i64), Value::Text(new_ddl)]),
                )];
                self.commit_catalog_and_ddl(state, &[], &[], &cat_puts, &[], &[])?;
                Arc::make_mut(&mut state.catalog).replace_table(schema);
                state.mark_or_publish_shared(&self.shared);
                Ok(ExecResult::Ok(format!(
                    "ALTER TABLE {} ALTER COLUMN {column} DEFAULT",
                    at.table
                )))
            }
            AlterTableAction::RenameTable(new_name) => {
                let new_key = new_name.to_ascii_lowercase();
                if new_key == CATALOG_TABLE
                    || new_key == STATS_TABLE
                    || new_key.starts_with(INDEX_TABLE_PREFIX)
                {
                    return Err(ExecError::Constraint(format!(
                        "cannot rename table to reserved internal name '{new_name}'"
                    )));
                }
                if new_key != table_key && state.catalog.get_table(&new_key).is_some() {
                    return Err(ExecError::Constraint(format!(
                        "table '{new_name}' already exists"
                    )));
                }
                let kvs = self.scan_table_kv(state, &table_key)?;
                let mut renamed = schema.clone();
                renamed.name = new_name.clone();
                let new_ddl = renamed.to_create_table_sql();
                let seq = state.alloc_catalog_seq();

                let mut cat_puts = vec![(
                    format!("table:{new_key}").into_bytes(),
                    encode_row(&[Value::Int(seq as i64), Value::Text(new_ddl)]),
                )];
                let mut cat_deletes = Vec::new();
                if new_key != table_key {
                    cat_deletes.push(format!("table:{table_key}").into_bytes());
                    cat_deletes.push(format!("rowid:{table_key}").into_bytes());
                }
                if let Some(rid) = state.get_shared_rowid(&table_key) {
                    cat_puts.push((
                        format!("rowid:{new_key}").into_bytes(),
                        encode_u64_key(rid).to_vec(),
                    ));
                }

                // Update indexes pointing to the renamed table.
                let updated_indexes: Vec<(String, IndexMeta)> = state
                    .indexes
                    .iter()
                    .filter_map(|(ik, meta)| {
                        if meta.table == table_key {
                            let mut nm = meta.clone();
                            nm.table = new_key.clone();
                            Some((ik.clone(), nm))
                        } else {
                            None
                        }
                    })
                    .collect();
                for (ik, nm) in &updated_indexes {
                    let iseq = state.alloc_catalog_seq();
                    let iddl = format_index_ddl(nm, new_name);
                    cat_puts.push((
                        format!("index:{ik}").into_bytes(),
                        encode_row(&[
                            Value::Int(iseq as i64),
                            Value::Text(iddl),
                            Value::Text(new_key.clone()),
                        ]),
                    ));
                }

                let created = if new_key != table_key {
                    vec![new_key.clone()]
                } else {
                    Vec::new()
                };
                let dropped = if new_key != table_key {
                    vec![table_key.clone()]
                } else {
                    Vec::new()
                };
                let extra_puts: Vec<(&str, Vec<u8>, Vec<u8>)> = if new_key != table_key {
                    kvs.into_iter()
                        .map(|(pk, raw)| (new_key.as_str(), pk, raw))
                        .collect()
                } else {
                    Vec::new()
                };

                self.commit_catalog_and_ddl(
                    state,
                    &created,
                    &dropped,
                    &cat_puts,
                    &cat_deletes,
                    &extra_puts,
                )?;
                Arc::make_mut(&mut state.catalog).rename_table(&at.table, new_name)?;
                if new_key != table_key {
                    if let Some(rid) = state.remove_shared_rowid(&table_key) {
                        state.set_shared_rowid(&new_key, rid);
                    }
                    if let Some(stats) = Arc::make_mut(&mut state.table_stats).remove(&table_key) {
                        Arc::make_mut(&mut state.table_stats).insert(new_key.clone(), stats);
                    }
                    if let Some(rm) = Arc::make_mut(&mut state.rtrees).remove(&table_key) {
                        Arc::make_mut(&mut state.rtrees).insert(new_key.clone(), rm);
                    }
                    if state.pax_segments.contains_key(&table_key) {
                        Arc::make_mut(&mut state.pax_segments).remove(&table_key);
                    }
                }
                for (ik, nm) in updated_indexes {
                    mutate_shared_index(
                        &mut state.vamana_indexes,
                        state.active_tx.is_some(),
                        &ik,
                        |vm| {
                            vm.table = new_key.clone();
                            Ok(())
                        },
                    )?;
                    mutate_shared_index(
                        &mut state.bm25_indexes,
                        state.active_tx.is_some(),
                        &ik,
                        |bm| {
                            bm.table = new_key.clone();
                            Ok(())
                        },
                    )?;
                    Arc::make_mut(&mut state.indexes).insert(ik, nm);
                }
                state.mark_or_publish_shared(&self.shared);
                Ok(ExecResult::Ok(format!(
                    "ALTER TABLE {} RENAME TO {new_name}",
                    at.table
                )))
            }
            AlterTableAction::AddIndex {
                unique,
                if_not_exists,
                name,
                columns,
                using,
            } => {
                let ci = CreateIndexStmt {
                    unique: *unique,
                    if_not_exists: *if_not_exists,
                    name: name.clone(),
                    table: schema.name.clone(),
                    columns: columns.clone(),
                    using: *using,
                    where_clause: None,
                };
                let cols_sql = columns
                    .iter()
                    .map(|c| {
                        let ord = match c.order {
                            Some(SortOrder::Asc) => " ASC",
                            Some(SortOrder::Desc) => " DESC",
                            None => "",
                        };
                        format!("`{}`{ord}", c.name.replace('`', "``"))
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                let uq = if *unique { "UNIQUE " } else { "" };
                let method = match using {
                    IndexMethod::BTree => "",
                    IndexMethod::Vamana => " USING vamana",
                    IndexMethod::Bm25 => " USING bm25",
                };
                let iddl = format!(
                    "CREATE {uq}INDEX `{}` ON `{}` ({cols_sql}){method}",
                    name.replace('`', "``"),
                    schema.name.replace('`', "``")
                );
                self.exec_create_index(state, &ci, &iddl)
            }
            AlterTableAction::DropIndex { name, if_exists } => {
                let di = DropIndexStmt {
                    if_exists: *if_exists,
                    name: name.clone(),
                };
                self.exec_drop_index(state, &di)
            }
        }
    }

    fn exec_drop_table(
        &self,
        state: &mut EngineState,
        dt: &DropTableStmt,
    ) -> Result<ExecResult, ExecError> {
        let key = dt.name.to_ascii_lowercase();
        if key == CATALOG_TABLE || key == STATS_TABLE || key.starts_with(INDEX_TABLE_PREFIX) {
            return Err(ExecError::Constraint(format!(
                "cannot drop reserved internal table '{}'",
                dt.name
            )));
        }
        if state.temp_catalog.get_table(&key).is_some() {
            state.temp_catalog.drop_table(&dt.name, dt.if_exists)?;
            state.temp_rows.remove(&key);
            state.temp_seq_ids.remove(&key);
            return Ok(ExecResult::Ok(format!("DROP TABLE {}", dt.name)));
        }
        let existed = state.catalog.get_table(&key).is_some();
        Arc::make_mut(&mut state.catalog).drop_table(&dt.name, dt.if_exists)?;
        if existed {
            let mut dropped_storage_tables = vec![key.clone()];
            let mut catalog_deletes = vec![
                format!("table:{key}").into_bytes(),
                format!("vtable:{key}").into_bytes(),
                format!("rowid:{key}").into_bytes(),
            ];
            let dead_indexes: Vec<(String, IndexMethod)> = state
                .indexes
                .iter()
                .filter(|(_, idx)| idx.table == key)
                .map(|(k, idx)| (k.clone(), idx.method))
                .collect();
            for (idx_key, method) in &dead_indexes {
                catalog_deletes.push(format!("index:{idx_key}").into_bytes());
                if *method == IndexMethod::BTree {
                    dropped_storage_tables.push(index_table_name(idx_key));
                }
            }
            let dead_triggers: Vec<String> = state
                .triggers
                .iter()
                .filter(|(_, t)| t.table == key)
                .map(|(k, _)| k.clone())
                .collect();
            for trig_key in &dead_triggers {
                catalog_deletes.push(format!("trigger:{trig_key}").into_bytes());
            }

            self.commit_catalog_and_ddl(
                state,
                &[],
                &dropped_storage_tables,
                &[],
                &catalog_deletes,
                &[],
            )?;

            if state.active_tx.is_none() {
                if state.pax_segments.contains_key(&key) {
                    Arc::make_mut(&mut state.pax_segments).remove(&key);
                }
                if state.table_stats.contains_key(&key) {
                    Arc::make_mut(&mut state.table_stats).remove(&key);
                }
            }
            for (idx_key, _) in dead_indexes {
                Arc::make_mut(&mut state.indexes).remove(&idx_key);
                if state.vamana_indexes.contains_key(&idx_key) {
                    Arc::make_mut(&mut state.vamana_indexes).remove(&idx_key);
                }
                if state.bm25_indexes.contains_key(&idx_key) {
                    Arc::make_mut(&mut state.bm25_indexes).remove(&idx_key);
                }
            }
            for trig_key in dead_triggers {
                Arc::make_mut(&mut state.triggers).remove(&trig_key);
            }
            if state.rtrees.contains_key(&key) {
                Arc::make_mut(&mut state.rtrees).remove(&key);
            }
            state.remove_shared_rowid(&key);
            state.mark_or_publish_shared(&self.shared);
        }
        Ok(ExecResult::Ok(format!("DROP TABLE {}", dt.name)))
    }

    fn exec_create_virtual_table(
        &self,
        state: &mut EngineState,
        cvt: &CreateVirtualTableStmt,
        ddl_sql: &str,
    ) -> Result<ExecResult, ExecError> {
        let key = cvt.name.to_ascii_lowercase();
        if key == CATALOG_TABLE || key == STATS_TABLE || key.starts_with(INDEX_TABLE_PREFIX) {
            return Err(ExecError::Constraint(format!(
                "cannot create reserved internal table '{}'",
                cvt.name
            )));
        }
        let existed = state.catalog.get_table(&key).is_some();
        if existed {
            if cvt.if_not_exists {
                return Ok(ExecResult::Ok(format!("CREATE VIRTUAL TABLE {}", cvt.name)));
            }
            return Err(ExecError::Constraint(format!(
                "table '{}' already exists",
                cvt.name
            )));
        }

        register_virtual_table_in_state(state, cvt)?;

        let seq = state.alloc_catalog_seq();
        let entry = encode_row(&[Value::Int(seq as i64), Value::Text(ddl_sql.to_string())]);
        self.commit_catalog_and_ddl(
            state,
            std::slice::from_ref(&key),
            &[],
            &[(format!("vtable:{key}").into_bytes(), entry)],
            &[],
            &[],
        )?;
        if self.shared.sessions.load(AtomicOrdering::Acquire) <= 1 {
            Arc::make_mut(&mut state.table_stats)
                .entry(key)
                .or_default();
        }
        state.mark_or_publish_shared(&self.shared);
        Ok(ExecResult::Ok(format!("CREATE VIRTUAL TABLE {}", cvt.name)))
    }

    fn exec_create_trigger(
        &self,
        state: &mut EngineState,
        ct: &CreateTriggerStmt,
        ddl_sql: &str,
    ) -> Result<ExecResult, ExecError> {
        let tkey = ct.name.to_ascii_lowercase();
        if state.triggers.contains_key(&tkey) {
            if ct.if_not_exists {
                return Ok(ExecResult::Ok(format!("CREATE TRIGGER {}", ct.name)));
            }
            return Err(ExecError::Constraint(format!(
                "trigger '{}' already exists",
                ct.name
            )));
        }
        let table = state
            .catalog
            .get_table(&ct.table)
            .ok_or_else(|| ExecError::TableNotFound(ct.table.clone()))?;
        let table_key = table.name.to_ascii_lowercase();

        let cat_seq = state.alloc_catalog_seq();
        let entry = encode_row(&[
            Value::Int(cat_seq as i64),
            Value::Text(ddl_sql.to_string()),
            Value::Text(table_key.clone()),
        ]);
        self.commit_catalog_and_ddl(
            state,
            &[],
            &[],
            &[(format!("trigger:{tkey}").into_bytes(), entry)],
            &[],
            &[],
        )?;

        let seq = state.next_trigger_seq;
        state.next_trigger_seq = state.next_trigger_seq.saturating_add(1);
        Arc::make_mut(&mut state.triggers).insert(
            tkey,
            TriggerMeta {
                seq,
                name: ct.name.clone(),
                timing: ct.timing,
                event: ct.event,
                table: table_key,
                when: ct.when.clone(),
                body: ct.body.clone(),
            },
        );
        state.mark_or_publish_shared(&self.shared);
        Ok(ExecResult::Ok(format!("CREATE TRIGGER {}", ct.name)))
    }

    fn exec_drop_trigger(
        &self,
        state: &mut EngineState,
        dt: &DropTriggerStmt,
    ) -> Result<ExecResult, ExecError> {
        let tkey = dt.name.to_ascii_lowercase();
        if !state.triggers.contains_key(&tkey) {
            if dt.if_exists {
                return Ok(ExecResult::Ok(format!("DROP TRIGGER {}", dt.name)));
            }
            return Err(ExecError::Runtime(format!(
                "trigger '{}' does not exist",
                dt.name
            )));
        }
        Arc::make_mut(&mut state.triggers).remove(&tkey);
        self.commit_catalog_and_ddl(
            state,
            &[],
            &[],
            &[],
            &[format!("trigger:{tkey}").into_bytes()],
            &[],
        )?;
        state.mark_or_publish_shared(&self.shared);
        Ok(ExecResult::Ok(format!("DROP TRIGGER {}", dt.name)))
    }

    fn exec_create_index(
        &self,
        state: &mut EngineState,
        ci: &CreateIndexStmt,
        ddl_sql: &str,
    ) -> Result<ExecResult, ExecError> {
        let idx_key = ci.name.to_ascii_lowercase();
        if state.indexes.contains_key(&idx_key) {
            if ci.if_not_exists {
                return Ok(ExecResult::Ok(format!("CREATE INDEX {}", ci.name)));
            }
            return Err(ExecError::Constraint(format!(
                "index '{}' already exists",
                ci.name
            )));
        }
        let table = state
            .catalog
            .get_table(&ci.table)
            .ok_or_else(|| ExecError::TableNotFound(ci.table.clone()))?
            .clone();
        let table_key = table.name.to_ascii_lowercase();

        let mut col_names = Vec::with_capacity(ci.columns.len());
        let mut col_indices = Vec::with_capacity(ci.columns.len());
        let mut orders = Vec::with_capacity(ci.columns.len());
        let mut collations = Vec::with_capacity(ci.columns.len());
        for ic in &ci.columns {
            let idx = table
                .column_index(&ic.name)
                .ok_or_else(|| ExecError::ColumnNotFound(ic.name.clone()))?;
            let eff_coll = ic
                .collation
                .clone()
                .or_else(|| table.columns[idx].collation.clone());
            if let Some(ref c) = eff_coll {
                state.collations.validate(c)?;
            }
            col_names.push(table.columns[idx].name.clone());
            col_indices.push(idx);
            orders.push(ic.order.unwrap_or(SortOrder::Asc));
            collations.push(eff_coll);
        }

        // Validate index-method-specific constraints upfront before mutating storage.
        match ci.using {
            IndexMethod::BTree => {}
            IndexMethod::Vamana => {
                if ci.unique {
                    return Err(ExecError::Unsupported(
                        "UNIQUE is not supported with USING vamana".into(),
                    ));
                }
                if col_indices.len() != 1 {
                    return Err(ExecError::Constraint(
                        "USING vamana requires exactly one vector column".into(),
                    ));
                }
                let dt = table.columns[col_indices[0]].data_type;
                if !matches!(dt, DataType::Vector(_) | DataType::Blob | DataType::Text) {
                    return Err(ExecError::TypeError(format!(
                        "USING vamana requires VECTOR/BLOB/TEXT column, got {}",
                        dt.canonical_name()
                    )));
                }
            }
            IndexMethod::Bm25 => {
                if ci.unique {
                    return Err(ExecError::Unsupported(
                        "UNIQUE is not supported with USING bm25".into(),
                    ));
                }
                if col_indices.len() != 1 {
                    return Err(ExecError::Constraint(
                        "USING bm25 requires exactly one TEXT column".into(),
                    ));
                }
                let dt = table.columns[col_indices[0]].data_type;
                if dt != DataType::Text {
                    return Err(ExecError::TypeError(format!(
                        "USING bm25 requires TEXT column, got {}",
                        dt.canonical_name()
                    )));
                }
            }
        }

        // Scan current table rows once to backfill the new index and check UNIQUE constraints.
        let existing = self.scan_table_kv(state, &table_key)?;
        let row_schema = table_row_schema(&table, None);
        let mut decoded_rows: Vec<(Vec<u8>, Vec<Value>)> = Vec::with_capacity(existing.len());
        for (pk_bytes, raw) in existing {
            let mut row = decode_row(&raw)?;
            materialize_virtual_columns(&table, &mut row, &[])?;
            if let Some(ref pred) = ci.where_clause {
                if !eval_predicate_row(pred, &row_schema, &row, &[], None)? {
                    continue;
                }
            }
            decoded_rows.push((pk_bytes, row));
        }

        let cat_seq = state.alloc_catalog_seq();
        let cat_entry = encode_row(&[
            Value::Int(cat_seq as i64),
            Value::Text(ddl_sql.to_string()),
            Value::Text(table_key.clone()),
        ]);
        let cat_key = format!("index:{idx_key}").into_bytes();

        match ci.using {
            IndexMethod::BTree => {
                let idx_tbl = index_table_name(&idx_key);
                let mut seen_unique: HashSet<Vec<u8>> = HashSet::new();
                let mut idx_entries: Vec<(Vec<u8>, Vec<u8>)> =
                    Vec::with_capacity(decoded_rows.len());

                for (pk_bytes, row) in &decoded_rows {
                    let vals: Vec<Value> = col_indices
                        .iter()
                        .zip(collations.iter())
                        .map(|(&i, c)| normalize_index_val(&row[i], c.as_deref()))
                        .collect();
                    let entry_key = encode_index_entry_key(&vals, &orders, pk_bytes, ci.unique);
                    if ci.unique
                        && !vals.iter().any(|v| matches!(v, Value::Null))
                        && !seen_unique.insert(entry_key.clone())
                    {
                        return Err(ExecError::Constraint(format!(
                            "UNIQUE index '{}' violated by existing rows in '{}'",
                            ci.name, table.name
                        )));
                    }
                    idx_entries.push((entry_key, pk_bytes.clone()));
                }

                let extra_puts: Vec<(&str, Vec<u8>, Vec<u8>)> = idx_entries
                    .into_iter()
                    .map(|(k, v)| (idx_tbl.as_str(), k, v))
                    .collect();

                self.commit_catalog_and_ddl(
                    state,
                    std::slice::from_ref(&idx_tbl),
                    &[],
                    &[(cat_key, cat_entry)],
                    &[],
                    &extra_puts,
                )?;
            }
            IndexMethod::Vamana => {
                let cidx = col_indices[0];
                let dim = match table.columns[cidx].data_type {
                    DataType::Vector(d) => Some(d),
                    _ => None,
                };
                let mut vm = VamanaIndexMeta::new(table_key.clone(), cidx, dim);
                for (pk_bytes, row) in &decoded_rows {
                    vm.upsert_row(pk_bytes, &row[cidx])?;
                }
                self.commit_catalog_and_ddl(state, &[], &[], &[(cat_key, cat_entry)], &[], &[])?;
                Arc::make_mut(&mut state.vamana_indexes)
                    .insert(idx_key.clone(), Arc::new(RwLock::new(vm)));
            }
            IndexMethod::Bm25 => {
                let cidx = col_indices[0];
                let mut bm = Bm25IndexMeta::new(table_key.clone(), cidx);
                for (pk_bytes, row) in &decoded_rows {
                    bm.upsert_row(pk_bytes, &row[cidx])?;
                }
                self.commit_catalog_and_ddl(state, &[], &[], &[(cat_key, cat_entry)], &[], &[])?;
                Arc::make_mut(&mut state.bm25_indexes)
                    .insert(idx_key.clone(), Arc::new(RwLock::new(bm)));
            }
        }

        Arc::make_mut(&mut state.indexes).insert(
            idx_key,
            IndexMeta {
                name: ci.name.clone(),
                table: table_key,
                unique: ci.unique,
                method: ci.using,
                columns: col_names,
                orders,
                collations,
                where_clause: ci.where_clause.clone(),
            },
        );
        state.mark_or_publish_shared(&self.shared);
        Ok(ExecResult::Ok(format!("CREATE INDEX {}", ci.name)))
    }

    fn exec_drop_index(
        &self,
        state: &mut EngineState,
        di: &DropIndexStmt,
    ) -> Result<ExecResult, ExecError> {
        let idx_key = di.name.to_ascii_lowercase();
        let Some(meta) = state.indexes.get(&idx_key).cloned() else {
            if di.if_exists {
                return Ok(ExecResult::Ok(format!("DROP INDEX {}", di.name)));
            }
            return Err(ExecError::Runtime(format!(
                "index '{}' does not exist",
                di.name
            )));
        };
        Arc::make_mut(&mut state.indexes).remove(&idx_key);

        let dropped_tables = if meta.method == IndexMethod::BTree {
            vec![index_table_name(&idx_key)]
        } else {
            Vec::new()
        };
        if state.vamana_indexes.contains_key(&idx_key) {
            Arc::make_mut(&mut state.vamana_indexes).remove(&idx_key);
        }
        if state.bm25_indexes.contains_key(&idx_key) {
            Arc::make_mut(&mut state.bm25_indexes).remove(&idx_key);
        }

        self.commit_catalog_and_ddl(
            state,
            &[],
            &dropped_tables,
            &[],
            &[format!("index:{idx_key}").into_bytes()],
            &[],
        )?;
        state.mark_or_publish_shared(&self.shared);
        Ok(ExecResult::Ok(format!("DROP INDEX {}", di.name)))
    }

    fn exec_create_view(
        &self,
        state: &mut EngineState,
        cv: &CreateViewStmt,
        ddl_sql: &str,
    ) -> Result<ExecResult, ExecError> {
        let view_key = cv.name.to_ascii_lowercase();
        if cv.temporary {
            if cv.live {
                return Err(ExecError::Unsupported(
                    "TEMPORARY LIVE VIEW is not supported".into(),
                ));
            }
            if state.temp_catalog.get_view(&view_key).is_some() && cv.if_not_exists {
                return Ok(ExecResult::Ok(format!("CREATE TEMP VIEW {}", cv.name)));
            }
            state.temp_catalog.register_view(cv)?;
            return Ok(ExecResult::Ok(format!("CREATE TEMP VIEW {}", cv.name)));
        }
        let existed = state.catalog.get_view(&view_key).is_some();
        if existed && cv.if_not_exists {
            return Ok(ExecResult::Ok(format!("CREATE VIEW {}", cv.name)));
        }

        if cv.live {
            let (def, meta) = compile_live_view(&state.catalog, cv)?;
            let initial_kvs = self.scan_table_kv(state, &meta.source_table)?;
            let src_schema = state.catalog.get_table(&meta.source_table).cloned();
            let mut initial_rows = Vec::with_capacity(initial_kvs.len());
            for (_, raw) in initial_kvs {
                let mut row = decode_row(&raw)?;
                if let Some(ref tbl) = src_schema {
                    materialize_virtual_columns(tbl, &mut row, &[])?;
                }
                initial_rows.push(row);
            }
            let cat_seq = state.alloc_catalog_seq();
            let entry = encode_row(&[Value::Int(cat_seq as i64), Value::Text(ddl_sql.to_string())]);
            self.commit_catalog_and_ddl(
                state,
                &[],
                &[],
                &[(format!("view:{view_key}").into_bytes(), entry)],
                &[],
                &[],
            )?;
            state
                .live_views
                .write()
                .unwrap()
                .register_view(def, &initial_rows)?;
            Arc::make_mut(&mut state.catalog).register_view(cv)?;
            Arc::make_mut(&mut state.live_view_meta).insert(view_key, meta);
            state.mark_or_publish_shared(&self.shared);
            Ok(ExecResult::Ok(format!("CREATE LIVE VIEW {}", cv.name)))
        } else {
            Arc::make_mut(&mut state.catalog).register_view(cv)?;
            let cat_seq = state.alloc_catalog_seq();
            let entry = encode_row(&[Value::Int(cat_seq as i64), Value::Text(ddl_sql.to_string())]);
            self.commit_catalog_and_ddl(
                state,
                &[],
                &[],
                &[(format!("view:{view_key}").into_bytes(), entry)],
                &[],
                &[],
            )?;
            state.mark_or_publish_shared(&self.shared);
            Ok(ExecResult::Ok(format!("CREATE VIEW {}", cv.name)))
        }
    }

    fn exec_drop_view(
        &self,
        state: &mut EngineState,
        dv: &DropViewStmt,
    ) -> Result<ExecResult, ExecError> {
        let view_key = dv.name.to_ascii_lowercase();
        if state.temp_catalog.get_view(&view_key).is_some() {
            state
                .temp_catalog
                .drop_view(&dv.name, dv.live, dv.if_exists)?;
            return Ok(ExecResult::Ok(format!("DROP VIEW {}", dv.name)));
        }
        let existed = state.catalog.get_view(&view_key).is_some();
        Arc::make_mut(&mut state.catalog).drop_view(&dv.name, dv.live, dv.if_exists)?;
        if existed {
            if dv.live {
                state.live_views.write().unwrap().drop_view(&view_key);
                Arc::make_mut(&mut state.live_view_meta).remove(&view_key);
            }
            self.commit_catalog_and_ddl(
                state,
                &[],
                &[],
                &[],
                &[format!("view:{view_key}").into_bytes()],
                &[],
            )?;
            state.mark_or_publish_shared(&self.shared);
        }
        Ok(ExecResult::Ok(format!("DROP VIEW {}", dv.name)))
    }

    // ------------------------------------------------------------------
    // EXPLAIN
    // ------------------------------------------------------------------

    fn exec_explain(
        &self,
        state: &EngineState,
        inner: &Statement,
    ) -> Result<ExecResult, ExecError> {
        match inner {
            Statement::Query(q) => {
                let cte_schemas = derive_cte_schemas(state, q)?;
                let owner = OptimizerCtxOwner::from_state(state);
                let ctx = owner.as_ctx(state, &cte_schemas);
                let plan = optimize_query(q, &ctx)?;
                Ok(ExecResult::Explain(explain(&plan)))
            }
            Statement::Insert(ins) => Ok(ExecResult::Explain(format!(
                "DmlInsert table={} on_conflict={}",
                ins.table,
                ins.on_conflict.is_some()
            ))),
            Statement::Update(upd) => Ok(ExecResult::Explain(format!(
                "DmlUpdate table={} has_where={}",
                upd.table,
                upd.where_clause.is_some()
            ))),
            Statement::Delete(del) => Ok(ExecResult::Explain(format!(
                "DmlDelete table={} has_where={}",
                del.table,
                del.where_clause.is_some()
            ))),
            other => Ok(ExecResult::Explain(format!("Statement({other:?})"))),
        }
    }

    // ------------------------------------------------------------------
    // DML: INSERT (with ON CONFLICT / UPSERT & RETURNING)
    // ------------------------------------------------------------------

    fn exec_insert(
        &self,
        state: &mut EngineState,
        ins: &InsertStmt,
        params: &[Value],
    ) -> Result<ExecResult, ExecError> {
        // Delegate `INSERT INTO <attached>.<table>` directly to the attached engine.
        if let Some(ref db) = ins.schema {
            if !db.eq_ignore_ascii_case("main") && !db.eq_ignore_ascii_case("temp") {
                let db_key = db.to_ascii_lowercase();
                let attached = state
                    .attached_dbs
                    .get(&db_key)
                    .cloned()
                    .ok_or_else(|| ExecError::Runtime(format!("unknown database '{db}'")))?;
                let mut delegated = ins.clone();
                delegated.schema = None;
                if let InsertSource::Query(q) = &ins.source {
                    let (_, rows) = self.exec_query_with_ctes(state, q, params, &HashMap::new())?;
                    let lit_rows: Vec<Vec<Expr>> = rows
                        .into_iter()
                        .map(|r| r.into_iter().map(value_to_sql_expr).collect())
                        .collect();
                    delegated.source = InsertSource::Values(lit_rows);
                }
                let mut a_state = attached.state.lock().unwrap();
                return attached.exec_insert(&mut a_state, &delegated, params);
            }
        }
        let is_temp = match ins.schema.as_deref() {
            Some(s) if s.eq_ignore_ascii_case("temp") => true,
            Some(s) if s.eq_ignore_ascii_case("main") => false,
            _ => state.temp_catalog.get_table(&ins.table).is_some(),
        };
        let table = if is_temp {
            state
                .temp_catalog
                .get_table(&ins.table)
                .ok_or_else(|| ExecError::TableNotFound(format!("temp.{}", ins.table)))?
                .clone()
        } else {
            state
                .catalog
                .get_table(&ins.table)
                .ok_or_else(|| ExecError::TableNotFound(ins.table.clone()))?
                .clone()
        };
        let table_key = table.name.to_ascii_lowercase();
        let row_schema = table_row_schema(&table, None);

        // 1. Evaluate source rows (VALUES or INSERT ... SELECT).
        let raw_input_rows: Vec<Vec<Value>> = match &ins.source {
            InsertSource::Values(expr_rows) => {
                let mut out = Vec::with_capacity(expr_rows.len());
                for expr_row in expr_rows {
                    let mut vals = Vec::with_capacity(expr_row.len());
                    for e in expr_row {
                        vals.push(eval_expr_row_collated(
                            e,
                            &RowSchema::default(),
                            &[],
                            params,
                            None,
                            Some(&state.collations),
                        )?);
                    }
                    out.push(vals);
                }
                out
            }
            InsertSource::Query(q) => {
                let (_, rows) = self.exec_query_with_ctes(state, q, params, &HashMap::new())?;
                rows
            }
        };

        // 2. Bind each row to full table column order, evaluating defaults & generated columns.
        let rtree_meta = if is_temp {
            None
        } else {
            state.rtrees.get(&table_key).map(|r| {
                let g = r.read().unwrap();
                RTreeCols {
                    id_col: g.id_col.clone(),
                    dim_cols: g.dim_cols.clone(),
                }
            })
        };
        let table_indexes: Vec<(String, IndexMeta)> = if is_temp {
            Vec::new()
        } else {
            state
                .indexes
                .iter()
                .filter(|(_, m)| m.table == table_key)
                .map(|(k, m)| (k.clone(), m.clone()))
                .collect()
        };
        let auto_inc_idx = table.columns.iter().position(|c| c.auto_increment);
        let mut bound_rows = Vec::with_capacity(raw_input_rows.len());
        for raw_vals in raw_input_rows {
            let bind_res = (|| -> Result<Vec<Value>, ExecError> {
                let mut row = bind_insert_values(&table, &ins.columns, &raw_vals, params)?;
                // Fill AUTO_INCREMENT column before generated columns and strict validation.
                if let Some(ai_idx) = auto_inc_idx {
                    if is_temp {
                        match row[ai_idx] {
                            Value::Null | Value::Int(0) => {
                                let counter =
                                    state.temp_seq_ids.entry(table_key.clone()).or_insert(0);
                                *counter += 1;
                                row[ai_idx] = Value::Int(*counter as i64);
                            }
                            Value::Int(explicit) if explicit > 0 => {
                                let counter =
                                    state.temp_seq_ids.entry(table_key.clone()).or_insert(0);
                                *counter = (*counter).max(explicit as u64);
                            }
                            _ => {}
                        }
                    } else {
                        match row[ai_idx] {
                            Value::Null | Value::Int(0) => {
                                let assigned = state.alloc_shared_seq_id(&table_key);
                                row[ai_idx] = Value::Int(assigned as i64);
                            }
                            Value::Int(explicit) if explicit > 0 => {
                                state.observe_shared_rowid(&table_key, explicit as u64);
                            }
                            _ => {}
                        }
                    }
                }
                evaluate_generated_columns(&table, &mut row, params, true)?;
                validate_all_columns(&table, &row)?;
                validate_check_constraints(&table, &row_schema, &row, params)?;
                if let Some(ref rm) = rtree_meta {
                    // Validate R-Tree min <= max bounds before mutating storage or index.
                    let _ = extract_rtree_entry(rm, &table, &row)?;
                }
                validate_search_index_row(state, &table, &table_indexes, &row)?;
                Ok(row)
            })();
            match bind_res {
                Ok(row) => bound_rows.push(row),
                Err(ExecError::Constraint(_) | ExecError::TypeError(_)) if ins.ignore => continue,
                Err(e) => return Err(e),
            }
        }

        // 2b. Fire BEFORE INSERT triggers before writing rows.
        if has_triggers(
            state,
            &table_key,
            TriggerTiming::Before,
            TriggerEvent::Insert,
        ) {
            for proposed in &bound_rows {
                self.fire_triggers(
                    state,
                    &table,
                    &table_key,
                    TriggerTiming::Before,
                    TriggerEvent::Insert,
                    None,
                    Some(proposed),
                )?;
            }
        }

        let pk_indices = table_pk_indices(&table);
        let unique_sets = collect_unique_constraints(state, &table, &table_key, is_temp);

        // 3. Apply rows inside active transaction or a fresh auto-commit MVCC transaction.
        let in_explicit_tx = state.active_tx.is_some();
        let mut auto_tx = if is_temp || in_explicit_tx {
            None
        } else {
            Some(self.storage.begin(self.storage.config().isolation))
        };

        let mut ivm_inserts: Vec<Vec<Value>> = Vec::new();
        let mut ivm_deletes: Vec<Vec<Value>> = Vec::new();
        let mut after_inserts: Vec<Vec<Value>> = Vec::new();
        let mut after_updates: Vec<(Vec<Value>, Vec<Value>)> = Vec::new();
        let mut rtree_ops: Vec<RTreeOp> = Vec::new();
        let mut search_ops: Vec<SearchIndexOp> = Vec::new();
        let mut affected = 0usize;
        let mut rowid_advanced = auto_inc_idx.is_some();
        let mut returning_rows: Vec<Vec<Value>> = Vec::new();
        let ret_schema = if !ins.returning.is_empty() {
            Some(derive_projection_schema(&row_schema, &ins.returning)?)
        } else {
            None
        };
        let child_fks = if is_temp {
            Vec::new()
        } else {
            collect_child_fks(&table)
        };

        for proposed in bound_rows {
            let mut allocated_synth_rid: Option<u64> = None;
            let pk_key = if is_temp {
                encode_row_pk(&pk_indices, &proposed, &table_key, &mut state.temp_seq_ids)
            } else if pk_indices.is_empty() {
                let rid = state.alloc_shared_seq_id(&table_key);
                allocated_synth_rid = Some(rid);
                encode_u64_key(rid).to_vec()
            } else {
                encode_explicit_pk(&pk_indices, &proposed)
            };
            if pk_indices.is_empty() {
                rowid_advanced = true;
            }

            // Enforce FOREIGN KEY references before inserting/upserting.
            if !child_fks.is_empty() {
                let fk_res =
                    self.validate_child_fks(state, auto_tx.as_mut(), &child_fks, &proposed);
                match fk_res {
                    Ok(()) => {}
                    Err(ExecError::Constraint(_)) if ins.ignore => continue,
                    Err(e) => return Err(e),
                }
            }

            // Detect PK or UNIQUE conflict against current snapshot + own writes.
            let conflict = self.find_conflict(
                state,
                auto_tx.as_mut(),
                is_temp,
                &table,
                &table_key,
                &pk_indices,
                &pk_key,
                &proposed,
                &unique_sets,
                None,
            )?;

            match conflict {
                None => {
                    let mut stored_row = proposed.clone();
                    strip_virtual_columns(&table, &mut stored_row);
                    let encoded = encode_row(&stored_row);
                    dml_put(
                        state,
                        auto_tx.as_mut(),
                        is_temp,
                        &table_key,
                        &pk_key,
                        &encoded,
                    )?;
                    if !is_temp {
                        apply_btree_index_insert(
                            state,
                            auto_tx.as_mut(),
                            &table,
                            &row_schema,
                            &table_indexes,
                            &pk_key,
                            &proposed,
                        )?;
                    }
                    if let Some(ref rm) = rtree_meta {
                        let entry = extract_rtree_entry(rm, &table, &proposed)?;
                        rtree_ops.push((None, Some(entry)));
                    }
                    // Track last_insert_id for AUTO_INCREMENT, single INT PK, or synthetic rowid.
                    if let Some(ai_idx) = auto_inc_idx {
                        if let Value::Int(id) = proposed[ai_idx] {
                            if id > 0 {
                                state.last_insert_id = id as u64;
                            }
                        }
                    } else if pk_indices.len() == 1 {
                        if let Value::Int(id) = proposed[pk_indices[0]] {
                            if id > 0 {
                                state.last_insert_id = id as u64;
                            }
                        }
                    } else if pk_indices.is_empty() {
                        if let Some(rid) =
                            allocated_synth_rid.or_else(|| state.get_shared_rowid(&table_key))
                        {
                            state.last_insert_id = rid;
                        }
                    }
                    search_ops.push(SearchIndexOp::Upsert(pk_key, proposed.clone()));
                    ivm_inserts.push(proposed.clone());
                    after_inserts.push(proposed.clone());
                    affected += 1;
                    if !ins.returning.is_empty() {
                        returning_rows.push(eval_select_items_row(
                            &ins.returning,
                            &row_schema,
                            &proposed,
                            params,
                        )?);
                    }
                }
                Some((existing_key, mut existing_row, conflict_cols)) => {
                    let Some(ref oc) = ins.on_conflict else {
                        if ins.ignore {
                            continue;
                        }
                        return Err(ExecError::Constraint(format!(
                            "duplicate key violates unique constraint ({}) on table '{}'",
                            conflict_cols.join(", "),
                            table.name
                        )));
                    };
                    if !oc.target.is_empty() && !conflict_matches_target(&oc.target, &conflict_cols)
                    {
                        if ins.ignore {
                            continue;
                        }
                        return Err(ExecError::Constraint(format!(
                            "duplicate key violates unique constraint ({}) not matched by ON CONFLICT ({})",
                            conflict_cols.join(", "),
                            oc.target.join(", ")
                        )));
                    }
                    match &oc.action {
                        ConflictAction::DoNothing => {}
                        ConflictAction::DoUpdate {
                            assignments,
                            where_clause,
                        } => {
                            materialize_virtual_columns(&table, &mut existing_row, params)?;
                            // Build combined schema `[table cols..., EXCLUDED.<col>...]`
                            let excluded_schema = table_row_schema(&table, Some("excluded"));
                            let combined_schema = row_schema.concat(&excluded_schema);
                            let mut combined_row = existing_row.clone();
                            combined_row.extend(proposed.iter().cloned());

                            if let Some(ref w) = where_clause {
                                if !eval_predicate_row_collated(
                                    w,
                                    &combined_schema,
                                    &combined_row,
                                    params,
                                    None,
                                    Some(&state.collations),
                                )? {
                                    continue;
                                }
                            }

                            let mut updated = existing_row.clone();
                            for assign in assignments {
                                let col_idx =
                                    table.column_index(&assign.column).ok_or_else(|| {
                                        ExecError::ColumnNotFound(assign.column.clone())
                                    })?;
                                if table.columns[col_idx].generated.is_some() {
                                    return Err(ExecError::Constraint(format!(
                                        "cannot update generated column '{}' on table '{}'",
                                        table.columns[col_idx].name, table.name
                                    )));
                                }
                                let new_val = eval_expr_row_collated(
                                    &assign.value,
                                    &combined_schema,
                                    &combined_row,
                                    params,
                                    None,
                                    Some(&state.collations),
                                )?;
                                updated[col_idx] = coerce_for_column(
                                    &table.columns[col_idx],
                                    table.strict,
                                    new_val,
                                )?;
                            }

                            evaluate_generated_columns(&table, &mut updated, params, true)?;
                            validate_all_columns(&table, &updated)?;
                            validate_check_constraints(&table, &row_schema, &updated, params)?;
                            if !child_fks.is_empty() {
                                self.validate_child_fks(
                                    state,
                                    auto_tx.as_mut(),
                                    &child_fks,
                                    &updated,
                                )?;
                            }
                            validate_search_index_row(state, &table, &table_indexes, &updated)?;

                            let new_pk_key = if pk_indices.is_empty() {
                                existing_key.clone()
                            } else if is_temp {
                                encode_row_pk(
                                    &pk_indices,
                                    &updated,
                                    &table_key,
                                    &mut state.temp_seq_ids,
                                )
                            } else {
                                encode_explicit_pk(&pk_indices, &updated)
                            };

                            if let Some((_, _, other_cols)) = self.find_conflict(
                                state,
                                auto_tx.as_mut(),
                                is_temp,
                                &table,
                                &table_key,
                                &pk_indices,
                                &new_pk_key,
                                &updated,
                                &unique_sets,
                                Some(&existing_key),
                            )? {
                                return Err(ExecError::Constraint(format!(
                                    "ON CONFLICT DO UPDATE violates unique constraint ({}) on '{}'",
                                    other_cols.join(", "),
                                    table.name
                                )));
                            }

                            if let Some(ref rm) = rtree_meta {
                                let (old_id, _) = extract_rtree_entry(rm, &table, &existing_row)?;
                                let new_entry = extract_rtree_entry(rm, &table, &updated)?;
                                rtree_ops.push((Some(old_id), Some(new_entry)));
                            }

                            if new_pk_key != existing_key {
                                dml_delete(
                                    state,
                                    auto_tx.as_mut(),
                                    is_temp,
                                    &table_key,
                                    &existing_key,
                                )?;
                            }
                            let mut stored_updated = updated.clone();
                            strip_virtual_columns(&table, &mut stored_updated);
                            let encoded = encode_row(&stored_updated);
                            dml_put(
                                state,
                                auto_tx.as_mut(),
                                is_temp,
                                &table_key,
                                &new_pk_key,
                                &encoded,
                            )?;
                            if !is_temp {
                                apply_btree_index_update(
                                    state,
                                    auto_tx.as_mut(),
                                    &table,
                                    &row_schema,
                                    &table_indexes,
                                    &existing_key,
                                    &existing_row,
                                    &new_pk_key,
                                    &updated,
                                )?;
                            }
                            if new_pk_key != existing_key {
                                search_ops.push(SearchIndexOp::Delete(existing_key));
                            }
                            search_ops.push(SearchIndexOp::Upsert(new_pk_key, updated.clone()));
                            ivm_deletes.push(existing_row.clone());
                            ivm_inserts.push(updated.clone());
                            after_updates.push((existing_row, updated.clone()));
                            affected += 1;
                            if !ins.returning.is_empty() {
                                returning_rows.push(eval_select_items_row(
                                    &ins.returning,
                                    &row_schema,
                                    &updated,
                                    params,
                                )?);
                            }
                        }
                    }
                }
            }
        }

        // Persist `rowid:<table>` in `_dinky_catalog` only when `AUTO_INCREMENT` cannot be
        // recovered in O(log N) from the primary B+Tree's max key (`StorageEngine::max_key`).
        // Avoiding `_dinky_catalog` puts on standard single-INT-PK and PK-less tables prevents
        // false MVCC write-write conflicts across concurrent `INSERT` sessions on the same table.
        let rowid_recoverable_from_pk = pk_indices.is_empty()
            || (pk_indices.len() == 1
                && table.columns[pk_indices[0]].data_type == DataType::Int
                && auto_inc_idx.is_none_or(|ai| ai == pk_indices[0]));
        if !is_temp && rowid_advanced && !rowid_recoverable_from_pk {
            if let Some(rid) = state.get_shared_rowid(&table_key) {
                self.persist_rowid_in_tx(state, auto_tx.as_mut(), &table_key, rid)?;
            }
        }

        // 4. Commit or stage IVM deltas, and sync R-Tree + Vamana/BM25 indexes.
        if !is_temp {
            self.finalize_dml_write(state, auto_tx, &table, &table_key, ivm_inserts, ivm_deletes)?;
        }
        let mut mutated_in_mem_idx = false;
        if !rtree_ops.is_empty()
            && mutate_shared_index(
                &mut state.rtrees,
                state.active_tx.is_some(),
                &table_key,
                |rm| {
                    for (del_id, ins_entry) in rtree_ops {
                        if let Some(id) = del_id {
                            rm.index.delete(id);
                        }
                        if let Some((id, bbox)) = ins_entry {
                            rm.index.insert(id, bbox);
                        }
                    }
                    Ok(())
                },
            )?
        {
            mutated_in_mem_idx = true;
        }
        if apply_search_index_ops(state, &table_indexes, &row_schema, search_ops)? {
            mutated_in_mem_idx = true;
        }
        if !is_temp && mutated_in_mem_idx {
            state.mark_or_publish_shared(&self.shared);
        }

        // 5. Fire AFTER INSERT / AFTER UPDATE triggers post-write.
        if !after_inserts.is_empty()
            && has_triggers(
                state,
                &table_key,
                TriggerTiming::After,
                TriggerEvent::Insert,
            )
        {
            for inserted in &after_inserts {
                self.fire_triggers(
                    state,
                    &table,
                    &table_key,
                    TriggerTiming::After,
                    TriggerEvent::Insert,
                    None,
                    Some(inserted),
                )?;
            }
        }
        if !after_updates.is_empty()
            && has_triggers(
                state,
                &table_key,
                TriggerTiming::After,
                TriggerEvent::Update,
            )
        {
            for (old_r, new_r) in &after_updates {
                self.fire_triggers(
                    state,
                    &table,
                    &table_key,
                    TriggerTiming::After,
                    TriggerEvent::Update,
                    Some(old_r),
                    Some(new_r),
                )?;
            }
        }

        let returning = ret_schema.map(|s| (s.output_names(), returning_rows));
        Ok(ExecResult::Affected {
            count: affected,
            returning,
        })
    }

    // ------------------------------------------------------------------
    // DML: UPDATE [RETURNING]
    // ------------------------------------------------------------------

    fn exec_update(
        &self,
        state: &mut EngineState,
        upd: &UpdateStmt,
        params: &[Value],
    ) -> Result<ExecResult, ExecError> {
        if let Some(ref db) = upd.schema {
            if !db.eq_ignore_ascii_case("main") && !db.eq_ignore_ascii_case("temp") {
                if !upd.joins.is_empty() {
                    return Err(ExecError::Unsupported(
                        "UPDATE JOIN on an attached database is not supported".into(),
                    ));
                }
                let db_key = db.to_ascii_lowercase();
                let attached = state
                    .attached_dbs
                    .get(&db_key)
                    .cloned()
                    .ok_or_else(|| ExecError::Runtime(format!("unknown database '{db}'")))?;
                let mut delegated = upd.clone();
                delegated.schema = None;
                let mut a_state = attached.state.lock().unwrap();
                return attached.exec_update(&mut a_state, &delegated, params);
            }
        }
        let is_temp = match upd.schema.as_deref() {
            Some(s) if s.eq_ignore_ascii_case("temp") => true,
            Some(s) if s.eq_ignore_ascii_case("main") => false,
            _ => state.temp_catalog.get_table(&upd.table).is_some(),
        };
        let table = if is_temp {
            state
                .temp_catalog
                .get_table(&upd.table)
                .ok_or_else(|| ExecError::TableNotFound(format!("temp.{}", upd.table)))?
                .clone()
        } else {
            state
                .catalog
                .get_table(&upd.table)
                .ok_or_else(|| ExecError::TableNotFound(upd.table.clone()))?
                .clone()
        };
        let table_key = table.name.to_ascii_lowercase();
        let row_schema = table_row_schema(&table, None);
        let pk_indices = table_pk_indices(&table);
        let unique_sets = collect_unique_constraints(state, &table, &table_key, is_temp);

        // Reject updates targeting generated columns immediately.
        for assign in &upd.assignments {
            let col_idx = table
                .column_index(&assign.column)
                .ok_or_else(|| ExecError::ColumnNotFound(assign.column.clone()))?;
            if table.columns[col_idx].generated.is_some() {
                return Err(ExecError::Constraint(format!(
                    "cannot update generated column '{}' on table '{}'",
                    table.columns[col_idx].name, table.name
                )));
            }
        }

        let rtree_meta = if is_temp {
            None
        } else {
            state.rtrees.get(&table_key).map(|r| {
                let g = r.read().unwrap();
                RTreeCols {
                    id_col: g.id_col.clone(),
                    dim_cols: g.dim_cols.clone(),
                }
            })
        };
        let table_indexes: Vec<(String, IndexMeta)> = if is_temp {
            Vec::new()
        } else {
            state
                .indexes
                .iter()
                .filter(|(_, m)| m.table == table_key)
                .map(|(k, m)| (k.clone(), m.clone()))
                .collect()
        };

        let has_before = !is_temp
            && has_triggers(
                state,
                &table_key,
                TriggerTiming::Before,
                TriggerEvent::Update,
            );
        let in_explicit_tx = state.active_tx.is_some();
        let mut auto_tx = if is_temp || in_explicit_tx || has_before {
            None
        } else {
            Some(self.storage.begin(self.storage.config().isolation))
        };

        // 1. Collect matching `(key, old_row)` pairs (streaming 1024-row chunks on single-table
        //    persistent updates so non-matching rows are freed immediately).
        let mut updates_plan: Vec<(Vec<u8>, Vec<Value>, Vec<Value>)> = Vec::new();
        if upd.joins.is_empty() {
            let target_schema = if upd.alias.is_some() {
                table_row_schema(&table, upd.alias.as_deref())
            } else {
                row_schema.clone()
            };
            let mut ro_scan = if !is_temp && auto_tx.is_none() && !in_explicit_tx {
                Some(self.storage.begin(IsolationMode::Si))
            } else {
                None
            };
            let scan_res = (|| -> Result<(), ExecError> {
                if is_temp {
                    let candidates = dml_scan_all(state, None, true, &table_key)?;
                    for (k, raw) in candidates {
                        let mut old_row = decode_row(&raw)?;
                        materialize_virtual_columns(&table, &mut old_row, params)?;
                        let keep = match &upd.where_clause {
                            Some(pred) if expr_has_subquery(pred) => {
                                is_truthy(&self.eval_expr_row_with_sq(
                                    state,
                                    pred,
                                    &target_schema,
                                    &old_row,
                                    params,
                                    &HashMap::new(),
                                )?)
                            }
                            Some(pred) => eval_predicate_row_collated(
                                pred,
                                &target_schema,
                                &old_row,
                                params,
                                None,
                                Some(&state.collations),
                            )?,
                            None => true,
                        };
                        if !keep {
                            continue;
                        }
                        let mut new_row = old_row.clone();
                        for assign in &upd.assignments {
                            let col_idx = table
                                .column_index(&assign.column)
                                .ok_or_else(|| ExecError::ColumnNotFound(assign.column.clone()))?;
                            let val = eval_expr_row_collated(
                                &assign.value,
                                &target_schema,
                                &old_row,
                                params,
                                None,
                                Some(&state.collations),
                            )?;
                            new_row[col_idx] =
                                coerce_for_column(&table.columns[col_idx], table.strict, val)?;
                        }
                        evaluate_generated_columns(&table, &mut new_row, params, true)?;
                        validate_all_columns(&table, &new_row)?;
                        validate_check_constraints(&table, &row_schema, &new_row, params)?;
                        if let Some(ref rm) = rtree_meta {
                            let _ = extract_rtree_entry(rm, &table, &new_row)?;
                        }
                        validate_search_index_row(state, &table, &table_indexes, &new_row)?;
                        updates_plan.push((k, old_row, new_row));
                    }
                    return Ok(());
                }

                let mut after_key: Option<Vec<u8>> = None;
                loop {
                    let (chunk, next_after) = tx_scan_all_chunk(
                        state,
                        if auto_tx.is_some() {
                            auto_tx.as_mut()
                        } else {
                            ro_scan.as_mut()
                        },
                        &table_key,
                        after_key.as_deref(),
                        1024,
                    )?;
                    for (k, raw) in chunk {
                        let mut old_row = decode_row(&raw)?;
                        materialize_virtual_columns(&table, &mut old_row, params)?;
                        let keep = match &upd.where_clause {
                            Some(pred) if expr_has_subquery(pred) => {
                                is_truthy(&self.eval_expr_row_with_sq(
                                    state,
                                    pred,
                                    &target_schema,
                                    &old_row,
                                    params,
                                    &HashMap::new(),
                                )?)
                            }
                            Some(pred) => eval_predicate_row_collated(
                                pred,
                                &target_schema,
                                &old_row,
                                params,
                                None,
                                Some(&state.collations),
                            )?,
                            None => true,
                        };
                        if !keep {
                            continue;
                        }
                        let mut new_row = old_row.clone();
                        for assign in &upd.assignments {
                            let col_idx = table
                                .column_index(&assign.column)
                                .ok_or_else(|| ExecError::ColumnNotFound(assign.column.clone()))?;
                            let val = eval_expr_row_collated(
                                &assign.value,
                                &target_schema,
                                &old_row,
                                params,
                                None,
                                Some(&state.collations),
                            )?;
                            new_row[col_idx] =
                                coerce_for_column(&table.columns[col_idx], table.strict, val)?;
                        }
                        evaluate_generated_columns(&table, &mut new_row, params, true)?;
                        validate_all_columns(&table, &new_row)?;
                        validate_check_constraints(&table, &row_schema, &new_row, params)?;
                        if let Some(ref rm) = rtree_meta {
                            let _ = extract_rtree_entry(rm, &table, &new_row)?;
                        }
                        validate_search_index_row(state, &table, &table_indexes, &new_row)?;
                        updates_plan.push((k, old_row, new_row));
                    }
                    if next_after.is_none() {
                        break;
                    }
                    after_key = next_after;
                }
                Ok(())
            })();
            if let Some(ro) = ro_scan {
                ro.rollback();
            }
            scan_res?;
        } else {
            let candidates = if is_temp || auto_tx.is_some() || in_explicit_tx {
                dml_scan_all(state, auto_tx.as_mut(), is_temp, &table_key)?
            } else {
                let mut ro = self.storage.begin(IsolationMode::Si);
                let res = tx_scan_all(state, Some(&mut ro), &table_key)?;
                ro.rollback();
                res
            };
            // `UPDATE t1 [alias] [INNER|LEFT|RIGHT|FULL|CROSS] JOIN t2 ON ... SET ... [WHERE ...]`
            let base_qualifier = upd.alias.as_deref().unwrap_or(&table.name);
            let mut combined_schema = table_row_schema(&table, Some(base_qualifier));
            let mut joined_rows: Vec<(Vec<u8>, Vec<Value>, Vec<Value>)> =
                Vec::with_capacity(candidates.len());
            for (k, raw) in candidates {
                let mut r = decode_row(&raw)?;
                materialize_virtual_columns(&table, &mut r, params)?;
                joined_rows.push((k, r.clone(), r));
            }

            for join in &upd.joins {
                let (right_tbl_name, right_alias) = match &join.relation {
                    TableFactor::Table {
                        schema: _,
                        name,
                        alias,
                    } => (name.clone(), alias.clone()),
                    TableFactor::Derived { .. } => {
                        return Err(ExecError::Unsupported(
                            "derived table inside UPDATE JOIN is not supported".into(),
                        ));
                    }
                };
                let right_table = state
                    .catalog
                    .get_table(&right_tbl_name)
                    .ok_or_else(|| ExecError::TableNotFound(right_tbl_name.clone()))?
                    .clone();
                let right_key = right_table.name.to_ascii_lowercase();
                let right_qual = right_alias.as_deref().unwrap_or(&right_table.name);
                let right_schema = table_row_schema(&right_table, Some(right_qual));
                let right_raw_rows = if auto_tx.is_some() || in_explicit_tx {
                    tx_scan_all(state, auto_tx.as_mut(), &right_key)?
                } else {
                    let mut ro = self.storage.begin(IsolationMode::Si);
                    let res = tx_scan_all(state, Some(&mut ro), &right_key)?;
                    ro.rollback();
                    res
                };
                let mut right_rows = Vec::with_capacity(right_raw_rows.len());
                for (_, raw) in right_raw_rows {
                    let mut rr = decode_row(&raw)?;
                    materialize_virtual_columns(&right_table, &mut rr, params)?;
                    right_rows.push(rr);
                }
                let next_schema = combined_schema.concat(&right_schema);
                let right_width = right_table.columns.len();
                let mut next_joined = Vec::new();
                for (pk, old_base, comb_left) in joined_rows {
                    let mut matched = false;
                    for rr in &right_rows {
                        let mut cand = comb_left.clone();
                        cand.extend(rr.iter().cloned());
                        let ok = match &join.on {
                            Some(on_expr) => eval_predicate_row_collated(
                                on_expr,
                                &next_schema,
                                &cand,
                                params,
                                None,
                                Some(&state.collations),
                            )?,
                            None => true,
                        };
                        if ok {
                            matched = true;
                            next_joined.push((pk.clone(), old_base.clone(), cand));
                        }
                    }
                    if !matched && matches!(join.join_type, JoinType::Left | JoinType::Full) {
                        let mut cand = comb_left;
                        cand.extend(std::iter::repeat_n(Value::Null, right_width));
                        next_joined.push((pk, old_base, cand));
                    }
                }
                combined_schema = next_schema;
                joined_rows = next_joined;
            }

            let target_len = table.columns.len();
            let mut planned_pos: HashMap<Vec<u8>, usize> = HashMap::new();
            for (k, old_row, mut comb_row) in joined_rows {
                let keep = match &upd.where_clause {
                    Some(pred) if expr_has_subquery(pred) => {
                        is_truthy(&self.eval_expr_row_with_sq(
                            state,
                            pred,
                            &combined_schema,
                            &comb_row,
                            params,
                            &HashMap::new(),
                        )?)
                    }
                    Some(pred) => eval_predicate_row_collated(
                        pred,
                        &combined_schema,
                        &comb_row,
                        params,
                        None,
                        Some(&state.collations),
                    )?,
                    None => true,
                };
                if !keep {
                    continue;
                }
                let mut new_row = if let Some(&pos) = planned_pos.get(&k) {
                    updates_plan[pos].2.clone()
                } else {
                    old_row.clone()
                };
                for (i, v) in new_row.iter().enumerate().take(target_len) {
                    comb_row[i] = v.clone();
                }
                for assign in &upd.assignments {
                    let col_idx = table
                        .column_index(&assign.column)
                        .ok_or_else(|| ExecError::ColumnNotFound(assign.column.clone()))?;
                    let val = eval_expr_row_collated(
                        &assign.value,
                        &combined_schema,
                        &comb_row,
                        params,
                        None,
                        Some(&state.collations),
                    )?;
                    new_row[col_idx] =
                        coerce_for_column(&table.columns[col_idx], table.strict, val)?;
                }
                evaluate_generated_columns(&table, &mut new_row, params, true)?;
                validate_all_columns(&table, &new_row)?;
                validate_check_constraints(&table, &row_schema, &new_row, params)?;
                if let Some(ref rm) = rtree_meta {
                    let _ = extract_rtree_entry(rm, &table, &new_row)?;
                }
                validate_search_index_row(state, &table, &table_indexes, &new_row)?;
                if let Some(&pos) = planned_pos.get(&k) {
                    updates_plan[pos].2 = new_row;
                } else {
                    planned_pos.insert(k.clone(), updates_plan.len());
                    updates_plan.push((k, old_row, new_row));
                }
            }
        }

        // 1b. Fire BEFORE UPDATE triggers before mutating storage.
        if has_before {
            for (_, old_row, new_row) in &updates_plan {
                self.fire_triggers(
                    state,
                    &table,
                    &table_key,
                    TriggerTiming::Before,
                    TriggerEvent::Update,
                    Some(old_row),
                    Some(new_row),
                )?;
            }
        }

        if !is_temp && auto_tx.is_none() && !in_explicit_tx {
            auto_tx = Some(self.storage.begin(self.storage.config().isolation));
        }

        let mut ivm_inserts = Vec::with_capacity(updates_plan.len());
        let mut ivm_deletes = Vec::with_capacity(updates_plan.len());
        let mut rtree_ops: Vec<(i64, (i64, BBox))> = Vec::new();
        let mut search_ops: Vec<SearchIndexOp> = Vec::new();
        let mut returning_rows = Vec::new();
        let ret_schema = if !upd.returning.is_empty() {
            Some(derive_projection_schema(&row_schema, &upd.returning)?)
        } else {
            None
        };

        let child_fks = if is_temp {
            Vec::new()
        } else {
            collect_child_fks(&table)
        };
        let parent_refs = if is_temp {
            Vec::new()
        } else {
            collect_referencing_fks(&state.catalog, &table_key)
        };

        // 2. Apply updates.
        for (old_key, old_row, new_row) in updates_plan {
            if !child_fks.is_empty() {
                self.validate_child_fks(state, auto_tx.as_mut(), &child_fks, &new_row)?;
            }
            if !parent_refs.is_empty() {
                self.enforce_parent_update_fks(
                    state,
                    auto_tx.as_mut(),
                    &table,
                    &parent_refs,
                    &old_row,
                    &new_row,
                    0,
                )?;
            }
            let new_key = if pk_indices.is_empty() {
                old_key.clone()
            } else if is_temp {
                encode_row_pk(&pk_indices, &new_row, &table_key, &mut state.temp_seq_ids)
            } else {
                encode_explicit_pk(&pk_indices, &new_row)
            };

            if let Some((_, _, cols)) = self.find_conflict(
                state,
                auto_tx.as_mut(),
                is_temp,
                &table,
                &table_key,
                &pk_indices,
                &new_key,
                &new_row,
                &unique_sets,
                Some(&old_key),
            )? {
                return Err(ExecError::Constraint(format!(
                    "UPDATE violates unique constraint ({}) on table '{}'",
                    cols.join(", "),
                    table.name
                )));
            }

            if let Some(ref rm) = rtree_meta {
                let (old_id, _) = extract_rtree_entry(rm, &table, &old_row)?;
                let new_entry = extract_rtree_entry(rm, &table, &new_row)?;
                rtree_ops.push((old_id, new_entry));
            }

            if new_key != old_key {
                dml_delete(state, auto_tx.as_mut(), is_temp, &table_key, &old_key)?;
            }
            let mut stored_row = new_row.clone();
            strip_virtual_columns(&table, &mut stored_row);
            let encoded = encode_row(&stored_row);
            dml_put(
                state,
                auto_tx.as_mut(),
                is_temp,
                &table_key,
                &new_key,
                &encoded,
            )?;
            if !is_temp {
                apply_btree_index_update(
                    state,
                    auto_tx.as_mut(),
                    &table,
                    &row_schema,
                    &table_indexes,
                    &old_key,
                    &old_row,
                    &new_key,
                    &new_row,
                )?;
            }
            if new_key != old_key {
                search_ops.push(SearchIndexOp::Delete(old_key));
            }
            search_ops.push(SearchIndexOp::Upsert(new_key, new_row.clone()));
            ivm_deletes.push(old_row);
            ivm_inserts.push(new_row.clone());
            if !upd.returning.is_empty() {
                returning_rows.push(eval_select_items_row(
                    &upd.returning,
                    &row_schema,
                    &new_row,
                    params,
                )?);
            }
        }

        let affected = ivm_inserts.len();
        let after_pairs: Vec<(Vec<Value>, Vec<Value>)> = ivm_deletes
            .iter()
            .cloned()
            .zip(ivm_inserts.iter().cloned())
            .collect();
        if !is_temp {
            self.finalize_dml_write(state, auto_tx, &table, &table_key, ivm_inserts, ivm_deletes)?;
        }
        let mut mutated_in_mem_idx = false;
        if !rtree_ops.is_empty()
            && mutate_shared_index(
                &mut state.rtrees,
                state.active_tx.is_some(),
                &table_key,
                |rm| {
                    for (old_id, (new_id, new_bbox)) in rtree_ops {
                        rm.index.delete(old_id);
                        rm.index.insert(new_id, new_bbox);
                    }
                    Ok(())
                },
            )?
        {
            mutated_in_mem_idx = true;
        }
        if apply_search_index_ops(state, &table_indexes, &row_schema, search_ops)? {
            mutated_in_mem_idx = true;
        }
        if !is_temp && mutated_in_mem_idx {
            state.mark_or_publish_shared(&self.shared);
        }

        // 3. Fire AFTER UPDATE triggers post-write.
        if !after_pairs.is_empty()
            && has_triggers(
                state,
                &table_key,
                TriggerTiming::After,
                TriggerEvent::Update,
            )
        {
            for (old_r, new_r) in &after_pairs {
                self.fire_triggers(
                    state,
                    &table,
                    &table_key,
                    TriggerTiming::After,
                    TriggerEvent::Update,
                    Some(old_r),
                    Some(new_r),
                )?;
            }
        }

        let returning = ret_schema.map(|s| (s.output_names(), returning_rows));
        Ok(ExecResult::Affected {
            count: affected,
            returning,
        })
    }

    // ------------------------------------------------------------------
    // DML: DELETE [RETURNING]
    // ------------------------------------------------------------------

    fn exec_delete(
        &self,
        state: &mut EngineState,
        del: &DeleteStmt,
        params: &[Value],
    ) -> Result<ExecResult, ExecError> {
        if let Some(ref db) = del.schema {
            if !db.eq_ignore_ascii_case("main") && !db.eq_ignore_ascii_case("temp") {
                let db_key = db.to_ascii_lowercase();
                let attached = state
                    .attached_dbs
                    .get(&db_key)
                    .cloned()
                    .ok_or_else(|| ExecError::Runtime(format!("unknown database '{db}'")))?;
                let mut delegated = del.clone();
                delegated.schema = None;
                let mut a_state = attached.state.lock().unwrap();
                return attached.exec_delete(&mut a_state, &delegated, params);
            }
        }
        let is_temp = match del.schema.as_deref() {
            Some(s) if s.eq_ignore_ascii_case("temp") => true,
            Some(s) if s.eq_ignore_ascii_case("main") => false,
            _ => state.temp_catalog.get_table(&del.table).is_some(),
        };
        let table = if is_temp {
            state
                .temp_catalog
                .get_table(&del.table)
                .ok_or_else(|| ExecError::TableNotFound(format!("temp.{}", del.table)))?
                .clone()
        } else {
            state
                .catalog
                .get_table(&del.table)
                .ok_or_else(|| ExecError::TableNotFound(del.table.clone()))?
                .clone()
        };
        let table_key = table.name.to_ascii_lowercase();
        let row_schema = table_row_schema(&table, None);

        let rtree_meta = if is_temp {
            None
        } else {
            state.rtrees.get(&table_key).map(|r| {
                let g = r.read().unwrap();
                RTreeCols {
                    id_col: g.id_col.clone(),
                    dim_cols: g.dim_cols.clone(),
                }
            })
        };
        let table_indexes: Vec<(String, IndexMeta)> = if is_temp {
            Vec::new()
        } else {
            state
                .indexes
                .iter()
                .filter(|(_, m)| m.table == table_key)
                .map(|(k, m)| (k.clone(), m.clone()))
                .collect()
        };
        let has_before = !is_temp
            && has_triggers(
                state,
                &table_key,
                TriggerTiming::Before,
                TriggerEvent::Delete,
            );
        let in_explicit_tx = state.active_tx.is_some();
        let mut auto_tx = if is_temp || in_explicit_tx || has_before {
            None
        } else {
            Some(self.storage.begin(self.storage.config().isolation))
        };

        let mut to_delete: Vec<(Vec<u8>, Vec<Value>)> = Vec::new();
        if is_temp {
            let candidates = dml_scan_all(state, None, true, &table_key)?;
            for (k, raw) in candidates {
                let mut row = decode_row(&raw)?;
                materialize_virtual_columns(&table, &mut row, params)?;
                let keep = match &del.where_clause {
                    Some(pred) if expr_has_subquery(pred) => {
                        is_truthy(&self.eval_expr_row_with_sq(
                            state,
                            pred,
                            &row_schema,
                            &row,
                            params,
                            &HashMap::new(),
                        )?)
                    }
                    Some(pred) => eval_predicate_row_collated(
                        pred,
                        &row_schema,
                        &row,
                        params,
                        None,
                        Some(&state.collations),
                    )?,
                    None => true,
                };
                if keep {
                    to_delete.push((k, row));
                }
            }
        } else {
            let mut ro_scan = if auto_tx.is_none() && !in_explicit_tx {
                Some(self.storage.begin(IsolationMode::Si))
            } else {
                None
            };
            let scan_res = (|| -> Result<(), ExecError> {
                let mut after_key: Option<Vec<u8>> = None;
                loop {
                    let (chunk, next_after) = tx_scan_all_chunk(
                        state,
                        if auto_tx.is_some() {
                            auto_tx.as_mut()
                        } else {
                            ro_scan.as_mut()
                        },
                        &table_key,
                        after_key.as_deref(),
                        1024,
                    )?;
                    for (k, raw) in chunk {
                        let mut row = decode_row(&raw)?;
                        materialize_virtual_columns(&table, &mut row, params)?;
                        let keep = match &del.where_clause {
                            Some(pred) if expr_has_subquery(pred) => {
                                is_truthy(&self.eval_expr_row_with_sq(
                                    state,
                                    pred,
                                    &row_schema,
                                    &row,
                                    params,
                                    &HashMap::new(),
                                )?)
                            }
                            Some(pred) => eval_predicate_row_collated(
                                pred,
                                &row_schema,
                                &row,
                                params,
                                None,
                                Some(&state.collations),
                            )?,
                            None => true,
                        };
                        if keep {
                            to_delete.push((k, row));
                        }
                    }
                    if next_after.is_none() {
                        break;
                    }
                    after_key = next_after;
                }
                Ok(())
            })();
            if let Some(ro) = ro_scan {
                ro.rollback();
            }
            scan_res?;
        }

        // Apply optional `ORDER BY ... LIMIT n`.
        if !del.order_by.is_empty() {
            let order_colls =
                resolve_order_collations(&del.order_by, &row_schema, &state.collations)?;
            let mut keys: Vec<Vec<Value>> = Vec::with_capacity(to_delete.len());
            for (_, row) in &to_delete {
                let mut row_keys = Vec::with_capacity(del.order_by.len());
                for ob in &del.order_by {
                    row_keys.push(eval_expr_row_collated(
                        &ob.expr,
                        &row_schema,
                        row,
                        params,
                        None,
                        Some(&state.collations),
                    )?);
                }
                keys.push(row_keys);
            }
            let mut order: Vec<usize> = (0..to_delete.len()).collect();
            order.sort_by(|&a, &b| {
                compare_sort_key_slices_collated(
                    &keys[a],
                    &keys[b],
                    &del.order_by,
                    &order_colls,
                    &state.collations,
                )
            });
            let mut sorted = Vec::with_capacity(to_delete.len());
            for idx in order {
                sorted.push(to_delete[idx].clone());
            }
            to_delete = sorted;
        }
        if let Some(ref lim_expr) = del.limit {
            let lim_val = eval_expr_row(lim_expr, &RowSchema::default(), &[], params, None)?;
            let lim = match lim_val {
                Value::Int(n) if n >= 0 => n as usize,
                _ => {
                    return Err(ExecError::TypeError(
                        "DELETE LIMIT must be a non-negative integer".into(),
                    ));
                }
            };
            to_delete.truncate(lim);
        }

        // Fire BEFORE DELETE triggers before removing rows.
        if has_before {
            for (_, row) in &to_delete {
                self.fire_triggers(
                    state,
                    &table,
                    &table_key,
                    TriggerTiming::Before,
                    TriggerEvent::Delete,
                    Some(row),
                    None,
                )?;
            }
        }

        if !is_temp && auto_tx.is_none() && !in_explicit_tx {
            auto_tx = Some(self.storage.begin(self.storage.config().isolation));
        }

        let mut ivm_deletes = Vec::with_capacity(to_delete.len());
        let mut rtree_del_ids: Vec<i64> = Vec::new();
        let mut search_ops: Vec<SearchIndexOp> = Vec::new();
        let mut returning_rows = Vec::new();
        let ret_schema = if !del.returning.is_empty() {
            Some(derive_projection_schema(&row_schema, &del.returning)?)
        } else {
            None
        };

        let parent_refs = if is_temp {
            Vec::new()
        } else {
            collect_referencing_fks(&state.catalog, &table_key)
        };
        let pk_indices = table_pk_indices(&table);
        let has_auto_inc = table.columns.iter().any(|c| c.auto_increment);
        let track_deleted_rowid = !is_temp && (pk_indices.is_empty() || has_auto_inc);
        let pre_max_id = if track_deleted_rowid {
            self.storage
                .max_key(&table_key)
                .ok()
                .flatten()
                .and_then(|mk| {
                    if pk_indices.is_empty() {
                        decode_u64_key(&mk)
                    } else if pk_indices.len() == 1
                        && table.columns[pk_indices[0]].data_type == DataType::Int
                    {
                        decode_i64_key(&mk).filter(|&i| i > 0).map(|i| i as u64)
                    } else {
                        None
                    }
                })
        } else {
            None
        };
        let mut max_deleted_id: Option<u64> = None;

        for (k, row) in to_delete {
            if track_deleted_rowid {
                let deleted_id = if pk_indices.is_empty() {
                    decode_u64_key(&k)
                } else if pk_indices.len() == 1
                    && table.columns[pk_indices[0]].data_type == DataType::Int
                {
                    decode_i64_key(&k).filter(|&i| i > 0).map(|i| i as u64)
                } else {
                    None
                };
                if let Some(id) = deleted_id {
                    max_deleted_id = Some(max_deleted_id.map_or(id, |cur| cur.max(id)));
                }
            }
            if !parent_refs.is_empty() {
                self.enforce_parent_delete_fks(
                    state,
                    auto_tx.as_mut(),
                    &table,
                    &parent_refs,
                    &row,
                    0,
                )?;
            }
            dml_delete(state, auto_tx.as_mut(), is_temp, &table_key, &k)?;
            if !is_temp {
                apply_btree_index_delete(
                    state,
                    auto_tx.as_mut(),
                    &table,
                    &row_schema,
                    &table_indexes,
                    &k,
                    &row,
                )?;
            }
            if let Some(ref rm) = rtree_meta {
                let (id, _) = extract_rtree_entry(rm, &table, &row)?;
                rtree_del_ids.push(id);
            }
            search_ops.push(SearchIndexOp::Delete(k));
            if !del.returning.is_empty() {
                returning_rows.push(eval_select_items_row(
                    &del.returning,
                    &row_schema,
                    &row,
                    params,
                )?);
            }
            ivm_deletes.push(row);
        }

        let affected = ivm_deletes.len();
        let after_deletes = ivm_deletes.clone();
        if !is_temp {
            // Persist high-water rowid floor before removing the table's maximum live PK so
            // deleting the highest row and reopening never reuses an allocated AUTO_INCREMENT ID.
            if let Some(del_max) = max_deleted_id {
                if del_max >= pre_max_id.unwrap_or(0) {
                    let rowid_key = format!("rowid:{table_key}").into_bytes();
                    let persisted_floor = if let Some(ref atx) = state.active_tx {
                        if let Some(ov) = atx
                            .overlay
                            .get(&(CATALOG_TABLE.to_string(), rowid_key.clone()))
                        {
                            ov.as_deref().and_then(decode_u64_key).unwrap_or(0)
                        } else if state.catalog_table_ready {
                            let mut ro = self.storage.begin(IsolationMode::Si);
                            let v = ro
                                .get(CATALOG_TABLE, &rowid_key)
                                .ok()
                                .flatten()
                                .and_then(|b| decode_u64_key(&b))
                                .unwrap_or(0);
                            ro.rollback();
                            v
                        } else {
                            0
                        }
                    } else if let Some(tx) = auto_tx.as_mut() {
                        if state.catalog_table_ready {
                            tx.get(CATALOG_TABLE, &rowid_key)
                                .ok()
                                .flatten()
                                .and_then(|b| decode_u64_key(&b))
                                .unwrap_or(0)
                        } else {
                            0
                        }
                    } else {
                        0
                    };
                    if del_max > persisted_floor {
                        self.persist_rowid_in_tx(state, auto_tx.as_mut(), &table_key, del_max)?;
                    }
                }
            }
            self.finalize_dml_write(state, auto_tx, &table, &table_key, Vec::new(), ivm_deletes)?;
        }
        let mut mutated_in_mem_idx = false;
        if !rtree_del_ids.is_empty()
            && mutate_shared_index(
                &mut state.rtrees,
                state.active_tx.is_some(),
                &table_key,
                |rm| {
                    for id in rtree_del_ids {
                        rm.index.delete(id);
                    }
                    Ok(())
                },
            )?
        {
            mutated_in_mem_idx = true;
        }
        if apply_search_index_ops(state, &table_indexes, &row_schema, search_ops)? {
            mutated_in_mem_idx = true;
        }
        if !is_temp && mutated_in_mem_idx {
            state.mark_or_publish_shared(&self.shared);
        }

        // Fire AFTER DELETE triggers post-write.
        if !after_deletes.is_empty()
            && has_triggers(
                state,
                &table_key,
                TriggerTiming::After,
                TriggerEvent::Delete,
            )
        {
            for deleted in &after_deletes {
                self.fire_triggers(
                    state,
                    &table,
                    &table_key,
                    TriggerTiming::After,
                    TriggerEvent::Delete,
                    Some(deleted),
                    None,
                )?;
            }
        }

        let returning = ret_schema.map(|s| (s.output_names(), returning_rows));
        Ok(ExecResult::Affected {
            count: affected,
            returning,
        })
    }

    fn persist_rowid_in_tx(
        &self,
        state: &mut EngineState,
        auto_tx: Option<&mut Transaction>,
        table_key: &str,
        rowid: u64,
    ) -> Result<(), ExecError> {
        let catalog_exists = state.catalog_table_ready
            || self
                .storage
                .table_names()
                .iter()
                .any(|t| t == CATALOG_TABLE);
        if catalog_exists {
            state.catalog_table_ready = true;
        }
        let key = format!("rowid:{table_key}").into_bytes();
        let val = encode_u64_key(rowid);
        if let Some(tx) = auto_tx {
            if !catalog_exists {
                tx.create_table(CATALOG_TABLE);
            }
            tx.put(CATALOG_TABLE, &key, &val)?;
            return Ok(());
        }
        if let Some(atx) = state.active_tx.as_mut() {
            if !catalog_exists && !atx.created_tables.iter().any(|t| t == CATALOG_TABLE) {
                atx.created_tables.push(CATALOG_TABLE.to_string());
            }
            atx.overlay
                .insert((CATALOG_TABLE.to_string(), key), Some(val.to_vec()));
        }
        Ok(())
    }

    fn finalize_dml_write(
        &self,
        state: &mut EngineState,
        auto_tx: Option<Transaction>,
        table: &TableSchema,
        table_key: &str,
        inserts: Vec<Vec<Value>>,
        deletes: Vec<Vec<Value>>,
    ) -> Result<(), ExecError> {
        if let Some(tx) = auto_tx {
            tx.commit()?;
            if !state.catalog_table_ready
                && self
                    .storage
                    .table_names()
                    .iter()
                    .any(|t| t == CATALOG_TABLE)
            {
                state.catalog_table_ready = true;
            }
            if !inserts.is_empty() || !deletes.is_empty() {
                // Invalidate stale cold PAX segment on hot mutation to preserve MVCC consistency.
                if state.pax_segments.contains_key(table_key) {
                    Arc::make_mut(&mut state.pax_segments).remove(table_key);
                    self.shared.invalidate_pax_table(table_key);
                }
                if self.shared.sessions.load(AtomicOrdering::Acquire) <= 1 {
                    let st = Arc::make_mut(&mut state.table_stats)
                        .entry(table_key.to_string())
                        .or_default();
                    st.has_pax = false;
                    for row in &inserts {
                        st.record_insert(table, row);
                    }
                    for _ in &deletes {
                        st.record_delete();
                    }
                }
                if !state.live_view_meta.is_empty() {
                    state
                        .live_views
                        .write()
                        .unwrap()
                        .apply_delta(table_key, &inserts, &deletes)?;
                }
            }
        } else if let Some(atx) = state.active_tx.as_mut() {
            let entry = atx.pending_ivm.entry(table_key.to_string()).or_default();
            entry.0.extend(inserts);
            entry.1.extend(deletes);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn find_conflict(
        &self,
        state: &mut EngineState,
        mut auto_tx: Option<&mut Transaction>,
        is_temp: bool,
        table: &TableSchema,
        table_key: &str,
        pk_indices: &[usize],
        pk_key: &[u8],
        proposed: &[Value],
        unique_sets: &[UniqueCheck],
        ignore_key: Option<&[u8]>,
    ) -> Result<Option<ConflictHit>, ExecError> {
        // 1. O(log N) Primary Key lookup first.
        if !pk_indices.is_empty() && ignore_key != Some(pk_key) {
            if let Some(raw) = dml_get(state, auto_tx.as_deref_mut(), is_temp, table_key, pk_key)? {
                let existing = decode_row(&raw)?;
                let cols: Vec<String> = pk_indices
                    .iter()
                    .map(|&i| table.columns[i].name.clone())
                    .collect();
                return Ok(Some((pk_key.to_vec(), existing, cols)));
            }
        }

        // 2. O(log N) Secondary UNIQUE B+Tree index probes directly against `"_dinky_idx_<name>"`.
        let row_schema = table_row_schema(table, None);
        let mut unindexed_secondary: Vec<&UniqueCheck> = Vec::new();
        for uq in unique_sets.iter().filter(|u| !u.is_pk) {
            if let Some((ref idx_table, ref orders, ref colls)) = uq.backing_index {
                if let Some(ref pred) = uq.where_clause {
                    if !eval_predicate_row_collated(
                        pred,
                        &row_schema,
                        proposed,
                        &[],
                        None,
                        Some(&state.collations),
                    )? {
                        continue;
                    }
                }
                let prop_vals: Vec<Value> = uq
                    .col_indices
                    .iter()
                    .enumerate()
                    .map(|(pos, &i)| {
                        let coll = colls
                            .get(pos)
                            .and_then(|c| c.as_deref())
                            .or_else(|| table.columns[i].collation.as_deref());
                        normalize_index_val(&proposed[i], coll)
                    })
                    .collect();
                if prop_vals.iter().any(|v| matches!(v, Value::Null)) {
                    continue;
                }
                let prefix = encode_index_prefix(&prop_vals, orders);
                if let Some(existing_pk) =
                    tx_get(state, auto_tx.as_deref_mut(), idx_table, &prefix)?
                {
                    if ignore_key != Some(existing_pk.as_slice()) {
                        if let Some(raw) =
                            tx_get(state, auto_tx.as_deref_mut(), table_key, &existing_pk)?
                        {
                            let existing = decode_row(&raw)?;
                            return Ok(Some((existing_pk, existing, uq.col_names.clone())));
                        }
                    }
                }
            } else {
                unindexed_secondary.push(uq);
            }
        }

        // 3. Fallback scan only for table/column UNIQUE constraints lacking a backing B+Tree index.
        if unindexed_secondary.is_empty() {
            return Ok(None);
        }
        let all_kvs = dml_scan_all(state, auto_tx, is_temp, table_key)?;
        for (ek, raw) in all_kvs {
            if ignore_key == Some(ek.as_slice()) {
                continue;
            }
            let existing = decode_row(&raw)?;
            for uq in &unindexed_secondary {
                if let Some(ref pred) = uq.where_clause {
                    if !eval_predicate_row_collated(
                        pred,
                        &row_schema,
                        proposed,
                        &[],
                        None,
                        Some(&state.collations),
                    )? || !eval_predicate_row_collated(
                        pred,
                        &row_schema,
                        &existing,
                        &[],
                        None,
                        Some(&state.collations),
                    )? {
                        continue;
                    }
                }
                let prop_vals: Vec<Value> = uq
                    .col_indices
                    .iter()
                    .map(|&i| proposed[i].clone())
                    .collect();
                if prop_vals.iter().any(|v| matches!(v, Value::Null)) {
                    continue;
                }
                let ex_vals: Vec<Value> = uq
                    .col_indices
                    .iter()
                    .map(|&i| existing[i].clone())
                    .collect();
                if ex_vals.iter().any(|v| matches!(v, Value::Null)) {
                    continue;
                }
                let mut all_eq = true;
                for ((pv, ev), &ci) in prop_vals
                    .iter()
                    .zip(ex_vals.iter())
                    .zip(uq.col_indices.iter())
                {
                    let coll = table.columns[ci].collation.as_deref();
                    if coll.is_some() {
                        if sql_compare_collated(pv, ev, coll, Some(&state.collations))?
                            != Ordering::Equal
                        {
                            all_eq = false;
                            break;
                        }
                    } else if OrderedValue(pv.clone()) != OrderedValue(ev.clone()) {
                        all_eq = false;
                        break;
                    }
                }
                if all_eq {
                    return Ok(Some((ek, existing, uq.col_names.clone())));
                }
            }
        }
        Ok(None)
    }

    // ------------------------------------------------------------------
    // Query Execution (CTEs + Optimizer + Hybrid Fast-Path / Vectorized)
    // ------------------------------------------------------------------

    fn exec_query_with_ctes(
        &self,
        state: &mut EngineState,
        query: &Query,
        params: &[Value],
        outer_ctes: &HashMap<String, (Vec<String>, Vec<Vec<Value>>)>,
    ) -> Result<(Vec<String>, Vec<Vec<Value>>), ExecError> {
        let mut ctes = outer_ctes.clone();

        // 1. Materialize `WITH [RECURSIVE]` CTEs in declaration order.
        if let Some(with) = &query.with {
            for cte in &with.ctes {
                let cte_key = cte.name.to_ascii_lowercase();
                let (mut cols, rows) = if with.recursive {
                    self.exec_recursive_cte(
                        state,
                        &cte_key,
                        &cte.columns,
                        &cte.query,
                        params,
                        &ctes,
                    )?
                } else {
                    self.exec_query_with_ctes(state, &cte.query, params, &ctes)?
                };
                if !cte.columns.is_empty() {
                    if cte.columns.len() != cols.len() {
                        return Err(ExecError::TypeError(format!(
                            "CTE '{}' column alias count {} does not match query column count {}",
                            cte.name,
                            cte.columns.len(),
                            cols.len()
                        )));
                    }
                    cols = cte.columns.clone();
                }
                ctes.insert(cte_key, (cols, rows));
            }
        }

        // 2. Rewrite `LAST_INSERT_ID()` and optimize the main query body with CTE schemas in scope.
        let mut query_rewritten = query.clone();
        rewrite_last_insert_id_query(&mut query_rewritten, state.last_insert_id);

        if let Some(lock_mode) = query_rewritten.lock_mode {
            if let SetExpr::Select(ref sel) = query_rewritten.body {
                if sel.from.len() == 1
                    && sel.from[0].joins.is_empty()
                    && matches!(sel.from[0].relation, TableFactor::Table { .. })
                    && sel.group_by.is_empty()
                    && !sel.distinct
                {
                    return self.exec_locked_select(
                        state,
                        sel,
                        &query_rewritten,
                        lock_mode,
                        params,
                        &ctes,
                    );
                }
            }
        }

        let cte_schemas: HashMap<String, Vec<String>> = ctes
            .iter()
            .map(|(k, (cols, _))| (k.clone(), cols.clone()))
            .collect();
        let plan = {
            let owner = OptimizerCtxOwner::from_state(state);
            let ctx = owner.as_ctx(state, &cte_schemas);
            optimize_query(&query_rewritten, &ctx)?
        };
        let out_cols = plan.schema().output_names();

        // 3. Execute optimized physical plan (with OLTP zero-batch fast-path bypass).
        let rows = self.exec_physical_top(state, &plan, params, &ctes)?;
        Ok((out_cols, rows))
    }

    fn exec_recursive_cte(
        &self,
        state: &mut EngineState,
        cte_key: &str,
        alias_cols: &[String],
        query: &Query,
        params: &[Value],
        outer_ctes: &HashMap<String, (Vec<String>, Vec<Vec<Value>>)>,
    ) -> Result<(Vec<String>, Vec<Vec<Value>>), ExecError> {
        let SetExpr::SetOperation {
            op: SetOperator::Union,
            all,
            left,
            right,
        } = &query.body
        else {
            return self.exec_query_with_ctes(state, query, params, outer_ctes);
        };

        let anchor_q = Query {
            with: None,
            body: *left.clone(),
            order_by: Vec::new(),
            limit: None,
            offset: None,
            lock_mode: None,
        };
        let (mut cols, mut working) =
            self.exec_query_with_ctes(state, &anchor_q, params, outer_ctes)?;
        if !alias_cols.is_empty() {
            cols = alias_cols.to_vec();
        }
        let mut total = working.clone();
        let mut seen: HashSet<GroupKey> = if *all {
            HashSet::new()
        } else {
            total.iter().map(|r| GroupKey::from_values(r)).collect()
        };

        let step_q = Query {
            with: None,
            body: *right.clone(),
            order_by: Vec::new(),
            limit: None,
            offset: None,
            lock_mode: None,
        };
        for _ in 0..10_000 {
            if working.is_empty() {
                break;
            }
            let mut step_ctes = outer_ctes.clone();
            step_ctes.insert(cte_key.to_string(), (cols.clone(), working));
            let (_, next_rows) = self.exec_query_with_ctes(state, &step_q, params, &step_ctes)?;
            let mut next_working = Vec::new();
            for row in next_rows {
                if *all || seen.insert(GroupKey::from_values(&row)) {
                    total.push(row.clone());
                    next_working.push(row);
                }
            }
            working = next_working;
        }
        Ok((cols, total))
    }

    /// Top-level physical executor with zero-batch OLTP fast-path bypass for `PointGet`.
    fn exec_physical_top(
        &self,
        state: &mut EngineState,
        plan: &PhysicalPlan,
        params: &[Value],
        ctes: &HashMap<String, (Vec<String>, Vec<Vec<Value>>)>,
    ) -> Result<Vec<Vec<Value>>, ExecError> {
        // OLTP zero-vector bypass: directly serve `PointGet` and `Project(PointGet)` without
        // allocating any 1024-row `VectorBatch`!
        match plan {
            PhysicalPlan::PointGet { .. } => self.exec_point_get(state, plan, params),
            PhysicalPlan::Project { input, items, .. }
                if matches!(input.as_ref(), PhysicalPlan::PointGet { .. }) =>
            {
                let raw_rows = self.exec_point_get(state, input, params)?;
                let mut out = Vec::with_capacity(raw_rows.len());
                for row in &raw_rows {
                    out.push(eval_select_items_row(items, input.schema(), row, params)?);
                }
                Ok(out)
            }
            _ => {
                let batches = self.exec_physical_batches(state, plan, params, ctes)?;
                Ok(VectorBatch::batches_to_rows(&batches))
            }
        }
    }

    /// Executes single-table `SELECT ... FOR UPDATE | SHARE [NOWAIT | SKIP LOCKED]` with
    /// lock-first LIMIT handling and read-committed row refresh after blocking waits.
    fn exec_locked_select(
        &self,
        state: &mut EngineState,
        sel: &SelectStmt,
        query: &Query,
        lock_mode: RowLockMode,
        params: &[Value],
        _ctes: &HashMap<String, (Vec<String>, Vec<Vec<Value>>)>,
    ) -> Result<(Vec<String>, Vec<Vec<Value>>), ExecError> {
        let TableFactor::Table {
            ref schema,
            ref name,
            ref alias,
        } = sel.from[0].relation
        else {
            return Err(ExecError::Unsupported(
                "FOR UPDATE/SHARE requires a base table".into(),
            ));
        };
        if schema
            .as_deref()
            .is_some_and(|s| !s.eq_ignore_ascii_case("main"))
        {
            return Err(ExecError::Unsupported(
                "FOR UPDATE/SHARE is only supported on main database tables".into(),
            ));
        }
        let table_key = name.to_ascii_lowercase();
        let table_schema = state
            .catalog
            .get_table(&table_key)
            .ok_or_else(|| ExecError::TableNotFound(name.clone()))?
            .clone();
        let row_schema = table_row_schema(&table_schema, alias.as_deref());

        let (lock_kind, lock_wait) = match lock_mode {
            RowLockMode::ForUpdate => (
                RowLockKind::Exclusive,
                RowLockWait::Wait(Duration::from_secs(5)),
            ),
            RowLockMode::ForUpdateNowait => (RowLockKind::Exclusive, RowLockWait::NoWait),
            RowLockMode::ForUpdateSkipLocked => (RowLockKind::Exclusive, RowLockWait::SkipLocked),
            RowLockMode::ForShare => (
                RowLockKind::Shared,
                RowLockWait::Wait(Duration::from_secs(5)),
            ),
            RowLockMode::ForShareNowait => (RowLockKind::Shared, RowLockWait::NoWait),
            RowLockMode::ForShareSkipLocked => (RowLockKind::Shared, RowLockWait::SkipLocked),
        };

        let mut local_tx = if state.active_tx.is_none() {
            Some(self.storage.begin(IsolationMode::Si))
        } else {
            None
        };

        // 1. Scan candidate rows matching WHERE at current view.
        let kvs = tx_scan_all(state, local_tx.as_mut(), &table_key)?;
        let mut candidates: Vec<(Vec<u8>, Vec<Value>)> = Vec::with_capacity(kvs.len());
        for (pk, raw) in kvs {
            let mut row = decode_row(&raw)?;
            materialize_virtual_columns(&table_schema, &mut row, params)?;
            let keep = match &sel.where_clause {
                Some(pred) => eval_predicate_row_collated(
                    pred,
                    &row_schema,
                    &row,
                    params,
                    None,
                    Some(&state.collations),
                )?,
                None => true,
            };
            if keep {
                candidates.push((pk, row));
            }
        }

        // 2. Sort candidates before acquiring locks so LIMIT 1 SKIP LOCKED is deterministic.
        if !query.order_by.is_empty() {
            let order_colls =
                resolve_order_collations(&query.order_by, &row_schema, &state.collations)?;
            let mut keyed: Vec<(Vec<Value>, Vec<u8>, Vec<Value>)> =
                Vec::with_capacity(candidates.len());
            for (pk, row) in candidates {
                let mut sk = Vec::with_capacity(query.order_by.len());
                for ob in &query.order_by {
                    sk.push(eval_expr_row_collated(
                        &ob.expr,
                        &row_schema,
                        &row,
                        params,
                        None,
                        Some(&state.collations),
                    )?);
                }
                keyed.push((sk, pk, row));
            }
            keyed.sort_by(|a, b| {
                compare_sort_key_slices_collated(
                    &a.0,
                    &b.0,
                    &query.order_by,
                    &order_colls,
                    &state.collations,
                )
            });
            candidates = keyed.into_iter().map(|(_, pk, r)| (pk, r)).collect();
        }

        let offset = match &query.offset {
            Some(e) => match eval_expr_row(e, &RowSchema::default(), &[], params, None)? {
                Value::Int(i) if i >= 0 => i as usize,
                _ => 0,
            },
            None => 0,
        };
        let limit = match &query.limit {
            Some(e) => match eval_expr_row(e, &RowSchema::default(), &[], params, None)? {
                Value::Int(i) if i >= 0 => Some(i as usize),
                _ => None,
            },
            None => None,
        };

        // 3. Acquire row locks, skipping locked rows before applying OFFSET/LIMIT, and refresh on Wait.
        let mut locked_rows: Vec<Vec<Value>> = Vec::new();
        let mut skipped = 0usize;
        for (pk, mut row) in candidates {
            if limit.is_some_and(|l| locked_rows.len() >= l) {
                break;
            }
            let acquired = if let Some(atx) = state.active_tx.as_mut() {
                let tx = atx
                    .tx
                    .as_mut()
                    .ok_or_else(|| ExecError::TxState("transaction already finalized".into()))?;
                tx.lock_row(&table_key, &pk, lock_kind, lock_wait)
                    .map_err(map_tx_err)?
            } else {
                local_tx
                    .as_mut()
                    .expect("autocommit tx")
                    .lock_row(&table_key, &pk, lock_kind, lock_wait)
                    .map_err(map_tx_err)?
            };
            if !acquired {
                continue;
            }
            if matches!(lock_wait, RowLockWait::Wait(_)) {
                // Read-committed refresh: after acquiring a blocking lock, re-read the latest committed row.
                let refreshed_raw = if let Some(atx) = state.active_tx.as_mut() {
                    if let Some(ov) = atx.overlay.get(&(table_key.clone(), pk.clone())) {
                        ov.clone()
                    } else {
                        atx.tx
                            .as_mut()
                            .expect("active tx")
                            .get_latest(&table_key, &pk)
                            .map_err(map_tx_err)?
                    }
                } else {
                    local_tx
                        .as_mut()
                        .expect("autocommit tx")
                        .get_latest(&table_key, &pk)
                        .map_err(map_tx_err)?
                };
                let Some(raw_bytes) = refreshed_raw else {
                    continue;
                };
                row = decode_row(&raw_bytes)?;
                materialize_virtual_columns(&table_schema, &mut row, params)?;
                if let Some(pred) = &sel.where_clause {
                    if !eval_predicate_row(pred, &row_schema, &row, params, None)? {
                        continue;
                    }
                }
            }
            if skipped < offset {
                skipped += 1;
                continue;
            }
            locked_rows.push(row);
        }

        if let Some(tx) = local_tx {
            tx.rollback();
        }

        // 4. Derive output columns and evaluate projection.
        let out_schema = derive_projection_schema(&row_schema, &sel.projection)?;
        let out_cols = out_schema.output_names();
        let mut out_rows = Vec::with_capacity(locked_rows.len());
        for row in &locked_rows {
            out_rows.push(eval_select_items_row(
                &sel.projection,
                &row_schema,
                row,
                params,
            )?);
        }
        Ok((out_cols, out_rows))
    }

    /// Executes `PhysicalPlan::PointGet` directly against MVCC B+Tree with zero scan vectors.
    fn exec_point_get(
        &self,
        state: &mut EngineState,
        plan: &PhysicalPlan,
        params: &[Value],
    ) -> Result<Vec<Vec<Value>>, ExecError> {
        let PhysicalPlan::PointGet {
            table,
            pk_col_idx,
            pk_value,
            residual_filter,
            projection,
            schema,
            ..
        } = plan
        else {
            unreachable!();
        };

        let table_schema = state
            .catalog
            .get_table(table)
            .ok_or_else(|| ExecError::TableNotFound(table.clone()))?
            .clone();
        let table_key = table_schema.name.to_ascii_lowercase();

        // 1. Evaluate PK literal/parameter once (zero batch allocations).
        let raw_pk = eval_expr_row(pk_value, &RowSchema::default(), &[], params, None)?;
        if matches!(raw_pk, Value::Null) {
            return Ok(Vec::new());
        }
        let pk_val = coerce_for_column(&table_schema.columns[*pk_col_idx], false, raw_pk)?;
        if !table_schema.columns[*pk_col_idx]
            .data_type
            .matches_value(&pk_val)
        {
            return Err(ExecError::TypeError(format!(
                "cannot compare {} and {}",
                table_schema.columns[*pk_col_idx].data_type.canonical_name(),
                crate::expr::value_type_name(&pk_val)
            )));
        }
        let pk_key = encode_single_pk(&pk_val);

        // 2. Direct MVCC point lookup (`O(log N)` B+Tree / overlay lookup).
        let raw_opt = if state.active_tx.is_some() {
            tx_get(state, None, &table_key, &pk_key)?
        } else {
            let mut tx = self.storage.begin(IsolationMode::Si);
            let res = tx.get(&table_key, &pk_key)?;
            tx.rollback();
            res
        };

        let Some(raw_bytes) = raw_opt else {
            return Ok(Vec::new());
        };
        let mut full_row = decode_row(&raw_bytes)?;
        materialize_virtual_columns(&table_schema, &mut full_row, params)?;
        let projected: Vec<Value> = projection
            .iter()
            .map(|&idx| full_row.get(idx).cloned().unwrap_or(Value::Null))
            .collect();

        if let Some(ref pred) = residual_filter {
            if !eval_predicate_row(pred, schema, &projected, params, None)? {
                return Ok(Vec::new());
            }
        }

        Ok(vec![projected])
    }

    /// Executes any [`PhysicalPlan`] node in 1024-row [`VectorBatch`]es.
    fn exec_physical_batches(
        &self,
        state: &mut EngineState,
        plan: &PhysicalPlan,
        params: &[Value],
        ctes: &HashMap<String, (Vec<String>, Vec<Vec<Value>>)>,
    ) -> Result<Vec<VectorBatch>, ExecError> {
        match plan {
            PhysicalPlan::SingleEmptyRow { .. } => Ok(vec![VectorBatch {
                columns: Vec::new(),
                row_count: 1,
            }]),

            PhysicalPlan::PointGet { schema, .. } => {
                let rows = self.exec_point_get(state, plan, params)?;
                Ok(VectorBatch::from_rows(schema.len(), rows))
            }

            PhysicalPlan::LiveViewScan {
                view_name,
                residual_filter,
                schema,
                ..
            } => {
                let meta = state
                    .live_view_meta
                    .get(view_name)
                    .ok_or_else(|| ExecError::TableNotFound(view_name.clone()))?
                    .clone();
                let entries = state
                    .live_views
                    .read()
                    .unwrap()
                    .query_view(&meta.canonical_name)
                    .ok_or_else(|| ExecError::TableNotFound(view_name.clone()))?;
                let mut rows = Vec::with_capacity(entries.len());
                for (gk, aggs) in entries {
                    let mut row = Vec::with_capacity(meta.layout.len());
                    for slot in &meta.layout {
                        match *slot {
                            LiveViewOutputCol::GroupKey(i) => {
                                row.push(gk.get(i).cloned().unwrap_or(Value::Null));
                            }
                            LiveViewOutputCol::Agg(i) => {
                                row.push(aggs.get(i).cloned().unwrap_or(Value::Null));
                            }
                        }
                    }
                    rows.push(row);
                }
                let mut batches = VectorBatch::from_rows(schema.len(), rows);
                if let Some(pred) = residual_filter {
                    batches =
                        self.apply_filter_batches(state, batches, schema, pred, params, ctes)?;
                }
                Ok(batches)
            }

            PhysicalPlan::RTreeScan {
                table,
                projection,
                query_min,
                query_max,
                residual_filter,
                batch_size,
                schema,
                ..
            } => {
                let table_key = table.to_ascii_lowercase();
                let table_schema = state
                    .catalog
                    .get_table(&table_key)
                    .ok_or_else(|| ExecError::TableNotFound(table.clone()))?
                    .clone();
                let matching_ids = {
                    let rm_lock = state.rtrees.get(&table_key).ok_or_else(|| {
                        ExecError::Runtime(format!("R-Tree missing for '{table}'"))
                    })?;
                    let rm = rm_lock.read().unwrap();
                    let query_bbox = BBox::new_query(query_min.clone(), query_max.clone())?;
                    rm.index.search_overlap(&query_bbox)
                };

                let mut batches =
                    Vec::with_capacity(matching_ids.len().div_ceil(*batch_size).max(1));
                let mut current = VectorBatch::with_capacity(
                    projection.len(),
                    (*batch_size).min(matching_ids.len().max(1)),
                );
                let mut ro_tx = if state.active_tx.is_some() {
                    None
                } else {
                    Some(self.storage.begin(IsolationMode::Si))
                };
                for id in matching_ids {
                    let pk_key = encode_single_pk(&Value::Int(id));
                    if let Some(raw) = tx_get(state, ro_tx.as_mut(), &table_key, &pk_key)? {
                        let mut full_row = decode_row(&raw)?;
                        materialize_virtual_columns(&table_schema, &mut full_row, params)?;
                        let proj_row: Vec<Value> = projection
                            .iter()
                            .map(|&idx| full_row.get(idx).cloned().unwrap_or(Value::Null))
                            .collect();
                        current.push_row(proj_row);
                        if current.row_count >= *batch_size {
                            batches.push(current);
                            current = VectorBatch::with_capacity(projection.len(), *batch_size);
                        }
                    }
                }
                if let Some(ro) = ro_tx {
                    ro.rollback();
                }
                if !current.is_empty() {
                    batches.push(current);
                }

                if let Some(pred) = residual_filter {
                    batches =
                        self.apply_filter_batches(state, batches, schema, pred, params, ctes)?;
                }
                Ok(batches)
            }

            PhysicalPlan::IndexScan {
                index_name,
                table,
                eq_predicates,
                range_bound,
                residual_filter,
                projection,
                batch_size,
                schema,
                ..
            } => {
                let table_key = table.to_ascii_lowercase();
                let idx_table = index_table_name(&index_name.to_ascii_lowercase());
                let table_schema = state
                    .catalog
                    .get_table(&table_key)
                    .ok_or_else(|| ExecError::TableNotFound(table.clone()))?
                    .clone();

                // 1. Evaluate & coerce prefix equality bounds and optional trailing range bound.
                let idx_meta = state.indexes.get(&index_name.to_ascii_lowercase()).cloned();
                let col_coll_for = |pos: usize, col_idx: usize| -> Option<&str> {
                    idx_meta
                        .as_ref()
                        .and_then(|m| m.collations.get(pos))
                        .and_then(|c| c.as_deref())
                        .or_else(|| table_schema.columns[col_idx].collation.as_deref())
                };
                let mut eq_vals = Vec::with_capacity(eq_predicates.len());
                let mut eq_orders = Vec::with_capacity(eq_predicates.len());
                for (pos, (col_idx, _, order, expr)) in eq_predicates.iter().enumerate() {
                    let raw = eval_expr_row(expr, &RowSchema::default(), &[], params, None)?;
                    if matches!(raw, Value::Null) {
                        return Ok(Vec::new());
                    }
                    let coerced = coerce_for_column(&table_schema.columns[*col_idx], false, raw)?;
                    if !table_schema.columns[*col_idx]
                        .data_type
                        .matches_value(&coerced)
                    {
                        return Ok(Vec::new());
                    }
                    eq_vals.push(normalize_index_val(&coerced, col_coll_for(pos, *col_idx)));
                    eq_orders.push(*order);
                }

                let mut range_lo_val: Option<Value> = None;
                let mut range_hi_val: Option<Value> = None;
                let range_order = if let Some(rb) = range_bound {
                    let range_coll = col_coll_for(eq_predicates.len(), rb.col_idx);
                    if let Some(ref lo_expr) = rb.low {
                        let raw = eval_expr_row(lo_expr, &RowSchema::default(), &[], params, None)?;
                        if matches!(raw, Value::Null) {
                            return Ok(Vec::new());
                        }
                        let coerced =
                            coerce_for_column(&table_schema.columns[rb.col_idx], false, raw)?;
                        range_lo_val = Some(normalize_index_val(&coerced, range_coll));
                    }
                    if let Some(ref hi_expr) = rb.high {
                        let raw = eval_expr_row(hi_expr, &RowSchema::default(), &[], params, None)?;
                        if matches!(raw, Value::Null) {
                            return Ok(Vec::new());
                        }
                        let coerced =
                            coerce_for_column(&table_schema.columns[rb.col_idx], false, raw)?;
                        range_hi_val = Some(normalize_index_val(&coerced, range_coll));
                    }
                    Some(rb.order)
                } else {
                    None
                };

                let range_spec =
                    range_order.map(|ord| (range_lo_val.as_ref(), range_hi_val.as_ref(), ord));
                let Some((lo_key, hi_key)) =
                    build_index_scan_bounds(&eq_vals, &eq_orders, range_spec)
                else {
                    return Ok(Vec::new());
                };

                // 2. Scan persistent B+Tree secondary index over `[lo_key, hi_key]` and fetch
                //    only matching base-table rows via O(log N) PK point gets.
                let mut ro_tx = if state.active_tx.is_some() {
                    None
                } else {
                    Some(self.storage.begin(IsolationMode::Si))
                };
                let idx_hits = tx_scan_range(state, ro_tx.as_mut(), &idx_table, &lo_key, &hi_key)?;

                let mut batches = Vec::with_capacity(idx_hits.len().div_ceil(*batch_size).max(1));
                let mut current = VectorBatch::with_capacity(
                    projection.len(),
                    (*batch_size).min(idx_hits.len().max(1)),
                );
                for (_, pk_bytes) in idx_hits {
                    if let Some(raw) = tx_get(state, ro_tx.as_mut(), &table_key, &pk_bytes)? {
                        let mut full_row = decode_row(&raw)?;
                        materialize_virtual_columns(&table_schema, &mut full_row, params)?;
                        let proj_row: Vec<Value> = projection
                            .iter()
                            .map(|&idx| full_row.get(idx).cloned().unwrap_or(Value::Null))
                            .collect();
                        current.push_row(proj_row);
                        if current.row_count >= *batch_size {
                            batches.push(current);
                            current = VectorBatch::with_capacity(projection.len(), *batch_size);
                        }
                    }
                }
                if let Some(ro) = ro_tx {
                    ro.rollback();
                }
                if !current.is_empty() {
                    batches.push(current);
                }

                if let Some(pred) = residual_filter {
                    batches =
                        self.apply_filter_batches(state, batches, schema, pred, params, ctes)?;
                }
                Ok(batches)
            }

            PhysicalPlan::VamanaIndexScan {
                index_name,
                table,
                col_idx,
                metric,
                query_vec,
                nulls_order,
                exclude_nulls,
                limit,
                offset,
                extra_order_by,
                residual_filter,
                projection,
                schema,
                ..
            } => {
                let table_key = table.to_ascii_lowercase();
                let idx_key = index_name.to_ascii_lowercase();
                let table_schema = state
                    .catalog
                    .get_table(&table_key)
                    .ok_or_else(|| ExecError::TableNotFound(table.clone()))?
                    .clone();

                // 1. Evaluate query vector, LIMIT, and OFFSET.
                let q_val = eval_expr_row(query_vec, &RowSchema::default(), &[], params, None)?;
                if matches!(q_val, Value::Null) {
                    return Ok(Vec::new());
                }
                let q_f32 = parse_vector_arg(&q_val)?;

                let lim = match eval_expr_row(limit, &RowSchema::default(), &[], params, None)? {
                    Value::Int(i) if i >= 0 => i as usize,
                    Value::Null => usize::MAX,
                    _ => {
                        return Err(ExecError::TypeError(
                            "LIMIT must be a non-negative INT".into(),
                        ))
                    }
                };
                let off = match offset {
                    Some(e) => match eval_expr_row(e, &RowSchema::default(), &[], params, None)? {
                        Value::Int(i) if i >= 0 => i as usize,
                        Value::Null => 0,
                        _ => {
                            return Err(ExecError::TypeError(
                                "OFFSET must be a non-negative INT".into(),
                            ))
                        }
                    },
                    None => 0,
                };
                if lim == 0 {
                    return Ok(Vec::new());
                }
                let need = off.saturating_add(lim);

                // 2. Query VamanaIndex directly (cosine graph for `vec_cosine`, L2 graph for `vec_l2`/`vec_l2_sq`).
                let (total_live, expected_dim, null_pks) = {
                    let vm_lock = state.vamana_indexes.get(&idx_key).ok_or_else(|| {
                        ExecError::Runtime(format!("Vamana index '{index_name}' missing"))
                    })?;
                    let vm = vm_lock.read().unwrap();
                    let live = vm.l2_index.as_ref().map_or(0, VamanaIndex::len);
                    let nulls: Vec<Vec<u8>> = if *exclude_nulls {
                        Vec::new()
                    } else {
                        vm.null_pks.iter().cloned().collect()
                    };
                    (live, vm.dim, nulls)
                };
                if let Some(d) = expected_dim {
                    if q_f32.len() != d {
                        return Err(ExecError::TypeError(format!(
                            "vector dimension mismatch ({} vs {d})",
                            q_f32.len()
                        )));
                    }
                }

                let search_vec = match metric {
                    VectorMetric::Cosine | VectorMetric::CosineDistance => normalize_vector(&q_f32),
                    VectorMetric::L2 | VectorMetric::L2Sq => q_f32.clone(),
                };

                let mut cand_k = if residual_filter.is_some() || !extra_order_by.is_empty() {
                    need.saturating_mul(8).max(64).min(total_live)
                } else {
                    need.min(total_live)
                };

                let mut survivors: Vec<(Value, Vec<Value>, Vec<Value>)> = Vec::new();
                if total_live > 0 {
                    loop {
                        let candidate_pks: Vec<Vec<u8>> = {
                            let vm = state.vamana_indexes.get(&idx_key).unwrap().read().unwrap();
                            let graph = match metric {
                                VectorMetric::Cosine | VectorMetric::CosineDistance => {
                                    vm.cosine_index.as_ref().unwrap()
                                }
                                VectorMetric::L2 | VectorMetric::L2Sq => {
                                    vm.l2_index.as_ref().unwrap()
                                }
                            };
                            let hits = graph
                                .search(&search_vec, cand_k, DEFAULT_RERANK_FACTOR)
                                .map_err(|e| {
                                    ExecError::TypeError(format!("Vamana search error: {e}"))
                                })?;
                            hits.into_iter()
                                .filter_map(|h| vm.doc_to_pk.get(&h.doc_id).cloned())
                                .collect()
                        };

                        survivors.clear();
                        let mut ro_tx = if state.active_tx.is_some() {
                            None
                        } else {
                            Some(self.storage.begin(IsolationMode::Si))
                        };
                        let mut fetched_rows: Vec<(Vec<Value>, Vec<Value>)> =
                            Vec::with_capacity(candidate_pks.len());
                        for pk_bytes in &candidate_pks {
                            if let Some(raw) = tx_get(state, ro_tx.as_mut(), &table_key, pk_bytes)?
                            {
                                let mut full_row = decode_row(&raw)?;
                                materialize_virtual_columns(&table_schema, &mut full_row, params)?;
                                let proj_row: Vec<Value> = projection
                                    .iter()
                                    .map(|&idx| full_row.get(idx).cloned().unwrap_or(Value::Null))
                                    .collect();
                                fetched_rows.push((full_row, proj_row));
                            }
                        }
                        if let Some(ro) = ro_tx {
                            ro.rollback();
                        }

                        for (full_row, proj_row) in fetched_rows {
                            if let Some(pred) = residual_filter {
                                let pass = if expr_has_subquery(pred) {
                                    is_truthy(&self.eval_expr_row_with_sq(
                                        state, pred, schema, &proj_row, params, ctes,
                                    )?)
                                } else {
                                    eval_predicate_row(pred, schema, &proj_row, params, None)?
                                };
                                if !pass {
                                    continue;
                                }
                            }
                            let exact_score = match metric {
                                VectorMetric::Cosine => {
                                    eval_vec_cosine(&full_row[*col_idx], &q_val)?
                                }
                                VectorMetric::CosineDistance => {
                                    eval_vec_distance_cosine(&full_row[*col_idx], &q_val)?
                                }
                                VectorMetric::L2 => eval_vec_l2(&full_row[*col_idx], &q_val)?,
                                VectorMetric::L2Sq => eval_vec_l2_sq(&full_row[*col_idx], &q_val)?,
                            };
                            let mut extra_keys = Vec::with_capacity(extra_order_by.len());
                            for ob in extra_order_by {
                                extra_keys.push(eval_expr_row(
                                    &ob.expr, schema, &proj_row, params, None,
                                )?);
                            }
                            survivors.push((exact_score, extra_keys, proj_row));
                        }

                        if survivors.len() >= need || cand_k >= total_live {
                            break;
                        }
                        cand_k = cand_k.saturating_mul(4).min(total_live);
                    }
                }

                // 2b. Include tracked NULL-vector rows via point gets when NULLs can rank in top-K.
                let primary_desc = matches!(metric, VectorMetric::Cosine);
                let nulls_first = match nulls_order {
                    Some(NullsOrder::First) => true,
                    Some(NullsOrder::Last) => false,
                    None => primary_desc,
                };
                if !null_pks.is_empty() && (nulls_first || survivors.len() < need) {
                    let mut ro_tx = if state.active_tx.is_some() {
                        None
                    } else {
                        Some(self.storage.begin(IsolationMode::Si))
                    };
                    let mut null_rows = Vec::with_capacity(null_pks.len());
                    for pk_bytes in &null_pks {
                        if let Some(raw) = tx_get(state, ro_tx.as_mut(), &table_key, pk_bytes)? {
                            let mut full_row = decode_row(&raw)?;
                            materialize_virtual_columns(&table_schema, &mut full_row, params)?;
                            let proj_row: Vec<Value> = projection
                                .iter()
                                .map(|&idx| full_row.get(idx).cloned().unwrap_or(Value::Null))
                                .collect();
                            null_rows.push(proj_row);
                        }
                    }
                    if let Some(ro) = ro_tx {
                        ro.rollback();
                    }
                    for proj_row in null_rows {
                        if let Some(pred) = residual_filter {
                            let pass = if expr_has_subquery(pred) {
                                is_truthy(&self.eval_expr_row_with_sq(
                                    state, pred, schema, &proj_row, params, ctes,
                                )?)
                            } else {
                                eval_predicate_row(pred, schema, &proj_row, params, None)?
                            };
                            if !pass {
                                continue;
                            }
                        }
                        let mut extra_keys = Vec::with_capacity(extra_order_by.len());
                        for ob in extra_order_by {
                            extra_keys
                                .push(eval_expr_row(&ob.expr, schema, &proj_row, params, None)?);
                        }
                        survivors.push((Value::Null, extra_keys, proj_row));
                    }
                }

                // 3. Exact score + secondary ORDER BY sorting, then OFFSET/LIMIT slicing.
                let primary_spec = [OrderByExpr {
                    expr: query_vec.clone(),
                    collation: None,
                    order: Some(if primary_desc {
                        SortOrder::Desc
                    } else {
                        SortOrder::Asc
                    }),
                    nulls: *nulls_order,
                }];
                survivors.sort_by(|a, b| {
                    let ord = compare_sort_key_slices(
                        std::slice::from_ref(&a.0),
                        std::slice::from_ref(&b.0),
                        &primary_spec,
                    );
                    if ord != Ordering::Equal {
                        return ord;
                    }
                    compare_sort_key_slices(&a.1, &b.1, extra_order_by)
                });
                let rows: Vec<Vec<Value>> = survivors
                    .into_iter()
                    .skip(off)
                    .take(lim)
                    .map(|(_, _, r)| r)
                    .collect();
                Ok(VectorBatch::from_rows(schema.len(), rows))
            }

            PhysicalPlan::Bm25IndexScan {
                index_name,
                table,
                col_idx,
                query_text,
                require_positive,
                nulls_order,
                exclude_nulls,
                limit,
                offset,
                extra_order_by,
                residual_filter,
                projection,
                schema,
                ..
            } => {
                let table_key = table.to_ascii_lowercase();
                let idx_key = index_name.to_ascii_lowercase();
                let table_schema = state
                    .catalog
                    .get_table(&table_key)
                    .ok_or_else(|| ExecError::TableNotFound(table.clone()))?
                    .clone();

                // 1. Evaluate query string, optional LIMIT, and OFFSET.
                let q_val = eval_expr_row(query_text, &RowSchema::default(), &[], params, None)?;
                if matches!(q_val, Value::Null) {
                    return Ok(Vec::new());
                }
                let Value::Text(ref q_str) = q_val else {
                    return Err(ExecError::TypeError("BM25_MATCH arg 2 expects TEXT".into()));
                };

                let lim_opt = match limit {
                    Some(e) => match eval_expr_row(e, &RowSchema::default(), &[], params, None)? {
                        Value::Int(i) if i >= 0 => Some(i as usize),
                        Value::Null => None,
                        _ => {
                            return Err(ExecError::TypeError(
                                "LIMIT must be a non-negative INT".into(),
                            ))
                        }
                    },
                    None => None,
                };
                let off = match offset {
                    Some(e) => match eval_expr_row(e, &RowSchema::default(), &[], params, None)? {
                        Value::Int(i) if i >= 0 => i as usize,
                        Value::Null => 0,
                        _ => {
                            return Err(ExecError::TypeError(
                                "OFFSET must be a non-negative INT".into(),
                            ))
                        }
                    },
                    None => 0,
                };
                if lim_opt == Some(0) {
                    return Ok(Vec::new());
                }
                let need = lim_opt.map(|k| off.saturating_add(k));

                // 2. Execute Block-Max WAND `Bm25Index::search_bm25` directly.
                let (total_live, null_pks) = {
                    let bm_lock = state.bm25_indexes.get(&idx_key).ok_or_else(|| {
                        ExecError::Runtime(format!("BM25 index '{index_name}' missing"))
                    })?;
                    let bm = bm_lock.read().unwrap();
                    let nulls: Vec<Vec<u8>> = if *exclude_nulls {
                        Vec::new()
                    } else {
                        bm.null_pks.iter().cloned().collect()
                    };
                    (bm.index.len(), nulls)
                };

                let q_tokens = bm25_tokenize(q_str, true);
                let mut cand_k = match need {
                    None => total_live,
                    Some(n) if q_tokens.len() <= 1 && residual_filter.is_none() => {
                        n.saturating_mul(4).max(32).min(total_live)
                    }
                    Some(n) => n.saturating_mul(16).max(256).min(total_live),
                };

                let mut survivors: Vec<(Value, Vec<Value>, Vec<Value>)> = Vec::new();
                let mut seen_pks: HashSet<Vec<u8>> = HashSet::new();

                if total_live > 0 && !q_tokens.is_empty() {
                    loop {
                        let (candidate_pks, hit_count): (Vec<Vec<u8>>, usize) = {
                            let bm = state.bm25_indexes.get(&idx_key).unwrap().read().unwrap();
                            let hits = bm.index.search_bm25(q_str, cand_k);
                            let count = hits.len();
                            let pks = hits
                                .into_iter()
                                .filter_map(|h| bm.doc_to_pk.get(&h.doc_id).cloned())
                                .collect();
                            (pks, count)
                        };

                        survivors.clear();
                        seen_pks.clear();
                        let mut ro_tx = if state.active_tx.is_some() {
                            None
                        } else {
                            Some(self.storage.begin(IsolationMode::Si))
                        };
                        let mut fetched_rows: Vec<(Vec<u8>, Vec<Value>, Vec<Value>)> =
                            Vec::with_capacity(candidate_pks.len());
                        for pk_bytes in candidate_pks {
                            if let Some(raw) = tx_get(state, ro_tx.as_mut(), &table_key, &pk_bytes)?
                            {
                                let mut full_row = decode_row(&raw)?;
                                materialize_virtual_columns(&table_schema, &mut full_row, params)?;
                                let proj_row: Vec<Value> = projection
                                    .iter()
                                    .map(|&idx| full_row.get(idx).cloned().unwrap_or(Value::Null))
                                    .collect();
                                fetched_rows.push((pk_bytes, full_row, proj_row));
                            }
                        }
                        if let Some(ro) = ro_tx {
                            ro.rollback();
                        }

                        for (pk_bytes, full_row, proj_row) in fetched_rows {
                            if let Some(pred) = residual_filter {
                                let pass = if expr_has_subquery(pred) {
                                    is_truthy(&self.eval_expr_row_with_sq(
                                        state, pred, schema, &proj_row, params, ctes,
                                    )?)
                                } else {
                                    eval_predicate_row(pred, schema, &proj_row, params, None)?
                                };
                                if !pass {
                                    continue;
                                }
                            }
                            let score = eval_bm25_match(&full_row[*col_idx], &q_val)?;
                            let mut extra_keys = Vec::with_capacity(extra_order_by.len());
                            for ob in extra_order_by {
                                extra_keys.push(eval_expr_row(
                                    &ob.expr, schema, &proj_row, params, None,
                                )?);
                            }
                            seen_pks.insert(pk_bytes);
                            survivors.push((score, extra_keys, proj_row));
                        }

                        let enough = need.is_none_or(|n| survivors.len() >= n);
                        if enough || hit_count < cand_k || cand_k >= total_live {
                            break;
                        }
                        cand_k = cand_k.saturating_mul(4).min(total_live);
                    }
                }

                // 2b. Include tracked NULL-body rows via point gets when NULLs can rank in top-K.
                let nulls_first = match nulls_order {
                    Some(NullsOrder::First) => true,
                    Some(NullsOrder::Last) => false,
                    None => true,
                };
                if !null_pks.is_empty() && (nulls_first || need.is_none_or(|n| survivors.len() < n))
                {
                    let mut ro_tx = if state.active_tx.is_some() {
                        None
                    } else {
                        Some(self.storage.begin(IsolationMode::Si))
                    };
                    let mut null_rows = Vec::with_capacity(null_pks.len());
                    for pk_bytes in null_pks {
                        if seen_pks.contains(&pk_bytes) {
                            continue;
                        }
                        if let Some(raw) = tx_get(state, ro_tx.as_mut(), &table_key, &pk_bytes)? {
                            let mut full_row = decode_row(&raw)?;
                            materialize_virtual_columns(&table_schema, &mut full_row, params)?;
                            let proj_row: Vec<Value> = projection
                                .iter()
                                .map(|&idx| full_row.get(idx).cloned().unwrap_or(Value::Null))
                                .collect();
                            null_rows.push((pk_bytes, proj_row));
                        }
                    }
                    if let Some(ro) = ro_tx {
                        ro.rollback();
                    }
                    for (pk_bytes, proj_row) in null_rows {
                        if let Some(pred) = residual_filter {
                            let pass = if expr_has_subquery(pred) {
                                is_truthy(&self.eval_expr_row_with_sq(
                                    state, pred, schema, &proj_row, params, ctes,
                                )?)
                            } else {
                                eval_predicate_row(pred, schema, &proj_row, params, None)?
                            };
                            if !pass {
                                continue;
                            }
                        }
                        let mut extra_keys = Vec::with_capacity(extra_order_by.len());
                        for ob in extra_order_by {
                            extra_keys
                                .push(eval_expr_row(&ob.expr, schema, &proj_row, params, None)?);
                        }
                        seen_pks.insert(pk_bytes);
                        survivors.push((Value::Null, extra_keys, proj_row));
                    }
                }

                // 3. When no `WHERE bm25_match(...) > 0` filter was specified and fewer than
                //    `offset + limit` rows matched any query term, pad with 0-score/NULL rows so
                //    results maintain strict parity with unfiltered SQL `ORDER BY ... LIMIT k`.
                if !*require_positive {
                    if let Some(n) = need {
                        if survivors.len() < n {
                            let all_kvs = self.scan_table_kv(state, &table_key)?;
                            for (pk_bytes, raw) in all_kvs {
                                if seen_pks.contains(&pk_bytes) {
                                    continue;
                                }
                                let mut full_row = decode_row(&raw)?;
                                materialize_virtual_columns(&table_schema, &mut full_row, params)?;
                                let proj_row: Vec<Value> = projection
                                    .iter()
                                    .map(|&idx| full_row.get(idx).cloned().unwrap_or(Value::Null))
                                    .collect();
                                if let Some(pred) = residual_filter {
                                    let pass = if expr_has_subquery(pred) {
                                        is_truthy(&self.eval_expr_row_with_sq(
                                            state, pred, schema, &proj_row, params, ctes,
                                        )?)
                                    } else {
                                        eval_predicate_row(pred, schema, &proj_row, params, None)?
                                    };
                                    if !pass {
                                        continue;
                                    }
                                }
                                let score = eval_bm25_match(&full_row[*col_idx], &q_val)?;
                                let mut extra_keys = Vec::with_capacity(extra_order_by.len());
                                for ob in extra_order_by {
                                    extra_keys.push(eval_expr_row(
                                        &ob.expr, schema, &proj_row, params, None,
                                    )?);
                                }
                                survivors.push((score, extra_keys, proj_row));
                            }
                        }
                    }
                }

                // 4. Sort descending by exact BM25 score (matching SQL `ORDER BY ... DESC`),
                //    then apply secondary ORDER BY tie-breakers and OFFSET/LIMIT.
                let primary_spec = [OrderByExpr {
                    expr: query_text.clone(),
                    collation: None,
                    order: Some(SortOrder::Desc),
                    nulls: *nulls_order,
                }];
                survivors.sort_by(|a, b| {
                    let ord = compare_sort_key_slices(
                        std::slice::from_ref(&a.0),
                        std::slice::from_ref(&b.0),
                        &primary_spec,
                    );
                    if ord != Ordering::Equal {
                        return ord;
                    }
                    compare_sort_key_slices(&a.1, &b.1, extra_order_by)
                });
                let iter = survivors.into_iter().skip(off);
                let rows: Vec<Vec<Value>> = match lim_opt {
                    Some(k) => iter.take(k).map(|(_, _, r)| r).collect(),
                    None => iter.map(|(_, _, r)| r).collect(),
                };
                Ok(VectorBatch::from_rows(schema.len(), rows))
            }

            PhysicalPlan::PaxScan {
                table,
                projection,
                pushed_ranges,
                pushed_likes,
                residual_filter,
                schema,
                ..
            } => {
                let table_key = table.to_ascii_lowercase();
                let table_schema = state
                    .catalog
                    .get_table(&table_key)
                    .ok_or_else(|| ExecError::TableNotFound(table.clone()))?
                    .clone();
                let segment = state.pax_segments.get(&table_key).cloned().ok_or_else(|| {
                    ExecError::Runtime(format!("PAX segment missing for '{table}'"))
                })?;

                // 1. Evaluate pushed BRIN/Grafite range filters & compressed DICT-FSST+ LIKE filters.
                let mut candidate_ids: Option<Vec<u32>> = None;
                for rp in pushed_ranges {
                    let ids = segment.filter_range_i64(rp.col_idx, rp.lo, rp.hi)?;
                    candidate_ids = Some(match candidate_ids {
                        None => ids,
                        Some(prev) => intersect_sorted_u32(&prev, &ids),
                    });
                }
                for lp in pushed_likes {
                    let ids = segment.filter_like_text(lp.col_idx, &lp.pattern)?;
                    candidate_ids = Some(match candidate_ids {
                        None => ids,
                        Some(prev) => intersect_sorted_u32(&prev, &ids),
                    });
                }

                // 2. Materialize surviving row IDs in 1024-row PAX blocks and project pruned columns.
                let mut batches = Vec::new();
                match candidate_ids {
                    Some(ids) => {
                        for chunk in ids.chunks(PAX_BLOCK_ROWS) {
                            let full_rows = segment.materialize_rows(chunk)?;
                            let mut batch =
                                VectorBatch::with_capacity(projection.len(), full_rows.len());
                            for mut row in full_rows {
                                materialize_virtual_columns(&table_schema, &mut row, params)?;
                                let proj_row: Vec<Value> = projection
                                    .iter()
                                    .map(|&idx| row.get(idx).cloned().unwrap_or(Value::Null))
                                    .collect();
                                batch.push_row(proj_row);
                            }
                            if !batch.is_empty() {
                                batches.push(batch);
                            }
                        }
                    }
                    None => {
                        let total = segment.row_count();
                        let mut start = 0usize;
                        while start < total {
                            let end = (start + PAX_BLOCK_ROWS).min(total);
                            let chunk: Vec<u32> = (start as u32..end as u32).collect();
                            let full_rows = segment.materialize_rows(&chunk)?;
                            let mut batch =
                                VectorBatch::with_capacity(projection.len(), full_rows.len());
                            for mut row in full_rows {
                                materialize_virtual_columns(&table_schema, &mut row, params)?;
                                let proj_row: Vec<Value> = projection
                                    .iter()
                                    .map(|&idx| row.get(idx).cloned().unwrap_or(Value::Null))
                                    .collect();
                                batch.push_row(proj_row);
                            }
                            if !batch.is_empty() {
                                batches.push(batch);
                            }
                            start = end;
                        }
                    }
                }

                // 3. Apply any residual non-pushable predicate over 1024-row batches.
                if let Some(pred) = residual_filter {
                    batches =
                        self.apply_filter_batches(state, batches, schema, pred, params, ctes)?;
                }
                Ok(batches)
            }

            PhysicalPlan::SeqScan {
                db_schema,
                table,
                projection,
                pushed_filter,
                batch_size,
                schema,
                ..
            } => self.exec_seq_scan_streaming(
                state,
                db_schema.as_deref(),
                table,
                projection,
                pushed_filter.as_ref(),
                *batch_size,
                schema,
                params,
                ctes,
                None,
            ),

            PhysicalPlan::CteScan {
                cte_name,
                pushed_filter,
                schema,
                ..
            } => {
                let (_, rows) = ctes
                    .get(cte_name)
                    .ok_or_else(|| ExecError::TableNotFound(cte_name.clone()))?;
                let mut batches = VectorBatch::from_rows(schema.len(), rows.clone());
                if let Some(pred) = pushed_filter {
                    batches =
                        self.apply_filter_batches(state, batches, schema, pred, params, ctes)?;
                }
                Ok(batches)
            }

            PhysicalPlan::DerivedScan {
                plan,
                pushed_filter,
                schema,
                ..
            } => {
                let mut batches = self.exec_physical_batches(state, plan, params, ctes)?;
                if let Some(pred) = pushed_filter {
                    batches =
                        self.apply_filter_batches(state, batches, schema, pred, params, ctes)?;
                }
                Ok(batches)
            }

            PhysicalPlan::Filter { input, predicate } => {
                let batches = self.exec_physical_batches(state, input, params, ctes)?;
                self.apply_filter_batches(state, batches, input.schema(), predicate, params, ctes)
            }

            PhysicalPlan::HashJoin {
                build,
                probe,
                join_type,
                build_keys,
                probe_keys,
                residual_on,
                rpt_enabled,
                build_is_left,
                schema,
                ..
            } => self.exec_hash_join(
                state,
                build,
                probe,
                *join_type,
                build_keys,
                probe_keys,
                residual_on.as_ref(),
                *rpt_enabled,
                *build_is_left,
                schema,
                params,
                ctes,
            ),

            PhysicalPlan::NestedLoopJoin {
                left,
                right,
                join_type,
                on,
                schema,
            } => self.exec_nested_loop_join(
                state,
                left,
                right,
                *join_type,
                on.as_ref(),
                schema,
                params,
                ctes,
            ),

            PhysicalPlan::HashAggregate {
                input,
                group_by,
                agg_exprs,
                having,
                projection,
                schema,
            } => self.exec_hash_aggregate(
                state,
                input,
                group_by,
                agg_exprs,
                having.as_ref(),
                projection,
                schema,
                params,
                ctes,
            ),

            PhysicalPlan::Window {
                input,
                window_exprs,
                schema,
            } => self.exec_window(state, input, window_exprs, schema, params, ctes),

            PhysicalPlan::Project {
                input,
                items,
                schema,
            } => {
                let in_batches = self.exec_physical_batches(state, input, params, ctes)?;
                let in_schema = input.schema();
                let window_map = match input.as_ref() {
                    PhysicalPlan::Window {
                        input: win_in,
                        window_exprs,
                        ..
                    } => {
                        let base = win_in.schema().len();
                        window_exprs
                            .iter()
                            .enumerate()
                            .map(|(i, e)| (e, base + i))
                            .collect::<Vec<_>>()
                    }
                    _ => Vec::new(),
                };

                let mut out_batches = Vec::with_capacity(in_batches.len());
                for batch in &in_batches {
                    let mut cols: Vec<Vec<Value>> = Vec::with_capacity(schema.len());
                    for item in items {
                        match item {
                            SelectItem::Wildcard => {
                                for c in &batch.columns {
                                    cols.push(c.clone());
                                }
                            }
                            SelectItem::QualifiedWildcard(tbl) => {
                                for (i, col_meta) in in_schema.columns.iter().enumerate() {
                                    if col_meta
                                        .table
                                        .as_deref()
                                        .is_some_and(|t| t.eq_ignore_ascii_case(tbl))
                                    {
                                        cols.push(batch.columns[i].clone());
                                    }
                                }
                            }
                            SelectItem::Expr { expr, .. } => {
                                if window_map.is_empty() {
                                    let vals = self.eval_expr_batch_with_sq(
                                        state, expr, in_schema, batch, params, ctes,
                                    )?;
                                    cols.push(vals);
                                } else {
                                    let rewritten = substitute_window_exprs(expr, &window_map);
                                    let vals = self.eval_expr_batch_with_sq(
                                        state, &rewritten, in_schema, batch, params, ctes,
                                    )?;
                                    cols.push(vals);
                                }
                            }
                        }
                    }
                    out_batches.push(VectorBatch {
                        columns: cols,
                        row_count: batch.row_count,
                    });
                }
                Ok(out_batches)
            }

            PhysicalPlan::Distinct { input } => {
                let batches = self.exec_physical_batches(state, input, params, ctes)?;
                let num_cols = input.schema().len();
                let mut seen = HashSet::new();
                let mut rows = Vec::new();
                for batch in &batches {
                    for r in 0..batch.row_count {
                        let row = batch.get_row(r);
                        if seen.insert(GroupKey::from_values(&row)) {
                            rows.push(row);
                        }
                    }
                }
                Ok(VectorBatch::from_rows(num_cols, rows))
            }

            PhysicalPlan::Sort { input, order_by } => {
                self.exec_sort(state, input, order_by, params, ctes)
            }

            PhysicalPlan::Limit {
                input,
                limit,
                offset,
            } => {
                // 1. Evaluate OFFSET and LIMIT upfront so invalid types fail before scanning,
                //    and push `off + lim` down into streaming `SeqScan` / bounded Top-K `Sort`.
                let off = match offset {
                    Some(e) => match eval_expr_row(e, &RowSchema::default(), &[], params, None)? {
                        Value::Int(i) if i >= 0 => i as usize,
                        Value::Text(s) => s.trim().parse::<usize>().map_err(|_| {
                            ExecError::TypeError("OFFSET must be a non-negative INT".into())
                        })?,
                        Value::Null => 0,
                        _ => {
                            return Err(ExecError::TypeError(
                                "OFFSET must be a non-negative INT".into(),
                            ))
                        }
                    },
                    None => 0,
                };
                let lim_opt = match limit {
                    Some(e) => match eval_expr_row(e, &RowSchema::default(), &[], params, None)? {
                        Value::Int(i) if i >= 0 => Some(i as usize),
                        Value::Text(s) => {
                            let n = s.trim().parse::<usize>().map_err(|_| {
                                ExecError::TypeError("LIMIT must be a non-negative INT".into())
                            })?;
                            Some(n)
                        }
                        Value::Null => None,
                        _ => {
                            return Err(ExecError::TypeError(
                                "LIMIT must be a non-negative INT".into(),
                            ))
                        }
                    },
                    None => None,
                };
                let max_needed = lim_opt.map(|l| off.saturating_add(l));

                // 2. Fast path A: streaming `SeqScan` (or `Project` directly over `SeqScan`) halts at `off + lim`.
                if let Some(needed) = max_needed {
                    if let PhysicalPlan::SeqScan {
                        db_schema,
                        table,
                        projection,
                        pushed_filter,
                        batch_size,
                        schema,
                        ..
                    } = input.as_ref()
                    {
                        let batches = self.exec_seq_scan_streaming(
                            state,
                            db_schema.as_deref(),
                            table,
                            projection,
                            pushed_filter.as_ref(),
                            *batch_size,
                            schema,
                            params,
                            ctes,
                            Some(needed),
                        )?;
                        let mut rows = VectorBatch::batches_to_rows(&batches);
                        if off >= rows.len() {
                            rows.clear();
                        } else if off > 0 {
                            rows.drain(0..off);
                        }
                        if let Some(l) = lim_opt {
                            rows.truncate(l);
                        }
                        return Ok(VectorBatch::from_rows(input.schema().len(), rows));
                    }

                    // 3. Fast path B: bounded Top-K `Sort` over streaming `SeqScan` (`ORDER BY ... LIMIT k`).
                    if needed <= 16_384 {
                        if let PhysicalPlan::Sort {
                            input: sort_in,
                            order_by,
                        } = input.as_ref()
                        {
                            if let Some(rows) = self.try_exec_top_k_sort_over_seq_scan(
                                state, sort_in, order_by, off, lim_opt, needed, params, ctes,
                            )? {
                                return Ok(VectorBatch::from_rows(input.schema().len(), rows));
                            }
                        }
                    }
                }

                let batches = self.exec_physical_batches(state, input, params, ctes)?;
                let mut rows = VectorBatch::batches_to_rows(&batches);
                if off >= rows.len() {
                    rows.clear();
                } else if off > 0 {
                    rows.drain(0..off);
                }
                if let Some(l) = lim_opt {
                    rows.truncate(l);
                }
                Ok(VectorBatch::from_rows(input.schema().len(), rows))
            }

            PhysicalPlan::SetOp {
                op,
                all,
                left,
                right,
                schema,
            } => {
                let l_rows = VectorBatch::batches_to_rows(
                    &self.exec_physical_batches(state, left, params, ctes)?,
                );
                let r_rows = VectorBatch::batches_to_rows(
                    &self.exec_physical_batches(state, right, params, ctes)?,
                );
                let out_rows = eval_set_op(*op, *all, l_rows, r_rows);
                Ok(VectorBatch::from_rows(schema.len(), out_rows))
            }
        }
    }

    // ------------------------------------------------------------------
    // HashJoin + Robust Predicate Transfer (`BinaryFuse8`)
    // ------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn exec_hash_join(
        &self,
        state: &mut EngineState,
        build: &PhysicalPlan,
        probe: &PhysicalPlan,
        join_type: JoinType,
        build_keys: &[Expr],
        probe_keys: &[Expr],
        residual_on: Option<&Expr>,
        rpt_enabled: bool,
        build_is_left: bool,
        schema: &RowSchema,
        params: &[Value],
        ctes: &HashMap<String, (Vec<String>, Vec<Vec<Value>>)>,
    ) -> Result<Vec<VectorBatch>, ExecError> {
        let build_schema = build.schema();
        let probe_schema = probe.schema();
        let build_cols = build_schema.len();
        let probe_cols = probe_schema.len();

        // 1. Materialize build side and construct hash table + canonical key bytes for BinaryFuse8 RPT.
        let build_batches = self.exec_physical_batches(state, build, params, ctes)?;
        let build_rows = VectorBatch::batches_to_rows(&build_batches);

        if join_type == JoinType::Inner && build_rows.is_empty() {
            return Ok(Vec::new());
        }

        let mut build_items: Vec<(Vec<Value>, Vec<Value>)> = Vec::with_capacity(build_rows.len());
        let mut build_null_rows: Vec<Vec<Value>> = Vec::new();
        let mut build_bytes = 0usize;

        for b_row in &build_rows {
            let mut key_vals = Vec::with_capacity(build_keys.len());
            let mut has_null = false;
            for ke in build_keys {
                let v = eval_expr_row_collated(
                    ke,
                    build_schema,
                    b_row,
                    params,
                    None,
                    Some(&state.collations),
                )?;
                if matches!(v, Value::Null) {
                    has_null = true;
                    break;
                }
                key_vals.push(normalize_join_key(v));
            }
            build_bytes = build_bytes.saturating_add(estimate_row_bytes(b_row));
            if has_null {
                if join_type == JoinType::Full {
                    build_null_rows.push(b_row.clone());
                }
            } else {
                build_bytes = build_bytes.saturating_add(estimate_row_bytes(&key_vals));
                build_items.push((key_vals, b_row.clone()));
            }
        }

        // Spill via Grace hash join when build side exceeds `work_mem_bytes`.
        if build_bytes > state.work_mem_bytes && build_rows.len() > 1 {
            let probe_batches = self.exec_physical_batches(state, probe, params, ctes)?;
            let mut probe_items: Vec<(Option<Vec<Value>>, Vec<Value>)> = Vec::new();
            for p_batch in &probe_batches {
                let mut eval_probe_keys: Vec<Vec<Value>> = Vec::with_capacity(probe_keys.len());
                for ke in probe_keys {
                    eval_probe_keys.push(eval_expr_batch_collated(
                        ke,
                        probe_schema,
                        p_batch,
                        params,
                        None,
                        Some(&state.collations),
                    )?);
                }
                for r in 0..p_batch.row_count {
                    let mut key_vals = Vec::with_capacity(probe_keys.len());
                    let mut has_null = false;
                    for col_vals in &eval_probe_keys {
                        if matches!(col_vals[r], Value::Null) {
                            has_null = true;
                            break;
                        }
                        key_vals.push(normalize_join_key(col_vals[r].clone()));
                    }
                    probe_items.push(((!has_null).then_some(key_vals), p_batch.get_row(r)));
                }
            }
            let collations_ref = Arc::clone(&state.collations);
            let work_mem = state.work_mem_bytes;
            let (out_rows, parts) = grace_hash_join(
                build_items,
                probe_items,
                build_null_rows,
                build_cols,
                probe_cols,
                join_type,
                build_is_left,
                work_mem,
                |combined| match residual_on {
                    Some(cond) => eval_predicate_row_collated(
                        cond,
                        schema,
                        combined,
                        params,
                        None,
                        Some(&collations_ref),
                    ),
                    None => Ok(true),
                },
            )?;
            state.spill_hash_partitions = state.spill_hash_partitions.saturating_add(parts as u64);
            return Ok(VectorBatch::from_rows(schema.len(), out_rows));
        }

        let mut ht: HashMap<GroupKey, Vec<usize>, dinkydb_math::SimdBuildHasher> =
            HashMap::with_capacity_and_hasher(build_items.len(), dinkydb_math::SimdBuildHasher);
        let mut rpt_key_bytes: Vec<Vec<u8>> = if rpt_enabled {
            Vec::with_capacity(build_items.len())
        } else {
            Vec::new()
        };

        let mut non_null_build_rows: Vec<Vec<Value>> = Vec::with_capacity(build_items.len());
        for (b_idx, (key_vals, b_row)) in build_items.into_iter().enumerate() {
            if rpt_enabled {
                rpt_key_bytes.push(encode_row(&key_vals));
            }
            ht.entry(GroupKey::from_values(&key_vals))
                .or_default()
                .push(b_idx);
            non_null_build_rows.push(b_row);
        }
        let mut build_rows = non_null_build_rows;
        if join_type == JoinType::Full {
            build_rows.extend(build_null_rows);
        }

        // 2. Build Robust Predicate Transfer (RPT) `dinkydb_math::BinaryFuse8` semi-join filter!
        let rpt_filter: Option<BinaryFuse8> = if rpt_enabled && !rpt_key_bytes.is_empty() {
            BinaryFuse8::from_byte_keys(rpt_key_bytes.iter().map(Vec::as_slice)).ok()
        } else {
            None
        };

        // 3. Stream probe side in 1024-row vectorized batches, applying RPT filter before probing.
        let probe_batches = self.exec_physical_batches(state, probe, params, ctes)?;
        let mut matched_build = if join_type == JoinType::Full {
            vec![false; build_rows.len()]
        } else {
            Vec::new()
        };
        let mut out_rows = Vec::new();
        let emit_unmatched_probe =
            matches!(join_type, JoinType::Left | JoinType::Right | JoinType::Full);

        for p_batch in &probe_batches {
            let mut eval_probe_keys: Vec<Vec<Value>> = Vec::with_capacity(probe_keys.len());
            for ke in probe_keys {
                eval_probe_keys.push(eval_expr_batch_collated(
                    ke,
                    probe_schema,
                    p_batch,
                    params,
                    None,
                    Some(&state.collations),
                )?);
            }

            for r in 0..p_batch.row_count {
                let mut key_vals = Vec::with_capacity(probe_keys.len());
                let mut has_null = false;
                for col_vals in &eval_probe_keys {
                    if matches!(col_vals[r], Value::Null) {
                        has_null = true;
                        break;
                    }
                    key_vals.push(normalize_join_key(col_vals[r].clone()));
                }

                if has_null {
                    if emit_unmatched_probe {
                        let p_row = p_batch.get_row(r);
                        let nulls = vec![Value::Null; build_cols];
                        out_rows.push(assemble_join_row(build_is_left, &nulls, &p_row));
                    }
                    continue;
                }

                // RPT BinaryFuse8 semi-join check eliminates non-matching probe rows before materializing!
                if let Some(ref bf) = rpt_filter {
                    let key_bytes = encode_row(&key_vals);
                    if !bf.contains_bytes(&key_bytes) {
                        continue;
                    }
                }

                let gk = GroupKey::from_values(&key_vals);
                let mut matched_any = false;
                if let Some(b_indices) = ht.get(&gk) {
                    let p_row = p_batch.get_row(r);
                    for &b_idx in b_indices {
                        let combined = assemble_join_row(build_is_left, &build_rows[b_idx], &p_row);
                        if let Some(cond) = residual_on {
                            if !eval_predicate_row_collated(
                                cond,
                                schema,
                                &combined,
                                params,
                                None,
                                Some(&state.collations),
                            )? {
                                continue;
                            }
                        }
                        if join_type == JoinType::Full {
                            matched_build[b_idx] = true;
                        }
                        out_rows.push(combined);
                        matched_any = true;
                    }
                }
                if !matched_any && emit_unmatched_probe {
                    let p_row = p_batch.get_row(r);
                    let nulls = vec![Value::Null; build_cols];
                    out_rows.push(assemble_join_row(build_is_left, &nulls, &p_row));
                }
            }
        }

        // 4. Emit unmatched build rows for FULL OUTER JOIN.
        if join_type == JoinType::Full {
            let probe_nulls = vec![Value::Null; probe_cols];
            for (b_idx, b_row) in build_rows.iter().enumerate() {
                if !matched_build[b_idx] {
                    out_rows.push(assemble_join_row(build_is_left, b_row, &probe_nulls));
                }
            }
        }

        Ok(VectorBatch::from_rows(schema.len(), out_rows))
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_nested_loop_join(
        &self,
        state: &mut EngineState,
        left: &PhysicalPlan,
        right: &PhysicalPlan,
        join_type: JoinType,
        on: Option<&Expr>,
        schema: &RowSchema,
        params: &[Value],
        ctes: &HashMap<String, (Vec<String>, Vec<Vec<Value>>)>,
    ) -> Result<Vec<VectorBatch>, ExecError> {
        let l_rows =
            VectorBatch::batches_to_rows(&self.exec_physical_batches(state, left, params, ctes)?);
        let r_rows =
            VectorBatch::batches_to_rows(&self.exec_physical_batches(state, right, params, ctes)?);
        let l_cols = left.schema().len();
        let r_cols = right.schema().len();
        let mut matched_right = vec![false; r_rows.len()];
        let mut out = Vec::new();

        for lr in &l_rows {
            let mut matched_left = false;
            for (ri, rr) in r_rows.iter().enumerate() {
                let mut combined = Vec::with_capacity(l_cols + r_cols);
                combined.extend(lr.iter().cloned());
                combined.extend(rr.iter().cloned());
                let ok = match on {
                    Some(cond) => eval_predicate_row_collated(
                        cond,
                        schema,
                        &combined,
                        params,
                        None,
                        Some(&state.collations),
                    )?,
                    None => true,
                };
                if ok {
                    matched_left = true;
                    matched_right[ri] = true;
                    out.push(combined);
                }
            }
            if !matched_left && matches!(join_type, JoinType::Left | JoinType::Full) {
                let mut combined = lr.clone();
                combined.extend(std::iter::repeat_n(Value::Null, r_cols));
                out.push(combined);
            }
        }

        if matches!(join_type, JoinType::Right | JoinType::Full) {
            for (ri, rr) in r_rows.iter().enumerate() {
                if !matched_right[ri] {
                    let mut combined = vec![Value::Null; l_cols];
                    combined.extend(rr.iter().cloned());
                    out.push(combined);
                }
            }
        }

        Ok(VectorBatch::from_rows(schema.len(), out))
    }

    // ------------------------------------------------------------------
    // HashAggregate (`GROUP BY`, `HAVING`, `SUM(CASE WHEN ...)`, etc.)
    // ------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn exec_hash_aggregate(
        &self,
        state: &mut EngineState,
        input: &PhysicalPlan,
        group_by: &[Expr],
        agg_exprs: &[Expr],
        having: Option<&Expr>,
        projection: &[SelectItem],
        schema: &RowSchema,
        params: &[Value],
        ctes: &HashMap<String, (Vec<String>, Vec<Vec<Value>>)>,
    ) -> Result<Vec<VectorBatch>, ExecError> {
        let in_batches = self.exec_physical_batches(state, input, params, ctes)?;
        let in_schema = input.schema();

        // Preserve insertion order for deterministic group output.
        let mut group_order: Vec<GroupKey> = Vec::new();
        let mut groups: HashMap<GroupKey, Vec<RuntimeAgg>, dinkydb_math::SimdBuildHasher> =
            HashMap::with_hasher(dinkydb_math::SimdBuildHasher);
        let mut scratch_row: Vec<Value> = Vec::new();
        let mut gk_vals: Vec<Value> = Vec::with_capacity(group_by.len());

        for batch in &in_batches {
            for r in 0..batch.row_count {
                scratch_row.clear();
                for col in &batch.columns {
                    scratch_row.push(col[r].clone());
                }
                gk_vals.clear();
                for gb in group_by {
                    gk_vals.push(eval_expr_row(gb, in_schema, &scratch_row, params, None)?);
                }
                let gk = GroupKey::from_values(&gk_vals);
                // Avoid cloning `gk` on the 99%+ group-hit hot path.
                let accs = if let Some(existing) = groups.get_mut(&gk) {
                    existing
                } else {
                    group_order.push(gk.clone());
                    groups
                        .entry(gk)
                        .or_insert_with(|| agg_exprs.iter().map(RuntimeAgg::from_expr).collect())
                };
                for (acc, agg_expr) in accs.iter_mut().zip(agg_exprs.iter()) {
                    acc.update(agg_expr, in_schema, &scratch_row, params)?;
                }
            }
        }

        // Global aggregate without GROUP BY on empty table yields 1 default row!
        if groups.is_empty() && group_by.is_empty() {
            let empty_gk = GroupKey::empty();
            group_order.push(empty_gk.clone());
            groups.insert(
                empty_gk,
                agg_exprs.iter().map(RuntimeAgg::from_expr).collect(),
            );
        }

        // Build synthetic post-aggregate schema: `[__gb_0.., __agg_0..]` plus aliases for column refs.
        let mut post_cols = Vec::with_capacity(group_by.len() + agg_exprs.len());
        for (i, gb) in group_by.iter().enumerate() {
            match gb {
                Expr::Column(ColumnRef { table, column }) => {
                    let coll = infer_expr_collation(gb, in_schema).map(|s| s.to_string());
                    post_cols.push(
                        ColumnBinding::new(table.clone(), column.clone()).with_collation(coll),
                    );
                }
                _ => post_cols.push(ColumnBinding::unqualified(format!("__gb_{i}"))),
            }
        }
        for i in 0..agg_exprs.len() {
            post_cols.push(ColumnBinding::unqualified(format!("__agg_{i}")));
        }
        let post_schema = RowSchema::new(post_cols);

        let mut out_rows = Vec::with_capacity(group_order.len());
        for gk in group_order {
            let accs = &groups[&gk];
            let mut post_row = gk.to_values();
            for acc in accs {
                post_row.push(acc.finalize());
            }

            if let Some(h) = having {
                let h_rewritten = substitute_agg_and_gb(h, group_by, agg_exprs);
                if !eval_predicate_row_collated(
                    &h_rewritten,
                    &post_schema,
                    &post_row,
                    params,
                    None,
                    Some(&state.collations),
                )? {
                    continue;
                }
            }

            let mut out_row = Vec::with_capacity(schema.len());
            for item in projection {
                match item {
                    SelectItem::Expr { expr, .. } => {
                        let rewritten = substitute_agg_and_gb(expr, group_by, agg_exprs);
                        out_row.push(eval_expr_row_collated(
                            &rewritten,
                            &post_schema,
                            &post_row,
                            params,
                            None,
                            Some(&state.collations),
                        )?);
                    }
                    SelectItem::Wildcard => {
                        out_row.extend(post_row.iter().take(group_by.len()).cloned());
                    }
                    SelectItem::QualifiedWildcard(_) => {
                        return Err(ExecError::Unsupported(
                            "qualified wildcard not supported in aggregate query".into(),
                        ));
                    }
                }
            }
            out_rows.push(out_row);
        }

        Ok(VectorBatch::from_rows(schema.len(), out_rows))
    }

    // ------------------------------------------------------------------
    // Window Operator (`ROW_NUMBER`, `RANK`, `DENSE_RANK`, `NTILE`, `PERCENT_RANK`, `CUME_DIST`,
    // `LAG`, `LEAD`, `FIRST_VALUE`, `LAST_VALUE`, `NTH_VALUE`, `SUM`/`AVG`/`COUNT`/`MIN`/`MAX`
    // + `ROWS`/`RANGE`/`GROUPS` frames)
    // ------------------------------------------------------------------

    fn exec_window(
        &self,
        state: &mut EngineState,
        input: &PhysicalPlan,
        window_exprs: &[Expr],
        schema: &RowSchema,
        params: &[Value],
        ctes: &HashMap<String, (Vec<String>, Vec<Vec<Value>>)>,
    ) -> Result<Vec<VectorBatch>, ExecError> {
        let in_batches = self.exec_physical_batches(state, input, params, ctes)?;
        let in_schema = input.schema();
        let mut rows = VectorBatch::batches_to_rows(&in_batches);
        let n = rows.len();

        let mut win_results: Vec<Vec<Value>> = vec![vec![Value::Null; n]; window_exprs.len()];

        for (wi, w_expr) in window_exprs.iter().enumerate() {
            let Expr::FunctionCall {
                name,
                args,
                over:
                    Some(WindowSpec {
                        partition_by,
                        order_by,
                        frame,
                    }),
                ..
            } = w_expr
            else {
                return Err(ExecError::Runtime("invalid window expression".into()));
            };

            let order_colls = resolve_order_collations(order_by, in_schema, &state.collations)?;

            // 1. Group row indices by PARTITION BY key.
            let mut partitions: BTreeMap<GroupKey, Vec<usize>> = BTreeMap::new();
            for (row_idx, row) in rows.iter().enumerate() {
                let mut p_vals = Vec::with_capacity(partition_by.len());
                for pe in partition_by {
                    p_vals.push(eval_expr_row_collated(
                        pe,
                        in_schema,
                        row,
                        params,
                        None,
                        Some(&state.collations),
                    )?);
                }
                partitions
                    .entry(GroupKey::from_values(&p_vals))
                    .or_default()
                    .push(row_idx);
            }

            let func_upper = name.to_ascii_uppercase();

            // 2. Sort each partition by ORDER BY, identify peer groups, and compute window values.
            for (_pk, mut part_indices) in partitions {
                let mut sort_keys: HashMap<usize, Vec<Value>> =
                    HashMap::with_capacity(part_indices.len());
                if !order_by.is_empty() {
                    for &ri in &part_indices {
                        let mut ks = Vec::with_capacity(order_by.len());
                        for ob in order_by {
                            ks.push(eval_expr_row_collated(
                                &ob.expr,
                                in_schema,
                                &rows[ri],
                                params,
                                None,
                                Some(&state.collations),
                            )?);
                        }
                        sort_keys.insert(ri, ks);
                    }
                    part_indices.sort_by(|a, b| {
                        compare_sort_key_slices_collated(
                            &sort_keys[a],
                            &sort_keys[b],
                            order_by,
                            &order_colls,
                            &state.collations,
                        )
                    });
                }

                let part_len = part_indices.len();
                let mut peer_groups: Vec<(usize, usize)> = Vec::new();
                let mut row_to_group: Vec<usize> = vec![0; part_len];
                if part_len > 0 {
                    let mut g_start = 0usize;
                    for pos in 1..part_len {
                        let same_peer = order_by.is_empty()
                            || compare_sort_key_slices_collated(
                                &sort_keys[&part_indices[pos - 1]],
                                &sort_keys[&part_indices[pos]],
                                order_by,
                                &order_colls,
                                &state.collations,
                            ) == Ordering::Equal;
                        if !same_peer {
                            peer_groups.push((g_start, pos));
                            g_start = pos;
                        }
                        row_to_group[pos] = peer_groups.len();
                    }
                    peer_groups.push((g_start, part_len));
                }

                match func_upper.as_str() {
                    "ROW_NUMBER" => {
                        for (pos, &ri) in part_indices.iter().enumerate() {
                            win_results[wi][ri] = Value::Int((pos + 1) as i64);
                        }
                    }
                    "RANK" => {
                        for &(gs, ge) in &peer_groups {
                            let rank = (gs + 1) as i64;
                            for &ri in &part_indices[gs..ge] {
                                win_results[wi][ri] = Value::Int(rank);
                            }
                        }
                    }
                    "DENSE_RANK" => {
                        for (gi, &(gs, ge)) in peer_groups.iter().enumerate() {
                            let rank = (gi + 1) as i64;
                            for &ri in &part_indices[gs..ge] {
                                win_results[wi][ri] = Value::Int(rank);
                            }
                        }
                    }
                    "NTILE" => {
                        let Some(FunctionArg::Expr(buckets_expr)) = args.first() else {
                            return Err(ExecError::Runtime(
                                "NTILE requires a positive integer argument".into(),
                            ));
                        };
                        for (pos, &ri) in part_indices.iter().enumerate() {
                            let b_val = eval_expr_row_collated(
                                buckets_expr,
                                in_schema,
                                &rows[ri],
                                params,
                                None,
                                Some(&state.collations),
                            )?;
                            let buckets = match b_val {
                                Value::Int(k) if k >= 1 => k as usize,
                                _ => {
                                    return Err(ExecError::TypeError(
                                        "NTILE argument must be a positive integer".into(),
                                    ));
                                }
                            };
                            let base = part_len / buckets;
                            let rem = part_len % buckets;
                            let large_span = rem * (base + 1);
                            let bucket = if pos < large_span {
                                pos / (base + 1) + 1
                            } else if let Some(q) = (pos - large_span).checked_div(base) {
                                rem + q + 1
                            } else {
                                pos + 1
                            };
                            win_results[wi][ri] = Value::Int(bucket as i64);
                        }
                    }
                    "PERCENT_RANK" => {
                        let denom = if part_len <= 1 {
                            0.0
                        } else {
                            (part_len - 1) as f64
                        };
                        for &(gs, ge) in &peer_groups {
                            let pr = if part_len <= 1 {
                                0.0
                            } else {
                                gs as f64 / denom
                            };
                            for &ri in &part_indices[gs..ge] {
                                win_results[wi][ri] = Value::Float(pr);
                            }
                        }
                    }
                    "CUME_DIST" => {
                        let denom = part_len as f64;
                        for &(gs, ge) in &peer_groups {
                            let cd = ge as f64 / denom;
                            for &ri in &part_indices[gs..ge] {
                                win_results[wi][ri] = Value::Float(cd);
                            }
                        }
                    }
                    "LAG" | "LEAD" => {
                        let Some(FunctionArg::Expr(val_expr)) = args.first() else {
                            return Err(ExecError::Runtime(format!(
                                "{func_upper} requires at least 1 argument"
                            )));
                        };
                        let mut arg_vals = Vec::with_capacity(part_len);
                        for &ri in &part_indices {
                            arg_vals.push(eval_expr_row_collated(
                                val_expr,
                                in_schema,
                                &rows[ri],
                                params,
                                None,
                                Some(&state.collations),
                            )?);
                        }
                        let is_lead = func_upper == "LEAD";
                        for (pos, &ri) in part_indices.iter().enumerate() {
                            let offset = match args.get(1) {
                                None => 1isize,
                                Some(FunctionArg::Expr(oe)) => {
                                    match eval_expr_row_collated(
                                        oe,
                                        in_schema,
                                        &rows[ri],
                                        params,
                                        None,
                                        Some(&state.collations),
                                    )? {
                                        Value::Int(k) if k >= 0 => k as isize,
                                        Value::Int(_) => {
                                            return Err(ExecError::Runtime(format!(
                                                "{func_upper} offset cannot be negative"
                                            )));
                                        }
                                        _ => {
                                            return Err(ExecError::TypeError(format!(
                                                "{func_upper} offset must be an integer"
                                            )));
                                        }
                                    }
                                }
                                Some(FunctionArg::Wildcard) => {
                                    return Err(ExecError::Runtime(format!(
                                        "{func_upper} offset cannot be '*'"
                                    )));
                                }
                            };
                            let target = if is_lead {
                                pos as isize + offset
                            } else {
                                pos as isize - offset
                            };
                            if target >= 0 && (target as usize) < part_len {
                                win_results[wi][ri] = arg_vals[target as usize].clone();
                            } else {
                                let default_val = match args.get(2) {
                                    None => Value::Null,
                                    Some(FunctionArg::Expr(de)) => eval_expr_row_collated(
                                        de,
                                        in_schema,
                                        &rows[ri],
                                        params,
                                        None,
                                        Some(&state.collations),
                                    )?,
                                    Some(FunctionArg::Wildcard) => Value::Null,
                                };
                                win_results[wi][ri] = default_val;
                            }
                        }
                    }
                    "FIRST_VALUE" | "LAST_VALUE" | "NTH_VALUE" | "SUM" | "AVG" | "COUNT"
                    | "MIN" | "MAX" => {
                        let mut arg_vals = Vec::with_capacity(part_len);
                        for &ri in &part_indices {
                            let val = match args.first() {
                                None | Some(FunctionArg::Wildcard) => Value::Int(1),
                                Some(FunctionArg::Expr(e)) => eval_expr_row_collated(
                                    e,
                                    in_schema,
                                    &rows[ri],
                                    params,
                                    None,
                                    Some(&state.collations),
                                )?,
                            };
                            arg_vals.push(val);
                        }

                        for (pos, &ri) in part_indices.iter().enumerate() {
                            let (f_start, f_end) = resolve_window_frame(
                                frame.as_ref(),
                                pos,
                                part_len,
                                &part_indices,
                                &sort_keys,
                                order_by,
                                &order_colls,
                                &peer_groups,
                                &row_to_group,
                                in_schema,
                                &rows[ri],
                                params,
                                &state.collations,
                            )?;
                            let slice = if f_start < f_end {
                                &arg_vals[f_start..f_end]
                            } else {
                                &[]
                            };
                            let val = match func_upper.as_str() {
                                "FIRST_VALUE" => slice.first().cloned().unwrap_or(Value::Null),
                                "LAST_VALUE" => slice.last().cloned().unwrap_or(Value::Null),
                                "NTH_VALUE" => {
                                    let Some(FunctionArg::Expr(ne)) = args.get(1) else {
                                        return Err(ExecError::Runtime(
                                            "NTH_VALUE requires 2 arguments".into(),
                                        ));
                                    };
                                    let n_idx = match eval_expr_row_collated(
                                        ne,
                                        in_schema,
                                        &rows[ri],
                                        params,
                                        None,
                                        Some(&state.collations),
                                    )? {
                                        Value::Int(k) if k >= 1 => (k - 1) as usize,
                                        _ => {
                                            return Err(ExecError::TypeError(
                                                "NTH_VALUE index must be a positive integer".into(),
                                            ));
                                        }
                                    };
                                    slice.get(n_idx).cloned().unwrap_or(Value::Null)
                                }
                                _ => compute_slice_agg(&func_upper, args, slice),
                            };
                            win_results[wi][ri] = val;
                        }
                    }
                    other => {
                        return Err(ExecError::Unsupported(format!(
                            "unsupported window function '{other}'"
                        )));
                    }
                }
            }
        }

        // 3. Append computed window columns to each row.
        for (row_idx, row) in rows.iter_mut().enumerate() {
            for w_col in &win_results {
                row.push(w_col[row_idx].clone());
            }
        }
        Ok(VectorBatch::from_rows(schema.len(), rows))
    }

    // ------------------------------------------------------------------
    // Sort (`ORDER BY` supporting aliases, pre-projection columns & 1-based positions)
    // ------------------------------------------------------------------

    fn exec_sort(
        &self,
        state: &mut EngineState,
        input: &PhysicalPlan,
        order_by: &[OrderByExpr],
        params: &[Value],
        ctes: &HashMap<String, (Vec<String>, Vec<Vec<Value>>)>,
    ) -> Result<Vec<VectorBatch>, ExecError> {
        // When sorting directly over a Project, also retain pre-projection rows so
        // `SELECT domain FROM dns_queries ORDER BY reply_ms DESC` resolves `reply_ms`!
        let (out_schema, mut out_rows, pre_schema_and_rows) = match input {
            PhysicalPlan::Project {
                input: proj_in,
                items,
                schema: proj_schema,
            } => {
                let pre_batches = self.exec_physical_batches(state, proj_in, params, ctes)?;
                let pre_rows = VectorBatch::batches_to_rows(&pre_batches);
                let window_map = match proj_in.as_ref() {
                    PhysicalPlan::Window {
                        input: win_in,
                        window_exprs,
                        ..
                    } => {
                        let base = win_in.schema().len();
                        window_exprs
                            .iter()
                            .enumerate()
                            .map(|(i, e)| (e, base + i))
                            .collect::<Vec<_>>()
                    }
                    _ => Vec::new(),
                };
                let mut projected = Vec::with_capacity(pre_rows.len());
                for row in &pre_rows {
                    let mut p_row = Vec::with_capacity(proj_schema.len());
                    for item in items {
                        match item {
                            SelectItem::Wildcard => p_row.extend(row.iter().cloned()),
                            SelectItem::QualifiedWildcard(tbl) => {
                                for (i, cm) in proj_in.schema().columns.iter().enumerate() {
                                    if cm
                                        .table
                                        .as_deref()
                                        .is_some_and(|t| t.eq_ignore_ascii_case(tbl))
                                    {
                                        p_row.push(row[i].clone());
                                    }
                                }
                            }
                            SelectItem::Expr { expr, .. } => {
                                let eff = if window_map.is_empty() {
                                    expr.clone()
                                } else {
                                    substitute_window_exprs(expr, &window_map)
                                };
                                let v = if expr_has_subquery(&eff) {
                                    self.eval_expr_row_with_sq(
                                        state,
                                        &eff,
                                        proj_in.schema(),
                                        row,
                                        params,
                                        ctes,
                                    )?
                                } else {
                                    eval_expr_row(&eff, proj_in.schema(), row, params, None)?
                                };
                                p_row.push(v);
                            }
                        }
                    }
                    projected.push(p_row);
                }
                (
                    proj_schema.clone(),
                    projected,
                    Some((proj_in.schema().clone(), pre_rows)),
                )
            }
            other => {
                let batches = self.exec_physical_batches(state, other, params, ctes)?;
                (
                    other.schema().clone(),
                    VectorBatch::batches_to_rows(&batches),
                    None,
                )
            }
        };

        let mut keys_per_row: Vec<(usize, Vec<Value>)> = Vec::with_capacity(out_rows.len());
        for idx in 0..out_rows.len() {
            let mut ks = Vec::with_capacity(order_by.len());
            for ob in order_by {
                // Support 1-based positional ORDER BY (e.g. `ORDER BY 2 DESC`).
                let val = if let Expr::Literal(Literal::Int(pos)) = ob.expr {
                    if pos >= 1 && (pos as usize) <= out_rows[idx].len() {
                        out_rows[idx][(pos as usize) - 1].clone()
                    } else {
                        Value::Int(pos)
                    }
                } else {
                    match eval_expr_row_collated(
                        &ob.expr,
                        &out_schema,
                        &out_rows[idx],
                        params,
                        None,
                        Some(&state.collations),
                    ) {
                        Ok(v) => v,
                        Err(_) => {
                            if let Some((ref pre_schema, ref pre_rows)) = pre_schema_and_rows {
                                eval_expr_row_collated(
                                    &ob.expr,
                                    pre_schema,
                                    &pre_rows[idx],
                                    params,
                                    None,
                                    Some(&state.collations),
                                )?
                            } else {
                                eval_expr_row_collated(
                                    &ob.expr,
                                    &out_schema,
                                    &out_rows[idx],
                                    params,
                                    None,
                                    Some(&state.collations),
                                )?
                            }
                        }
                    }
                };
                ks.push(val);
            }
            keys_per_row.push((idx, ks));
        }

        let mut order_colls: Vec<Option<String>> = Vec::with_capacity(order_by.len());
        for ob in order_by {
            let eff = ob
                .collation
                .as_deref()
                .or_else(|| infer_expr_collation(&ob.expr, &out_schema))
                .or_else(|| {
                    pre_schema_and_rows
                        .as_ref()
                        .and_then(|(ps, _)| infer_expr_collation(&ob.expr, ps))
                });
            if let Some(c) = eff {
                state.collations.validate(c)?;
            }
            order_colls.push(eff.map(|s| s.to_string()));
        }

        let est_bytes: usize = out_rows
            .iter()
            .zip(keys_per_row.iter())
            .map(|(r, (_, k))| estimate_row_bytes(r).saturating_add(estimate_row_bytes(k)))
            .sum();
        if est_bytes > state.work_mem_bytes && out_rows.len() > 1 {
            let keys_only: Vec<Vec<Value>> = keys_per_row.into_iter().map(|(_, k)| k).collect();
            let (sorted, runs) =
                external_merge_sort(out_rows, keys_only, state.work_mem_bytes, |ka, kb| {
                    compare_sort_key_slices_collated(
                        ka,
                        kb,
                        order_by,
                        &order_colls,
                        &state.collations,
                    )
                })?;
            state.spill_sort_runs = state.spill_sort_runs.saturating_add(runs as u64);
            return Ok(VectorBatch::from_rows(out_schema.len(), sorted));
        }

        keys_per_row.sort_by(|(_, ka), (_, kb)| {
            compare_sort_key_slices_collated(ka, kb, order_by, &order_colls, &state.collations)
        });

        let sorted: Vec<Vec<Value>> = keys_per_row
            .into_iter()
            .map(|(idx, _)| std::mem::take(&mut out_rows[idx]))
            .collect();
        Ok(VectorBatch::from_rows(out_schema.len(), sorted))
    }

    // ------------------------------------------------------------------
    // Filter & Subquery Helpers
    // ------------------------------------------------------------------

    fn apply_filter_batches(
        &self,
        state: &mut EngineState,
        batches: Vec<VectorBatch>,
        schema: &RowSchema,
        predicate: &Expr,
        params: &[Value],
        ctes: &HashMap<String, (Vec<String>, Vec<Vec<Value>>)>,
    ) -> Result<Vec<VectorBatch>, ExecError> {
        let mut out = Vec::with_capacity(batches.len());
        let has_sq = expr_has_subquery(predicate);
        for batch in batches {
            let mask = if has_sq {
                let mut m = Vec::with_capacity(batch.row_count);
                for r in 0..batch.row_count {
                    let row = batch.get_row(r);
                    let val =
                        self.eval_expr_row_with_sq(state, predicate, schema, &row, params, ctes)?;
                    m.push(is_truthy(&val));
                }
                m
            } else {
                eval_predicate_batch_collated(
                    predicate,
                    schema,
                    &batch,
                    params,
                    None,
                    Some(&state.collations),
                )?
            };
            let filtered = batch.filter_by_mask(&mask);
            if !filtered.is_empty() {
                out.push(filtered);
            }
        }
        Ok(out)
    }

    fn eval_expr_batch_with_sq(
        &self,
        state: &mut EngineState,
        expr: &Expr,
        schema: &RowSchema,
        batch: &VectorBatch,
        params: &[Value],
        ctes: &HashMap<String, (Vec<String>, Vec<Vec<Value>>)>,
    ) -> Result<Vec<Value>, ExecError> {
        if !expr_has_subquery(expr) {
            return eval_expr_batch_collated(
                expr,
                schema,
                batch,
                params,
                None,
                Some(&state.collations),
            );
        }
        let mut out = Vec::with_capacity(batch.row_count);
        for r in 0..batch.row_count {
            let row = batch.get_row(r);
            out.push(self.eval_expr_row_with_sq(state, expr, schema, &row, params, ctes)?);
        }
        Ok(out)
    }

    fn eval_expr_row_with_sq(
        &self,
        state: &mut EngineState,
        expr: &Expr,
        schema: &RowSchema,
        row: &[Value],
        params: &[Value],
        ctes: &HashMap<String, (Vec<String>, Vec<Vec<Value>>)>,
    ) -> Result<Value, ExecError> {
        // Pre-evaluate any subqueries (binding correlated outer-row refs when present)
        // so the expression evaluator stays pure and non-reentrant.
        let mut sq_cache: Vec<(Query, Vec<Vec<Value>>)> = Vec::new();
        self.pre_eval_subqueries(state, expr, schema, row, params, ctes, &mut sq_cache)?;
        let lookup = |q: &Query| -> Result<Vec<Vec<Value>>, ExecError> {
            for (cached_q, rows) in &sq_cache {
                if cached_q == q {
                    return Ok(rows.clone());
                }
            }
            Err(ExecError::Runtime("subquery not pre-evaluated".into()))
        };
        let cb: SubqueryEval<'_> = &lookup;
        eval_expr_row_collated(expr, schema, row, params, Some(cb), Some(&state.collations))
    }

    #[allow(clippy::too_many_arguments)]
    fn pre_eval_subqueries(
        &self,
        state: &mut EngineState,
        expr: &Expr,
        outer_schema: &RowSchema,
        outer_row: &[Value],
        params: &[Value],
        ctes: &HashMap<String, (Vec<String>, Vec<Vec<Value>>)>,
        out: &mut Vec<(Query, Vec<Vec<Value>>)>,
    ) -> Result<(), ExecError> {
        match expr {
            Expr::InSubquery { expr, subquery, .. } => {
                self.pre_eval_subqueries(state, expr, outer_schema, outer_row, params, ctes, out)?;
                let mut bound_q = (**subquery).clone();
                if !outer_schema.is_empty() && !outer_row.is_empty() {
                    bind_outer_refs_query(&mut bound_q, &state.catalog, outer_schema, outer_row);
                }
                let (_, rows) = self.exec_query_with_ctes(state, &bound_q, params, ctes)?;
                out.push(((**subquery).clone(), rows));
            }
            Expr::Exists { subquery, .. } | Expr::Subquery(subquery) => {
                let mut bound_q = (**subquery).clone();
                if !outer_schema.is_empty() && !outer_row.is_empty() {
                    bind_outer_refs_query(&mut bound_q, &state.catalog, outer_schema, outer_row);
                }
                let (_, rows) = self.exec_query_with_ctes(state, &bound_q, params, ctes)?;
                out.push(((**subquery).clone(), rows));
            }
            Expr::Unary { expr, .. }
            | Expr::IsNull { expr, .. }
            | Expr::Cast { expr, .. }
            | Expr::Nested(expr) => {
                self.pre_eval_subqueries(state, expr, outer_schema, outer_row, params, ctes, out)?
            }
            Expr::Binary { left, right, .. } => {
                self.pre_eval_subqueries(state, left, outer_schema, outer_row, params, ctes, out)?;
                self.pre_eval_subqueries(state, right, outer_schema, outer_row, params, ctes, out)?;
            }
            Expr::InList { expr, list, .. } => {
                self.pre_eval_subqueries(state, expr, outer_schema, outer_row, params, ctes, out)?;
                for e in list {
                    self.pre_eval_subqueries(state, e, outer_schema, outer_row, params, ctes, out)?;
                }
            }
            Expr::Between {
                expr, low, high, ..
            } => {
                self.pre_eval_subqueries(state, expr, outer_schema, outer_row, params, ctes, out)?;
                self.pre_eval_subqueries(state, low, outer_schema, outer_row, params, ctes, out)?;
                self.pre_eval_subqueries(state, high, outer_schema, outer_row, params, ctes, out)?;
            }
            Expr::Like { expr, pattern, .. } => {
                self.pre_eval_subqueries(state, expr, outer_schema, outer_row, params, ctes, out)?;
                self.pre_eval_subqueries(
                    state,
                    pattern,
                    outer_schema,
                    outer_row,
                    params,
                    ctes,
                    out,
                )?;
            }
            Expr::Case {
                operand,
                when_clauses,
                else_clause,
            } => {
                if let Some(op) = operand {
                    self.pre_eval_subqueries(
                        state,
                        op,
                        outer_schema,
                        outer_row,
                        params,
                        ctes,
                        out,
                    )?;
                }
                for (w, t) in when_clauses {
                    self.pre_eval_subqueries(state, w, outer_schema, outer_row, params, ctes, out)?;
                    self.pre_eval_subqueries(state, t, outer_schema, outer_row, params, ctes, out)?;
                }
                if let Some(el) = else_clause {
                    self.pre_eval_subqueries(
                        state,
                        el,
                        outer_schema,
                        outer_row,
                        params,
                        ctes,
                        out,
                    )?;
                }
            }
            Expr::FunctionCall { args, .. } => {
                for a in args {
                    if let FunctionArg::Expr(e) = a {
                        self.pre_eval_subqueries(
                            state,
                            e,
                            outer_schema,
                            outer_row,
                            params,
                            ctes,
                            out,
                        )?;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn scan_table_kv(&self, state: &mut EngineState, table_key: &str) -> Result<KvRows, ExecError> {
        if state.active_tx.is_some() {
            tx_scan_all(state, None, table_key)
        } else {
            let mut tx = self.storage.begin(IsolationMode::Si);
            let kvs = tx.scan_all(table_key)?;
            tx.rollback();
            Ok(kvs)
        }
    }

    /// Streams a `SeqScan` leaf-by-leaf in `batch_size` (1024-row) chunks under a single MVCC
    /// snapshot, skipping unprojected `LONGTEXT`/`BLOB` columns via [`dinkydb_core::decode_row_projected`],
    /// filtering each chunk immediately before fetching the next, and halting early at `max_rows`.
    #[allow(clippy::too_many_arguments)]
    fn exec_seq_scan_streaming(
        &self,
        state: &mut EngineState,
        db_schema: Option<&str>,
        table: &str,
        projection: &[usize],
        pushed_filter: Option<&Expr>,
        batch_size: usize,
        schema: &RowSchema,
        params: &[Value],
        ctes: &HashMap<String, (Vec<String>, Vec<Vec<Value>>)>,
        max_rows: Option<usize>,
    ) -> Result<Vec<VectorBatch>, ExecError> {
        let eff_batch = batch_size.max(1);
        let mut out_batches: Vec<VectorBatch> = Vec::new();
        let mut pack = VectorBatch::with_capacity(projection.len(), eff_batch);
        let mut collected = 0usize;

        self.for_each_seq_scan_filtered_batch(
            state,
            db_schema,
            table,
            projection,
            pushed_filter,
            eff_batch,
            schema,
            params,
            ctes,
            |filtered_batch| {
                if max_rows == Some(0) {
                    return Ok(false);
                }
                for r in 0..filtered_batch.row_count {
                    pack.push_row(filtered_batch.get_row(r));
                    collected += 1;
                    if pack.row_count >= eff_batch {
                        out_batches.push(std::mem::replace(
                            &mut pack,
                            VectorBatch::with_capacity(projection.len(), eff_batch),
                        ));
                    }
                    if max_rows.is_some_and(|m| collected >= m) {
                        return Ok(false);
                    }
                }
                Ok(true)
            },
        )?;

        if !pack.is_empty() {
            out_batches.push(pack);
        }
        Ok(out_batches)
    }

    /// Invokes `on_batch` for every filtered `eff_batch`-sized chunk of `SeqScan`; returning
    /// `Ok(false)` from `on_batch` stops the leaf scan immediately.
    #[allow(clippy::too_many_arguments)]
    fn for_each_seq_scan_filtered_batch<F>(
        &self,
        state: &mut EngineState,
        db_schema: Option<&str>,
        table: &str,
        projection: &[usize],
        pushed_filter: Option<&Expr>,
        eff_batch: usize,
        schema: &RowSchema,
        params: &[Value],
        ctes: &HashMap<String, (Vec<String>, Vec<Vec<Value>>)>,
        mut on_batch: F,
    ) -> Result<(), ExecError>
    where
        F: FnMut(VectorBatch) -> Result<bool, ExecError>,
    {
        let table_key = table.to_ascii_lowercase();

        // 1. Session-local TEMP table branch.
        if let Some(s) = db_schema {
            if s.eq_ignore_ascii_case("temp") {
                let ts = state
                    .temp_catalog
                    .get_table(&table_key)
                    .ok_or_else(|| ExecError::TableNotFound(format!("temp.{table}")))?
                    .clone();
                let has_virtual = table_has_virtual_generated(&ts);
                let raw_vals: Vec<Vec<u8>> = state
                    .temp_rows
                    .get(&table_key)
                    .map(|m| m.values().cloned().collect())
                    .unwrap_or_default();
                for slice in raw_vals.chunks(eff_batch) {
                    let mut raw_batch = VectorBatch::with_capacity(projection.len(), slice.len());
                    for raw in slice {
                        let proj_row =
                            decode_and_project_scan_row(raw, &ts, projection, has_virtual, params)?;
                        raw_batch.push_row(proj_row);
                    }
                    let filtered = if let Some(pred) = pushed_filter {
                        self.apply_filter_batches(
                            state,
                            vec![raw_batch],
                            schema,
                            pred,
                            params,
                            ctes,
                        )?
                    } else {
                        vec![raw_batch]
                    };
                    for fb in filtered {
                        if !fb.is_empty() && !on_batch(fb)? {
                            return Ok(());
                        }
                    }
                }
                return Ok(());
            }

            // 2. Attached database branch (streamed under a single attached SI snapshot).
            if !s.eq_ignore_ascii_case("main") {
                let key = s.to_ascii_lowercase();
                let attached = state
                    .attached_dbs
                    .get(&key)
                    .cloned()
                    .ok_or_else(|| ExecError::Runtime(format!("unknown database '{s}'")))?;
                let ts = {
                    let a_state = attached.state.lock().unwrap();
                    a_state
                        .catalog
                        .get_table(&table_key)
                        .ok_or_else(|| ExecError::TableNotFound(format!("{s}.{table}")))?
                        .clone()
                };
                let has_virtual = table_has_virtual_generated(&ts);
                let mut after_key: Option<Vec<u8>> = None;
                let mut ro_attached = {
                    let a_state = attached.state.lock().unwrap();
                    if a_state.active_tx.is_none() {
                        Some(attached.storage.begin(IsolationMode::Si))
                    } else {
                        None
                    }
                };
                let res = (|| -> Result<(), ExecError> {
                    loop {
                        let (chunk_kvs, next_after) = {
                            let mut a_state = attached.state.lock().unwrap();
                            tx_scan_all_chunk(
                                &mut a_state,
                                ro_attached.as_mut(),
                                &table_key,
                                after_key.as_deref(),
                                eff_batch,
                            )?
                        };
                        if !chunk_kvs.is_empty() {
                            let mut raw_batch =
                                VectorBatch::with_capacity(projection.len(), chunk_kvs.len());
                            for (_, raw) in chunk_kvs {
                                let proj_row = decode_and_project_scan_row(
                                    &raw,
                                    &ts,
                                    projection,
                                    has_virtual,
                                    params,
                                )?;
                                raw_batch.push_row(proj_row);
                            }
                            let filtered = if let Some(pred) = pushed_filter {
                                self.apply_filter_batches(
                                    state,
                                    vec![raw_batch],
                                    schema,
                                    pred,
                                    params,
                                    ctes,
                                )?
                            } else {
                                vec![raw_batch]
                            };
                            for fb in filtered {
                                if !fb.is_empty() && !on_batch(fb)? {
                                    return Ok(());
                                }
                            }
                        }
                        if next_after.is_none() {
                            break;
                        }
                        after_key = next_after;
                    }
                    Ok(())
                })();
                if let Some(tx) = ro_attached {
                    tx.rollback();
                }
                return res;
            }
        }

        // 3. Main persistent table branch: hold one MVCC SI snapshot across all 1024-row chunks.
        let ts = state
            .catalog
            .get_table(&table_key)
            .ok_or_else(|| ExecError::TableNotFound(table.to_string()))?
            .clone();
        let has_virtual = table_has_virtual_generated(&ts);
        let mut ro_tx = if state.active_tx.is_none() {
            Some(self.storage.begin(IsolationMode::Si))
        } else {
            None
        };
        let res = (|| -> Result<(), ExecError> {
            let mut after_key: Option<Vec<u8>> = None;
            loop {
                let (chunk_kvs, next_after) = tx_scan_all_chunk(
                    state,
                    ro_tx.as_mut(),
                    &table_key,
                    after_key.as_deref(),
                    eff_batch,
                )?;
                if !chunk_kvs.is_empty() {
                    let mut raw_batch =
                        VectorBatch::with_capacity(projection.len(), chunk_kvs.len());
                    for (_, raw) in chunk_kvs {
                        let proj_row = decode_and_project_scan_row(
                            &raw,
                            &ts,
                            projection,
                            has_virtual,
                            params,
                        )?;
                        raw_batch.push_row(proj_row);
                    }
                    let filtered = if let Some(pred) = pushed_filter {
                        self.apply_filter_batches(
                            state,
                            vec![raw_batch],
                            schema,
                            pred,
                            params,
                            ctes,
                        )?
                    } else {
                        vec![raw_batch]
                    };
                    for fb in filtered {
                        if !fb.is_empty() && !on_batch(fb)? {
                            return Ok(());
                        }
                    }
                }
                if next_after.is_none() {
                    break;
                }
                after_key = next_after;
            }
            Ok(())
        })();
        if let Some(tx) = ro_tx {
            tx.rollback();
        }
        res
    }

    /// Bounded Top-K sort over a streaming `SeqScan` (or `Project` directly over `SeqScan`),
    /// retaining at most `max(2 * needed, 1024)` candidate rows in RAM across the entire scan.
    #[allow(clippy::too_many_arguments)]
    fn try_exec_top_k_sort_over_seq_scan(
        &self,
        state: &mut EngineState,
        sort_in: &PhysicalPlan,
        order_by: &[OrderByExpr],
        off: usize,
        lim_opt: Option<usize>,
        needed: usize,
        params: &[Value],
        ctes: &HashMap<String, (Vec<String>, Vec<Vec<Value>>)>,
    ) -> Result<Option<Vec<Vec<Value>>>, ExecError> {
        let (scan_plan, proj_items_and_schema) = match sort_in {
            PhysicalPlan::SeqScan { .. } => (sort_in, None),
            PhysicalPlan::Project {
                input: proj_in,
                items,
                schema: proj_schema,
            } if matches!(proj_in.as_ref(), PhysicalPlan::SeqScan { .. }) => {
                (proj_in.as_ref(), Some((items.as_slice(), proj_schema)))
            }
            _ => return Ok(None),
        };
        let PhysicalPlan::SeqScan {
            db_schema,
            table,
            projection,
            pushed_filter,
            batch_size,
            schema: scan_schema,
            ..
        } = scan_plan
        else {
            return Ok(None);
        };

        if order_by.iter().any(|ob| expr_has_subquery(&ob.expr))
            || proj_items_and_schema.is_some_and(|(items, _)| {
                items.iter().any(
                    |it| matches!(it, SelectItem::Expr { expr, .. } if expr_has_subquery(expr)),
                )
            })
        {
            return Ok(None);
        }

        let out_schema = match proj_items_and_schema {
            Some((_, ps)) => ps,
            None => scan_schema,
        };
        let mut order_colls: Vec<Option<String>> = Vec::with_capacity(order_by.len());
        for ob in order_by {
            let eff = ob
                .collation
                .as_deref()
                .or_else(|| infer_expr_collation(&ob.expr, out_schema))
                .or_else(|| {
                    proj_items_and_schema
                        .is_some()
                        .then(|| infer_expr_collation(&ob.expr, scan_schema))
                        .flatten()
                });
            if let Some(c) = eff {
                state.collations.validate(c)?;
            }
            order_colls.push(eff.map(|s| s.to_string()));
        }

        if needed == 0 {
            // Still validate table existence before returning empty resultset.
            let _ = self.exec_seq_scan_streaming(
                state,
                db_schema.as_deref(),
                table,
                projection,
                pushed_filter.as_ref(),
                *batch_size,
                scan_schema,
                params,
                ctes,
                Some(0),
            )?;
            return Ok(Some(Vec::new()));
        }

        let prune_threshold = needed.saturating_mul(2).max(1024);
        let mut candidates: Vec<(Vec<Value>, u64, Vec<Value>)> =
            Vec::with_capacity(prune_threshold.min(2048));
        let mut seq_no: u64 = 0;

        // 1. Stream 1024-row filtered chunks, projecting and pruning to Top-K in `O(batch)` time.
        let collations_snapshot = state.collations.clone();
        self.for_each_seq_scan_filtered_batch(
            state,
            db_schema.as_deref(),
            table,
            projection,
            pushed_filter.as_ref(),
            (*batch_size).max(1),
            scan_schema,
            params,
            ctes,
            |fb| {
                for r in 0..fb.row_count {
                    let pre_row = fb.get_row(r);
                    let out_row = if let Some((items, proj_schema)) = proj_items_and_schema {
                        let mut p_row = Vec::with_capacity(proj_schema.len());
                        for item in items {
                            match item {
                                SelectItem::Wildcard => p_row.extend(pre_row.iter().cloned()),
                                SelectItem::QualifiedWildcard(tbl) => {
                                    for (i, cm) in scan_schema.columns.iter().enumerate() {
                                        if cm
                                            .table
                                            .as_deref()
                                            .is_some_and(|t| t.eq_ignore_ascii_case(tbl))
                                        {
                                            p_row.push(pre_row[i].clone());
                                        }
                                    }
                                }
                                SelectItem::Expr { expr, .. } => {
                                    p_row.push(eval_expr_row(
                                        expr,
                                        scan_schema,
                                        &pre_row,
                                        params,
                                        None,
                                    )?);
                                }
                            }
                        }
                        p_row
                    } else {
                        pre_row.clone()
                    };

                    let mut ks = Vec::with_capacity(order_by.len());
                    for ob in order_by {
                        let val = if let Expr::Literal(Literal::Int(pos)) = ob.expr {
                            if pos >= 1 && (pos as usize) <= out_row.len() {
                                out_row[(pos as usize) - 1].clone()
                            } else {
                                Value::Int(pos)
                            }
                        } else {
                            match eval_expr_row_collated(
                                &ob.expr,
                                out_schema,
                                &out_row,
                                params,
                                None,
                                Some(&collations_snapshot),
                            ) {
                                Ok(v) => v,
                                Err(_) if proj_items_and_schema.is_some() => {
                                    eval_expr_row_collated(
                                        &ob.expr,
                                        scan_schema,
                                        &pre_row,
                                        params,
                                        None,
                                        Some(&collations_snapshot),
                                    )?
                                }
                                Err(e) => return Err(e),
                            }
                        };
                        ks.push(val);
                    }

                    candidates.push((ks, seq_no, out_row));
                    seq_no += 1;

                    if candidates.len() >= prune_threshold && candidates.len() > needed {
                        candidates.select_nth_unstable_by(needed, |(ka, sa, _), (kb, sb, _)| {
                            compare_sort_key_slices_collated(
                                ka,
                                kb,
                                order_by,
                                &order_colls,
                                &collations_snapshot,
                            )
                            .then_with(|| sa.cmp(sb))
                        });
                        candidates.truncate(needed);
                    }
                }
                Ok(true)
            },
        )?;

        // 2. Final-sort only the `<= needed` finalists and apply `OFFSET`/`LIMIT`.
        if candidates.len() > needed {
            candidates.select_nth_unstable_by(needed, |(ka, sa, _), (kb, sb, _)| {
                compare_sort_key_slices_collated(ka, kb, order_by, &order_colls, &state.collations)
                    .then_with(|| sa.cmp(sb))
            });
            candidates.truncate(needed);
        }
        candidates.sort_by(|(ka, sa, _), (kb, sb, _)| {
            compare_sort_key_slices_collated(ka, kb, order_by, &order_colls, &state.collations)
                .then_with(|| sa.cmp(sb))
        });

        let iter = candidates.into_iter().skip(off).map(|(_, _, r)| r);
        let rows = match lim_opt {
            Some(l) => iter.take(l).collect(),
            None => iter.collect(),
        };
        Ok(Some(rows))
    }
}

// ======================================================================
// Storage Transaction Overlay Helpers
// ======================================================================

fn value_to_sql_expr(val: Value) -> Expr {
    match val {
        Value::Decimal(m, s) => Expr::Cast {
            expr: Box::new(Expr::Literal(Literal::Text(dinkydb_core::format_decimal(
                m, s,
            )))),
            data_type: DataType::Decimal(38, s),
        },
        other => match value_to_literal(&other) {
            Some(lit) => Expr::Literal(lit),
            None => Expr::Literal(Literal::Null),
        },
    }
}

fn dml_get(
    state: &mut EngineState,
    auto_tx: Option<&mut Transaction>,
    is_temp: bool,
    table_key: &str,
    key: &[u8],
) -> Result<Option<Vec<u8>>, ExecError> {
    if is_temp {
        return Ok(state
            .temp_rows
            .get(table_key)
            .and_then(|m| m.get(key).cloned()));
    }
    tx_get(state, auto_tx, table_key, key)
}

fn dml_scan_all(
    state: &mut EngineState,
    auto_tx: Option<&mut Transaction>,
    is_temp: bool,
    table_key: &str,
) -> Result<KvRows, ExecError> {
    if is_temp {
        return Ok(state
            .temp_rows
            .get(table_key)
            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default());
    }
    tx_scan_all(state, auto_tx, table_key)
}

fn dml_put(
    state: &mut EngineState,
    auto_tx: Option<&mut Transaction>,
    is_temp: bool,
    table_key: &str,
    key: &[u8],
    value: &[u8],
) -> Result<(), ExecError> {
    if is_temp {
        state
            .temp_rows
            .entry(table_key.to_string())
            .or_default()
            .insert(key.to_vec(), value.to_vec());
        return Ok(());
    }
    tx_put(state, auto_tx, table_key, key, value)
}

fn dml_delete(
    state: &mut EngineState,
    auto_tx: Option<&mut Transaction>,
    is_temp: bool,
    table_key: &str,
    key: &[u8],
) -> Result<(), ExecError> {
    if is_temp {
        if let Some(m) = state.temp_rows.get_mut(table_key) {
            m.remove(key);
        }
        return Ok(());
    }
    tx_delete(state, auto_tx, table_key, key)
}

fn tx_get(
    state: &mut EngineState,
    auto_tx: Option<&mut Transaction>,
    table_key: &str,
    key: &[u8],
) -> Result<Option<Vec<u8>>, ExecError> {
    if let Some(tx) = auto_tx {
        return Ok(tx.get(table_key, key)?);
    }
    let atx = state
        .active_tx
        .as_mut()
        .ok_or_else(|| ExecError::TxState("expected active transaction".into()))?;
    let is_new_table = atx.created_tables.iter().any(|t| t == table_key);
    let base = if is_new_table {
        None
    } else {
        let tx = atx.tx.as_mut().unwrap();
        // Always touch underlying `tx.get` so SSI tracks read_keys even when overlay matches!
        tx.get(table_key, key)?
    };
    if let Some(ov) = atx.overlay.get(&(table_key.to_string(), key.to_vec())) {
        return Ok(ov.clone());
    }
    Ok(base)
}

fn tx_scan_all(
    state: &mut EngineState,
    auto_tx: Option<&mut Transaction>,
    table_key: &str,
) -> Result<KvRows, ExecError> {
    if let Some(tx) = auto_tx {
        return Ok(tx.scan_all(table_key)?);
    }
    let atx = state
        .active_tx
        .as_mut()
        .ok_or_else(|| ExecError::TxState("expected active transaction".into()))?;
    let mut base: BTreeMap<Vec<u8>, Vec<u8>> =
        if atx.created_tables.iter().any(|t| t == table_key) {
            BTreeMap::new()
        } else {
            let tx = atx.tx.as_mut().unwrap();
            tx.scan_all(table_key)?.into_iter().collect()
        };
    for ((t, k), v_opt) in &atx.overlay {
        if t == table_key {
            match v_opt {
                Some(v) => {
                    base.insert(k.clone(), v.clone());
                }
                None => {
                    base.remove(k);
                }
            }
        }
    }
    Ok(base.into_iter().collect())
}

fn decode_and_project_scan_row(
    raw: &[u8],
    table_schema: &TableSchema,
    projection: &[usize],
    has_virtual: bool,
    params: &[Value],
) -> Result<Vec<Value>, ExecError> {
    if !has_virtual {
        return Ok(dinkydb_core::decode_row_projected(raw, projection)?);
    }
    let mut full_row = decode_row(raw)?;
    materialize_virtual_columns(table_schema, &mut full_row, params)?;
    Ok(projection
        .iter()
        .map(|&idx| full_row.get(idx).cloned().unwrap_or(Value::Null))
        .collect())
}

fn tx_scan_all_chunk(
    state: &mut EngineState,
    auto_tx: Option<&mut Transaction>,
    table_key: &str,
    after_key: Option<&[u8]>,
    limit: usize,
) -> Result<(KvRows, Option<Vec<u8>>), ExecError> {
    let limit = limit.max(1);
    if let Some(tx) = auto_tx {
        return Ok(tx.scan_all_chunk(table_key, after_key, limit)?);
    }
    let atx = state
        .active_tx
        .as_mut()
        .ok_or_else(|| ExecError::TxState("expected active transaction".into()))?;
    let is_new_table = atx.created_tables.iter().any(|t| t == table_key);

    let mut cur_after: Option<Vec<u8>> = after_key.map(|k| k.to_vec());
    loop {
        let (base, next_base_after) = if is_new_table {
            (Vec::new(), None)
        } else {
            let tx = atx.tx.as_mut().unwrap();
            tx.scan_all_chunk(table_key, cur_after.as_deref(), limit)?
        };
        let mut merged: BTreeMap<Vec<u8>, Vec<u8>> = base.into_iter().collect();
        if !atx.overlay.is_empty() {
            for ((t, k), v_opt) in &atx.overlay {
                if t == table_key
                    && cur_after.as_deref().is_none_or(|ak| k.as_slice() > ak)
                    && next_base_after
                        .as_deref()
                        .is_none_or(|upper| k.as_slice() <= upper)
                {
                    match v_opt {
                        Some(v) => {
                            merged.insert(k.clone(), v.clone());
                        }
                        None => {
                            merged.remove(k);
                        }
                    }
                }
            }
        }

        let mut out: KvRows = merged.into_iter().collect();
        if out.len() > limit {
            out.truncate(limit);
            let resume = out.last().map(|(k, _)| k.clone());
            return Ok((out, resume));
        }
        if out.is_empty() {
            if let Some(next_ak) = next_base_after {
                cur_after = Some(next_ak);
                continue;
            }
            return Ok((Vec::new(), None));
        }
        return Ok((out, next_base_after));
    }
}

fn tx_scan_range(
    state: &mut EngineState,
    auto_tx: Option<&mut Transaction>,
    table_key: &str,
    lo: &[u8],
    hi: &[u8],
) -> Result<KvRows, ExecError> {
    if lo > hi {
        return Ok(Vec::new());
    }
    if let Some(tx) = auto_tx {
        return Ok(tx.scan_range(table_key, lo, hi)?);
    }
    let atx = state
        .active_tx
        .as_mut()
        .ok_or_else(|| ExecError::TxState("expected active transaction".into()))?;
    let is_new_table = atx.created_tables.iter().any(|t| t == table_key);
    let mut merged: BTreeMap<Vec<u8>, Vec<u8>> = if is_new_table {
        BTreeMap::new()
    } else {
        let tx = atx.tx.as_mut().unwrap();
        tx.scan_range(table_key, lo, hi)?.into_iter().collect()
    };
    for ((t, k), v_opt) in &atx.overlay {
        if t == table_key && k.as_slice() >= lo && k.as_slice() <= hi {
            match v_opt {
                Some(v) => {
                    merged.insert(k.clone(), v.clone());
                }
                None => {
                    merged.remove(k);
                }
            }
        }
    }
    Ok(merged.into_iter().collect())
}

fn tx_put(
    state: &mut EngineState,
    auto_tx: Option<&mut Transaction>,
    table_key: &str,
    key: &[u8],
    value: &[u8],
) -> Result<(), ExecError> {
    if let Some(tx) = auto_tx {
        tx.put(table_key, key, value)?;
        return Ok(());
    }
    let atx = state
        .active_tx
        .as_mut()
        .ok_or_else(|| ExecError::TxState("expected active transaction".into()))?;
    atx.overlay
        .insert((table_key.to_string(), key.to_vec()), Some(value.to_vec()));
    Ok(())
}

fn tx_delete(
    state: &mut EngineState,
    auto_tx: Option<&mut Transaction>,
    table_key: &str,
    key: &[u8],
) -> Result<(), ExecError> {
    if let Some(tx) = auto_tx {
        tx.delete(table_key, key)?;
        return Ok(());
    }
    let atx = state
        .active_tx
        .as_mut()
        .ok_or_else(|| ExecError::TxState("expected active transaction".into()))?;
    atx.overlay
        .insert((table_key.to_string(), key.to_vec()), None);
    Ok(())
}

// ======================================================================
// Optimizer & Live View Compilation Helpers
// ======================================================================

struct OptimizerCtxOwner {
    live_views: HashMap<String, Vec<String>>,
    pax_tables: HashSet<String>,
    rtree_tables: HashMap<String, Vec<(String, String)>>,
    indexes: Vec<IndexInfo>,
    attached_catalogs: HashMap<String, SchemaCatalog>,
}

impl OptimizerCtxOwner {
    fn from_state(state: &EngineState) -> Self {
        let live_views = state
            .live_view_meta
            .iter()
            .map(|(k, m)| (k.clone(), m.output_columns.clone()))
            .collect();
        let pax_tables = state.pax_segments.keys().cloned().collect();
        let rtree_tables = state
            .rtrees
            .iter()
            .map(|(k, rm)| (k.clone(), rm.read().unwrap().dim_cols.clone()))
            .collect();
        let indexes = state
            .indexes
            .values()
            .map(|idx| IndexInfo {
                name: idx.name.clone(),
                table: idx.table.clone(),
                unique: idx.unique,
                method: idx.method,
                columns: idx
                    .columns
                    .iter()
                    .cloned()
                    .zip(idx.orders.iter().copied())
                    .collect(),
                collations: idx.collations.clone(),
                has_where_clause: idx.where_clause.is_some(),
            })
            .collect();
        let attached_catalogs = state
            .attached_dbs
            .iter()
            .map(|(k, eng)| (k.clone(), (*eng.state.lock().unwrap().catalog).clone()))
            .collect();
        Self {
            live_views,
            pax_tables,
            rtree_tables,
            indexes,
            attached_catalogs,
        }
    }

    fn as_ctx<'a>(
        &'a self,
        state: &'a EngineState,
        cte_schemas: &'a HashMap<String, Vec<String>>,
    ) -> OptimizerContext<'a> {
        OptimizerContext {
            catalog: &state.catalog,
            temp_catalog: &state.temp_catalog,
            attached_catalogs: &self.attached_catalogs,
            live_views: &self.live_views,
            pax_tables: &self.pax_tables,
            rtree_tables: &self.rtree_tables,
            indexes: &self.indexes,
            stats: &state.table_stats,
            cte_schemas,
            in_active_tx: state.active_tx.is_some(),
        }
    }
}

fn derive_cte_schemas(
    state: &EngineState,
    query: &Query,
) -> Result<HashMap<String, Vec<String>>, ExecError> {
    let mut cte_schemas = HashMap::new();
    let owner = OptimizerCtxOwner::from_state(state);
    if let Some(with) = &query.with {
        for cte in &with.ctes {
            let key = cte.name.to_ascii_lowercase();
            let cols = if !cte.columns.is_empty() {
                cte.columns.clone()
            } else {
                let ctx = owner.as_ctx(state, &cte_schemas);
                let plan = optimize_query(&cte.query, &ctx)?;
                plan.schema().output_names()
            };
            cte_schemas.insert(key, cols);
        }
    }
    Ok(cte_schemas)
}

/// Compiles a `CREATE LIVE VIEW` AST into a `dinkydb_ivm::LiveViewDef` and output projection layout.
fn compile_live_view(
    catalog: &SchemaCatalog,
    cv: &CreateViewStmt,
) -> Result<(LiveViewDef, LiveViewMeta), ExecError> {
    let SetExpr::Select(sel) = &cv.query.body else {
        return Err(ExecError::Unsupported(
            "CREATE LIVE VIEW requires a single-table SELECT query".into(),
        ));
    };
    if sel.from.len() != 1 || !sel.from[0].joins.is_empty() {
        return Err(ExecError::Unsupported(
            "CREATE LIVE VIEW currently supports a single base table".into(),
        ));
    }
    let TableFactor::Table {
        schema: _,
        name: src_name,
        alias: _,
    } = &sel.from[0].relation
    else {
        return Err(ExecError::Unsupported(
            "CREATE LIVE VIEW source must be a base table".into(),
        ));
    };
    let table = catalog
        .get_table(src_name)
        .ok_or_else(|| ExecError::TableNotFound(src_name.clone()))?;
    let source_table = table.name.to_ascii_lowercase();

    // 1. Translate optional WHERE clause into `dinkydb_ivm::RowFilter`.
    let filter = match &sel.where_clause {
        Some(pred) => Some(expr_to_row_filter(&fold_constants(pred), table)?),
        None => None,
    };

    // 2. Resolve GROUP BY column indices.
    let mut group_by_cols = Vec::with_capacity(sel.group_by.len());
    for gb in &sel.group_by {
        let idx = resolve_table_col_expr(gb, table)?;
        group_by_cols.push(idx);
    }

    // 3. Map projection items to group keys and incremental `AggSpec`s.
    let mut aggs: Vec<(String, AggSpec)> = Vec::new();
    let mut output_columns: Vec<String> = Vec::new();
    let mut layout: Vec<LiveViewOutputCol> = Vec::new();

    for item in &sel.projection {
        let SelectItem::Expr { expr, alias } = item else {
            return Err(ExecError::Unsupported(
                "wildcard '*' is not supported in CREATE LIVE VIEW projection".into(),
            ));
        };
        let col_label = alias.clone().unwrap_or_else(|| default_expr_name(expr));
        if let Ok(col_idx) = resolve_table_col_expr(expr, table) {
            let gb_pos = group_by_cols
                .iter()
                .position(|&c| c == col_idx)
                .ok_or_else(|| {
                    ExecError::TypeError(format!(
                        "column '{}' in LIVE VIEW projection must appear in GROUP BY",
                        table.columns[col_idx].name
                    ))
                })?;
            layout.push(LiveViewOutputCol::GroupKey(gb_pos));
            output_columns.push(col_label);
        } else {
            let spec = expr_to_agg_spec(&fold_constants(expr), table)?;
            let agg_pos = aggs.len();
            aggs.push((col_label.clone(), spec));
            layout.push(LiveViewOutputCol::Agg(agg_pos));
            output_columns.push(col_label);
        }
    }

    let canonical_name = cv.name.to_ascii_lowercase();
    let def = LiveViewDef {
        name: canonical_name.clone(),
        source_table: source_table.clone(),
        filter,
        group_by_cols,
        aggs,
    };
    let meta = LiveViewMeta {
        canonical_name,
        source_table,
        output_columns,
        layout,
    };
    Ok((def, meta))
}

fn resolve_table_col_expr(expr: &Expr, table: &TableSchema) -> Result<usize, ExecError> {
    match expr {
        Expr::Column(ColumnRef { column, .. }) => table
            .column_index(column)
            .ok_or_else(|| ExecError::ColumnNotFound(column.clone())),
        Expr::Nested(inner) => resolve_table_col_expr(inner, table),
        _ => Err(ExecError::Unsupported(
            "expected table column reference".into(),
        )),
    }
}

fn expr_to_row_filter(expr: &Expr, table: &TableSchema) -> Result<RowFilter, ExecError> {
    match expr {
        Expr::Nested(inner) => expr_to_row_filter(inner, table),
        Expr::Binary {
            left,
            op: BinaryOp::And,
            right,
        } => Ok(RowFilter::and(
            expr_to_row_filter(left, table)?,
            expr_to_row_filter(right, table)?,
        )),
        Expr::Binary {
            left,
            op: BinaryOp::Or,
            right,
        } => Ok(RowFilter::or(
            expr_to_row_filter(left, table)?,
            expr_to_row_filter(right, table)?,
        )),
        Expr::Binary { left, op, right } => {
            if let (Ok(col_idx), Expr::Literal(lit)) =
                (resolve_table_col_expr(left, table), unwrap_expr(right))
            {
                let val = coerce_for_column(&table.columns[col_idx], false, lit.to_value())?;
                return make_cmp_filter(col_idx, *op, val);
            }
            if let (Expr::Literal(lit), Ok(col_idx)) =
                (unwrap_expr(left), resolve_table_col_expr(right, table))
            {
                let val = coerce_for_column(&table.columns[col_idx], false, lit.to_value())?;
                let flipped = match op {
                    BinaryOp::Lt => BinaryOp::Gt,
                    BinaryOp::LtEq => BinaryOp::GtEq,
                    BinaryOp::Gt => BinaryOp::Lt,
                    BinaryOp::GtEq => BinaryOp::LtEq,
                    other => *other,
                };
                return make_cmp_filter(col_idx, flipped, val);
            }
            Err(ExecError::Unsupported(
                "LIVE VIEW WHERE filter requires column-to-literal comparisons".into(),
            ))
        }
        _ => Err(ExecError::Unsupported(
            "unsupported WHERE predicate in CREATE LIVE VIEW".into(),
        )),
    }
}

fn make_cmp_filter(col_idx: usize, op: BinaryOp, val: Value) -> Result<RowFilter, ExecError> {
    match op {
        BinaryOp::Eq => Ok(RowFilter::eq(col_idx, val)),
        BinaryOp::NotEq => Ok(RowFilter::ne(col_idx, val)),
        BinaryOp::Gt => Ok(RowFilter::gt(col_idx, val)),
        BinaryOp::GtEq => Ok(RowFilter::ge(col_idx, val)),
        BinaryOp::Lt => Ok(RowFilter::lt(col_idx, val)),
        BinaryOp::LtEq => Ok(RowFilter::le(col_idx, val)),
        _ => Err(ExecError::Unsupported(
            "unsupported operator in LIVE VIEW WHERE filter".into(),
        )),
    }
}

fn expr_to_agg_spec(expr: &Expr, table: &TableSchema) -> Result<AggSpec, ExecError> {
    let Expr::FunctionCall { name, args, .. } = unwrap_expr(expr) else {
        return Err(ExecError::Unsupported(
            "LIVE VIEW projection item must be a GROUP BY column or aggregate function".into(),
        ));
    };
    match name.to_ascii_uppercase().as_str() {
        "COUNT" => match args.first() {
            Some(FunctionArg::Wildcard) => Ok(AggSpec::CountAll),
            Some(FunctionArg::Expr(e)) => {
                let col_idx = resolve_table_col_expr(e, table)?;
                Ok(AggSpec::CountCol(col_idx))
            }
            None => Err(ExecError::TypeError("COUNT requires an argument".into())),
        },
        "SUM" => {
            let Some(FunctionArg::Expr(arg_expr)) = args.first() else {
                return Err(ExecError::TypeError(
                    "SUM requires an expression argument".into(),
                ));
            };
            // Support `SUM(CASE WHEN col = lit THEN 1 ELSE 0 END)` -> `AggSpec::CountWhereEq`!
            if let Some(spec) = try_case_count_where_eq(arg_expr, table)? {
                return Ok(spec);
            }
            let col_idx = resolve_table_col_expr(arg_expr, table)?;
            match table.columns[col_idx].data_type {
                DataType::Int => Ok(AggSpec::SumInt(col_idx)),
                _ => Ok(AggSpec::SumFloat(col_idx)),
            }
        }
        "AVG" => {
            let Some(FunctionArg::Expr(e)) = args.first() else {
                return Err(ExecError::TypeError(
                    "AVG requires a column argument".into(),
                ));
            };
            let col_idx = resolve_table_col_expr(e, table)?;
            Ok(AggSpec::AvgFloat(col_idx))
        }
        "MIN" => {
            let Some(FunctionArg::Expr(e)) = args.first() else {
                return Err(ExecError::TypeError(
                    "MIN requires a column argument".into(),
                ));
            };
            let col_idx = resolve_table_col_expr(e, table)?;
            Ok(AggSpec::Min(col_idx))
        }
        "MAX" => {
            let Some(FunctionArg::Expr(e)) = args.first() else {
                return Err(ExecError::TypeError(
                    "MAX requires a column argument".into(),
                ));
            };
            let col_idx = resolve_table_col_expr(e, table)?;
            Ok(AggSpec::Max(col_idx))
        }
        other => Err(ExecError::Unsupported(format!(
            "unsupported aggregate '{other}' in CREATE LIVE VIEW"
        ))),
    }
}

fn try_case_count_where_eq(expr: &Expr, table: &TableSchema) -> Result<Option<AggSpec>, ExecError> {
    let Expr::Case {
        operand,
        when_clauses,
        else_clause,
    } = unwrap_expr(expr)
    else {
        return Ok(None);
    };
    if when_clauses.len() != 1 {
        return Ok(None);
    }
    let (when_e, then_e) = &when_clauses[0];
    let then_is_one = matches!(unwrap_expr(then_e), Expr::Literal(Literal::Int(1)));
    let else_is_zero_or_none = matches!(
        else_clause.as_deref().map(unwrap_expr),
        None | Some(Expr::Literal(Literal::Int(0)))
    );
    if !then_is_one || !else_is_zero_or_none {
        return Ok(None);
    }
    if let Some(op_e) = operand {
        if let (Ok(col_idx), Expr::Literal(lit)) =
            (resolve_table_col_expr(op_e, table), unwrap_expr(when_e))
        {
            let val = coerce_for_column(&table.columns[col_idx], false, lit.to_value())?;
            return Ok(Some(AggSpec::CountWhereEq {
                col: col_idx,
                target: OrderedValue(val),
            }));
        }
    } else if let Expr::Binary {
        left,
        op: BinaryOp::Eq,
        right,
    } = unwrap_expr(when_e)
    {
        if let (Ok(col_idx), Expr::Literal(lit)) =
            (resolve_table_col_expr(left, table), unwrap_expr(right))
        {
            let val = coerce_for_column(&table.columns[col_idx], false, lit.to_value())?;
            return Ok(Some(AggSpec::CountWhereEq {
                col: col_idx,
                target: OrderedValue(val),
            }));
        }
    }
    Ok(None)
}

fn unwrap_expr(expr: &Expr) -> &Expr {
    match expr {
        Expr::Nested(inner) => unwrap_expr(inner),
        other => other,
    }
}

// ======================================================================
// Runtime Aggregation, Window, SetOp, Key Encoding & Schema Helpers
// ======================================================================

enum RuntimeAgg {
    CountAll(i64),
    Count {
        distinct: bool,
        count: i64,
        seen: HashSet<GroupKey>,
    },
    Sum {
        distinct: bool,
        int_sum: i128,
        dec_sum: Option<(i128, u8)>,
        has_decimal: bool,
        float_sum: f64,
        has_float: bool,
        count: usize,
        seen: HashSet<GroupKey>,
    },
    Avg {
        distinct: bool,
        dec_sum: Option<(i128, u8)>,
        has_decimal: bool,
        sum: f64,
        has_float: bool,
        count: usize,
        seen: HashSet<GroupKey>,
    },
    Min(Option<Value>),
    Max(Option<Value>),
    GroupConcat {
        distinct: bool,
        separator: String,
        values: Vec<String>,
        seen: HashSet<String>,
    },
}

impl RuntimeAgg {
    fn from_expr(expr: &Expr) -> Self {
        let Expr::FunctionCall {
            name,
            distinct,
            args,
            ..
        } = expr
        else {
            return Self::CountAll(0);
        };
        match name.to_ascii_uppercase().as_str() {
            "COUNT" => {
                if matches!(args.first(), Some(FunctionArg::Wildcard)) {
                    Self::CountAll(0)
                } else {
                    Self::Count {
                        distinct: *distinct,
                        count: 0,
                        seen: HashSet::new(),
                    }
                }
            }
            "SUM" => Self::Sum {
                distinct: *distinct,
                int_sum: 0,
                dec_sum: None,
                has_decimal: false,
                float_sum: 0.0,
                has_float: false,
                count: 0,
                seen: HashSet::new(),
            },
            "AVG" => Self::Avg {
                distinct: *distinct,
                dec_sum: None,
                has_decimal: false,
                sum: 0.0,
                has_float: false,
                count: 0,
                seen: HashSet::new(),
            },
            "MIN" => Self::Min(None),
            "MAX" => Self::Max(None),
            "GROUP_CONCAT" => {
                let separator = match args.get(1) {
                    Some(FunctionArg::Expr(Expr::Literal(Literal::Text(s)))) => s.clone(),
                    _ => ",".to_string(),
                };
                Self::GroupConcat {
                    distinct: *distinct,
                    separator,
                    values: Vec::new(),
                    seen: HashSet::new(),
                }
            }
            _ => Self::CountAll(0),
        }
    }

    fn update(
        &mut self,
        expr: &Expr,
        schema: &RowSchema,
        row: &[Value],
        params: &[Value],
    ) -> Result<(), ExecError> {
        let Expr::FunctionCall { args, .. } = expr else {
            return Ok(());
        };
        if let Self::CountAll(c) = self {
            *c += 1;
            return Ok(());
        }
        let Some(FunctionArg::Expr(arg_e)) = args.first() else {
            return Ok(());
        };
        let val = eval_expr_row(arg_e, schema, row, params, None)?;
        if matches!(val, Value::Null) {
            return Ok(());
        }
        match self {
            Self::CountAll(_) => unreachable!(),
            Self::Count {
                distinct,
                count,
                seen,
            } => {
                if !*distinct || seen.insert(GroupKey::from_values(&[val])) {
                    *count += 1;
                }
            }
            Self::Sum {
                distinct,
                int_sum,
                dec_sum,
                has_decimal,
                float_sum,
                has_float,
                count,
                seen,
            } => {
                if *distinct && !seen.insert(GroupKey::from_values(std::slice::from_ref(&val))) {
                    return Ok(());
                }
                match val {
                    Value::Int(i) => {
                        *int_sum += i128::from(i);
                        *float_sum += i as f64;
                        if *has_decimal {
                            let (cm, cs) = dec_sum.unwrap_or((0, 0));
                            *dec_sum = decimal_add(cm, cs, i128::from(i), 0);
                        }
                        *count += 1;
                    }
                    Value::Decimal(m, s) => {
                        if !*has_decimal {
                            *has_decimal = true;
                            let seed = (*int_sum, 0u8);
                            *dec_sum = decimal_add(seed.0, seed.1, m, s);
                        } else {
                            let (cm, cs) = dec_sum.unwrap_or((0, 0));
                            *dec_sum = decimal_add(cm, cs, m, s);
                        }
                        *float_sum += dinkydb_core::decimal_to_f64(m, s);
                        *count += 1;
                    }
                    Value::Float(f) => {
                        *has_float = true;
                        *float_sum += f;
                        *count += 1;
                    }
                    other => {
                        return Err(ExecError::TypeError(format!(
                            "SUM expects numeric value, got {other:?}"
                        )));
                    }
                }
            }
            Self::Avg {
                distinct,
                dec_sum,
                has_decimal,
                sum,
                has_float,
                count,
                seen,
            } => {
                if *distinct && !seen.insert(GroupKey::from_values(std::slice::from_ref(&val))) {
                    return Ok(());
                }
                match &val {
                    Value::Decimal(m, s) => {
                        if !*has_decimal {
                            *has_decimal = true;
                            let seed = if *count > 0 && !*has_float {
                                dinkydb_core::parse_decimal_str(&format!("{}", *sum))
                                    .unwrap_or((0, 0))
                            } else {
                                (0, 0)
                            };
                            *dec_sum = decimal_add(seed.0, seed.1, *m, *s);
                        } else {
                            let (cm, cs) = dec_sum.unwrap_or((0, 0));
                            *dec_sum = decimal_add(cm, cs, *m, *s);
                        }
                    }
                    Value::Int(i) if *has_decimal => {
                        let (cm, cs) = dec_sum.unwrap_or((0, 0));
                        *dec_sum = decimal_add(cm, cs, i128::from(*i), 0);
                    }
                    Value::Float(_) => *has_float = true,
                    _ => {}
                }
                let x = as_f64(&val).ok_or_else(|| {
                    ExecError::TypeError(format!("AVG expects numeric value, got {val:?}"))
                })?;
                *sum += x;
                *count += 1;
            }
            Self::Min(cur) => {
                let replace = match cur {
                    None => true,
                    Some(existing) => compare_values_for_sort(&val, existing) == Ordering::Less,
                };
                if replace {
                    *cur = Some(val);
                }
            }
            Self::Max(cur) => {
                let replace = match cur {
                    None => true,
                    Some(existing) => compare_values_for_sort(&val, existing) == Ordering::Greater,
                };
                if replace {
                    *cur = Some(val);
                }
            }
            Self::GroupConcat {
                distinct,
                values,
                seen,
                ..
            } => {
                let s = crate::expr::value_to_string(&val);
                if !*distinct || seen.insert(s.clone()) {
                    values.push(s);
                }
            }
        }
        Ok(())
    }

    fn finalize(&self) -> Value {
        match self {
            Self::CountAll(c) => Value::Int(*c),
            Self::Count { count, .. } => Value::Int(*count),
            Self::Sum {
                int_sum,
                dec_sum,
                has_decimal,
                float_sum,
                has_float,
                count,
                ..
            } => {
                if *count == 0 {
                    Value::Null
                } else if *has_float {
                    Value::Float(*float_sum)
                } else if *has_decimal {
                    if let Some((m, s)) = *dec_sum {
                        Value::Decimal(m, s)
                    } else {
                        Value::Float(*float_sum)
                    }
                } else {
                    Value::Int(*int_sum as i64)
                }
            }
            Self::Avg {
                dec_sum,
                has_decimal,
                sum,
                has_float,
                count,
                ..
            } => {
                if *count == 0 {
                    Value::Null
                } else if *has_decimal && !*has_float {
                    dec_sum
                        .and_then(|(m, s)| decimal_div(m, s, *count as i128, 0))
                        .map(|(m, s)| Value::Decimal(m, s))
                        .unwrap_or_else(|| Value::Float(*sum / (*count as f64)))
                } else {
                    Value::Float(*sum / (*count as f64))
                }
            }
            Self::Min(v) | Self::Max(v) => v.clone().unwrap_or(Value::Null),
            Self::GroupConcat {
                separator, values, ..
            } => {
                if values.is_empty() {
                    Value::Null
                } else {
                    Value::Text(values.join(separator))
                }
            }
        }
    }
}

fn compute_slice_agg(func: &str, args: &[FunctionArg], vals: &[Value]) -> Value {
    match func {
        "COUNT" => {
            if matches!(args.first(), Some(FunctionArg::Wildcard) | None) {
                Value::Int(vals.len() as i64)
            } else {
                Value::Int(vals.iter().filter(|v| !matches!(v, Value::Null)).count() as i64)
            }
        }
        "SUM" => {
            let mut int_sum = 0i128;
            let mut dec_sum: Option<(i128, u8)> = None;
            let mut has_decimal = false;
            let mut float_sum = 0.0f64;
            let mut has_float = false;
            let mut count = 0usize;
            for v in vals {
                match v {
                    Value::Int(i) => {
                        int_sum += i128::from(*i);
                        float_sum += *i as f64;
                        if has_decimal {
                            let (cm, cs) = dec_sum.unwrap_or((0, 0));
                            dec_sum = decimal_add(cm, cs, i128::from(*i), 0);
                        }
                        count += 1;
                    }
                    Value::Decimal(m, s) => {
                        if !has_decimal {
                            has_decimal = true;
                            dec_sum = decimal_add(int_sum, 0, *m, *s);
                        } else {
                            let (cm, cs) = dec_sum.unwrap_or((0, 0));
                            dec_sum = decimal_add(cm, cs, *m, *s);
                        }
                        float_sum += dinkydb_core::decimal_to_f64(*m, *s);
                        count += 1;
                    }
                    Value::Float(f) => {
                        has_float = true;
                        float_sum += *f;
                        count += 1;
                    }
                    _ => {}
                }
            }
            if count == 0 {
                Value::Null
            } else if has_float {
                Value::Float(float_sum)
            } else if has_decimal {
                dec_sum
                    .map(|(m, s)| Value::Decimal(m, s))
                    .unwrap_or(Value::Float(float_sum))
            } else {
                Value::Int(int_sum as i64)
            }
        }
        "AVG" => {
            let mut dec_sum: Option<(i128, u8)> = None;
            let mut has_decimal = false;
            let mut has_float = false;
            let mut sum = 0.0f64;
            let mut count = 0usize;
            for v in vals {
                match v {
                    Value::Decimal(m, s) => {
                        if !has_decimal {
                            has_decimal = true;
                            let seed = if count > 0 && !has_float {
                                dinkydb_core::parse_decimal_str(&format!("{sum}")).unwrap_or((0, 0))
                            } else {
                                (0, 0)
                            };
                            dec_sum = decimal_add(seed.0, seed.1, *m, *s);
                        } else {
                            let (cm, cs) = dec_sum.unwrap_or((0, 0));
                            dec_sum = decimal_add(cm, cs, *m, *s);
                        }
                    }
                    Value::Int(i) if has_decimal => {
                        let (cm, cs) = dec_sum.unwrap_or((0, 0));
                        dec_sum = decimal_add(cm, cs, i128::from(*i), 0);
                    }
                    Value::Float(_) => has_float = true,
                    _ => {}
                }
                if let Some(x) = as_f64(v) {
                    sum += x;
                    count += 1;
                }
            }
            if count == 0 {
                Value::Null
            } else if has_decimal && !has_float {
                dec_sum
                    .and_then(|(m, s)| decimal_div(m, s, count as i128, 0))
                    .map(|(m, s)| Value::Decimal(m, s))
                    .unwrap_or(Value::Float(sum / (count as f64)))
            } else {
                Value::Float(sum / (count as f64))
            }
        }
        "MIN" => vals
            .iter()
            .filter(|v| !matches!(v, Value::Null))
            .min_by(|a, b| compare_values_for_sort(a, b))
            .cloned()
            .unwrap_or(Value::Null),
        "MAX" => vals
            .iter()
            .filter(|v| !matches!(v, Value::Null))
            .max_by(|a, b| compare_values_for_sort(a, b))
            .cloned()
            .unwrap_or(Value::Null),
        _ => Value::Null,
    }
}

fn substitute_agg_and_gb(expr: &Expr, group_by: &[Expr], agg_exprs: &[Expr]) -> Expr {
    if let Some(i) = agg_exprs.iter().position(|a| a == expr) {
        return Expr::Column(ColumnRef {
            table: None,
            column: format!("__agg_{i}"),
        });
    }
    if let Some(i) = group_by.iter().position(|g| g == expr) {
        match &group_by[i] {
            Expr::Column(cr) => return Expr::Column(cr.clone()),
            _ => {
                return Expr::Column(ColumnRef {
                    table: None,
                    column: format!("__gb_{i}"),
                });
            }
        }
    }
    match expr {
        Expr::Unary { op, expr } => Expr::Unary {
            op: *op,
            expr: Box::new(substitute_agg_and_gb(expr, group_by, agg_exprs)),
        },
        Expr::Binary { left, op, right } => Expr::Binary {
            left: Box::new(substitute_agg_and_gb(left, group_by, agg_exprs)),
            op: *op,
            right: Box::new(substitute_agg_and_gb(right, group_by, agg_exprs)),
        },
        Expr::IsNull { expr, negated } => Expr::IsNull {
            expr: Box::new(substitute_agg_and_gb(expr, group_by, agg_exprs)),
            negated: *negated,
        },
        Expr::Between {
            expr,
            low,
            high,
            negated,
        } => Expr::Between {
            expr: Box::new(substitute_agg_and_gb(expr, group_by, agg_exprs)),
            low: Box::new(substitute_agg_and_gb(low, group_by, agg_exprs)),
            high: Box::new(substitute_agg_and_gb(high, group_by, agg_exprs)),
            negated: *negated,
        },
        Expr::InList {
            expr,
            list,
            negated,
        } => Expr::InList {
            expr: Box::new(substitute_agg_and_gb(expr, group_by, agg_exprs)),
            list: list
                .iter()
                .map(|e| substitute_agg_and_gb(e, group_by, agg_exprs))
                .collect(),
            negated: *negated,
        },
        Expr::Like {
            expr,
            pattern,
            negated,
        } => Expr::Like {
            expr: Box::new(substitute_agg_and_gb(expr, group_by, agg_exprs)),
            pattern: Box::new(substitute_agg_and_gb(pattern, group_by, agg_exprs)),
            negated: *negated,
        },
        Expr::Case {
            operand,
            when_clauses,
            else_clause,
        } => Expr::Case {
            operand: operand
                .as_ref()
                .map(|e| Box::new(substitute_agg_and_gb(e, group_by, agg_exprs))),
            when_clauses: when_clauses
                .iter()
                .map(|(w, t)| {
                    (
                        substitute_agg_and_gb(w, group_by, agg_exprs),
                        substitute_agg_and_gb(t, group_by, agg_exprs),
                    )
                })
                .collect(),
            else_clause: else_clause
                .as_ref()
                .map(|e| Box::new(substitute_agg_and_gb(e, group_by, agg_exprs))),
        },
        Expr::Cast { expr, data_type } => Expr::Cast {
            expr: Box::new(substitute_agg_and_gb(expr, group_by, agg_exprs)),
            data_type: *data_type,
        },
        Expr::FunctionCall {
            name,
            distinct,
            args,
            over,
        } => Expr::FunctionCall {
            name: name.clone(),
            distinct: *distinct,
            args: args
                .iter()
                .map(|a| match a {
                    FunctionArg::Wildcard => FunctionArg::Wildcard,
                    FunctionArg::Expr(e) => {
                        FunctionArg::Expr(substitute_agg_and_gb(e, group_by, agg_exprs))
                    }
                })
                .collect(),
            over: over.clone(),
        },
        Expr::Nested(inner) => substitute_agg_and_gb(inner, group_by, agg_exprs),
        other => other.clone(),
    }
}

fn substitute_window_exprs(expr: &Expr, win_map: &[(&Expr, usize)]) -> Expr {
    if let Some((i, _)) = win_map.iter().enumerate().find(|(_, (we, _))| *we == expr) {
        return Expr::Column(ColumnRef {
            table: None,
            column: format!("__win_{i}"),
        });
    }
    match expr {
        Expr::Unary { op, expr } => Expr::Unary {
            op: *op,
            expr: Box::new(substitute_window_exprs(expr, win_map)),
        },
        Expr::Binary { left, op, right } => Expr::Binary {
            left: Box::new(substitute_window_exprs(left, win_map)),
            op: *op,
            right: Box::new(substitute_window_exprs(right, win_map)),
        },
        Expr::Cast { expr, data_type } => Expr::Cast {
            expr: Box::new(substitute_window_exprs(expr, win_map)),
            data_type: *data_type,
        },
        Expr::FunctionCall {
            name,
            distinct,
            args,
            over,
        } => Expr::FunctionCall {
            name: name.clone(),
            distinct: *distinct,
            args: args
                .iter()
                .map(|a| match a {
                    FunctionArg::Wildcard => FunctionArg::Wildcard,
                    FunctionArg::Expr(e) => FunctionArg::Expr(substitute_window_exprs(e, win_map)),
                })
                .collect(),
            over: over.clone(),
        },
        Expr::Case {
            operand,
            when_clauses,
            else_clause,
        } => Expr::Case {
            operand: operand
                .as_ref()
                .map(|e| Box::new(substitute_window_exprs(e, win_map))),
            when_clauses: when_clauses
                .iter()
                .map(|(w, t)| {
                    (
                        substitute_window_exprs(w, win_map),
                        substitute_window_exprs(t, win_map),
                    )
                })
                .collect(),
            else_clause: else_clause
                .as_ref()
                .map(|e| Box::new(substitute_window_exprs(e, win_map))),
        },
        Expr::Nested(inner) => substitute_window_exprs(inner, win_map),
        other => other.clone(),
    }
}

fn eval_set_op(
    op: SetOperator,
    all: bool,
    left: Vec<Vec<Value>>,
    right: Vec<Vec<Value>>,
) -> Vec<Vec<Value>> {
    match op {
        SetOperator::Union => {
            if all {
                let mut out = left;
                out.extend(right);
                out
            } else {
                let mut seen = HashSet::new();
                let mut out = Vec::new();
                for r in left.into_iter().chain(right) {
                    if seen.insert(GroupKey::from_values(&r)) {
                        out.push(r);
                    }
                }
                out
            }
        }
        SetOperator::Intersect => {
            let mut right_counts: HashMap<GroupKey, usize> = HashMap::new();
            for r in right {
                *right_counts.entry(GroupKey::from_values(&r)).or_insert(0) += 1;
            }
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for r in left {
                let gk = GroupKey::from_values(&r);
                if let Some(cnt) = right_counts.get_mut(&gk) {
                    if *cnt > 0 {
                        if all {
                            *cnt -= 1;
                            out.push(r);
                        } else if seen.insert(gk) {
                            out.push(r);
                        }
                    }
                }
            }
            out
        }
        SetOperator::Except => {
            let mut right_counts: HashMap<GroupKey, usize> = HashMap::new();
            for r in right {
                *right_counts.entry(GroupKey::from_values(&r)).or_insert(0) += 1;
            }
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for r in left {
                let gk = GroupKey::from_values(&r);
                if all {
                    if let Some(cnt) = right_counts.get_mut(&gk) {
                        if *cnt > 0 {
                            *cnt -= 1;
                            continue;
                        }
                    }
                    out.push(r);
                } else if !right_counts.contains_key(&gk) && seen.insert(gk) {
                    out.push(r);
                }
            }
            out
        }
    }
}

fn normalize_index_val(val: &Value, collation: Option<&str>) -> Value {
    match val {
        Value::Text(s) => Value::Text(normalize_index_text(collation, s)),
        other => other.clone(),
    }
}

fn resolve_order_collations(
    order_by: &[OrderByExpr],
    schema: &RowSchema,
    registry: &CollationRegistry,
) -> Result<Vec<Option<String>>, ExecError> {
    let mut out = Vec::with_capacity(order_by.len());
    for ob in order_by {
        let eff = ob
            .collation
            .as_deref()
            .or_else(|| infer_expr_collation(&ob.expr, schema));
        if let Some(c) = eff {
            registry.validate(c)?;
        }
        out.push(eff.map(|s| s.to_string()));
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn resolve_window_frame(
    frame: Option<&WindowFrame>,
    pos: usize,
    part_len: usize,
    part_indices: &[usize],
    sort_keys: &HashMap<usize, Vec<Value>>,
    order_by: &[OrderByExpr],
    order_colls: &[Option<String>],
    peer_groups: &[(usize, usize)],
    row_to_group: &[usize],
    schema: &RowSchema,
    row: &[Value],
    params: &[Value],
    registry: &CollationRegistry,
) -> Result<(usize, usize), ExecError> {
    if part_len == 0 {
        return Ok((0, 0));
    }
    let Some(f) = frame else {
        if order_by.is_empty() {
            return Ok((0, part_len));
        }
        let g = row_to_group[pos];
        return Ok((0, peer_groups[g].1));
    };

    let eval_offset_usize = |e: &Expr| -> Result<usize, ExecError> {
        let v = eval_expr_row_collated(e, schema, row, params, None, Some(registry))?;
        match v {
            Value::Int(k) if k >= 0 => Ok(k as usize),
            Value::Int(_) => Err(ExecError::Runtime(
                "window frame offset must be non-negative".into(),
            )),
            _ => Err(ExecError::TypeError(
                "window frame offset must be an integer".into(),
            )),
        }
    };

    let end_bound = f.end.as_ref().unwrap_or(&WindowFrameBound::CurrentRow);
    match f.units {
        WindowFrameUnits::Rows => {
            let start = match &f.start {
                WindowFrameBound::UnboundedPreceding => 0,
                WindowFrameBound::Preceding(e) => pos.saturating_sub(eval_offset_usize(e)?),
                WindowFrameBound::CurrentRow => pos,
                WindowFrameBound::Following(e) => {
                    pos.saturating_add(eval_offset_usize(e)?).min(part_len)
                }
                WindowFrameBound::UnboundedFollowing => part_len,
            };
            let end = match end_bound {
                WindowFrameBound::UnboundedPreceding => 0,
                WindowFrameBound::Preceding(e) => {
                    let k = eval_offset_usize(e)?;
                    if k > pos {
                        0
                    } else {
                        pos - k + 1
                    }
                }
                WindowFrameBound::CurrentRow => (pos + 1).min(part_len),
                WindowFrameBound::Following(e) => pos
                    .saturating_add(eval_offset_usize(e)?)
                    .saturating_add(1)
                    .min(part_len),
                WindowFrameBound::UnboundedFollowing => part_len,
            };
            Ok((start, end))
        }
        WindowFrameUnits::Groups => {
            let g = row_to_group[pos];
            let ng = peer_groups.len();
            let start = match &f.start {
                WindowFrameBound::UnboundedPreceding => 0,
                WindowFrameBound::Preceding(e) => {
                    let k = eval_offset_usize(e)?;
                    peer_groups[g.saturating_sub(k)].0
                }
                WindowFrameBound::CurrentRow => peer_groups[g].0,
                WindowFrameBound::Following(e) => {
                    let k = eval_offset_usize(e)?;
                    if g.saturating_add(k) >= ng {
                        part_len
                    } else {
                        peer_groups[g + k].0
                    }
                }
                WindowFrameBound::UnboundedFollowing => part_len,
            };
            let end = match end_bound {
                WindowFrameBound::UnboundedPreceding => 0,
                WindowFrameBound::Preceding(e) => {
                    let k = eval_offset_usize(e)?;
                    if k > g {
                        0
                    } else {
                        peer_groups[g - k].1
                    }
                }
                WindowFrameBound::CurrentRow => peer_groups[g].1,
                WindowFrameBound::Following(e) => {
                    let k = eval_offset_usize(e)?;
                    peer_groups[g.saturating_add(k).min(ng - 1)].1
                }
                WindowFrameBound::UnboundedFollowing => part_len,
            };
            Ok((start, end))
        }
        WindowFrameUnits::Range => {
            let has_value_offset = matches!(
                (&f.start, end_bound),
                (
                    WindowFrameBound::Preceding(_) | WindowFrameBound::Following(_),
                    _
                ) | (
                    _,
                    WindowFrameBound::Preceding(_) | WindowFrameBound::Following(_)
                )
            );
            let g = row_to_group[pos];
            if !has_value_offset || order_by.is_empty() {
                let start = match &f.start {
                    WindowFrameBound::UnboundedPreceding => 0,
                    WindowFrameBound::CurrentRow => peer_groups[g].0,
                    WindowFrameBound::UnboundedFollowing => part_len,
                    _ => 0,
                };
                let end = match end_bound {
                    WindowFrameBound::UnboundedPreceding => 0,
                    WindowFrameBound::CurrentRow => peer_groups[g].1,
                    WindowFrameBound::UnboundedFollowing => part_len,
                    _ => part_len,
                };
                return Ok((start, end));
            }
            if order_by.len() != 1 {
                return Err(ExecError::Unsupported(
                    "RANGE frame with offset requires exactly one ORDER BY column".into(),
                ));
            }
            let cur_key = &sort_keys[&part_indices[pos]][0];
            if matches!(cur_key, Value::Null) {
                return Ok(peer_groups[g]);
            }
            let desc = matches!(order_by[0].order, Some(SortOrder::Desc));
            let coll = order_colls.first().and_then(|c| c.as_deref());
            let eval_nonneg_delta = |e: &Expr| -> Result<Value, ExecError> {
                let d = eval_expr_row_collated(e, schema, row, params, None, Some(registry))?;
                let neg = match &d {
                    Value::Int(i) => *i < 0,
                    Value::Float(fv) => *fv < 0.0 || fv.is_nan(),
                    Value::Decimal(m, _) => *m < 0,
                    _ => {
                        return Err(ExecError::TypeError(
                            "RANGE frame offset must be numeric".into(),
                        ));
                    }
                };
                if neg {
                    return Err(ExecError::Runtime(
                        "RANGE frame offset must be non-negative".into(),
                    ));
                }
                Ok(d)
            };
            // In ASC order, PRECEDING subtracts and FOLLOWING adds; DESC reverses both.
            let compute_bound = |is_following: bool, e: &Expr| -> Result<Value, ExecError> {
                let d = eval_nonneg_delta(e)?;
                let op = if is_following ^ desc {
                    BinaryOp::Add
                } else {
                    BinaryOp::Sub
                };
                eval_binary(op, cur_key, &d)
            };
            let matches_start = |v: &Value, bound: &WindowFrameBound| -> Result<bool, ExecError> {
                match bound {
                    WindowFrameBound::UnboundedPreceding => Ok(true),
                    WindowFrameBound::UnboundedFollowing => Ok(false),
                    WindowFrameBound::CurrentRow => {
                        if matches!(v, Value::Null) {
                            return Ok(false);
                        }
                        let ord = sql_compare_collated(v, cur_key, coll, Some(registry))?;
                        Ok(if desc {
                            ord != Ordering::Greater
                        } else {
                            ord != Ordering::Less
                        })
                    }
                    WindowFrameBound::Preceding(e) => {
                        if matches!(v, Value::Null) {
                            return Ok(false);
                        }
                        let b = compute_bound(false, e)?;
                        let ord = sql_compare_collated(v, &b, coll, Some(registry))?;
                        Ok(if desc {
                            ord != Ordering::Greater
                        } else {
                            ord != Ordering::Less
                        })
                    }
                    WindowFrameBound::Following(e) => {
                        if matches!(v, Value::Null) {
                            return Ok(false);
                        }
                        let b = compute_bound(true, e)?;
                        let ord = sql_compare_collated(v, &b, coll, Some(registry))?;
                        Ok(if desc {
                            ord != Ordering::Greater
                        } else {
                            ord != Ordering::Less
                        })
                    }
                }
            };
            let matches_end = |v: &Value, bound: &WindowFrameBound| -> Result<bool, ExecError> {
                match bound {
                    WindowFrameBound::UnboundedPreceding => Ok(false),
                    WindowFrameBound::UnboundedFollowing => Ok(true),
                    WindowFrameBound::CurrentRow => {
                        if matches!(v, Value::Null) {
                            return Ok(false);
                        }
                        let ord = sql_compare_collated(v, cur_key, coll, Some(registry))?;
                        Ok(if desc {
                            ord != Ordering::Less
                        } else {
                            ord != Ordering::Greater
                        })
                    }
                    WindowFrameBound::Preceding(e) => {
                        if matches!(v, Value::Null) {
                            return Ok(false);
                        }
                        let b = compute_bound(false, e)?;
                        let ord = sql_compare_collated(v, &b, coll, Some(registry))?;
                        Ok(if desc {
                            ord != Ordering::Less
                        } else {
                            ord != Ordering::Greater
                        })
                    }
                    WindowFrameBound::Following(e) => {
                        if matches!(v, Value::Null) {
                            return Ok(false);
                        }
                        let b = compute_bound(true, e)?;
                        let ord = sql_compare_collated(v, &b, coll, Some(registry))?;
                        Ok(if desc {
                            ord != Ordering::Less
                        } else {
                            ord != Ordering::Greater
                        })
                    }
                }
            };
            let mut start = part_len;
            let mut end = 0usize;
            for (idx_p, &ri_p) in part_indices.iter().enumerate() {
                let kv = &sort_keys[&ri_p][0];
                if matches_start(kv, &f.start)? && matches_end(kv, end_bound)? {
                    if start == part_len {
                        start = idx_p;
                    }
                    end = idx_p + 1;
                }
            }
            if start == part_len {
                Ok((0, 0))
            } else {
                Ok((start, end))
            }
        }
    }
}

fn compare_sort_key_slices(ka: &[Value], kb: &[Value], specs: &[OrderByExpr]) -> Ordering {
    for ((va, vb), spec) in ka.iter().zip(kb.iter()).zip(specs.iter()) {
        let desc = matches!(spec.order, Some(SortOrder::Desc));
        let nulls_first = match spec.nulls {
            Some(NullsOrder::First) => true,
            Some(NullsOrder::Last) => false,
            None => desc,
        };
        let ord = match (va, vb) {
            (Value::Null, Value::Null) => Ordering::Equal,
            (Value::Null, _) => {
                if nulls_first {
                    Ordering::Less
                } else {
                    Ordering::Greater
                }
            }
            (_, Value::Null) => {
                if nulls_first {
                    Ordering::Greater
                } else {
                    Ordering::Less
                }
            }
            _ => {
                let base = compare_values_for_sort(va, vb);
                if desc {
                    base.reverse()
                } else {
                    base
                }
            }
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

fn compare_sort_key_slices_collated(
    ka: &[Value],
    kb: &[Value],
    specs: &[OrderByExpr],
    colls: &[Option<String>],
    registry: &CollationRegistry,
) -> Ordering {
    for (((va, vb), spec), coll) in ka.iter().zip(kb.iter()).zip(specs.iter()).zip(colls.iter()) {
        let desc = matches!(spec.order, Some(SortOrder::Desc));
        let nulls_first = match spec.nulls {
            Some(NullsOrder::First) => true,
            Some(NullsOrder::Last) => false,
            None => desc,
        };
        let ord = match (va, vb) {
            (Value::Null, Value::Null) => Ordering::Equal,
            (Value::Null, _) => {
                if nulls_first {
                    Ordering::Less
                } else {
                    Ordering::Greater
                }
            }
            (_, Value::Null) => {
                if nulls_first {
                    Ordering::Greater
                } else {
                    Ordering::Less
                }
            }
            _ => {
                let base = sql_compare_collated(va, vb, coll.as_deref(), Some(registry))
                    .unwrap_or_else(|_| compare_values_for_sort(va, vb));
                if desc {
                    base.reverse()
                } else {
                    base
                }
            }
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

fn assemble_join_row(build_is_left: bool, build_row: &[Value], probe_row: &[Value]) -> Vec<Value> {
    let mut out = Vec::with_capacity(build_row.len() + probe_row.len());
    if build_is_left {
        out.extend(build_row.iter().cloned());
        out.extend(probe_row.iter().cloned());
    } else {
        out.extend(probe_row.iter().cloned());
        out.extend(build_row.iter().cloned());
    }
    out
}

/// Normalizes numeric join keys (`Int` <-> `Float` when exact, `Timestamp` <-> `Int`).
fn normalize_join_key(v: Value) -> Value {
    match v {
        Value::Timestamp(ts) => Value::Int(ts),
        other => other,
    }
}

fn intersect_sorted_u32(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(a.len().min(b.len()));
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            Ordering::Less => i += 1,
            Ordering::Greater => j += 1,
            Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out
}

fn table_row_schema(table: &TableSchema, alias: Option<&str>) -> RowSchema {
    let qualifier = alias.unwrap_or(&table.name);
    RowSchema::new(
        table
            .columns
            .iter()
            .map(|c| {
                ColumnBinding::new(Some(qualifier.to_string()), c.name.clone())
                    .with_collation(c.collation.clone())
            })
            .collect(),
    )
}

fn table_pk_indices(table: &TableSchema) -> Vec<usize> {
    table
        .columns
        .iter()
        .enumerate()
        .filter_map(|(i, c)| c.primary_key.then_some(i))
        .collect()
}

fn encode_single_pk(val: &Value) -> Vec<u8> {
    match val {
        Value::Int(i) | Value::Timestamp(i) => encode_i64_key(*i).to_vec(),
        Value::Text(s) => s.as_bytes().to_vec(),
        other => encode_row(std::slice::from_ref(other)),
    }
}

fn encode_explicit_pk(pk_indices: &[usize], row: &[Value]) -> Vec<u8> {
    debug_assert!(!pk_indices.is_empty());
    if pk_indices.len() == 1 {
        encode_single_pk(&row[pk_indices[0]])
    } else {
        let vals: Vec<Value> = pk_indices.iter().map(|&i| row[i].clone()).collect();
        encode_row(&vals)
    }
}

fn encode_row_pk(
    pk_indices: &[usize],
    row: &[Value],
    table_key: &str,
    next_seq_ids: &mut HashMap<String, u64>,
) -> Vec<u8> {
    if pk_indices.len() == 1 {
        encode_single_pk(&row[pk_indices[0]])
    } else if pk_indices.len() > 1 {
        let vals: Vec<Value> = pk_indices.iter().map(|&i| row[i].clone()).collect();
        encode_row(&vals)
    } else {
        let counter = next_seq_ids.entry(table_key.to_string()).or_insert(0);
        *counter += 1;
        encode_u64_key(*counter).to_vec()
    }
}

struct UniqueCheck {
    is_pk: bool,
    col_indices: Vec<usize>,
    col_names: Vec<String>,
    where_clause: Option<Expr>,
    /// Present when backed by a persistent `UNIQUE` B+Tree secondary index `"_dinky_idx_<name>"`.
    backing_index: Option<(String, Vec<SortOrder>, Vec<Option<String>>)>,
}

fn collect_unique_constraints(
    state: &EngineState,
    table: &TableSchema,
    table_key: &str,
    is_temp: bool,
) -> Vec<UniqueCheck> {
    let mut out = Vec::new();
    let pk_indices = table_pk_indices(table);
    if !pk_indices.is_empty() {
        out.push(UniqueCheck {
            is_pk: true,
            col_names: pk_indices
                .iter()
                .map(|&i| table.columns[i].name.clone())
                .collect(),
            col_indices: pk_indices,
            where_clause: None,
            backing_index: None,
        });
    }
    for (i, col) in table.columns.iter().enumerate() {
        if col.unique && !col.primary_key {
            out.push(UniqueCheck {
                is_pk: false,
                col_indices: vec![i],
                col_names: vec![col.name.clone()],
                where_clause: None,
                backing_index: None,
            });
        }
    }
    for c in &table.constraints {
        if let TableConstraint::Unique { columns, .. } = c {
            let idxs: Vec<usize> = columns
                .iter()
                .filter_map(|n| table.column_index(n))
                .collect();
            if !idxs.is_empty() {
                out.push(UniqueCheck {
                    is_pk: false,
                    col_indices: idxs,
                    col_names: columns.clone(),
                    where_clause: None,
                    backing_index: None,
                });
            }
        }
    }
    if !is_temp {
        for (idx_key, idx) in state.indexes.iter() {
            if idx.unique && idx.method == IndexMethod::BTree && idx.table == table_key {
                let idxs: Vec<usize> = idx
                    .columns
                    .iter()
                    .filter_map(|n| table.column_index(n))
                    .collect();
                if !idxs.is_empty() {
                    let all_norm = idx
                        .collations
                        .iter()
                        .all(|c| supports_index_normalization(c.as_deref()));
                    let backing_index = all_norm.then(|| {
                        (
                            index_table_name(idx_key),
                            idx.orders.clone(),
                            idx.collations.clone(),
                        )
                    });
                    out.push(UniqueCheck {
                        is_pk: false,
                        col_indices: idxs,
                        col_names: idx.columns.clone(),
                        where_clause: idx.where_clause.clone(),
                        backing_index,
                    });
                }
            }
        }
    }
    out
}

/// Registers an R-Tree virtual table's backing `TableSchema` and empty `RTreeMeta` in `EngineState`
/// (shared between `CREATE VIRTUAL TABLE` execution and catalog restart recovery).
fn register_virtual_table_in_state(
    state: &mut EngineState,
    cvt: &CreateVirtualTableStmt,
) -> Result<(), ExecError> {
    if !cvt.module.eq_ignore_ascii_case("rtree") {
        return Err(ExecError::Unsupported(format!(
            "virtual table module '{}'",
            cvt.module
        )));
    }
    if cvt.args.len() < 5 || cvt.args.len() % 2 == 0 {
        return Err(ExecError::Constraint(format!(
            "rtree '{}' requires (id_col, min_x, max_x, min_y, max_y [, min_z, max_z ...])",
            cvt.name
        )));
    }
    let key = cvt.name.to_ascii_lowercase();
    let id_col = cvt.args[0].clone();
    let mut columns = Vec::with_capacity(cvt.args.len());
    columns.push(ColumnDef {
        name: id_col.clone(),
        data_type: DataType::Int,
        primary_key: true,
        auto_increment: false,
        not_null: true,
        unique: true,
        default: None,
        check: None,
        references: None,
        generated: None,
        collation: None,
    });
    let mut dim_cols = Vec::with_capacity((cvt.args.len() - 1) / 2);
    let (pairs, _) = cvt.args[1..].as_chunks::<2>();
    for [min_c, max_c] in pairs {
        dim_cols.push((min_c.clone(), max_c.clone()));
        for coord_name in [min_c, max_c] {
            columns.push(ColumnDef {
                name: coord_name.clone(),
                data_type: DataType::Float,
                primary_key: false,
                auto_increment: false,
                not_null: true,
                unique: false,
                default: None,
                check: None,
                references: None,
                generated: None,
                collation: None,
            });
        }
    }
    let backing = CreateTableStmt {
        if_not_exists: cvt.if_not_exists,
        temporary: false,
        name: cvt.name.clone(),
        columns,
        constraints: Vec::new(),
        inline_indexes: Vec::new(),
        auto_increment_start: None,
        strict: false,
        storage: None,
    };
    Arc::make_mut(&mut state.catalog).create_table(&backing)?;
    let dims = dim_cols.len();
    Arc::make_mut(&mut state.rtrees).insert(
        key,
        Arc::new(RwLock::new(RTreeMeta {
            id_col,
            dim_cols,
            index: RTreeIndex::new(dims),
        })),
    );
    Ok(())
}

/// Mutates a shared in-memory index (`RTreeMeta`, `VamanaIndexMeta`, `Bm25IndexMeta`) without
/// deep-cloning the entire index map on autocommit writes:
/// - Outside an explicit transaction (`!in_tx`): mutates the shared `Arc<RwLock<T>>` in place
///   (zero deep-clones, zero lost updates across concurrent sessions), returning `Ok(false)`.
/// - Inside an explicit transaction (`in_tx`): clones only the single touched index into a
///   session-local `Arc<RwLock<T>>` so `ROLLBACK` / `SAVEPOINT` restores cleanly, returning `Ok(true)`.
fn mutate_shared_index<T: Clone>(
    map: &mut Arc<HashMap<String, Arc<RwLock<T>>>>,
    in_tx: bool,
    key: &str,
    f: impl FnOnce(&mut T) -> Result<(), ExecError>,
) -> Result<bool, ExecError> {
    if !map.contains_key(key) {
        return Ok(false);
    }
    if !in_tx {
        let lock = map.get(key).unwrap();
        let mut guard = lock.write().unwrap();
        f(&mut guard)?;
        return Ok(false);
    }
    let cloned = {
        let lock = map.get(key).unwrap();
        let guard = lock.read().unwrap();
        guard.clone()
    };
    let mut updated = cloned;
    f(&mut updated)?;
    Arc::make_mut(map).insert(key.to_string(), Arc::new(RwLock::new(updated)));
    Ok(true)
}

fn validate_search_index_row(
    state: &EngineState,
    table: &TableSchema,
    table_indexes: &[(String, IndexMeta)],
    row: &[Value],
) -> Result<(), ExecError> {
    for (idx_key, idx) in table_indexes {
        match idx.method {
            IndexMethod::BTree => {}
            IndexMethod::Vamana => {
                if let Some(vm_lock) = state.vamana_indexes.get(idx_key) {
                    let vm = vm_lock.read().unwrap();
                    vm.validate_value(&row[vm.col_idx])?;
                }
            }
            IndexMethod::Bm25 => {
                if let Some(col_idx) = table.column_index(&idx.columns[0]) {
                    if !matches!(row[col_idx], Value::Null | Value::Text(_)) {
                        return Err(ExecError::TypeError(format!(
                            "BM25 index '{}' requires TEXT column",
                            idx.name
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

fn index_row_key_if_eligible(
    idx: &IndexMeta,
    table: &TableSchema,
    row_schema: &RowSchema,
    pk_bytes: &[u8],
    row: &[Value],
) -> Result<Option<Vec<u8>>, ExecError> {
    if let Some(ref pred) = idx.where_clause {
        if !eval_predicate_row(pred, row_schema, row, &[], None)? {
            return Ok(None);
        }
    }
    let mut vals = Vec::with_capacity(idx.columns.len());
    for (pos, cname) in idx.columns.iter().enumerate() {
        let cidx = table
            .column_index(cname)
            .ok_or_else(|| ExecError::ColumnNotFound(cname.clone()))?;
        let coll = idx
            .collations
            .get(pos)
            .and_then(|c| c.as_deref())
            .or_else(|| table.columns[cidx].collation.as_deref());
        vals.push(normalize_index_val(&row[cidx], coll));
    }
    Ok(Some(encode_index_entry_key(
        &vals,
        &idx.orders,
        pk_bytes,
        idx.unique,
    )))
}

fn apply_btree_index_insert(
    state: &mut EngineState,
    mut auto_tx: Option<&mut Transaction>,
    table: &TableSchema,
    row_schema: &RowSchema,
    table_indexes: &[(String, IndexMeta)],
    pk_bytes: &[u8],
    row: &[Value],
) -> Result<(), ExecError> {
    for (idx_key, idx) in table_indexes {
        if idx.method != IndexMethod::BTree {
            continue;
        }
        if let Some(ikey) = index_row_key_if_eligible(idx, table, row_schema, pk_bytes, row)? {
            let idx_tbl = index_table_name(idx_key);
            tx_put(state, auto_tx.as_deref_mut(), &idx_tbl, &ikey, pk_bytes)?;
        }
    }
    Ok(())
}

fn apply_btree_index_delete(
    state: &mut EngineState,
    mut auto_tx: Option<&mut Transaction>,
    table: &TableSchema,
    row_schema: &RowSchema,
    table_indexes: &[(String, IndexMeta)],
    pk_bytes: &[u8],
    row: &[Value],
) -> Result<(), ExecError> {
    for (idx_key, idx) in table_indexes {
        if idx.method != IndexMethod::BTree {
            continue;
        }
        if let Some(ikey) = index_row_key_if_eligible(idx, table, row_schema, pk_bytes, row)? {
            let idx_tbl = index_table_name(idx_key);
            tx_delete(state, auto_tx.as_deref_mut(), &idx_tbl, &ikey)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_btree_index_update(
    state: &mut EngineState,
    mut auto_tx: Option<&mut Transaction>,
    table: &TableSchema,
    row_schema: &RowSchema,
    table_indexes: &[(String, IndexMeta)],
    old_pk: &[u8],
    old_row: &[Value],
    new_pk: &[u8],
    new_row: &[Value],
) -> Result<(), ExecError> {
    for (idx_key, idx) in table_indexes {
        if idx.method != IndexMethod::BTree {
            continue;
        }
        let old_ikey = index_row_key_if_eligible(idx, table, row_schema, old_pk, old_row)?;
        let new_ikey = index_row_key_if_eligible(idx, table, row_schema, new_pk, new_row)?;
        if old_ikey != new_ikey || old_pk != new_pk {
            let idx_tbl = index_table_name(idx_key);
            if let Some(ok) = old_ikey {
                tx_delete(state, auto_tx.as_deref_mut(), &idx_tbl, &ok)?;
            }
            if let Some(nk) = new_ikey {
                tx_put(state, auto_tx.as_deref_mut(), &idx_tbl, &nk, new_pk)?;
            }
        }
    }
    Ok(())
}

fn apply_search_index_ops(
    state: &mut EngineState,
    table_indexes: &[(String, IndexMeta)],
    row_schema: &RowSchema,
    ops: Vec<SearchIndexOp>,
) -> Result<bool, ExecError> {
    if ops.is_empty() {
        return Ok(false);
    }
    let mut touched = false;
    let in_tx = state.active_tx.is_some();
    for (idx_key, idx) in table_indexes {
        match idx.method {
            IndexMethod::BTree => {}
            IndexMethod::Vamana => {
                if mutate_shared_index(&mut state.vamana_indexes, in_tx, idx_key, |vm| {
                    for op in &ops {
                        match op {
                            SearchIndexOp::Delete(pk) => vm.delete_pk(pk),
                            SearchIndexOp::Upsert(pk, row) => {
                                let eligible = match &idx.where_clause {
                                    Some(pred) => {
                                        eval_predicate_row(pred, row_schema, row, &[], None)?
                                    }
                                    None => true,
                                };
                                if eligible {
                                    vm.upsert_row(pk, &row[vm.col_idx])?;
                                } else {
                                    vm.delete_pk(pk);
                                }
                            }
                        }
                    }
                    Ok(())
                })? {
                    touched = true;
                }
            }
            IndexMethod::Bm25 => {
                if mutate_shared_index(&mut state.bm25_indexes, in_tx, idx_key, |bm| {
                    for op in &ops {
                        match op {
                            SearchIndexOp::Delete(pk) => bm.delete_pk(pk),
                            SearchIndexOp::Upsert(pk, row) => {
                                let eligible = match &idx.where_clause {
                                    Some(pred) => {
                                        eval_predicate_row(pred, row_schema, row, &[], None)?
                                    }
                                    None => true,
                                };
                                if eligible {
                                    bm.upsert_row(pk, &row[bm.col_idx])?;
                                } else {
                                    bm.delete_pk(pk);
                                }
                            }
                        }
                    }
                    Ok(())
                })? {
                    touched = true;
                }
            }
        }
    }
    Ok(touched)
}

fn conflict_matches_target(target: &[String], conflict_cols: &[String]) -> bool {
    if target.len() != conflict_cols.len() {
        return false;
    }
    target
        .iter()
        .all(|t| conflict_cols.iter().any(|c| c.eq_ignore_ascii_case(t)))
}

fn bind_insert_values(
    table: &TableSchema,
    target_cols: &[String],
    values: &[Value],
    params: &[Value],
) -> Result<Vec<Value>, ExecError> {
    let mut row = Vec::with_capacity(table.columns.len());
    for col in &table.columns {
        let def = if let Some(v) = &col.default_value {
            coerce_for_column(col, false, v.clone())?
        } else if let Some(expr) = &col.default {
            let v = eval_expr_row(expr, &RowSchema::default(), &[], params, None)?;
            coerce_for_column(col, false, v)?
        } else {
            Value::Null
        };
        row.push(def);
    }

    if target_cols.is_empty() {
        let writable_indices: Vec<usize> = table
            .columns
            .iter()
            .enumerate()
            .filter_map(|(i, c)| c.generated.is_none().then_some(i))
            .collect();
        if values.len() != writable_indices.len() {
            return Err(ExecError::TypeError(format!(
                "INSERT into '{}' expects {} values, got {}",
                table.name,
                writable_indices.len(),
                values.len()
            )));
        }
        for (idx, val) in writable_indices.into_iter().zip(values.iter()) {
            row[idx] = coerce_for_column(&table.columns[idx], table.strict, val.clone())?;
        }
    } else {
        if target_cols.len() != values.len() {
            return Err(ExecError::TypeError(format!(
                "INSERT into '{}' lists {} columns but provides {} values",
                table.name,
                target_cols.len(),
                values.len()
            )));
        }
        let mut seen = vec![false; table.columns.len()];
        for (cname, val) in target_cols.iter().zip(values.iter()) {
            let idx = table
                .column_index(cname)
                .ok_or_else(|| ExecError::ColumnNotFound(cname.clone()))?;
            if table.columns[idx].generated.is_some() {
                return Err(ExecError::Constraint(format!(
                    "cannot insert into generated column '{}' on table '{}'",
                    table.columns[idx].name, table.name
                )));
            }
            if seen[idx] {
                return Err(ExecError::TypeError(format!(
                    "duplicate column '{cname}' in INSERT into '{}'",
                    table.name
                )));
            }
            seen[idx] = true;
            row[idx] = coerce_for_column(&table.columns[idx], table.strict, val.clone())?;
        }
    }

    // Non-generated columns are validated now; generated & AUTO_INCREMENT NULL values are filled & re-validated next.
    for (i, col) in table.columns.iter().enumerate() {
        if col.generated.is_some() {
            continue;
        }
        if col.auto_increment && matches!(row[i], Value::Null) {
            continue;
        }
        table.validate_value(i, &row[i])?;
    }
    Ok(row)
}

fn table_has_virtual_generated(table: &TableSchema) -> bool {
    table
        .columns
        .iter()
        .any(|c| c.generated.as_ref().is_some_and(|g| !g.stored))
}

fn evaluate_generated_columns(
    table: &TableSchema,
    row: &mut [Value],
    params: &[Value],
    include_virtual: bool,
) -> Result<(), ExecError> {
    let gen_indices: Vec<usize> = table
        .columns
        .iter()
        .enumerate()
        .filter_map(|(i, c)| {
            let g = c.generated.as_ref()?;
            (include_virtual || g.stored).then_some(i)
        })
        .collect();
    if gen_indices.is_empty() {
        return Ok(());
    }
    let row_schema = table_row_schema(table, None);
    // Multi-pass evaluation supports chained generated columns regardless of column order.
    let passes = gen_indices.len();
    for _ in 0..passes {
        let mut changed = false;
        for &idx in &gen_indices {
            let col = &table.columns[idx];
            let expr = &col.generated.as_ref().unwrap().expr;
            let raw = eval_expr_row(expr, &row_schema, row, params, None)?;
            let coerced = coerce_for_column(col, table.strict, raw)?;
            if row[idx] != coerced {
                row[idx] = coerced;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    Ok(())
}

fn strip_virtual_columns(table: &TableSchema, row: &mut [Value]) {
    for (col, slot) in table.columns.iter().zip(row.iter_mut()) {
        if col.generated.as_ref().is_some_and(|g| !g.stored) {
            *slot = Value::Null;
        }
    }
}

fn materialize_virtual_columns(
    table: &TableSchema,
    row: &mut [Value],
    params: &[Value],
) -> Result<(), ExecError> {
    if !table_has_virtual_generated(table) {
        return Ok(());
    }
    let row_schema = table_row_schema(table, None);
    let virt_indices: Vec<usize> = table
        .columns
        .iter()
        .enumerate()
        .filter_map(|(i, c)| c.generated.as_ref().is_some_and(|g| !g.stored).then_some(i))
        .collect();
    for _ in 0..virt_indices.len() {
        let mut changed = false;
        for &idx in &virt_indices {
            let col = &table.columns[idx];
            let expr = &col.generated.as_ref().unwrap().expr;
            let raw = eval_expr_row(expr, &row_schema, row, params, None)?;
            let coerced = coerce_for_column(col, table.strict, raw)?;
            if row[idx] != coerced {
                row[idx] = coerced;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    Ok(())
}

fn validate_all_columns(table: &TableSchema, row: &[Value]) -> Result<(), ExecError> {
    table.validate_row(row)?;
    Ok(())
}

struct RTreeCols {
    id_col: String,
    dim_cols: Vec<(String, String)>,
}

fn extract_rtree_entry(
    rtree: &RTreeCols,
    table: &TableSchema,
    row: &[Value],
) -> Result<(i64, BBox), ExecError> {
    let id_idx = table
        .column_index(&rtree.id_col)
        .ok_or_else(|| ExecError::ColumnNotFound(rtree.id_col.clone()))?;
    let id = match row.get(id_idx) {
        Some(Value::Int(i)) => *i,
        _ => {
            return Err(ExecError::TypeError(format!(
                "rtree id column '{}' must be INT",
                rtree.id_col
            )))
        }
    };
    let mut mins = Vec::with_capacity(rtree.dim_cols.len());
    let mut maxs = Vec::with_capacity(rtree.dim_cols.len());
    for (min_c, max_c) in &rtree.dim_cols {
        let min_idx = table
            .column_index(min_c)
            .ok_or_else(|| ExecError::ColumnNotFound(min_c.clone()))?;
        let max_idx = table
            .column_index(max_c)
            .ok_or_else(|| ExecError::ColumnNotFound(max_c.clone()))?;
        let lo = as_f64(&row[min_idx]).ok_or_else(|| {
            ExecError::TypeError(format!("rtree bound column '{min_c}' must be numeric"))
        })?;
        let hi = as_f64(&row[max_idx]).ok_or_else(|| {
            ExecError::TypeError(format!("rtree bound column '{max_c}' must be numeric"))
        })?;
        mins.push(lo);
        maxs.push(hi);
    }
    let bbox = BBox::new(mins, maxs)?;
    Ok((id, bbox))
}

fn has_triggers(
    state: &EngineState,
    table_key: &str,
    timing: TriggerTiming,
    event: TriggerEvent,
) -> bool {
    state
        .triggers
        .values()
        .any(|t| t.table == table_key && t.timing == timing && t.event == event)
}

impl QueryEngine {
    #[allow(clippy::too_many_arguments)]
    fn fire_triggers(
        &self,
        state: &mut EngineState,
        table: &TableSchema,
        table_key: &str,
        timing: TriggerTiming,
        event: TriggerEvent,
        old_row: Option<&[Value]>,
        new_row: Option<&[Value]>,
    ) -> Result<(), ExecError> {
        let mut matching: Vec<TriggerMeta> = state
            .triggers
            .values()
            .filter(|t| t.table == table_key && t.timing == timing && t.event == event)
            .cloned()
            .collect();
        if matching.is_empty() {
            return Ok(());
        }
        if state.trigger_depth >= MAX_TRIGGER_DEPTH {
            return Err(ExecError::Runtime(format!(
                "trigger recursion depth exceeded maximum ({MAX_TRIGGER_DEPTH})"
            )));
        }
        matching.sort_by_key(|t| t.seq);

        // Build combined schema for WHEN clause evaluation (`OLD.<col>` and/or `NEW.<col>`).
        let mut bindings = Vec::new();
        let mut combined_row = Vec::new();
        if let Some(old_r) = old_row {
            for (c, v) in table.columns.iter().zip(old_r.iter()) {
                bindings.push(ColumnBinding::new(Some("old".to_string()), c.name.clone()));
                combined_row.push(v.clone());
            }
        }
        if let Some(new_r) = new_row {
            for (c, v) in table.columns.iter().zip(new_r.iter()) {
                bindings.push(ColumnBinding::new(Some("new".to_string()), c.name.clone()));
                combined_row.push(v.clone());
            }
        }
        let combined_schema = RowSchema::new(bindings);

        state.trigger_depth += 1;
        let run_res = (|| -> Result<(), ExecError> {
            for trig in &matching {
                if let Some(ref when_expr) = trig.when {
                    let pass =
                        eval_predicate_row(when_expr, &combined_schema, &combined_row, &[], None)?;
                    if !pass {
                        continue;
                    }
                }
                for body_stmt in &trig.body {
                    let mut rewritten =
                        substitute_trigger_stmt(body_stmt, table, old_row, new_row)?;
                    bind_statement_params(&mut rewritten);
                    self.exec_statement(state, &rewritten, "", &[])?;
                }
            }
            Ok(())
        })();
        state.trigger_depth -= 1;
        run_res
    }
}

fn value_to_expr(val: &Value) -> Expr {
    if let Some(lit) = value_to_literal(val) {
        return Expr::Literal(lit);
    }
    match val {
        Value::Timestamp(ts) => Expr::Cast {
            expr: Box::new(Expr::Literal(Literal::Int(*ts))),
            data_type: DataType::Timestamp,
        },
        Value::Uuid(u) => {
            let mut s = String::with_capacity(32);
            for b in u {
                s.push_str(&format!("{b:02x}"));
            }
            Expr::Cast {
                expr: Box::new(Expr::Literal(Literal::Text(s))),
                data_type: DataType::Uuid,
            }
        }
        Value::Ip(ip) => Expr::Cast {
            expr: Box::new(Expr::Literal(Literal::Text(ip.to_string()))),
            data_type: DataType::Ip,
        },
        Value::Decimal(m, s) => Expr::Cast {
            expr: Box::new(Expr::Literal(Literal::Text(dinkydb_core::format_decimal(
                *m, *s,
            )))),
            data_type: DataType::Decimal(38, *s),
        },
        _ => Expr::Literal(Literal::Null),
    }
}

fn substitute_trigger_stmt(
    stmt: &Statement,
    table: &TableSchema,
    old_row: Option<&[Value]>,
    new_row: Option<&[Value]>,
) -> Result<Statement, ExecError> {
    let mut cloned = stmt.clone();
    rewrite_stmt_trigger_refs(&mut cloned, table, old_row, new_row)?;
    Ok(cloned)
}

fn rewrite_stmt_trigger_refs(
    stmt: &mut Statement,
    table: &TableSchema,
    old_row: Option<&[Value]>,
    new_row: Option<&[Value]>,
) -> Result<(), ExecError> {
    match stmt {
        Statement::Insert(ins) => {
            match &mut ins.source {
                InsertSource::Values(rows) => {
                    for row in rows {
                        for e in row {
                            rewrite_expr_trigger_refs(e, table, old_row, new_row)?;
                        }
                    }
                }
                InsertSource::Query(q) => rewrite_query_trigger_refs(q, table, old_row, new_row)?,
            }
            if let Some(ref mut oc) = ins.on_conflict {
                if let ConflictAction::DoUpdate {
                    assignments,
                    where_clause,
                } = &mut oc.action
                {
                    for a in assignments {
                        rewrite_expr_trigger_refs(&mut a.value, table, old_row, new_row)?;
                    }
                    if let Some(w) = where_clause {
                        rewrite_expr_trigger_refs(w, table, old_row, new_row)?;
                    }
                }
            }
        }
        Statement::Update(upd) => {
            for a in &mut upd.assignments {
                rewrite_expr_trigger_refs(&mut a.value, table, old_row, new_row)?;
            }
            if let Some(ref mut w) = upd.where_clause {
                rewrite_expr_trigger_refs(w, table, old_row, new_row)?;
            }
        }
        Statement::Delete(del) => {
            if let Some(ref mut w) = del.where_clause {
                rewrite_expr_trigger_refs(w, table, old_row, new_row)?;
            }
        }
        Statement::Query(q) => rewrite_query_trigger_refs(q, table, old_row, new_row)?,
        _ => {}
    }
    Ok(())
}

fn rewrite_query_trigger_refs(
    q: &mut Query,
    table: &TableSchema,
    old_row: Option<&[Value]>,
    new_row: Option<&[Value]>,
) -> Result<(), ExecError> {
    if let Some(ref mut with) = q.with {
        for cte in &mut with.ctes {
            rewrite_query_trigger_refs(&mut cte.query, table, old_row, new_row)?;
        }
    }
    rewrite_set_expr_trigger_refs(&mut q.body, table, old_row, new_row)?;
    for ob in &mut q.order_by {
        rewrite_expr_trigger_refs(&mut ob.expr, table, old_row, new_row)?;
    }
    if let Some(ref mut l) = q.limit {
        rewrite_expr_trigger_refs(l, table, old_row, new_row)?;
    }
    if let Some(ref mut o) = q.offset {
        rewrite_expr_trigger_refs(o, table, old_row, new_row)?;
    }
    Ok(())
}

fn rewrite_set_expr_trigger_refs(
    se: &mut SetExpr,
    table: &TableSchema,
    old_row: Option<&[Value]>,
    new_row: Option<&[Value]>,
) -> Result<(), ExecError> {
    match se {
        SetExpr::Select(sel) => {
            for item in &mut sel.projection {
                if let SelectItem::Expr { expr, .. } = item {
                    rewrite_expr_trigger_refs(expr, table, old_row, new_row)?;
                }
            }
            for twj in &mut sel.from {
                for j in &mut twj.joins {
                    if let Some(ref mut on) = j.on {
                        rewrite_expr_trigger_refs(on, table, old_row, new_row)?;
                    }
                }
            }
            if let Some(ref mut w) = sel.where_clause {
                rewrite_expr_trigger_refs(w, table, old_row, new_row)?;
            }
            for g in &mut sel.group_by {
                rewrite_expr_trigger_refs(g, table, old_row, new_row)?;
            }
            if let Some(ref mut h) = sel.having {
                rewrite_expr_trigger_refs(h, table, old_row, new_row)?;
            }
        }
        SetExpr::SetOperation { left, right, .. } => {
            rewrite_set_expr_trigger_refs(left, table, old_row, new_row)?;
            rewrite_set_expr_trigger_refs(right, table, old_row, new_row)?;
        }
        SetExpr::Query(q) => rewrite_query_trigger_refs(q, table, old_row, new_row)?,
    }
    Ok(())
}

fn rewrite_expr_trigger_refs(
    expr: &mut Expr,
    table: &TableSchema,
    old_row: Option<&[Value]>,
    new_row: Option<&[Value]>,
) -> Result<(), ExecError> {
    match expr {
        Expr::Column(ColumnRef {
            table: Some(qual),
            column,
        }) if qual.eq_ignore_ascii_case("new") => {
            let new_vals = new_row.ok_or_else(|| {
                ExecError::Runtime("NEW reference is not valid in DELETE trigger".into())
            })?;
            let idx = table
                .column_index(column)
                .ok_or_else(|| ExecError::ColumnNotFound(format!("NEW.{column}")))?;
            *expr = value_to_expr(&new_vals[idx]);
            Ok(())
        }
        Expr::Column(ColumnRef {
            table: Some(qual),
            column,
        }) if qual.eq_ignore_ascii_case("old") => {
            let old_vals = old_row.ok_or_else(|| {
                ExecError::Runtime("OLD reference is not valid in INSERT trigger".into())
            })?;
            let idx = table
                .column_index(column)
                .ok_or_else(|| ExecError::ColumnNotFound(format!("OLD.{column}")))?;
            *expr = value_to_expr(&old_vals[idx]);
            Ok(())
        }
        Expr::Unary { expr: inner, .. }
        | Expr::IsNull { expr: inner, .. }
        | Expr::Cast { expr: inner, .. }
        | Expr::Nested(inner) => rewrite_expr_trigger_refs(inner, table, old_row, new_row),
        Expr::Binary { left, right, .. } => {
            rewrite_expr_trigger_refs(left, table, old_row, new_row)?;
            rewrite_expr_trigger_refs(right, table, old_row, new_row)
        }
        Expr::InList {
            expr: inner, list, ..
        } => {
            rewrite_expr_trigger_refs(inner, table, old_row, new_row)?;
            for item in list {
                rewrite_expr_trigger_refs(item, table, old_row, new_row)?;
            }
            Ok(())
        }
        Expr::Between {
            expr: inner,
            low,
            high,
            ..
        } => {
            rewrite_expr_trigger_refs(inner, table, old_row, new_row)?;
            rewrite_expr_trigger_refs(low, table, old_row, new_row)?;
            rewrite_expr_trigger_refs(high, table, old_row, new_row)
        }
        Expr::Like {
            expr: inner,
            pattern,
            ..
        } => {
            rewrite_expr_trigger_refs(inner, table, old_row, new_row)?;
            rewrite_expr_trigger_refs(pattern, table, old_row, new_row)
        }
        Expr::Case {
            operand,
            when_clauses,
            else_clause,
        } => {
            if let Some(op) = operand {
                rewrite_expr_trigger_refs(op, table, old_row, new_row)?;
            }
            for (w, t) in when_clauses {
                rewrite_expr_trigger_refs(w, table, old_row, new_row)?;
                rewrite_expr_trigger_refs(t, table, old_row, new_row)?;
            }
            if let Some(el) = else_clause {
                rewrite_expr_trigger_refs(el, table, old_row, new_row)?;
            }
            Ok(())
        }
        Expr::FunctionCall { args, .. } => {
            for arg in args {
                if let FunctionArg::Expr(e) = arg {
                    rewrite_expr_trigger_refs(e, table, old_row, new_row)?;
                }
            }
            Ok(())
        }
        Expr::InSubquery {
            expr: inner,
            subquery,
            ..
        } => {
            rewrite_expr_trigger_refs(inner, table, old_row, new_row)?;
            rewrite_query_trigger_refs(subquery, table, old_row, new_row)
        }
        Expr::Exists { subquery, .. } | Expr::Subquery(subquery) => {
            rewrite_query_trigger_refs(subquery, table, old_row, new_row)
        }
        _ => Ok(()),
    }
}

fn coerce_for_column(
    col: &dinkydb_sql::ColumnSchema,
    strict: bool,
    val: Value,
) -> Result<Value, ExecError> {
    if matches!(val, Value::Null) {
        return Ok(Value::Null);
    }
    if col.data_type.matches_value(&val) {
        return Ok(val);
    }
    // Parse native literal representations for Timestamp/Uuid/Ip and non-strict SQL coercions.
    match (col.data_type, &val) {
        (DataType::Timestamp, Value::Int(i)) => Ok(Value::Timestamp(*i)),
        (DataType::Timestamp, Value::Text(s)) => {
            Ok(crate::multimodal::parse_timestamp_value_secs(s).map_or(val, Value::Timestamp))
        }
        (DataType::Uuid, Value::Text(_)) => eval_cast(&val, DataType::Uuid),
        (DataType::Ip, Value::Text(_)) => eval_cast(&val, DataType::Ip),
        (DataType::Int, Value::Text(s)) if !strict => {
            Ok(s.trim().parse::<i64>().map_or(val, Value::Int))
        }
        (DataType::Int, Value::Bool(b)) if !strict => Ok(Value::Int(i64::from(*b))),
        (DataType::Float, Value::Int(i)) if !strict => Ok(Value::Float(*i as f64)),
        (DataType::Float, Value::Text(s)) if !strict => Ok(s
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|f| f.is_finite())
            .map_or(val, Value::Float)),
        (DataType::Bool, Value::Int(i)) if !strict => Ok(Value::Bool(*i != 0)),
        (DataType::Bool, Value::Text(s)) if !strict => {
            Ok(crate::expr::parse_bool_text(s).map_or(val, Value::Bool))
        }
        (DataType::Text, Value::Int(i)) if !strict => Ok(Value::Text(i.to_string())),
        (DataType::Text, Value::Float(f)) if !strict => Ok(Value::Text(f.to_string())),
        (DataType::Text, Value::Bool(b)) if !strict => {
            Ok(Value::Text(if *b { "1" } else { "0" }.to_string()))
        }
        (DataType::Text, Value::Decimal(m, s)) if !strict => {
            Ok(Value::Text(dinkydb_core::format_decimal(*m, *s)))
        }
        (DataType::Text, Value::Timestamp(ts)) if !strict => {
            Ok(Value::Text(crate::multimodal::format_unix_utc(*ts, true)))
        }
        (DataType::Decimal(p, s), Value::Decimal(_, _))
        | (DataType::Decimal(p, s), Value::Int(_))
        | (DataType::Decimal(p, s), Value::Float(_))
        | (DataType::Decimal(p, s), Value::Text(_))
            if !strict =>
        {
            crate::expr::cast_to_decimal(&val, p, s)
        }
        (DataType::Decimal(p, s), Value::Decimal(_, _)) if strict => {
            crate::expr::cast_to_decimal(&val, p, s)
        }
        _ => Ok(val), // Let `TableSchema::validate_row` report strict type mismatch cleanly.
    }
}

fn validate_check_constraints(
    table: &TableSchema,
    row_schema: &RowSchema,
    row: &[Value],
    params: &[Value],
) -> Result<(), ExecError> {
    for col in &table.columns {
        if let Some(ref check) = col.check {
            let v = eval_expr_row(check, row_schema, row, params, None)?;
            if matches!(v, Value::Bool(false)) {
                return Err(ExecError::Constraint(format!(
                    "CHECK constraint failed on '{}.{}'",
                    table.name, col.name
                )));
            }
        }
    }
    for c in &table.constraints {
        if let TableConstraint::Check { name, expr } = c {
            let v = eval_expr_row(expr, row_schema, row, params, None)?;
            if matches!(v, Value::Bool(false)) {
                return Err(ExecError::Constraint(format!(
                    "CHECK constraint '{}' failed on table '{}'",
                    name.as_deref().unwrap_or("<unnamed>"),
                    table.name
                )));
            }
        }
    }
    Ok(())
}

fn eval_select_items_row(
    items: &[SelectItem],
    schema: &RowSchema,
    row: &[Value],
    params: &[Value],
) -> Result<Vec<Value>, ExecError> {
    let mut out = Vec::new();
    for item in items {
        match item {
            SelectItem::Wildcard => out.extend(row.iter().cloned()),
            SelectItem::QualifiedWildcard(tbl) => {
                for (i, c) in schema.columns.iter().enumerate() {
                    if c.table
                        .as_deref()
                        .is_some_and(|t| t.eq_ignore_ascii_case(tbl))
                    {
                        out.push(row[i].clone());
                    }
                }
            }
            SelectItem::Expr { expr, .. } => {
                out.push(eval_expr_row(expr, schema, row, params, None)?);
            }
        }
    }
    Ok(out)
}

fn expr_has_subquery(expr: &Expr) -> bool {
    match expr {
        Expr::InSubquery { .. } | Expr::Exists { .. } | Expr::Subquery(_) => true,
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::Cast { expr, .. }
        | Expr::Nested(expr) => expr_has_subquery(expr),
        Expr::Binary { left, right, .. } => expr_has_subquery(left) || expr_has_subquery(right),
        Expr::InList { expr, list, .. } => {
            expr_has_subquery(expr) || list.iter().any(expr_has_subquery)
        }
        Expr::Between {
            expr, low, high, ..
        } => expr_has_subquery(expr) || expr_has_subquery(low) || expr_has_subquery(high),
        Expr::Like { expr, pattern, .. } => expr_has_subquery(expr) || expr_has_subquery(pattern),
        Expr::Case {
            operand,
            when_clauses,
            else_clause,
        } => {
            operand.as_deref().is_some_and(expr_has_subquery)
                || when_clauses
                    .iter()
                    .any(|(w, t)| expr_has_subquery(w) || expr_has_subquery(t))
                || else_clause.as_deref().is_some_and(expr_has_subquery)
        }
        Expr::FunctionCall { args, .. } => args.iter().any(|a| match a {
            FunctionArg::Wildcard => false,
            FunctionArg::Expr(e) => expr_has_subquery(e),
        }),
        _ => false,
    }
}

// ======================================================================
// SQL Dialect Helpers: FK Enforcement, ALTER TABLE, LAST_INSERT_ID,
// and Correlated Subquery Outer-Reference Binding
// ======================================================================

const MAX_FK_CASCADE_DEPTH: usize = 16;

fn map_tx_err(e: TxError) -> ExecError {
    match e {
        TxError::LockConflict { table, reason } => {
            ExecError::LockConflict(format!("{table}: {reason}"))
        }
        other => ExecError::Tx(other),
    }
}

#[derive(Debug, Clone)]
struct ForeignKeyDef {
    child_table: String,
    child_cols: Vec<usize>,
    parent_table: String,
    parent_cols: Vec<String>,
    on_delete: ForeignKeyAction,
    on_update: ForeignKeyAction,
    deferrable: bool,
    initially_deferred: bool,
}

#[derive(Debug, Clone)]
enum DeferredFkCheck {
    ChildRow {
        fk: ForeignKeyDef,
        child_row: Vec<Value>,
    },
    ParentNotReferenced {
        fk: ForeignKeyDef,
        parent_table_name: String,
        old_parent_vals: Vec<Value>,
    },
}

fn is_fk_deferred(state: &EngineState, fk: &ForeignKeyDef) -> bool {
    state.active_tx.as_ref().is_some_and(|atx| {
        fk.deferrable
            && atx
                .deferred_constraints_override
                .unwrap_or(fk.initially_deferred)
    })
}

fn collect_child_fks(table: &TableSchema) -> Vec<ForeignKeyDef> {
    let mut out = Vec::new();
    for (i, col) in table.columns.iter().enumerate() {
        if let Some(ref fk) = col.references {
            out.push(ForeignKeyDef {
                child_table: table.name.to_ascii_lowercase(),
                child_cols: vec![i],
                parent_table: fk.table.to_ascii_lowercase(),
                parent_cols: vec![fk.column.clone()],
                on_delete: fk.on_delete,
                on_update: fk.on_update,
                deferrable: fk.deferrable,
                initially_deferred: fk.initially_deferred,
            });
        }
    }
    for c in &table.constraints {
        if let TableConstraint::ForeignKey {
            columns,
            references_table,
            references_columns,
            on_delete,
            on_update,
            deferrable,
            initially_deferred,
            ..
        } = c
        {
            let child_cols: Vec<usize> = columns
                .iter()
                .filter_map(|cn| table.column_index(cn))
                .collect();
            if child_cols.len() == references_columns.len() && !child_cols.is_empty() {
                out.push(ForeignKeyDef {
                    child_table: table.name.to_ascii_lowercase(),
                    child_cols,
                    parent_table: references_table.to_ascii_lowercase(),
                    parent_cols: references_columns.clone(),
                    on_delete: *on_delete,
                    on_update: *on_update,
                    deferrable: *deferrable,
                    initially_deferred: *initially_deferred,
                });
            }
        }
    }
    out
}

fn collect_referencing_fks(catalog: &SchemaCatalog, parent_table_key: &str) -> Vec<ForeignKeyDef> {
    let mut out = Vec::new();
    for tbl_name in catalog.table_names() {
        let Some(tbl) = catalog.get_table(tbl_name) else {
            continue;
        };
        for fk in collect_child_fks(tbl) {
            if fk.parent_table == parent_table_key {
                out.push(fk);
            }
        }
    }
    out
}

impl QueryEngine {
    fn validate_deferred_fks(
        &self,
        state: &mut EngineState,
        pending: &[DeferredFkCheck],
    ) -> Result<(), ExecError> {
        for chk in pending {
            match chk {
                DeferredFkCheck::ChildRow { fk, child_row } => {
                    self.validate_one_child_fk(state, None, fk, child_row)?;
                }
                DeferredFkCheck::ParentNotReferenced {
                    fk,
                    parent_table_name,
                    old_parent_vals,
                } => {
                    let child_rows = tx_scan_all(state, None, &fk.child_table)?;
                    for (_, raw) in child_rows {
                        let crow = decode_row(&raw)?;
                        if fk
                            .child_cols
                            .iter()
                            .zip(old_parent_vals.iter())
                            .all(|(&ci, ov)| crow.get(ci).is_some_and(|cv| fk_values_eq(cv, ov)))
                        {
                            return Err(ExecError::Constraint(format!(
                                "FOREIGN KEY constraint failed at COMMIT: row in '{}' still references '{}'",
                                fk.child_table, parent_table_name
                            )));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn validate_one_child_fk(
        &self,
        state: &mut EngineState,
        auto_tx: Option<&mut Transaction>,
        fk: &ForeignKeyDef,
        row: &[Value],
    ) -> Result<(), ExecError> {
        let key_vals: Vec<Value> = fk.child_cols.iter().map(|&i| row[i].clone()).collect();
        // SQL standard: if any FK column is NULL, the constraint is satisfied.
        if key_vals.iter().any(|v| matches!(v, Value::Null)) {
            return Ok(());
        }
        let parent_schema = state
            .catalog
            .get_table(&fk.parent_table)
            .ok_or_else(|| ExecError::TableNotFound(fk.parent_table.clone()))?
            .clone();
        let mut parent_indices = Vec::with_capacity(fk.parent_cols.len());
        for pc in &fk.parent_cols {
            let idx = parent_schema
                .column_index(pc)
                .ok_or_else(|| ExecError::ColumnNotFound(pc.clone()))?;
            parent_indices.push(idx);
        }
        let parent_rows = tx_scan_all(state, auto_tx, &fk.parent_table)?;
        let mut found = false;
        for (_, raw) in parent_rows {
            let prow = decode_row(&raw)?;
            if parent_indices
                .iter()
                .zip(key_vals.iter())
                .all(|(&pi, kv)| prow.get(pi).is_some_and(|pv| fk_values_eq(pv, kv)))
            {
                found = true;
                break;
            }
        }
        if !found {
            return Err(ExecError::Constraint(format!(
                "FOREIGN KEY constraint failed on '{}' referencing '{}({})'",
                fk.child_table,
                parent_schema.name,
                fk.parent_cols.join(", ")
            )));
        }
        Ok(())
    }

    fn validate_child_fks(
        &self,
        state: &mut EngineState,
        mut auto_tx: Option<&mut Transaction>,
        child_fks: &[ForeignKeyDef],
        row: &[Value],
    ) -> Result<(), ExecError> {
        for fk in child_fks {
            let key_vals: Vec<Value> = fk.child_cols.iter().map(|&i| row[i].clone()).collect();
            if key_vals.iter().any(|v| matches!(v, Value::Null)) {
                continue;
            }
            if is_fk_deferred(state, fk) {
                if let Some(atx) = state.active_tx.as_mut() {
                    atx.pending_deferred_fks.push(DeferredFkCheck::ChildRow {
                        fk: fk.clone(),
                        child_row: row.to_vec(),
                    });
                }
                continue;
            }
            self.validate_one_child_fk(state, auto_tx.as_deref_mut(), fk, row)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn enforce_parent_update_fks(
        &self,
        state: &mut EngineState,
        mut auto_tx: Option<&mut Transaction>,
        parent_table: &TableSchema,
        parent_refs: &[ForeignKeyDef],
        old_row: &[Value],
        new_row: &[Value],
        depth: usize,
    ) -> Result<(), ExecError> {
        if depth >= MAX_FK_CASCADE_DEPTH {
            return Err(ExecError::Constraint(
                "FOREIGN KEY cascade depth exceeded".into(),
            ));
        }
        for fk in parent_refs {
            let mut parent_indices = Vec::with_capacity(fk.parent_cols.len());
            for pc in &fk.parent_cols {
                if let Some(idx) = parent_table.column_index(pc) {
                    parent_indices.push(idx);
                }
            }
            if parent_indices.len() != fk.parent_cols.len() {
                continue;
            }
            let old_vals: Vec<Value> = parent_indices.iter().map(|&i| old_row[i].clone()).collect();
            let new_vals: Vec<Value> = parent_indices.iter().map(|&i| new_row[i].clone()).collect();
            if old_vals
                .iter()
                .zip(new_vals.iter())
                .all(|(a, b)| fk_values_eq(a, b))
            {
                continue;
            }
            let Some(child_schema) = state.catalog.get_table(&fk.child_table).cloned() else {
                continue;
            };
            let child_row_schema = table_row_schema(&child_schema, None);
            let child_indexes: Vec<(String, IndexMeta)> = state
                .indexes
                .iter()
                .filter(|(_, m)| m.table == fk.child_table)
                .map(|(k, m)| (k.clone(), m.clone()))
                .collect();
            let child_rows = tx_scan_all(state, auto_tx.as_deref_mut(), &fk.child_table)?;
            let matching: Vec<(Vec<u8>, Vec<Value>)> = child_rows
                .into_iter()
                .filter_map(|(ck, raw)| {
                    let crow = decode_row(&raw).ok()?;
                    let matches = fk
                        .child_cols
                        .iter()
                        .zip(old_vals.iter())
                        .all(|(&ci, ov)| crow.get(ci).is_some_and(|cv| fk_values_eq(cv, ov)));
                    matches.then_some((ck, crow))
                })
                .collect();
            if matching.is_empty() {
                continue;
            }
            match fk.on_update {
                ForeignKeyAction::Restrict | ForeignKeyAction::NoAction => {
                    if is_fk_deferred(state, fk) {
                        if let Some(atx) = state.active_tx.as_mut() {
                            atx.pending_deferred_fks
                                .push(DeferredFkCheck::ParentNotReferenced {
                                    fk: fk.clone(),
                                    parent_table_name: parent_table.name.clone(),
                                    old_parent_vals: old_vals,
                                });
                        }
                    } else {
                        return Err(ExecError::Constraint(format!(
                            "FOREIGN KEY constraint failed: row in '{}' still references '{}'",
                            fk.child_table, parent_table.name
                        )));
                    }
                }
                ForeignKeyAction::Cascade => {
                    let grand_refs = collect_referencing_fks(&state.catalog, &fk.child_table);
                    for (ck, old_crow) in matching {
                        let mut new_crow = old_crow.clone();
                        for (&ci, nv) in fk.child_cols.iter().zip(new_vals.iter()) {
                            new_crow[ci] = coerce_for_column(
                                &child_schema.columns[ci],
                                child_schema.strict,
                                nv.clone(),
                            )?;
                        }
                        validate_all_columns(&child_schema, &new_crow)?;
                        validate_check_constraints(
                            &child_schema,
                            &child_row_schema,
                            &new_crow,
                            &[],
                        )?;
                        if !grand_refs.is_empty() {
                            self.enforce_parent_update_fks(
                                state,
                                auto_tx.as_deref_mut(),
                                &child_schema,
                                &grand_refs,
                                &old_crow,
                                &new_crow,
                                depth + 1,
                            )?;
                        }
                        let encoded = encode_row(&new_crow);
                        tx_put(
                            state,
                            auto_tx.as_deref_mut(),
                            &fk.child_table,
                            &ck,
                            &encoded,
                        )?;
                        apply_btree_index_update(
                            state,
                            auto_tx.as_deref_mut(),
                            &child_schema,
                            &child_row_schema,
                            &child_indexes,
                            &ck,
                            &old_crow,
                            &ck,
                            &new_crow,
                        )?;
                    }
                    if state.pax_segments.contains_key(&fk.child_table) {
                        Arc::make_mut(&mut state.pax_segments).remove(&fk.child_table);
                        self.shared.invalidate_pax_table(&fk.child_table);
                    }
                }
                ForeignKeyAction::SetNull => {
                    for (ck, old_crow) in matching {
                        let mut new_crow = old_crow.clone();
                        for &ci in &fk.child_cols {
                            if child_schema.columns[ci].not_null {
                                return Err(ExecError::Constraint(format!(
                                    "ON UPDATE SET NULL violates NOT NULL on '{}.{}'",
                                    child_schema.name, child_schema.columns[ci].name
                                )));
                            }
                            new_crow[ci] = Value::Null;
                        }
                        let encoded = encode_row(&new_crow);
                        tx_put(
                            state,
                            auto_tx.as_deref_mut(),
                            &fk.child_table,
                            &ck,
                            &encoded,
                        )?;
                        apply_btree_index_update(
                            state,
                            auto_tx.as_deref_mut(),
                            &child_schema,
                            &child_row_schema,
                            &child_indexes,
                            &ck,
                            &old_crow,
                            &ck,
                            &new_crow,
                        )?;
                    }
                    if state.pax_segments.contains_key(&fk.child_table) {
                        Arc::make_mut(&mut state.pax_segments).remove(&fk.child_table);
                        self.shared.invalidate_pax_table(&fk.child_table);
                    }
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn enforce_parent_delete_fks(
        &self,
        state: &mut EngineState,
        mut auto_tx: Option<&mut Transaction>,
        parent_table: &TableSchema,
        parent_refs: &[ForeignKeyDef],
        parent_row: &[Value],
        depth: usize,
    ) -> Result<(), ExecError> {
        if depth >= MAX_FK_CASCADE_DEPTH {
            return Err(ExecError::Constraint(
                "FOREIGN KEY cascade depth exceeded".into(),
            ));
        }
        for fk in parent_refs {
            let mut parent_indices = Vec::with_capacity(fk.parent_cols.len());
            for pc in &fk.parent_cols {
                if let Some(idx) = parent_table.column_index(pc) {
                    parent_indices.push(idx);
                }
            }
            if parent_indices.len() != fk.parent_cols.len() {
                continue;
            }
            let parent_vals: Vec<Value> = parent_indices
                .iter()
                .map(|&i| parent_row[i].clone())
                .collect();
            if parent_vals.iter().any(|v| matches!(v, Value::Null)) {
                continue;
            }
            let Some(child_schema) = state.catalog.get_table(&fk.child_table).cloned() else {
                continue;
            };
            let child_row_schema = table_row_schema(&child_schema, None);
            let child_indexes: Vec<(String, IndexMeta)> = state
                .indexes
                .iter()
                .filter(|(_, m)| m.table == fk.child_table)
                .map(|(k, m)| (k.clone(), m.clone()))
                .collect();
            let child_kvs = tx_scan_all(state, auto_tx.as_deref_mut(), &fk.child_table)?;
            let matching: Vec<(Vec<u8>, Vec<Value>)> = child_kvs
                .into_iter()
                .filter_map(|(ck, raw)| {
                    let crow = decode_row(&raw).ok()?;
                    let matches = fk
                        .child_cols
                        .iter()
                        .zip(parent_vals.iter())
                        .all(|(&ci, pv)| crow.get(ci).is_some_and(|cv| fk_values_eq(cv, pv)));
                    matches.then_some((ck, crow))
                })
                .collect();
            if matching.is_empty() {
                continue;
            }
            match fk.on_delete {
                ForeignKeyAction::Restrict | ForeignKeyAction::NoAction => {
                    if is_fk_deferred(state, fk) {
                        if let Some(atx) = state.active_tx.as_mut() {
                            atx.pending_deferred_fks
                                .push(DeferredFkCheck::ParentNotReferenced {
                                    fk: fk.clone(),
                                    parent_table_name: parent_table.name.clone(),
                                    old_parent_vals: parent_vals,
                                });
                        }
                    } else {
                        return Err(ExecError::Constraint(format!(
                            "FOREIGN KEY constraint failed: cannot delete from '{}' while referenced by '{}'",
                            parent_table.name, child_schema.name
                        )));
                    }
                }
                ForeignKeyAction::Cascade => {
                    let grand_refs = collect_referencing_fks(&state.catalog, &fk.child_table);
                    for (ck, crow) in matching {
                        if !grand_refs.is_empty() {
                            self.enforce_parent_delete_fks(
                                state,
                                auto_tx.as_deref_mut(),
                                &child_schema,
                                &grand_refs,
                                &crow,
                                depth + 1,
                            )?;
                        }
                        tx_delete(state, auto_tx.as_deref_mut(), &fk.child_table, &ck)?;
                        apply_btree_index_delete(
                            state,
                            auto_tx.as_deref_mut(),
                            &child_schema,
                            &child_row_schema,
                            &child_indexes,
                            &ck,
                            &crow,
                        )?;
                    }
                    if state.pax_segments.contains_key(&fk.child_table) {
                        Arc::make_mut(&mut state.pax_segments).remove(&fk.child_table);
                        self.shared.invalidate_pax_table(&fk.child_table);
                    }
                }
                ForeignKeyAction::SetNull => {
                    for (ck, old_crow) in matching {
                        let mut new_crow = old_crow.clone();
                        for &ci in &fk.child_cols {
                            if child_schema.columns[ci].not_null {
                                return Err(ExecError::Constraint(format!(
                                    "ON DELETE SET NULL violates NOT NULL on '{}.{}'",
                                    child_schema.name, child_schema.columns[ci].name
                                )));
                            }
                            new_crow[ci] = Value::Null;
                        }
                        let encoded = encode_row(&new_crow);
                        tx_put(
                            state,
                            auto_tx.as_deref_mut(),
                            &fk.child_table,
                            &ck,
                            &encoded,
                        )?;
                        apply_btree_index_update(
                            state,
                            auto_tx.as_deref_mut(),
                            &child_schema,
                            &child_row_schema,
                            &child_indexes,
                            &ck,
                            &old_crow,
                            &ck,
                            &new_crow,
                        )?;
                    }
                    if state.pax_segments.contains_key(&fk.child_table) {
                        Arc::make_mut(&mut state.pax_segments).remove(&fk.child_table);
                        self.shared.invalidate_pax_table(&fk.child_table);
                    }
                }
            }
        }
        Ok(())
    }
}

fn fk_values_eq(a: &Value, b: &Value) -> bool {
    if matches!(a, Value::Null) || matches!(b, Value::Null) {
        return false;
    }
    crate::expr::sql_compare(a, b).is_ok_and(|o| o == Ordering::Equal)
}

fn rename_col_in_expr(expr: &mut Expr, old_name: &str, new_name: &str) {
    match expr {
        Expr::Column(c) if c.column.eq_ignore_ascii_case(old_name) => {
            c.column = new_name.to_string();
        }
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::Cast { expr, .. }
        | Expr::Nested(expr) => rename_col_in_expr(expr, old_name, new_name),
        Expr::Binary { left, right, .. } => {
            rename_col_in_expr(left, old_name, new_name);
            rename_col_in_expr(right, old_name, new_name);
        }
        Expr::InList { expr, list, .. } => {
            rename_col_in_expr(expr, old_name, new_name);
            for e in list {
                rename_col_in_expr(e, old_name, new_name);
            }
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            rename_col_in_expr(expr, old_name, new_name);
            rename_col_in_expr(low, old_name, new_name);
            rename_col_in_expr(high, old_name, new_name);
        }
        Expr::Like { expr, pattern, .. } => {
            rename_col_in_expr(expr, old_name, new_name);
            rename_col_in_expr(pattern, old_name, new_name);
        }
        Expr::Case {
            operand,
            when_clauses,
            else_clause,
        } => {
            if let Some(op) = operand {
                rename_col_in_expr(op, old_name, new_name);
            }
            for (w, t) in when_clauses {
                rename_col_in_expr(w, old_name, new_name);
                rename_col_in_expr(t, old_name, new_name);
            }
            if let Some(el) = else_clause {
                rename_col_in_expr(el, old_name, new_name);
            }
        }
        Expr::FunctionCall { args, .. } => {
            for a in args {
                if let FunctionArg::Expr(e) = a {
                    rename_col_in_expr(e, old_name, new_name);
                }
            }
        }
        _ => {}
    }
}

fn format_index_ddl(meta: &IndexMeta, table_display_name: &str) -> String {
    let uq = if meta.unique { "UNIQUE " } else { "" };
    let cols = meta
        .columns
        .iter()
        .zip(meta.orders.iter())
        .map(|(c, o)| {
            let ord = match o {
                SortOrder::Asc => " ASC",
                SortOrder::Desc => " DESC",
            };
            format!("`{}`{ord}", c.replace('`', "``"))
        })
        .collect::<Vec<_>>()
        .join(", ");
    let method = match meta.method {
        IndexMethod::BTree => "",
        IndexMethod::Vamana => " USING vamana",
        IndexMethod::Bm25 => " USING bm25",
    };
    format!(
        "CREATE {uq}INDEX `{}` ON `{}` ({cols}){method}",
        meta.name.replace('`', "``"),
        table_display_name.replace('`', "``")
    )
}

fn rewrite_last_insert_id_query(q: &mut Query, last_id: u64) {
    if let Some(with) = &mut q.with {
        for cte in &mut with.ctes {
            rewrite_last_insert_id_query(&mut cte.query, last_id);
        }
    }
    rewrite_last_insert_id_set_expr(&mut q.body, last_id);
    for ob in &mut q.order_by {
        rewrite_last_insert_id_expr(&mut ob.expr, last_id);
    }
    if let Some(l) = &mut q.limit {
        rewrite_last_insert_id_expr(l, last_id);
    }
    if let Some(o) = &mut q.offset {
        rewrite_last_insert_id_expr(o, last_id);
    }
}

fn rewrite_last_insert_id_set_expr(se: &mut SetExpr, last_id: u64) {
    match se {
        SetExpr::Select(sel) => {
            for item in &mut sel.projection {
                if let SelectItem::Expr { expr, .. } = item {
                    rewrite_last_insert_id_expr(expr, last_id);
                }
            }
            if let Some(w) = &mut sel.where_clause {
                rewrite_last_insert_id_expr(w, last_id);
            }
            if let Some(h) = &mut sel.having {
                rewrite_last_insert_id_expr(h, last_id);
            }
        }
        SetExpr::SetOperation { left, right, .. } => {
            rewrite_last_insert_id_set_expr(left, last_id);
            rewrite_last_insert_id_set_expr(right, last_id);
        }
        SetExpr::Query(q) => rewrite_last_insert_id_query(q, last_id),
    }
}

fn rewrite_last_insert_id_expr(expr: &mut Expr, last_id: u64) {
    match expr {
        Expr::FunctionCall {
            name,
            args,
            over: None,
            ..
        } if name.eq_ignore_ascii_case("last_insert_id") && args.is_empty() => {
            *expr = Expr::Literal(Literal::Int(last_id as i64));
        }
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::Cast { expr, .. }
        | Expr::Nested(expr) => rewrite_last_insert_id_expr(expr, last_id),
        Expr::Binary { left, right, .. } => {
            rewrite_last_insert_id_expr(left, last_id);
            rewrite_last_insert_id_expr(right, last_id);
        }
        Expr::InList { expr, list, .. } => {
            rewrite_last_insert_id_expr(expr, last_id);
            for e in list {
                rewrite_last_insert_id_expr(e, last_id);
            }
        }
        Expr::InSubquery { expr, subquery, .. } => {
            rewrite_last_insert_id_expr(expr, last_id);
            rewrite_last_insert_id_query(subquery, last_id);
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            rewrite_last_insert_id_expr(expr, last_id);
            rewrite_last_insert_id_expr(low, last_id);
            rewrite_last_insert_id_expr(high, last_id);
        }
        Expr::Like { expr, pattern, .. } => {
            rewrite_last_insert_id_expr(expr, last_id);
            rewrite_last_insert_id_expr(pattern, last_id);
        }
        Expr::Case {
            operand,
            when_clauses,
            else_clause,
        } => {
            if let Some(op) = operand {
                rewrite_last_insert_id_expr(op, last_id);
            }
            for (w, t) in when_clauses {
                rewrite_last_insert_id_expr(w, last_id);
                rewrite_last_insert_id_expr(t, last_id);
            }
            if let Some(el) = else_clause {
                rewrite_last_insert_id_expr(el, last_id);
            }
        }
        Expr::FunctionCall { args, .. } => {
            for a in args {
                if let FunctionArg::Expr(e) = a {
                    rewrite_last_insert_id_expr(e, last_id);
                }
            }
        }
        Expr::Exists { subquery, .. } | Expr::Subquery(subquery) => {
            rewrite_last_insert_id_query(subquery, last_id);
        }
        _ => {}
    }
}

/// Substitutes correlated outer-row column references inside a subquery with literal values.
fn bind_outer_refs_query(
    q: &mut Query,
    catalog: &SchemaCatalog,
    outer_schema: &RowSchema,
    outer_row: &[Value],
) {
    bind_outer_refs_set_expr(&mut q.body, catalog, outer_schema, outer_row);
    for ob in &mut q.order_by {
        bind_outer_refs_expr(&mut ob.expr, catalog, &[], &[], outer_schema, outer_row);
    }
}

fn bind_outer_refs_set_expr(
    se: &mut SetExpr,
    catalog: &SchemaCatalog,
    outer_schema: &RowSchema,
    outer_row: &[Value],
) {
    match se {
        SetExpr::Select(sel) => {
            let mut inner_qualifiers: Vec<String> = Vec::new();
            let mut inner_cols: Vec<String> = Vec::new();
            for twj in &sel.from {
                collect_factor_scope(
                    &twj.relation,
                    catalog,
                    &mut inner_qualifiers,
                    &mut inner_cols,
                );
                for j in &twj.joins {
                    collect_factor_scope(
                        &j.relation,
                        catalog,
                        &mut inner_qualifiers,
                        &mut inner_cols,
                    );
                }
            }
            for item in &mut sel.projection {
                if let SelectItem::Expr { expr, .. } = item {
                    bind_outer_refs_expr(
                        expr,
                        catalog,
                        &inner_qualifiers,
                        &inner_cols,
                        outer_schema,
                        outer_row,
                    );
                }
            }
            if let Some(w) = &mut sel.where_clause {
                bind_outer_refs_expr(
                    w,
                    catalog,
                    &inner_qualifiers,
                    &inner_cols,
                    outer_schema,
                    outer_row,
                );
            }
            for g in &mut sel.group_by {
                bind_outer_refs_expr(
                    g,
                    catalog,
                    &inner_qualifiers,
                    &inner_cols,
                    outer_schema,
                    outer_row,
                );
            }
            if let Some(h) = &mut sel.having {
                bind_outer_refs_expr(
                    h,
                    catalog,
                    &inner_qualifiers,
                    &inner_cols,
                    outer_schema,
                    outer_row,
                );
            }
            for twj in &mut sel.from {
                for j in &mut twj.joins {
                    if let Some(on) = &mut j.on {
                        bind_outer_refs_expr(
                            on,
                            catalog,
                            &inner_qualifiers,
                            &inner_cols,
                            outer_schema,
                            outer_row,
                        );
                    }
                }
            }
        }
        SetExpr::SetOperation { left, right, .. } => {
            bind_outer_refs_set_expr(left, catalog, outer_schema, outer_row);
            bind_outer_refs_set_expr(right, catalog, outer_schema, outer_row);
        }
        SetExpr::Query(q) => bind_outer_refs_query(q, catalog, outer_schema, outer_row),
    }
}

fn collect_factor_scope(
    tf: &TableFactor,
    catalog: &SchemaCatalog,
    qualifiers: &mut Vec<String>,
    cols: &mut Vec<String>,
) {
    match tf {
        TableFactor::Table {
            schema: _,
            name,
            alias,
        } => {
            let q = alias.as_deref().unwrap_or(name);
            qualifiers.push(q.to_ascii_lowercase());
            if let Some(t) = catalog.get_table(name) {
                for c in &t.columns {
                    cols.push(c.name.to_ascii_lowercase());
                }
            }
        }
        TableFactor::Derived { alias, .. } => {
            if let Some(a) = alias {
                qualifiers.push(a.to_ascii_lowercase());
            }
        }
    }
}

fn bind_outer_refs_expr(
    expr: &mut Expr,
    catalog: &SchemaCatalog,
    inner_qualifiers: &[String],
    inner_cols: &[String],
    outer_schema: &RowSchema,
    outer_row: &[Value],
) {
    match expr {
        Expr::Column(cr) => {
            let is_inner = match &cr.table {
                Some(t) => inner_qualifiers.iter().any(|q| q.eq_ignore_ascii_case(t)),
                None => inner_cols
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(&cr.column)),
            };
            if !is_inner {
                if let Ok(idx) = outer_schema.resolve(cr.table.as_deref(), &cr.column) {
                    if let Some(val) = outer_row.get(idx) {
                        *expr = value_to_expr(val);
                    }
                }
            }
        }
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::Cast { expr, .. }
        | Expr::Nested(expr) => {
            bind_outer_refs_expr(
                expr,
                catalog,
                inner_qualifiers,
                inner_cols,
                outer_schema,
                outer_row,
            );
        }
        Expr::Binary { left, right, .. } => {
            bind_outer_refs_expr(
                left,
                catalog,
                inner_qualifiers,
                inner_cols,
                outer_schema,
                outer_row,
            );
            bind_outer_refs_expr(
                right,
                catalog,
                inner_qualifiers,
                inner_cols,
                outer_schema,
                outer_row,
            );
        }
        Expr::InList { expr, list, .. } => {
            bind_outer_refs_expr(
                expr,
                catalog,
                inner_qualifiers,
                inner_cols,
                outer_schema,
                outer_row,
            );
            for e in list {
                bind_outer_refs_expr(
                    e,
                    catalog,
                    inner_qualifiers,
                    inner_cols,
                    outer_schema,
                    outer_row,
                );
            }
        }
        Expr::InSubquery { expr, subquery, .. } => {
            bind_outer_refs_expr(
                expr,
                catalog,
                inner_qualifiers,
                inner_cols,
                outer_schema,
                outer_row,
            );
            bind_outer_refs_query(subquery, catalog, outer_schema, outer_row);
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            bind_outer_refs_expr(
                expr,
                catalog,
                inner_qualifiers,
                inner_cols,
                outer_schema,
                outer_row,
            );
            bind_outer_refs_expr(
                low,
                catalog,
                inner_qualifiers,
                inner_cols,
                outer_schema,
                outer_row,
            );
            bind_outer_refs_expr(
                high,
                catalog,
                inner_qualifiers,
                inner_cols,
                outer_schema,
                outer_row,
            );
        }
        Expr::Like { expr, pattern, .. } => {
            bind_outer_refs_expr(
                expr,
                catalog,
                inner_qualifiers,
                inner_cols,
                outer_schema,
                outer_row,
            );
            bind_outer_refs_expr(
                pattern,
                catalog,
                inner_qualifiers,
                inner_cols,
                outer_schema,
                outer_row,
            );
        }
        Expr::Case {
            operand,
            when_clauses,
            else_clause,
        } => {
            if let Some(op) = operand {
                bind_outer_refs_expr(
                    op,
                    catalog,
                    inner_qualifiers,
                    inner_cols,
                    outer_schema,
                    outer_row,
                );
            }
            for (w, t) in when_clauses {
                bind_outer_refs_expr(
                    w,
                    catalog,
                    inner_qualifiers,
                    inner_cols,
                    outer_schema,
                    outer_row,
                );
                bind_outer_refs_expr(
                    t,
                    catalog,
                    inner_qualifiers,
                    inner_cols,
                    outer_schema,
                    outer_row,
                );
            }
            if let Some(el) = else_clause {
                bind_outer_refs_expr(
                    el,
                    catalog,
                    inner_qualifiers,
                    inner_cols,
                    outer_schema,
                    outer_row,
                );
            }
        }
        Expr::FunctionCall { args, .. } => {
            for a in args {
                if let FunctionArg::Expr(e) = a {
                    bind_outer_refs_expr(
                        e,
                        catalog,
                        inner_qualifiers,
                        inner_cols,
                        outer_schema,
                        outer_row,
                    );
                }
            }
        }
        Expr::Exists { subquery, .. } | Expr::Subquery(subquery) => {
            bind_outer_refs_query(subquery, catalog, outer_schema, outer_row);
        }
        _ => {}
    }
}
