//! Rule & cost-based query optimizer (`HyperLogLog` cardinality),
//! Robust Predicate Transfer (`BinaryFuse8` semi-join pushdown), OLTP point-query fast-path,
//! incremental live-view routing, PAX BRIN/Grafite/FSST+ pushdown, and `EXPLAIN` formatter.

use std::collections::{BTreeMap, HashMap, HashSet};

use dinkydb_core::{normalize_decimal, Value};
use dinkydb_math::HyperLogLog;
use dinkydb_sql::{
    BinaryOp, ColumnRef, DataType, Expr, FunctionArg, IndexMethod, JoinType, Literal, NullsOrder,
    OrderByExpr, Query, SchemaCatalog, SelectItem, SelectStmt, SetExpr, SetOperator, SortOrder,
    TableFactor, TableSchema, TableWithJoins, UnaryOp,
};

use crate::batch::{ColumnBinding, RowSchema, VECTOR_BATCH_SIZE};
use crate::collation::supports_index_normalization;
use crate::error::ExecError;
use crate::expr::{
    collect_column_refs, contains_aggregate, contains_window, default_expr_name, fold_constants,
};

/// Per-column statistics collected by `ANALYZE` and persisted in `_dinky_stats`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ColumnStats {
    pub null_count: usize,
    pub ndv: f64,
    pub min_val: Option<Value>,
    pub max_val: Option<Value>,
}

/// Lightweight per-table cardinality & distinct-value statistics maintained via `HyperLogLog`.
#[derive(Debug, Clone, Default)]
pub struct TableStats {
    pub row_count: usize,
    pub has_pax: bool,
    pub col_hll: HashMap<String, HyperLogLog>,
    pub col_stats: HashMap<String, ColumnStats>,
}

impl TableStats {
    /// Updates cardinality and per-column `HyperLogLog` sketches for an inserted row.
    pub fn record_insert(&mut self, schema: &TableSchema, row: &[Value]) {
        self.row_count = self.row_count.saturating_add(1);
        for (col, val) in schema.columns.iter().zip(row.iter()) {
            if matches!(val, Value::Null) {
                continue;
            }
            let key = col.name.to_ascii_lowercase();
            let hll = self.col_hll.entry(key).or_insert_with(|| {
                HyperLogLog::new(8).unwrap_or_else(|_| HyperLogLog::default_4k())
            });
            insert_value_hll(hll, val);
        }
    }

    /// Decrements row count on delete (exact count kept in sync; HLL refreshed on compaction).
    pub fn record_delete(&mut self) {
        self.row_count = self.row_count.saturating_sub(1);
    }

    /// Rebuilds exact row count, `HyperLogLog` sketches, and per-column NULL/min/max summaries.
    pub fn rebuild_from_rows(&mut self, schema: &TableSchema, rows: &[Vec<Value>], has_pax: bool) {
        self.row_count = rows.len();
        self.has_pax = has_pax;
        self.col_hll.clear();
        self.col_stats.clear();
        let mut nulls = vec![0usize; schema.columns.len()];
        let mut non_nulls = vec![0usize; schema.columns.len()];
        let mut mins: Vec<Option<Value>> = vec![None; schema.columns.len()];
        let mut maxs: Vec<Option<Value>> = vec![None; schema.columns.len()];
        for col in &schema.columns {
            self.col_hll.insert(
                col.name.to_ascii_lowercase(),
                HyperLogLog::new(8).unwrap_or_else(|_| HyperLogLog::default_4k()),
            );
        }
        for row in rows {
            for (ci, (col, val)) in schema.columns.iter().zip(row.iter()).enumerate() {
                if matches!(val, Value::Null) {
                    nulls[ci] += 1;
                    continue;
                }
                non_nulls[ci] += 1;
                if let Some(hll) = self.col_hll.get_mut(&col.name.to_ascii_lowercase()) {
                    insert_value_hll(hll, val);
                }
                let cmp_ord = crate::expr::compare_values_for_sort;
                if mins[ci]
                    .as_ref()
                    .is_none_or(|cur| cmp_ord(val, cur) == std::cmp::Ordering::Less)
                {
                    mins[ci] = Some(val.clone());
                }
                if maxs[ci]
                    .as_ref()
                    .is_none_or(|cur| cmp_ord(val, cur) == std::cmp::Ordering::Greater)
                {
                    maxs[ci] = Some(val.clone());
                }
            }
        }
        for (ci, col) in schema.columns.iter().enumerate() {
            let key = col.name.to_ascii_lowercase();
            let ndv = if non_nulls[ci] == 0 {
                0.0
            } else {
                self.col_hll
                    .get(&key)
                    .map(|h| h.estimate().max(1.0))
                    .unwrap_or(1.0)
            };
            self.col_stats.insert(
                key,
                ColumnStats {
                    null_count: nulls[ci],
                    ndv,
                    min_val: mins[ci].take(),
                    max_val: maxs[ci].take(),
                },
            );
        }
    }

    /// Estimates distinct value count (NDV) for `column` using `HyperLogLog` or persisted stats.
    pub fn estimated_ndv(&self, column: &str) -> Option<f64> {
        let key = column.to_ascii_lowercase();
        self.col_hll
            .get(&key)
            .map(|h| h.estimate().max(1.0))
            .or_else(|| self.col_stats.get(&key).map(|s| s.ndv.max(1.0)))
    }
}

fn insert_value_hll(hll: &mut HyperLogLog, val: &Value) {
    match val {
        Value::Null => {}
        Value::Bool(b) => hll.insert_u64(u64::from(*b)),
        Value::Int(i) | Value::Timestamp(i) => hll.insert_u64(*i as u64),
        Value::Float(f) => hll.insert_u64(f.to_bits()),
        Value::Decimal(m, s) => {
            let (nm, ns) = normalize_decimal(*m, *s);
            hll.insert_bytes(&nm.to_le_bytes());
            hll.insert_u64(u64::from(ns));
        }
        Value::Text(s) => hll.insert_bytes(s.as_bytes()),
        Value::Blob(b) => hll.insert_bytes(b),
        Value::Uuid(u) => hll.insert_bytes(u),
        Value::Ip(ip) => hll.insert_bytes(ip.to_string().as_bytes()),
    }
}

/// Read-only secondary index descriptor supplied to the optimizer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexInfo {
    pub name: String,
    pub table: String,
    pub unique: bool,
    pub method: IndexMethod,
    pub columns: Vec<(String, SortOrder)>,
    pub collations: Vec<Option<String>>,
    pub has_where_clause: bool,
}

/// Vector similarity metric accelerated by `PhysicalPlan::VamanaIndexScan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VectorMetric {
    Cosine,
    CosineDistance,
    L2,
    L2Sq,
}

/// Range predicate bound on the trailing column of a B+Tree secondary index scan.
#[derive(Debug, Clone)]
pub struct IndexRangeBound {
    pub col_idx: usize,
    pub col_name: String,
    pub order: SortOrder,
    pub low: Option<Expr>,
    pub low_inclusive: bool,
    pub high: Option<Expr>,
    pub high_inclusive: bool,
}

/// Read-only snapshot of catalog, live views, PAX segments, secondary indexes, CTEs, and stats
/// needed by the optimizer.
pub struct OptimizerContext<'a> {
    pub catalog: &'a SchemaCatalog,
    pub temp_catalog: &'a SchemaCatalog,
    pub attached_catalogs: &'a HashMap<String, SchemaCatalog>,
    pub live_views: &'a HashMap<String, Vec<String>>,
    pub pax_tables: &'a HashSet<String>,
    /// R-Tree virtual tables mapped from lowercase table name to `(min_col, max_col)` pairs.
    pub rtree_tables: &'a HashMap<String, Vec<(String, String)>>,
    /// Registered secondary indexes (B+Tree, Vamana, BM25) available for pushdown.
    pub indexes: &'a [IndexInfo],
    pub stats: &'a HashMap<String, TableStats>,
    pub cte_schemas: &'a HashMap<String, Vec<String>>,
    /// True when an explicit uncommitted MVCC transaction is active (forces hot MVCC reads over cold PAX).
    pub in_active_tx: bool,
}

/// Pushed integer/timestamp inclusive range predicate `[lo, hi]` for PAX BRIN + Grafite skipping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaxRangePred {
    pub col_idx: usize,
    pub col_name: String,
    pub lo: i64,
    pub hi: i64,
}

/// Pushed `LIKE` predicate evaluated directly in compressed `DICT-FSST+` domain on PAX text columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaxLikePred {
    pub col_idx: usize,
    pub col_name: String,
    pub pattern: String,
}

/// Logical relational algebra tree translated directly from SQL AST.
#[derive(Debug, Clone)]
pub enum LogicalPlan {
    Values {
        schema: RowSchema,
    },
    Scan {
        db_schema: Option<String>,
        table: String,
        alias: Option<String>,
        schema: RowSchema,
    },
    LiveView {
        view_name: String,
        alias: Option<String>,
        schema: RowSchema,
    },
    CteScan {
        cte_name: String,
        alias: Option<String>,
        schema: RowSchema,
    },
    Derived {
        query: Box<Query>,
        plan: Box<LogicalPlan>,
        alias: Option<String>,
        schema: RowSchema,
    },
    Filter {
        input: Box<LogicalPlan>,
        predicate: Expr,
    },
    Join {
        left: Box<LogicalPlan>,
        right: Box<LogicalPlan>,
        join_type: JoinType,
        on: Option<Expr>,
        schema: RowSchema,
    },
    Aggregate {
        input: Box<LogicalPlan>,
        group_by: Vec<Expr>,
        agg_exprs: Vec<Expr>,
        having: Option<Expr>,
        projection: Vec<SelectItem>,
        schema: RowSchema,
    },
    Window {
        input: Box<LogicalPlan>,
        window_exprs: Vec<Expr>,
        schema: RowSchema,
    },
    Project {
        input: Box<LogicalPlan>,
        items: Vec<SelectItem>,
        schema: RowSchema,
    },
    Distinct {
        input: Box<LogicalPlan>,
    },
    Sort {
        input: Box<LogicalPlan>,
        order_by: Vec<OrderByExpr>,
    },
    Limit {
        input: Box<LogicalPlan>,
        limit: Option<Expr>,
        offset: Option<Expr>,
    },
    SetOp {
        op: SetOperator,
        all: bool,
        left: Box<LogicalPlan>,
        right: Box<LogicalPlan>,
        schema: RowSchema,
    },
}

impl LogicalPlan {
    pub fn schema(&self) -> &RowSchema {
        match self {
            Self::Values { schema }
            | Self::Scan { schema, .. }
            | Self::LiveView { schema, .. }
            | Self::CteScan { schema, .. }
            | Self::Derived { schema, .. }
            | Self::Join { schema, .. }
            | Self::Aggregate { schema, .. }
            | Self::Window { schema, .. }
            | Self::Project { schema, .. }
            | Self::SetOp { schema, .. } => schema,
            Self::Filter { input, .. }
            | Self::Distinct { input }
            | Self::Sort { input, .. }
            | Self::Limit { input, .. } => input.schema(),
        }
    }
}

/// Optimized executable physical plan supporting hybrid OLTP fast-path + 1024-row vectorized ops.
#[derive(Debug, Clone)]
pub enum PhysicalPlan {
    /// Single empty-row source for `SELECT <const_expr>` without `FROM`.
    SingleEmptyRow { schema: RowSchema },
    /// Zero-vector OLTP point lookup bypassing 1024-row batching (`SELECT ... WHERE pk = const`).
    PointGet {
        table: String,
        alias: Option<String>,
        pk_column: String,
        pk_col_idx: usize,
        pk_value: Expr,
        residual_filter: Option<Expr>,
        /// Pruned table column indices materialized before any outer `Project`.
        projection: Vec<usize>,
        schema: RowSchema,
    },
    /// Direct microsecond lookup from `dinkydb-ivm` `LiveViewEngine`.
    LiveViewScan {
        view_name: String,
        alias: Option<String>,
        residual_filter: Option<Expr>,
        schema: RowSchema,
    },
    /// Spatial R-Tree bounding-box overlap scan accelerated by `RTreeIndex::search_overlap`.
    RTreeScan {
        table: String,
        alias: Option<String>,
        projection: Vec<usize>,
        query_min: Vec<f64>,
        query_max: Vec<f64>,
        residual_filter: Option<Expr>,
        batch_size: usize,
        schema: RowSchema,
    },
    /// Persistent B+Tree secondary index range/equality scan (`"_dinky_idx_<name>"`) followed by
    /// base-table point gets for matching primary keys.
    IndexScan {
        index_name: String,
        table: String,
        alias: Option<String>,
        /// Prefix equality columns `(table_col_idx, col_name, sort_order, value_expr)`.
        eq_predicates: Vec<(usize, String, SortOrder, Expr)>,
        /// Optional range predicate on the column immediately following `eq_predicates`.
        range_bound: Option<IndexRangeBound>,
        residual_filter: Option<Expr>,
        projection: Vec<usize>,
        batch_size: usize,
        schema: RowSchema,
    },
    /// Direct `VamanaIndex` vector top-K pushdown (`ORDER BY vec_cosine|vec_l2|vec_l2_sq ... LIMIT k`).
    VamanaIndexScan {
        index_name: String,
        table: String,
        alias: Option<String>,
        column: String,
        col_idx: usize,
        metric: VectorMetric,
        query_vec: Expr,
        nulls_order: Option<NullsOrder>,
        exclude_nulls: bool,
        limit: Expr,
        offset: Option<Expr>,
        extra_order_by: Vec<OrderByExpr>,
        residual_filter: Option<Expr>,
        projection: Vec<usize>,
        batch_size: usize,
        schema: RowSchema,
    },
    /// Direct `Bm25Index` Block-Max WAND full-text pushdown
    /// (`[WHERE bm25_match(col, q) > 0] ORDER BY bm25_match(col, q) DESC [LIMIT k]`).
    Bm25IndexScan {
        index_name: String,
        table: String,
        alias: Option<String>,
        column: String,
        col_idx: usize,
        query_text: Expr,
        require_positive: bool,
        nulls_order: Option<NullsOrder>,
        exclude_nulls: bool,
        limit: Option<Expr>,
        offset: Option<Expr>,
        extra_order_by: Vec<OrderByExpr>,
        residual_filter: Option<Expr>,
        projection: Vec<usize>,
        batch_size: usize,
        schema: RowSchema,
    },
    /// Cold PAX columnar scan with pushed BRIN/Grafite range predicates and DICT-FSST+ `LIKE` filters.
    PaxScan {
        table: String,
        alias: Option<String>,
        projection: Vec<usize>,
        pushed_ranges: Vec<PaxRangePred>,
        pushed_likes: Vec<PaxLikePred>,
        residual_filter: Option<Expr>,
        batch_size: usize,
        schema: RowSchema,
    },
    /// Hot MVCC B+Tree vectorized 1024-row scan with pushed filter and projection pruning.
    SeqScan {
        db_schema: Option<String>,
        table: String,
        alias: Option<String>,
        projection: Vec<usize>,
        pushed_filter: Option<Expr>,
        batch_size: usize,
        schema: RowSchema,
    },
    /// Scan of a materialized `WITH` CTE.
    CteScan {
        cte_name: String,
        alias: Option<String>,
        pushed_filter: Option<Expr>,
        schema: RowSchema,
    },
    /// Derived subquery scan (`FROM (SELECT ...) AS alias` or non-live `VIEW`).
    DerivedScan {
        plan: Box<PhysicalPlan>,
        alias: Option<String>,
        pushed_filter: Option<Expr>,
        schema: RowSchema,
    },
    /// Vectorized filter operator.
    Filter {
        input: Box<PhysicalPlan>,
        predicate: Expr,
    },
    /// Equi-join using build-side hash table, `HyperLogLog` cardinality ordering, and optional
    /// Robust Predicate Transfer (`dinkydb_math::BinaryFuse8`) semi-join filter on the probe side.
    HashJoin {
        build: Box<PhysicalPlan>,
        probe: Box<PhysicalPlan>,
        join_type: JoinType,
        build_keys: Vec<Expr>,
        probe_keys: Vec<Expr>,
        residual_on: Option<Expr>,
        rpt_enabled: bool,
        build_is_left: bool,
        build_est_rows: f64,
        probe_est_rows: f64,
        schema: RowSchema,
    },
    /// Fallback join for `CROSS JOIN` or non-equi join conditions.
    NestedLoopJoin {
        left: Box<PhysicalPlan>,
        right: Box<PhysicalPlan>,
        join_type: JoinType,
        on: Option<Expr>,
        schema: RowSchema,
    },
    /// Vectorized hash grouping + aggregation + `HAVING` + post-aggregate projection.
    HashAggregate {
        input: Box<PhysicalPlan>,
        group_by: Vec<Expr>,
        agg_exprs: Vec<Expr>,
        having: Option<Expr>,
        projection: Vec<SelectItem>,
        schema: RowSchema,
    },
    /// Partitioned window function evaluation (`ROW_NUMBER`, `RANK`, `DENSE_RANK`, `SUM`/`AVG`/`COUNT`/`MIN`/`MAX`).
    Window {
        input: Box<PhysicalPlan>,
        window_exprs: Vec<Expr>,
        schema: RowSchema,
    },
    /// Vectorized projection operator.
    Project {
        input: Box<PhysicalPlan>,
        items: Vec<SelectItem>,
        schema: RowSchema,
    },
    /// Hash-based `DISTINCT` deduplication.
    Distinct { input: Box<PhysicalPlan> },
    /// Multi-key `ORDER BY` sort operator.
    Sort {
        input: Box<PhysicalPlan>,
        order_by: Vec<OrderByExpr>,
    },
    /// `LIMIT` / `OFFSET` slicing operator.
    Limit {
        input: Box<PhysicalPlan>,
        limit: Option<Expr>,
        offset: Option<Expr>,
    },
    /// Set operator (`UNION [ALL]`, `INTERSECT [ALL]`, `EXCEPT [ALL]`).
    SetOp {
        op: SetOperator,
        all: bool,
        left: Box<PhysicalPlan>,
        right: Box<PhysicalPlan>,
        schema: RowSchema,
    },
}

impl PhysicalPlan {
    pub fn schema(&self) -> &RowSchema {
        match self {
            Self::SingleEmptyRow { schema }
            | Self::PointGet { schema, .. }
            | Self::LiveViewScan { schema, .. }
            | Self::RTreeScan { schema, .. }
            | Self::IndexScan { schema, .. }
            | Self::VamanaIndexScan { schema, .. }
            | Self::Bm25IndexScan { schema, .. }
            | Self::PaxScan { schema, .. }
            | Self::SeqScan { schema, .. }
            | Self::CteScan { schema, .. }
            | Self::DerivedScan { schema, .. }
            | Self::HashJoin { schema, .. }
            | Self::NestedLoopJoin { schema, .. }
            | Self::HashAggregate { schema, .. }
            | Self::Window { schema, .. }
            | Self::Project { schema, .. }
            | Self::SetOp { schema, .. } => schema,
            Self::Filter { input, .. }
            | Self::Distinct { input }
            | Self::Sort { input, .. }
            | Self::Limit { input, .. } => input.schema(),
        }
    }
}

/// Builds a [`LogicalPlan`] from a parsed [`Query`] and optimizes it into a [`PhysicalPlan`].
pub fn optimize_query(
    query: &Query,
    ctx: &OptimizerContext<'_>,
) -> Result<PhysicalPlan, ExecError> {
    let logical = build_logical_query(query, ctx)?;
    optimize_logical(logical, ctx)
}

/// Translates a parsed [`Query`] into an unoptimized [`LogicalPlan`].
pub fn build_logical_query(
    query: &Query,
    ctx: &OptimizerContext<'_>,
) -> Result<LogicalPlan, ExecError> {
    // 1. Build body plan (`SELECT` or `SetOperation`).
    let mut plan = build_logical_set_expr(&query.body, ctx)?;

    // 2. Attach `ORDER BY`.
    if !query.order_by.is_empty() {
        let order_by = query
            .order_by
            .iter()
            .map(|ob| OrderByExpr {
                expr: fold_constants(&ob.expr),
                collation: ob.collation.clone(),
                order: ob.order,
                nulls: ob.nulls,
            })
            .collect();
        plan = LogicalPlan::Sort {
            input: Box::new(plan),
            order_by,
        };
    }

    // 3. Attach `LIMIT` / `OFFSET`.
    if query.limit.is_some() || query.offset.is_some() {
        plan = LogicalPlan::Limit {
            input: Box::new(plan),
            limit: query.limit.as_ref().map(fold_constants),
            offset: query.offset.as_ref().map(fold_constants),
        };
    }

    Ok(plan)
}

fn build_logical_set_expr(
    se: &SetExpr,
    ctx: &OptimizerContext<'_>,
) -> Result<LogicalPlan, ExecError> {
    match se {
        SetExpr::Select(sel) => build_logical_select(sel, ctx),
        SetExpr::Query(q) => build_logical_query(q, ctx),
        SetExpr::SetOperation {
            op,
            all,
            left,
            right,
        } => {
            let l = build_logical_set_expr(left, ctx)?;
            let r = build_logical_set_expr(right, ctx)?;
            if l.schema().len() != r.schema().len() {
                return Err(ExecError::TypeError(format!(
                    "set operation column count mismatch: left has {}, right has {}",
                    l.schema().len(),
                    r.schema().len()
                )));
            }
            let schema = l.schema().clone();
            Ok(LogicalPlan::SetOp {
                op: *op,
                all: *all,
                left: Box::new(l),
                right: Box::new(r),
                schema,
            })
        }
    }
}

fn build_logical_select(
    sel: &SelectStmt,
    ctx: &OptimizerContext<'_>,
) -> Result<LogicalPlan, ExecError> {
    // 1. Build `FROM` + `JOIN` tree.
    let mut plan = if sel.from.is_empty() {
        LogicalPlan::Values {
            schema: RowSchema::default(),
        }
    } else {
        let mut iter = sel.from.iter();
        let first = build_table_with_joins(iter.next().unwrap(), ctx)?;
        let mut acc = first;
        for next_twj in iter {
            let right = build_table_with_joins(next_twj, ctx)?;
            let schema = acc.schema().concat(right.schema());
            acc = LogicalPlan::Join {
                left: Box::new(acc),
                right: Box::new(right),
                join_type: JoinType::Cross,
                on: None,
                schema,
            };
        }
        acc
    };

    // 2. Attach `WHERE` filter (with constant folding).
    if let Some(pred) = &sel.where_clause {
        let folded = fold_constants(pred);
        plan = LogicalPlan::Filter {
            input: Box::new(plan),
            predicate: folded,
        };
    }

    // 3. Detect aggregation vs. window vs. plain projection.
    let proj_has_agg = sel.projection.iter().any(|item| match item {
        SelectItem::Expr { expr, .. } => contains_aggregate(expr),
        _ => false,
    });
    let is_aggregate = !sel.group_by.is_empty() || sel.having.is_some() || proj_has_agg;

    let proj_has_window = sel.projection.iter().any(|item| match item {
        SelectItem::Expr { expr, .. } => contains_window(expr),
        _ => false,
    });

    if is_aggregate {
        let group_by: Vec<Expr> = sel.group_by.iter().map(fold_constants).collect();
        let having = sel.having.as_ref().map(fold_constants);
        let projection = fold_select_items(&sel.projection);
        let mut agg_exprs = Vec::new();
        for item in &projection {
            if let SelectItem::Expr { expr, .. } = item {
                collect_agg_calls(expr, &mut agg_exprs);
            }
        }
        if let Some(h) = &having {
            collect_agg_calls(h, &mut agg_exprs);
        }
        let out_schema = derive_projection_schema(plan.schema(), &projection)?;
        plan = LogicalPlan::Aggregate {
            input: Box::new(plan),
            group_by,
            agg_exprs,
            having,
            projection,
            schema: out_schema,
        };
    } else {
        if proj_has_window {
            let folded_proj = fold_select_items(&sel.projection);
            let mut window_exprs = Vec::new();
            for item in &folded_proj {
                if let SelectItem::Expr { expr, .. } = item {
                    collect_window_calls(expr, &mut window_exprs);
                }
            }
            let mut win_cols = plan.schema().columns.clone();
            for (i, _) in window_exprs.iter().enumerate() {
                win_cols.push(ColumnBinding::unqualified(format!("__win_{i}")));
            }
            plan = LogicalPlan::Window {
                input: Box::new(plan),
                window_exprs,
                schema: RowSchema::new(win_cols),
            };
        }

        let projection = fold_select_items(&sel.projection);
        let out_schema = derive_projection_schema(plan.schema(), &projection)?;
        plan = LogicalPlan::Project {
            input: Box::new(plan),
            items: projection,
            schema: out_schema,
        };
    }

    // 4. Attach `DISTINCT`.
    if sel.distinct {
        plan = LogicalPlan::Distinct {
            input: Box::new(plan),
        };
    }

    Ok(plan)
}

fn build_table_with_joins(
    twj: &TableWithJoins,
    ctx: &OptimizerContext<'_>,
) -> Result<LogicalPlan, ExecError> {
    let mut left = build_table_factor(&twj.relation, ctx)?;
    for join in &twj.joins {
        let right = build_table_factor(&join.relation, ctx)?;
        let schema = left.schema().concat(right.schema());
        let on = join.on.as_ref().map(fold_constants);
        left = LogicalPlan::Join {
            left: Box::new(left),
            right: Box::new(right),
            join_type: join.join_type,
            on,
            schema,
        };
    }
    Ok(left)
}

fn table_row_schema_from(qualifier: &str, table: &TableSchema) -> RowSchema {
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

fn build_table_factor(
    factor: &TableFactor,
    ctx: &OptimizerContext<'_>,
) -> Result<LogicalPlan, ExecError> {
    match factor {
        TableFactor::Table {
            schema,
            name,
            alias,
        } => {
            let lower = name.to_ascii_lowercase();
            // 0. Explicit schema-qualified lookup (`temp.t`, `main.t`, `<attached>.t`).
            if let Some(db) = schema {
                let db_lower = db.to_ascii_lowercase();
                if db_lower == "temp" {
                    if let Some(view) = ctx.temp_catalog.get_view(&lower) {
                        if !view.live {
                            let inner = build_logical_query(&view.sql_ast.query, ctx)?;
                            let qualifier = alias.as_deref().unwrap_or(&view.name);
                            let out_names = inner.schema().output_names();
                            return Ok(LogicalPlan::Derived {
                                query: view.sql_ast.query.clone(),
                                plan: Box::new(inner),
                                alias: Some(qualifier.to_string()),
                                schema: RowSchema::from_table(qualifier, &out_names),
                            });
                        }
                    }
                    let table = ctx
                        .temp_catalog
                        .get_table(name)
                        .ok_or_else(|| ExecError::TableNotFound(format!("{db}.{name}")))?;
                    let qualifier = alias.as_deref().unwrap_or(&table.name);
                    return Ok(LogicalPlan::Scan {
                        db_schema: Some("temp".to_string()),
                        table: table.name.clone(),
                        alias: alias.clone(),
                        schema: table_row_schema_from(qualifier, table),
                    });
                } else if db_lower == "main" {
                    if let Some(cols) = ctx.live_views.get(&lower) {
                        let qualifier = alias.as_deref().unwrap_or(name);
                        return Ok(LogicalPlan::LiveView {
                            view_name: lower,
                            alias: alias.clone(),
                            schema: RowSchema::from_table(qualifier, cols),
                        });
                    }
                    if let Some(view) = ctx.catalog.get_view(&lower) {
                        if !view.live {
                            let inner = build_logical_query(&view.sql_ast.query, ctx)?;
                            let qualifier = alias.as_deref().unwrap_or(&view.name);
                            let out_names = inner.schema().output_names();
                            return Ok(LogicalPlan::Derived {
                                query: view.sql_ast.query.clone(),
                                plan: Box::new(inner),
                                alias: Some(qualifier.to_string()),
                                schema: RowSchema::from_table(qualifier, &out_names),
                            });
                        }
                    }
                    let table = ctx
                        .catalog
                        .get_table(name)
                        .ok_or_else(|| ExecError::TableNotFound(format!("{db}.{name}")))?;
                    let qualifier = alias.as_deref().unwrap_or(&table.name);
                    return Ok(LogicalPlan::Scan {
                        db_schema: Some("main".to_string()),
                        table: table.name.clone(),
                        alias: alias.clone(),
                        schema: table_row_schema_from(qualifier, table),
                    });
                } else {
                    let attached = ctx
                        .attached_catalogs
                        .get(&db_lower)
                        .ok_or_else(|| ExecError::Runtime(format!("unknown database '{db}'")))?;
                    if let Some(view) = attached.get_view(&lower) {
                        if !view.live {
                            let inner = build_logical_query(&view.sql_ast.query, ctx)?;
                            let qualifier = alias.as_deref().unwrap_or(&view.name);
                            let out_names = inner.schema().output_names();
                            return Ok(LogicalPlan::Derived {
                                query: view.sql_ast.query.clone(),
                                plan: Box::new(inner),
                                alias: Some(qualifier.to_string()),
                                schema: RowSchema::from_table(qualifier, &out_names),
                            });
                        }
                    }
                    let table = attached
                        .get_table(name)
                        .ok_or_else(|| ExecError::TableNotFound(format!("{db}.{name}")))?;
                    let qualifier = alias.as_deref().unwrap_or(&table.name);
                    return Ok(LogicalPlan::Scan {
                        db_schema: Some(db_lower),
                        table: table.name.clone(),
                        alias: alias.clone(),
                        schema: table_row_schema_from(qualifier, table),
                    });
                }
            }

            // 1. Check CTE scope first (SQL shadowing rule).
            if let Some(cols) = ctx.cte_schemas.get(&lower) {
                let qualifier = alias.as_deref().unwrap_or(name);
                return Ok(LogicalPlan::CteScan {
                    cte_name: lower,
                    alias: alias.clone(),
                    schema: RowSchema::from_table(qualifier, cols),
                });
            }
            // 2. Check TEMP views and TEMP tables (temp shadows main).
            if let Some(view) = ctx.temp_catalog.get_view(&lower) {
                if !view.live {
                    let inner = build_logical_query(&view.sql_ast.query, ctx)?;
                    let qualifier = alias.as_deref().unwrap_or(&view.name);
                    let out_names = inner.schema().output_names();
                    return Ok(LogicalPlan::Derived {
                        query: view.sql_ast.query.clone(),
                        plan: Box::new(inner),
                        alias: Some(qualifier.to_string()),
                        schema: RowSchema::from_table(qualifier, &out_names),
                    });
                }
            }
            if let Some(table) = ctx.temp_catalog.get_table(name) {
                let qualifier = alias.as_deref().unwrap_or(&table.name);
                return Ok(LogicalPlan::Scan {
                    db_schema: Some("temp".to_string()),
                    table: table.name.clone(),
                    alias: alias.clone(),
                    schema: table_row_schema_from(qualifier, table),
                });
            }
            // 3. Check registered LIVE VIEW (routes to incremental `LiveViewEngine`).
            if let Some(cols) = ctx.live_views.get(&lower) {
                let qualifier = alias.as_deref().unwrap_or(name);
                return Ok(LogicalPlan::LiveView {
                    view_name: lower,
                    alias: alias.clone(),
                    schema: RowSchema::from_table(qualifier, cols),
                });
            }
            // 4. Check standard non-live `VIEW` in `SchemaCatalog`.
            if let Some(view) = ctx.catalog.get_view(&lower) {
                if !view.live {
                    let inner = build_logical_query(&view.sql_ast.query, ctx)?;
                    let qualifier = alias.as_deref().unwrap_or(&view.name);
                    let out_names = inner.schema().output_names();
                    return Ok(LogicalPlan::Derived {
                        query: view.sql_ast.query.clone(),
                        plan: Box::new(inner),
                        alias: Some(qualifier.to_string()),
                        schema: RowSchema::from_table(qualifier, &out_names),
                    });
                }
            }
            // 5. Base table in `SchemaCatalog`.
            let table = ctx
                .catalog
                .get_table(name)
                .ok_or_else(|| ExecError::TableNotFound(name.clone()))?;
            let qualifier = alias.as_deref().unwrap_or(&table.name);
            Ok(LogicalPlan::Scan {
                db_schema: None,
                table: table.name.clone(),
                alias: alias.clone(),
                schema: table_row_schema_from(qualifier, table),
            })
        }
        TableFactor::Derived { query, alias } => {
            let inner = build_logical_query(query, ctx)?;
            let out_names = inner.schema().output_names();
            let schema = match alias {
                Some(a) => RowSchema::from_table(a, &out_names),
                None => RowSchema::from_names(&out_names),
            };
            Ok(LogicalPlan::Derived {
                query: query.clone(),
                plan: Box::new(inner),
                alias: alias.clone(),
                schema,
            })
        }
    }
}

/// Runs rule & cost optimization passes and translates `LogicalPlan` -> `PhysicalPlan`.
fn optimize_logical(
    logical: LogicalPlan,
    ctx: &OptimizerContext<'_>,
) -> Result<PhysicalPlan, ExecError> {
    // Pass 1: Predicate pushdown across joins & into scans.
    let pushed = pushdown_predicates(logical);

    // Pass 2: Collect top-down projection pruning requirements per scan.
    let mut needed: Option<HashSet<String>> = None;
    let phys = lower_to_physical(pushed, &mut needed, ctx)?;
    Ok(phys)
}

/// Splits an `AND` expression tree into flat conjuncts.
pub fn split_conjuncts(expr: &Expr) -> Vec<Expr> {
    match expr {
        Expr::Binary {
            left,
            op: BinaryOp::And,
            right,
        } => {
            let mut v = split_conjuncts(left);
            v.extend(split_conjuncts(right));
            v
        }
        Expr::Nested(inner) => split_conjuncts(inner),
        other => vec![other.clone()],
    }
}

/// Combines conjuncts back into a left-deep `AND` expression.
pub fn combine_conjuncts(mut exprs: Vec<Expr>) -> Option<Expr> {
    if exprs.is_empty() {
        return None;
    }
    let first = exprs.remove(0);
    Some(exprs.into_iter().fold(first, |acc, next| Expr::Binary {
        left: Box::new(acc),
        op: BinaryOp::And,
        right: Box::new(next),
    }))
}

fn expr_refs_subset_of(expr: &Expr, schema: &RowSchema) -> bool {
    let mut refs = Vec::new();
    collect_column_refs(expr, &mut refs);
    !refs.is_empty()
        && refs
            .iter()
            .all(|r| schema.has_column(r.table.as_deref(), &r.column))
}

fn pushdown_predicates(plan: LogicalPlan) -> LogicalPlan {
    match plan {
        LogicalPlan::Filter { input, predicate } => {
            let input = pushdown_predicates(*input);
            let predicate = fold_constants(&predicate);
            match input {
                LogicalPlan::Filter {
                    input: inner,
                    predicate: inner_pred,
                } => {
                    let combined = combine_conjuncts(vec![inner_pred, predicate]).unwrap();
                    pushdown_predicates(LogicalPlan::Filter {
                        input: inner,
                        predicate: combined,
                    })
                }
                LogicalPlan::Join {
                    left,
                    right,
                    join_type,
                    on,
                    schema,
                } => {
                    let conjuncts = split_conjuncts(&predicate);
                    let mut left_push = Vec::new();
                    let mut right_push = Vec::new();
                    let mut stay = Vec::new();

                    for c in conjuncts {
                        let fits_left = expr_refs_subset_of(&c, left.schema());
                        let fits_right = expr_refs_subset_of(&c, right.schema());
                        match join_type {
                            JoinType::Inner | JoinType::Cross => {
                                if fits_left && !fits_right {
                                    left_push.push(c);
                                } else if fits_right && !fits_left {
                                    right_push.push(c);
                                } else {
                                    stay.push(c);
                                }
                            }
                            JoinType::Left => {
                                if fits_left && !fits_right {
                                    left_push.push(c);
                                } else {
                                    stay.push(c);
                                }
                            }
                            JoinType::Right => {
                                if fits_right && !fits_left {
                                    right_push.push(c);
                                } else {
                                    stay.push(c);
                                }
                            }
                            JoinType::Full => stay.push(c),
                        }
                    }

                    let new_left = if let Some(lp) = combine_conjuncts(left_push) {
                        pushdown_predicates(LogicalPlan::Filter {
                            input: left,
                            predicate: lp,
                        })
                    } else {
                        *left
                    };
                    let new_right = if let Some(rp) = combine_conjuncts(right_push) {
                        pushdown_predicates(LogicalPlan::Filter {
                            input: right,
                            predicate: rp,
                        })
                    } else {
                        *right
                    };
                    let join = LogicalPlan::Join {
                        left: Box::new(new_left),
                        right: Box::new(new_right),
                        join_type,
                        on,
                        schema,
                    };
                    if let Some(rem) = combine_conjuncts(stay) {
                        LogicalPlan::Filter {
                            input: Box::new(join),
                            predicate: rem,
                        }
                    } else {
                        join
                    }
                }
                other => LogicalPlan::Filter {
                    input: Box::new(other),
                    predicate,
                },
            }
        }
        LogicalPlan::Join {
            left,
            right,
            join_type,
            on,
            schema,
        } => LogicalPlan::Join {
            left: Box::new(pushdown_predicates(*left)),
            right: Box::new(pushdown_predicates(*right)),
            join_type,
            on,
            schema,
        },
        LogicalPlan::Aggregate {
            input,
            group_by,
            agg_exprs,
            having,
            projection,
            schema,
        } => LogicalPlan::Aggregate {
            input: Box::new(pushdown_predicates(*input)),
            group_by,
            agg_exprs,
            having,
            projection,
            schema,
        },
        LogicalPlan::Window {
            input,
            window_exprs,
            schema,
        } => LogicalPlan::Window {
            input: Box::new(pushdown_predicates(*input)),
            window_exprs,
            schema,
        },
        LogicalPlan::Project {
            input,
            items,
            schema,
        } => LogicalPlan::Project {
            input: Box::new(pushdown_predicates(*input)),
            items,
            schema,
        },
        LogicalPlan::Distinct { input } => LogicalPlan::Distinct {
            input: Box::new(pushdown_predicates(*input)),
        },
        LogicalPlan::Sort { input, order_by } => LogicalPlan::Sort {
            input: Box::new(pushdown_predicates(*input)),
            order_by,
        },
        LogicalPlan::Limit {
            input,
            limit,
            offset,
        } => LogicalPlan::Limit {
            input: Box::new(pushdown_predicates(*input)),
            limit,
            offset,
        },
        LogicalPlan::SetOp {
            op,
            all,
            left,
            right,
            schema,
        } => LogicalPlan::SetOp {
            op,
            all,
            left: Box::new(pushdown_predicates(*left)),
            right: Box::new(pushdown_predicates(*right)),
            schema,
        },
        leaf => leaf,
    }
}

/// Lowers `LogicalPlan` to `PhysicalPlan`, applying projection pruning, OLTP `PointGet` bypass,
/// PAX BRIN/Grafite/FSST+ pushdown, incremental live-view routing, and `HashJoin` + `BinaryFuse8` RPT.
fn lower_to_physical(
    plan: LogicalPlan,
    parent_needed: &mut Option<HashSet<String>>,
    ctx: &OptimizerContext<'_>,
) -> Result<PhysicalPlan, ExecError> {
    match plan {
        LogicalPlan::Values { schema } => Ok(PhysicalPlan::SingleEmptyRow { schema }),

        LogicalPlan::Scan {
            db_schema,
            table,
            alias,
            schema: _,
        } => lower_scan(db_schema, &table, alias, None, parent_needed.as_ref(), ctx),

        LogicalPlan::LiveView {
            view_name,
            alias,
            schema,
        } => Ok(PhysicalPlan::LiveViewScan {
            view_name,
            alias,
            residual_filter: None,
            schema,
        }),

        LogicalPlan::CteScan {
            cte_name,
            alias,
            schema,
        } => Ok(PhysicalPlan::CteScan {
            cte_name,
            alias,
            pushed_filter: None,
            schema,
        }),

        LogicalPlan::Derived {
            plan,
            alias,
            schema,
            ..
        } => {
            let mut inner_needed = None;
            let phys = lower_to_physical(*plan, &mut inner_needed, ctx)?;
            Ok(PhysicalPlan::DerivedScan {
                plan: Box::new(phys),
                alias,
                pushed_filter: None,
                schema,
            })
        }

        LogicalPlan::Filter { input, predicate } => {
            // Disable projection pruning when a filter contains a subquery because correlated
            // predicates inside EXISTS/IN/scalar subqueries may reference any outer column.
            let mut child_needed = if expr_contains_subquery(&predicate) {
                None
            } else {
                parent_needed.clone()
            };
            if let Some(ref mut set) = child_needed {
                let mut refs = Vec::new();
                collect_column_refs(&predicate, &mut refs);
                for r in refs {
                    set.insert(r.column.to_ascii_lowercase());
                }
            }

            match *input {
                LogicalPlan::Scan {
                    db_schema,
                    table,
                    alias,
                    ..
                } => lower_scan(
                    db_schema,
                    &table,
                    alias,
                    Some(predicate),
                    child_needed.as_ref(),
                    ctx,
                ),
                LogicalPlan::LiveView {
                    view_name,
                    alias,
                    schema,
                } => Ok(PhysicalPlan::LiveViewScan {
                    view_name,
                    alias,
                    residual_filter: Some(predicate),
                    schema,
                }),
                LogicalPlan::CteScan {
                    cte_name,
                    alias,
                    schema,
                } => Ok(PhysicalPlan::CteScan {
                    cte_name,
                    alias,
                    pushed_filter: Some(predicate),
                    schema,
                }),
                LogicalPlan::Derived {
                    plan,
                    alias,
                    schema,
                    ..
                } => {
                    let mut inner_needed = None;
                    let phys = lower_to_physical(*plan, &mut inner_needed, ctx)?;
                    Ok(PhysicalPlan::DerivedScan {
                        plan: Box::new(phys),
                        alias,
                        pushed_filter: Some(predicate),
                        schema,
                    })
                }
                other => {
                    let phys_in = lower_to_physical(other, &mut child_needed, ctx)?;
                    Ok(PhysicalPlan::Filter {
                        input: Box::new(phys_in),
                        predicate,
                    })
                }
            }
        }

        LogicalPlan::Join {
            left,
            right,
            join_type,
            on,
            schema,
        } => {
            let mut child_needed = parent_needed.clone();
            if let (Some(ref mut set), Some(on_expr)) = (&mut child_needed, &on) {
                let mut refs = Vec::new();
                collect_column_refs(on_expr, &mut refs);
                for r in refs {
                    set.insert(r.column.to_ascii_lowercase());
                }
            }

            let left_est = estimate_logical_rows(&left, ctx);
            let right_est = estimate_logical_rows(&right, ctx);

            let mut left_needed = child_needed.clone();
            let mut right_needed = child_needed;
            let phys_left = lower_to_physical(*left, &mut left_needed, ctx)?;
            let phys_right = lower_to_physical(*right, &mut right_needed, ctx)?;

            // Rebuild combined schema from pruned children!
            let joined_schema = phys_left.schema().concat(phys_right.schema());

            if join_type == JoinType::Cross || on.is_none() {
                return Ok(PhysicalPlan::NestedLoopJoin {
                    left: Box::new(phys_left),
                    right: Box::new(phys_right),
                    join_type,
                    on,
                    schema: if joined_schema.is_empty() {
                        schema
                    } else {
                        joined_schema
                    },
                });
            }

            let (equi_pairs, residual) = extract_equi_join_keys(
                on.as_ref().unwrap(),
                phys_left.schema(),
                phys_right.schema(),
            );

            if equi_pairs.is_empty() {
                return Ok(PhysicalPlan::NestedLoopJoin {
                    left: Box::new(phys_left),
                    right: Box::new(phys_right),
                    join_type,
                    on,
                    schema: joined_schema,
                });
            }

            // Cost-based join ordering (using row counts + HLL estimates):
            // - Inner join: pick smaller side as build side and enable RPT BinaryFuse8!
            // - Left/Full join: right side is build side so unmatched left rows emit NULLs.
            // - Right join: left side is build side so unmatched right rows emit NULLs.
            let (build_is_left, rpt_enabled) = match join_type {
                JoinType::Inner => (left_est <= right_est, true),
                JoinType::Left | JoinType::Full => (false, false),
                JoinType::Right => (true, false),
                JoinType::Cross => (false, false),
            };

            let (build, probe, build_keys, probe_keys, build_est_rows, probe_est_rows) =
                if build_is_left {
                    let (bk, pk): (Vec<_>, Vec<_>) = equi_pairs.into_iter().unzip();
                    (phys_left, phys_right, bk, pk, left_est, right_est)
                } else {
                    let (pk, bk): (Vec<_>, Vec<_>) = equi_pairs.into_iter().unzip();
                    (phys_right, phys_left, bk, pk, right_est, left_est)
                };

            Ok(PhysicalPlan::HashJoin {
                build: Box::new(build),
                probe: Box::new(probe),
                join_type,
                build_keys,
                probe_keys,
                residual_on: residual,
                rpt_enabled,
                build_is_left,
                build_est_rows,
                probe_est_rows,
                schema: joined_schema,
            })
        }

        LogicalPlan::Aggregate {
            input,
            group_by,
            agg_exprs,
            having,
            projection,
            schema,
        } => {
            let mut child_needed =
                collect_aggregate_needed_cols(&group_by, &agg_exprs, having.as_ref(), &projection);
            let phys_in = lower_to_physical(*input, &mut child_needed, ctx)?;
            Ok(PhysicalPlan::HashAggregate {
                input: Box::new(phys_in),
                group_by,
                agg_exprs,
                having,
                projection,
                schema,
            })
        }

        LogicalPlan::Window {
            input,
            window_exprs,
            schema: _,
        } => {
            // Keep all needed columns plus columns referenced by window specs.
            let mut child_needed = parent_needed.clone();
            if let Some(ref mut set) = child_needed {
                for w in &window_exprs {
                    let mut refs = Vec::new();
                    collect_column_refs(w, &mut refs);
                    for r in refs {
                        set.insert(r.column.to_ascii_lowercase());
                    }
                }
            }
            let phys_in = lower_to_physical(*input, &mut child_needed, ctx)?;
            let mut cols = phys_in.schema().columns.clone();
            for i in 0..window_exprs.len() {
                cols.push(ColumnBinding::unqualified(format!("__win_{i}")));
            }
            Ok(PhysicalPlan::Window {
                input: Box::new(phys_in),
                window_exprs,
                schema: RowSchema::new(cols),
            })
        }

        LogicalPlan::Project {
            input,
            items,
            schema,
        } => {
            let mut child_needed = collect_project_needed_cols(&items);
            let phys_in = lower_to_physical(*input, &mut child_needed, ctx)?;

            // Elide redundant identity `SELECT *` directly over `PointGet` or `LiveViewScan`.
            if items.len() == 1
                && matches!(items[0], SelectItem::Wildcard)
                && matches!(
                    phys_in,
                    PhysicalPlan::PointGet { .. } | PhysicalPlan::LiveViewScan { .. }
                )
            {
                return Ok(phys_in);
            }

            Ok(PhysicalPlan::Project {
                input: Box::new(phys_in),
                items,
                schema,
            })
        }

        LogicalPlan::Distinct { input } => {
            let phys_in = lower_to_physical(*input, parent_needed, ctx)?;
            Ok(PhysicalPlan::Distinct {
                input: Box::new(phys_in),
            })
        }

        LogicalPlan::Sort { input, order_by } => {
            // Check direct BM25 pushdown for `WHERE bm25_match(col, q) > 0 ORDER BY bm25_match(col, q) DESC`
            // without an outer `LIMIT`.
            if let Some(pushed) = try_lower_search_top_k(&input, &order_by, None, None, ctx)? {
                return Ok(pushed);
            }
            // Preserve columns referenced by ORDER BY when pruning scans beneath Project.
            let phys_in = match *input {
                LogicalPlan::Project {
                    input: proj_in,
                    items,
                    schema,
                } => {
                    let mut child_needed = collect_project_needed_cols(&items);
                    if let Some(ref mut set) = child_needed {
                        for ob in &order_by {
                            let mut refs = Vec::new();
                            collect_column_refs(&ob.expr, &mut refs);
                            for r in refs {
                                set.insert(r.column.to_ascii_lowercase());
                            }
                        }
                    }
                    let phys_scan = lower_to_physical(*proj_in, &mut child_needed, ctx)?;
                    if items.len() == 1
                        && matches!(items[0], SelectItem::Wildcard)
                        && matches!(
                            phys_scan,
                            PhysicalPlan::PointGet { .. } | PhysicalPlan::LiveViewScan { .. }
                        )
                    {
                        phys_scan
                    } else {
                        PhysicalPlan::Project {
                            input: Box::new(phys_scan),
                            items,
                            schema,
                        }
                    }
                }
                other => {
                    let mut child_needed = None;
                    lower_to_physical(other, &mut child_needed, ctx)?
                }
            };
            Ok(PhysicalPlan::Sort {
                input: Box::new(phys_in),
                order_by,
            })
        }

        LogicalPlan::Limit {
            input,
            limit,
            offset,
        } => {
            // Recognize `ORDER BY vec_cosine|vec_l2|bm25_match ... LIMIT k` over an indexed column
            // and lower directly to `VamanaIndexScan` or `Bm25IndexScan`.
            if let LogicalPlan::Sort {
                input: sort_in,
                order_by,
            } = input.as_ref()
            {
                if let Some(pushed) =
                    try_lower_search_top_k(sort_in, order_by, limit.as_ref(), offset.as_ref(), ctx)?
                {
                    return Ok(pushed);
                }
            }
            let phys_in = lower_to_physical(*input, parent_needed, ctx)?;
            Ok(PhysicalPlan::Limit {
                input: Box::new(phys_in),
                limit,
                offset,
            })
        }

        LogicalPlan::SetOp {
            op,
            all,
            left,
            right,
            schema,
        } => {
            let mut ln = None;
            let mut rn = None;
            let phys_l = lower_to_physical(*left, &mut ln, ctx)?;
            let phys_r = lower_to_physical(*right, &mut rn, ctx)?;
            Ok(PhysicalPlan::SetOp {
                op,
                all,
                left: Box::new(phys_l),
                right: Box::new(phys_r),
                schema,
            })
        }
    }
}

/// Lowers a base-table scan + optional pushed filter into one of:
/// 1. `PhysicalPlan::PointGet` (`[OLTP FastPath]`) when `WHERE pk = <const/param>` matches!
/// 2. `PhysicalPlan::PaxScan` (`[PaxScan (BRIN/Grafite/FSST+)]`) when a fresh cold PAX segment exists!
/// 3. `PhysicalPlan::SeqScan` (`[VectorBatch(1024)]`) on hot MVCC B+Tree!
fn lower_scan(
    db_schema: Option<String>,
    table_name: &str,
    alias: Option<String>,
    filter: Option<Expr>,
    needed_cols: Option<&HashSet<String>>,
    ctx: &OptimizerContext<'_>,
) -> Result<PhysicalPlan, ExecError> {
    let non_main_schema = db_schema
        .as_deref()
        .is_some_and(|s| !s.eq_ignore_ascii_case("main"));
    let table = match db_schema.as_deref() {
        Some(s) if s.eq_ignore_ascii_case("temp") => ctx
            .temp_catalog
            .get_table(table_name)
            .ok_or_else(|| ExecError::TableNotFound(format!("temp.{table_name}")))?,
        Some(s) if !s.eq_ignore_ascii_case("main") => {
            let key = s.to_ascii_lowercase();
            let cat = ctx
                .attached_catalogs
                .get(&key)
                .ok_or_else(|| ExecError::Runtime(format!("unknown database '{s}'")))?;
            cat.get_table(table_name)
                .ok_or_else(|| ExecError::TableNotFound(format!("{s}.{table_name}")))?
        }
        _ => ctx
            .catalog
            .get_table(table_name)
            .ok_or_else(|| ExecError::TableNotFound(table_name.to_string()))?,
    };
    let qualifier = alias.as_deref().unwrap_or(&table.name);
    let table_lower = table.name.to_ascii_lowercase();

    // 1. Compute pruned projection indices (always at least 1 column for COUNT(*) row counting).
    let projection = compute_pruned_indices(table, needed_cols, filter.as_ref());
    let pruned_schema = RowSchema::new(
        projection
            .iter()
            .map(|&idx| {
                ColumnBinding::new(Some(qualifier.to_string()), table.columns[idx].name.clone())
                    .with_collation(table.columns[idx].collation.clone())
            })
            .collect(),
    );

    if non_main_schema {
        return Ok(PhysicalPlan::SeqScan {
            db_schema,
            table: table.name.clone(),
            alias,
            projection,
            pushed_filter: filter,
            batch_size: VECTOR_BATCH_SIZE,
            schema: pruned_schema,
        });
    }

    // 2. OLTP Point-Query Fast-Path Bypass (`WHERE pk = <const/param>`).
    let pk_indices: Vec<usize> = table
        .columns
        .iter()
        .enumerate()
        .filter_map(|(i, c)| c.primary_key.then_some(i))
        .collect();
    if pk_indices.len() == 1 {
        let pk_idx = pk_indices[0];
        let pk_col = &table.columns[pk_idx];
        let binary_pk = pk_col
            .collation
            .as_deref()
            .is_none_or(|c| c.eq_ignore_ascii_case("BINARY"));
        if binary_pk {
            if let Some(ref pred) = filter {
                if let Some((pk_val_expr, residual)) =
                    extract_pk_point_lookup(pred, &pk_col.name, qualifier)
                {
                    return Ok(PhysicalPlan::PointGet {
                        table: table.name.clone(),
                        alias,
                        pk_column: pk_col.name.clone(),
                        pk_col_idx: pk_idx,
                        pk_value: pk_val_expr,
                        residual_filter: residual,
                        projection,
                        schema: pruned_schema,
                    });
                }
            }
        }
    }

    // 3. Spatial R-Tree virtual table overlap acceleration (`[RTreeOverlap]`).
    if let Some(dim_cols) = ctx.rtree_tables.get(&table_lower) {
        if let Some(ref pred) = filter {
            if let Some((query_min, query_max, residual_filter)) =
                extract_rtree_overlap_query(pred, table, qualifier, dim_cols)
            {
                return Ok(PhysicalPlan::RTreeScan {
                    table: table.name.clone(),
                    alias,
                    projection,
                    query_min,
                    query_max,
                    residual_filter,
                    batch_size: VECTOR_BATCH_SIZE,
                    schema: pruned_schema,
                });
            }
        }
    }

    // 3b. Persistent B+Tree secondary index equality / prefix / range scan (`[IndexScan <name>]`).
    if let Some(ref pred) = filter {
        if let Some((index_name, eq_predicates, range_bound, residual_filter)) =
            extract_btree_index_scan(table, qualifier, pred, ctx)
        {
            return Ok(PhysicalPlan::IndexScan {
                index_name,
                table: table.name.clone(),
                alias,
                eq_predicates,
                range_bound,
                residual_filter,
                projection,
                batch_size: VECTOR_BATCH_SIZE,
                schema: pruned_schema,
            });
        }
    }

    // 4. Cold PAX columnar scan with pushed BRIN/Grafite range & DICT-FSST+ LIKE predicates.
    if !ctx.in_active_tx && ctx.pax_tables.contains(&table_lower) {
        let (pushed_ranges, pushed_likes, residual_filter) = match filter {
            Some(ref pred) => extract_pax_pushdowns(pred, table, qualifier),
            None => (Vec::new(), Vec::new(), None),
        };
        return Ok(PhysicalPlan::PaxScan {
            table: table.name.clone(),
            alias,
            projection,
            pushed_ranges,
            pushed_likes,
            residual_filter,
            batch_size: VECTOR_BATCH_SIZE,
            schema: pruned_schema,
        });
    }

    // 4. Hot MVCC B+Tree vectorized 1024-row scan.
    Ok(PhysicalPlan::SeqScan {
        db_schema,
        table: table.name.clone(),
        alias,
        projection,
        pushed_filter: filter,
        batch_size: VECTOR_BATCH_SIZE,
        schema: pruned_schema,
    })
}

fn compute_pruned_indices(
    table: &TableSchema,
    needed_cols: Option<&HashSet<String>>,
    filter: Option<&Expr>,
) -> Vec<usize> {
    let Some(needed) = needed_cols else {
        return (0..table.columns.len()).collect();
    };
    let mut keep = needed.clone();
    if let Some(f) = filter {
        let mut refs = Vec::new();
        collect_column_refs(f, &mut refs);
        for r in refs {
            keep.insert(r.column.to_ascii_lowercase());
        }
    }
    // Ensure source columns of any selected/filtered VIRTUAL generated column stay available.
    loop {
        let before = keep.len();
        for col in &table.columns {
            if let Some(ref gen_spec) = col.generated {
                if !gen_spec.stored && keep.contains(&col.name.to_ascii_lowercase()) {
                    let mut refs = Vec::new();
                    collect_column_refs(&gen_spec.expr, &mut refs);
                    for r in refs {
                        keep.insert(r.column.to_ascii_lowercase());
                    }
                }
            }
        }
        if keep.len() == before {
            break;
        }
    }
    let indices: Vec<usize> = table
        .columns
        .iter()
        .enumerate()
        .filter_map(|(i, c)| keep.contains(&c.name.to_ascii_lowercase()).then_some(i))
        .collect();
    if indices.is_empty() && !table.columns.is_empty() {
        // Keep column 0 so row-counting queries like `SELECT COUNT(*) FROM t` still know row count.
        vec![0]
    } else {
        indices
    }
}

fn is_const_or_param(expr: &Expr) -> bool {
    match expr {
        Expr::Literal(lit) => !matches!(lit, Literal::Null),
        Expr::Param(_) => true,
        Expr::Unary { expr, .. } | Expr::Cast { expr, .. } | Expr::Nested(expr) => {
            is_const_or_param(expr)
        }
        Expr::FunctionCall {
            name,
            args,
            over: None,
            ..
        } if name.eq_ignore_ascii_case("vec_fromtext") && args.len() == 1 => {
            matches!(&args[0], FunctionArg::Expr(e) if is_const_or_param(e))
        }
        _ => false,
    }
}

fn matches_col_name(expr: &Expr, col_name: &str, qualifier: &str) -> bool {
    match expr {
        Expr::Column(ColumnRef { table, column }) => {
            column.eq_ignore_ascii_case(col_name)
                && table
                    .as_deref()
                    .is_none_or(|t| t.eq_ignore_ascii_case(qualifier))
        }
        Expr::Nested(inner) => matches_col_name(inner, col_name, qualifier),
        _ => false,
    }
}

fn extract_pk_point_lookup(
    predicate: &Expr,
    pk_col: &str,
    qualifier: &str,
) -> Option<(Expr, Option<Expr>)> {
    let conjuncts = split_conjuncts(predicate);
    let mut pk_expr: Option<Expr> = None;
    let mut residuals = Vec::new();

    for c in conjuncts {
        if pk_expr.is_none() {
            if let Expr::Binary {
                left,
                op: BinaryOp::Eq,
                right,
            } = &c
            {
                if matches_col_name(left, pk_col, qualifier) && is_const_or_param(right) {
                    pk_expr = Some(right.as_ref().clone());
                    continue;
                }
                if matches_col_name(right, pk_col, qualifier) && is_const_or_param(left) {
                    pk_expr = Some(left.as_ref().clone());
                    continue;
                }
            }
        }
        residuals.push(c);
    }

    pk_expr.map(|val| (val, combine_conjuncts(residuals)))
}

type BTreeIndexMatch = (
    String,
    Vec<(usize, String, SortOrder, Expr)>,
    Option<IndexRangeBound>,
    Option<Expr>,
);

/// Checks whether a constant/parameter expression has a literal type compatible with `col_type`
/// so order-preserving B+Tree byte comparisons match SQL evaluation semantics exactly.
fn expr_compatible_with_col_type(expr: &Expr, col_type: DataType) -> bool {
    match unwrap_nested(expr) {
        Expr::Param(_) => true,
        Expr::Literal(Literal::Null) => false,
        Expr::Literal(lit) => match (col_type, lit) {
            (DataType::Int, Literal::Int(_)) => true,
            (DataType::Int, Literal::Text(s)) => s.trim().parse::<i64>().is_ok(),
            (DataType::Float, Literal::Float(_) | Literal::Int(_)) => true,
            (DataType::Float, Literal::Text(s)) => {
                s.trim().parse::<f64>().is_ok_and(f64::is_finite)
            }
            (DataType::Decimal(_, _), Literal::Float(_) | Literal::Int(_) | Literal::Text(_)) => {
                true
            }
            (DataType::Text, Literal::Text(_)) => true,
            (DataType::Bool, Literal::Bool(_) | Literal::Int(_)) => true,
            (DataType::Bool, Literal::Text(s)) => crate::expr::parse_bool_text(s).is_some(),
            (DataType::Blob, Literal::Blob(_)) => true,
            (DataType::Timestamp, Literal::Int(_)) => true,
            (DataType::Timestamp, Literal::Text(s)) => {
                crate::multimodal::parse_timestamp_value_secs(s).is_some()
            }
            (DataType::Uuid | DataType::Ip, Literal::Text(_)) => true,
            _ => false,
        },
        Expr::Unary {
            op: UnaryOp::Neg | UnaryOp::Pos,
            expr: inner,
        } => expr_compatible_with_col_type(inner, col_type),
        Expr::Cast { data_type, .. } => *data_type == col_type,
        _ => false,
    }
}

/// Selects the highest-scoring persistent B+Tree secondary index matching equality prefix and/or
/// trailing range predicates on `table`.
fn extract_btree_index_scan(
    table: &TableSchema,
    qualifier: &str,
    predicate: &Expr,
    ctx: &OptimizerContext<'_>,
) -> Option<BTreeIndexMatch> {
    let conjuncts = split_conjuncts(predicate);
    if conjuncts.is_empty() {
        return None;
    }

    type IndexScore = (
        bool,
        usize,
        bool,
        bool,
        std::cmp::Reverse<usize>,
        std::cmp::Reverse<String>,
    );
    let mut best_score: Option<IndexScore> = None;
    let mut best_match: Option<BTreeIndexMatch> = None;

    for idx in ctx.indexes {
        if idx.method != IndexMethod::BTree
            || idx.has_where_clause
            || idx.columns.is_empty()
            || !idx.table.eq_ignore_ascii_case(&table.name)
        {
            continue;
        }

        let mut used = vec![false; conjuncts.len()];
        let mut eq_predicates: Vec<(usize, String, SortOrder, Expr)> = Vec::new();
        let mut range_bound: Option<IndexRangeBound> = None;

        for (idx_pos, (col_name, sort_order)) in idx.columns.iter().enumerate() {
            let Some(col_idx) = table.column_index(col_name) else {
                break;
            };
            let col_coll = table.columns[col_idx].collation.as_deref();
            let idx_coll = idx
                .collations
                .get(idx_pos)
                .and_then(|c| c.as_deref())
                .or(col_coll);
            let norm = |c: Option<&str>| {
                c.map(|s| s.trim().to_ascii_uppercase())
                    .unwrap_or_else(|| "BINARY".to_string())
            };
            if !supports_index_normalization(idx_coll) || norm(col_coll) != norm(idx_coll) {
                break;
            }
            let col_type = table.columns[col_idx].data_type;

            // 1. Try matching an equality conjunct `col = <const/param>`.
            let mut matched_eq = false;
            for (ci, c) in conjuncts.iter().enumerate() {
                if used[ci] {
                    continue;
                }
                if let Expr::Binary {
                    left,
                    op: BinaryOp::Eq,
                    right,
                } = c
                {
                    let val_opt = if matches_col_name(left, col_name, qualifier)
                        && is_const_or_param(right)
                        && expr_compatible_with_col_type(right, col_type)
                    {
                        Some(right.as_ref().clone())
                    } else if matches_col_name(right, col_name, qualifier)
                        && is_const_or_param(left)
                        && expr_compatible_with_col_type(left, col_type)
                    {
                        Some(left.as_ref().clone())
                    } else {
                        None
                    };
                    if let Some(val_expr) = val_opt {
                        used[ci] = true;
                        eq_predicates.push((col_idx, col_name.clone(), *sort_order, val_expr));
                        matched_eq = true;
                        break;
                    }
                }
            }
            if matched_eq {
                continue;
            }

            // 2. No equality on this column: attempt a trailing range bound (`BETWEEN`, `>=`, `>`, `<=`, `<`).
            let mut low: Option<(Expr, bool)> = None;
            let mut high: Option<(Expr, bool)> = None;

            for (ci, c) in conjuncts.iter().enumerate() {
                if used[ci] {
                    continue;
                }
                match c {
                    Expr::Between {
                        expr,
                        low: lo_e,
                        high: hi_e,
                        negated: false,
                    } if low.is_none()
                        && high.is_none()
                        && matches_col_name(expr, col_name, qualifier)
                        && is_const_or_param(lo_e)
                        && is_const_or_param(hi_e)
                        && expr_compatible_with_col_type(lo_e, col_type)
                        && expr_compatible_with_col_type(hi_e, col_type) =>
                    {
                        low = Some((lo_e.as_ref().clone(), true));
                        high = Some((hi_e.as_ref().clone(), true));
                        used[ci] = true;
                    }
                    Expr::Binary { left, op, right }
                        if matches!(
                            op,
                            BinaryOp::Gt | BinaryOp::GtEq | BinaryOp::Lt | BinaryOp::LtEq
                        ) =>
                    {
                        let parsed = if matches_col_name(left, col_name, qualifier)
                            && is_const_or_param(right)
                            && expr_compatible_with_col_type(right, col_type)
                        {
                            Some((*op, right.as_ref().clone()))
                        } else if matches_col_name(right, col_name, qualifier)
                            && is_const_or_param(left)
                            && expr_compatible_with_col_type(left, col_type)
                        {
                            Some((flip_cmp(*op), left.as_ref().clone()))
                        } else {
                            None
                        };
                        if let Some((norm_op, val_expr)) = parsed {
                            match norm_op {
                                BinaryOp::GtEq if low.is_none() => {
                                    low = Some((val_expr, true));
                                    used[ci] = true;
                                }
                                BinaryOp::Gt if low.is_none() => {
                                    // Keep strict `>` in residual so boundary values are excluded.
                                    low = Some((val_expr, false));
                                }
                                BinaryOp::LtEq if high.is_none() => {
                                    high = Some((val_expr, true));
                                    used[ci] = true;
                                }
                                BinaryOp::Lt if high.is_none() => {
                                    // Keep strict `<` in residual so boundary values are excluded.
                                    high = Some((val_expr, false));
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }

            if low.is_some() || high.is_some() {
                range_bound = Some(IndexRangeBound {
                    col_idx,
                    col_name: col_name.clone(),
                    order: *sort_order,
                    low: low.as_ref().map(|(e, _)| e.clone()),
                    low_inclusive: low.as_ref().is_none_or(|(_, inc)| *inc),
                    high: high.as_ref().map(|(e, _)| e.clone()),
                    high_inclusive: high.as_ref().is_none_or(|(_, inc)| *inc),
                });
            }
            // Cannot match subsequent index columns after a gap or range bound.
            break;
        }

        if eq_predicates.is_empty() && range_bound.is_none() {
            continue;
        }

        let full_unique_eq = idx.unique && eq_predicates.len() == idx.columns.len();
        let has_both_bounds = range_bound
            .as_ref()
            .is_some_and(|rb| rb.low.is_some() && rb.high.is_some());
        let score = (
            full_unique_eq,
            eq_predicates.len(),
            has_both_bounds,
            range_bound.is_some(),
            std::cmp::Reverse(idx.columns.len()),
            std::cmp::Reverse(idx.name.to_ascii_lowercase()),
        );
        if best_score.as_ref().is_none_or(|b| score > *b) {
            let residuals: Vec<Expr> = conjuncts
                .iter()
                .enumerate()
                .filter_map(|(i, c)| (!used[i]).then_some(c.clone()))
                .collect();
            best_score = Some(score);
            best_match = Some((
                idx.name.clone(),
                eq_predicates,
                range_bound,
                combine_conjuncts(residuals),
            ));
        }
    }

    best_match
}

/// Resolves a bare column reference against projection aliases (e.g., `ORDER BY sim DESC`
/// where `SELECT vec_cosine(emb, '[1,0,0]') AS sim`).
fn resolve_order_expr_alias(expr: &Expr, project_items: Option<&[SelectItem]>) -> Expr {
    let Some(items) = project_items else {
        return expr.clone();
    };
    if let Expr::Column(ColumnRef {
        table: None,
        column,
    }) = unwrap_nested(expr)
    {
        for item in items {
            if let SelectItem::Expr {
                expr: item_expr,
                alias: Some(alias),
            } = item
            {
                if alias.eq_ignore_ascii_case(column) {
                    return item_expr.clone();
                }
            }
        }
    }
    expr.clone()
}

/// Resolves `expr` as a column on `table` (honoring `qualifier`), returning `(col_idx, col_name)`.
fn match_table_column(
    expr: &Expr,
    table: &TableSchema,
    qualifier: &str,
) -> Option<(usize, String)> {
    let Expr::Column(ColumnRef {
        table: col_tbl,
        column,
    }) = unwrap_nested(expr)
    else {
        return None;
    };
    if let Some(t) = col_tbl {
        if !t.eq_ignore_ascii_case(qualifier) && !t.eq_ignore_ascii_case(&table.name) {
            return None;
        }
    }
    let idx = table.column_index(column)?;
    Some((idx, table.columns[idx].name.clone()))
}

/// Checks whether `expr` is `bm25_match(col, query)` matching `(col_name, query_expr)`.
fn is_matching_bm25_call(expr: &Expr, col_name: &str, qualifier: &str, query_expr: &Expr) -> bool {
    let Expr::FunctionCall {
        name,
        distinct: false,
        args,
        over: None,
    } = unwrap_nested(expr)
    else {
        return false;
    };
    if !name.eq_ignore_ascii_case("bm25_match") || args.len() != 2 {
        return false;
    }
    let (FunctionArg::Expr(a0), FunctionArg::Expr(a1)) = (&args[0], &args[1]) else {
        return false;
    };
    matches_col_name(a0, col_name, qualifier) && unwrap_nested(a1) == unwrap_nested(query_expr)
}

/// Checks if `expr` is a numeric literal equal to zero (`0` or `0.0`).
fn is_zero_literal(expr: &Expr) -> bool {
    match unwrap_nested(expr) {
        Expr::Literal(Literal::Int(0)) => true,
        Expr::Literal(Literal::Float(f)) => *f == 0.0,
        _ => false,
    }
}

/// Checks whether a `WHERE` conjunct is `bm25_match(col, query) > 0` (exact match consumable)
/// or `bm25_match(col, query) > c` / `>= c` with `c > 0` (implies positive score, keep residual).
fn classify_bm25_positive_conjunct(
    conjunct: &Expr,
    col_name: &str,
    qualifier: &str,
    query_expr: &Expr,
) -> (bool, bool) {
    let Expr::Binary { left, op, right } = unwrap_nested(conjunct) else {
        return (false, false);
    };
    let (norm_op, rhs) = if is_matching_bm25_call(left, col_name, qualifier, query_expr) {
        (*op, right.as_ref())
    } else if is_matching_bm25_call(right, col_name, qualifier, query_expr) {
        (flip_cmp(*op), left.as_ref())
    } else {
        return (false, false);
    };
    match norm_op {
        BinaryOp::Gt if is_zero_literal(rhs) => (true, true),
        BinaryOp::Gt if extract_const_f64(rhs).is_some_and(|v| v >= 0.0) => (true, false),
        BinaryOp::GtEq if extract_const_f64(rhs).is_some_and(|v| v > 0.0) => (true, false),
        _ => (false, false),
    }
}

/// Recognizes direct SQL `Vamana` or `BM25` index pushdowns over a single base table:
/// - `SELECT ... FROM t [WHERE ...] ORDER BY vec_cosine(col, q) DESC LIMIT k`
/// - `SELECT ... FROM t [WHERE ...] ORDER BY vec_l2|vec_l2_sq(col, q) ASC LIMIT k`
/// - `SELECT ... FROM t [WHERE bm25_match(col, q) > 0] ORDER BY bm25_match(col, q) DESC [LIMIT k]`
fn try_lower_search_top_k(
    sort_input: &LogicalPlan,
    order_by: &[OrderByExpr],
    limit_opt: Option<&Expr>,
    offset_opt: Option<&Expr>,
    ctx: &OptimizerContext<'_>,
) -> Result<Option<PhysicalPlan>, ExecError> {
    if order_by.is_empty() || ctx.indexes.is_empty() {
        return Ok(None);
    }

    // 1. Unwrap optional `Project` and optional `Filter` above a single base-table `Scan`.
    let (project_info, after_proj) = match sort_input {
        LogicalPlan::Project {
            input,
            items,
            schema,
        } => (Some((items.clone(), schema.clone())), input.as_ref()),
        other => (None, other),
    };
    let (filter_opt, leaf) = match after_proj {
        LogicalPlan::Filter { input, predicate } => (Some(predicate.clone()), input.as_ref()),
        other => (None, other),
    };
    let LogicalPlan::Scan {
        db_schema,
        table,
        alias,
        ..
    } = leaf
    else {
        return Ok(None);
    };
    if db_schema
        .as_deref()
        .is_some_and(|s| !s.eq_ignore_ascii_case("main"))
    {
        return Ok(None);
    }

    let Some(table_schema) = ctx.catalog.get_table(table) else {
        return Ok(None);
    };
    let qualifier = alias.as_deref().unwrap_or(&table_schema.name);
    let proj_items_ref = project_info.as_ref().map(|(items, _)| items.as_slice());

    // 2. Resolve primary ORDER BY expression (supporting projection aliases) and secondary keys.
    let primary = &order_by[0];
    let primary_expr = resolve_order_expr_alias(&primary.expr, proj_items_ref);
    let extra_order_by: Vec<OrderByExpr> = order_by[1..]
        .iter()
        .map(|ob| OrderByExpr {
            expr: resolve_order_expr_alias(&ob.expr, proj_items_ref),
            collation: ob.collation.clone(),
            order: ob.order,
            nulls: ob.nulls,
        })
        .collect();

    // Ensure every column referenced by `extra_order_by` exists on `table_schema`.
    let base_schema = RowSchema::new(
        table_schema
            .columns
            .iter()
            .map(|c| ColumnBinding::new(Some(qualifier.to_string()), c.name.clone()))
            .collect(),
    );
    for ob in &extra_order_by {
        if !expr_refs_subset_of(&ob.expr, &base_schema) {
            return Ok(None);
        }
    }

    let Expr::FunctionCall {
        name,
        distinct: false,
        args,
        over: None,
    } = unwrap_nested(&primary_expr)
    else {
        return Ok(None);
    };
    if args.len() != 2 {
        return Ok(None);
    }
    let (FunctionArg::Expr(arg0), FunctionArg::Expr(arg1)) = (&args[0], &args[1]) else {
        return Ok(None);
    };

    // Helper to build the pruned scan schema covering project + residual + extra_order_by + indexed col.
    let build_scan_projection =
        |indexed_col_name: &str, residual: Option<&Expr>| -> (Vec<usize>, RowSchema) {
            let mut needed = proj_items_ref.and_then(collect_project_needed_cols);
            if let Some(ref mut set) = needed {
                set.insert(indexed_col_name.to_ascii_lowercase());
                for ob in &extra_order_by {
                    let mut refs = Vec::new();
                    collect_column_refs(&ob.expr, &mut refs);
                    for r in refs {
                        set.insert(r.column.to_ascii_lowercase());
                    }
                }
            }
            let projection = compute_pruned_indices(table_schema, needed.as_ref(), residual);
            let schema = RowSchema::new(
                projection
                    .iter()
                    .map(|&idx| {
                        ColumnBinding::new(
                            Some(qualifier.to_string()),
                            table_schema.columns[idx].name.clone(),
                        )
                    })
                    .collect(),
            );
            (projection, schema)
        };

    let wrap_project =
        |scan: PhysicalPlan, proj: Option<(Vec<SelectItem>, RowSchema)>| -> PhysicalPlan {
            match proj {
                Some((items, schema)) => {
                    if items.len() == 1 && matches!(items[0], SelectItem::Wildcard) {
                        scan
                    } else {
                        PhysicalPlan::Project {
                            input: Box::new(scan),
                            items,
                            schema,
                        }
                    }
                }
                None => scan,
            }
        };

    // 3. Match Vamana pushdown: `vec_cosine` DESC, `vec_distance_cosine` ASC, `vec_l2` ASC, or `vec_l2_sq` ASC with `LIMIT k`.
    let vamana_metric =
        if name.eq_ignore_ascii_case("vec_cosine") && primary.order == Some(SortOrder::Desc) {
            Some(VectorMetric::Cosine)
        } else if name.eq_ignore_ascii_case("vec_distance_cosine")
            && matches!(primary.order, None | Some(SortOrder::Asc))
        {
            Some(VectorMetric::CosineDistance)
        } else if name.eq_ignore_ascii_case("vec_l2")
            && matches!(primary.order, None | Some(SortOrder::Asc))
        {
            Some(VectorMetric::L2)
        } else if name.eq_ignore_ascii_case("vec_l2_sq")
            && matches!(primary.order, None | Some(SortOrder::Asc))
        {
            Some(VectorMetric::L2Sq)
        } else {
            None
        };

    if let (Some(metric), Some(limit_expr)) = (vamana_metric, limit_opt) {
        let matched_pair =
            if let Some((cidx, cname)) = match_table_column(arg0, table_schema, qualifier) {
                is_const_or_param(arg1).then(|| (cidx, cname, arg1.clone()))
            } else if let Some((cidx, cname)) = match_table_column(arg1, table_schema, qualifier) {
                is_const_or_param(arg0).then(|| (cidx, cname, arg0.clone()))
            } else {
                None
            };

        if let Some((col_idx, col_name, query_vec)) = matched_pair {
            let vamana_idx = ctx.indexes.iter().find(|idx| {
                idx.method == IndexMethod::Vamana
                    && !idx.has_where_clause
                    && idx.table.eq_ignore_ascii_case(&table_schema.name)
                    && idx.columns.len() == 1
                    && idx.columns[0].0.eq_ignore_ascii_case(&col_name)
            });

            if let Some(idx_info) = vamana_idx {
                // Strip redundant `col IS NOT NULL` conjunct (Vamana indexes only non-null vectors).
                let mut exclude_nulls = table_schema.columns[col_idx].not_null;
                let residual_filter = filter_opt.and_then(|pred| {
                    let mut kept = Vec::new();
                    for c in split_conjuncts(&pred) {
                        if matches!(
                            unwrap_nested(&c),
                            Expr::IsNull { expr, negated: true }
                                if matches_col_name(expr, &col_name, qualifier)
                        ) {
                            exclude_nulls = true;
                        } else {
                            kept.push(c);
                        }
                    }
                    combine_conjuncts(kept)
                });
                let (projection, scan_schema) =
                    build_scan_projection(&col_name, residual_filter.as_ref());
                let scan = PhysicalPlan::VamanaIndexScan {
                    index_name: idx_info.name.clone(),
                    table: table_schema.name.clone(),
                    alias: alias.clone(),
                    column: col_name,
                    col_idx,
                    metric,
                    query_vec,
                    nulls_order: primary.nulls,
                    exclude_nulls,
                    limit: limit_expr.clone(),
                    offset: offset_opt.cloned(),
                    extra_order_by,
                    residual_filter,
                    projection,
                    batch_size: VECTOR_BATCH_SIZE,
                    schema: scan_schema,
                };
                return Ok(Some(wrap_project(scan, project_info)));
            }
        }
    }

    // 4. Match BM25 pushdown: `[WHERE bm25_match(col, q) > 0] ORDER BY bm25_match(col, q) DESC [LIMIT k]`.
    if name.eq_ignore_ascii_case("bm25_match") && primary.order == Some(SortOrder::Desc) {
        if let Some((col_idx, col_name)) = match_table_column(arg0, table_schema, qualifier) {
            if is_const_or_param(arg1) {
                let bm25_idx = ctx.indexes.iter().find(|idx| {
                    idx.method == IndexMethod::Bm25
                        && !idx.has_where_clause
                        && idx.table.eq_ignore_ascii_case(&table_schema.name)
                        && idx.columns.len() == 1
                        && idx.columns[0].0.eq_ignore_ascii_case(&col_name)
                });

                if let Some(idx_info) = bm25_idx {
                    let mut require_positive = false;
                    let mut exclude_nulls = table_schema.columns[col_idx].not_null;
                    let residual_filter = filter_opt.and_then(|pred| {
                        let mut kept = Vec::new();
                        for c in split_conjuncts(&pred) {
                            if matches!(
                                unwrap_nested(&c),
                                Expr::IsNull { expr, negated: true }
                                    if matches_col_name(expr, &col_name, qualifier)
                            ) {
                                exclude_nulls = true;
                                continue;
                            }
                            let (implies_pos, consume) =
                                classify_bm25_positive_conjunct(&c, &col_name, qualifier, arg1);
                            if implies_pos {
                                require_positive = true;
                                exclude_nulls = true;
                            }
                            if !consume {
                                kept.push(c);
                            }
                        }
                        combine_conjuncts(kept)
                    });

                    // Without LIMIT, only push to BM25 index when `WHERE bm25_match(...) > 0`
                    // guarantees non-matching zero-score rows are excluded.
                    if limit_opt.is_none() && !require_positive {
                        return Ok(None);
                    }

                    let (projection, scan_schema) =
                        build_scan_projection(&col_name, residual_filter.as_ref());
                    let scan = PhysicalPlan::Bm25IndexScan {
                        index_name: idx_info.name.clone(),
                        table: table_schema.name.clone(),
                        alias: alias.clone(),
                        column: col_name,
                        col_idx,
                        query_text: arg1.clone(),
                        require_positive,
                        nulls_order: primary.nulls,
                        exclude_nulls,
                        limit: limit_opt.cloned(),
                        offset: offset_opt.cloned(),
                        extra_order_by,
                        residual_filter,
                        projection,
                        batch_size: VECTOR_BATCH_SIZE,
                        schema: scan_schema,
                    };
                    return Ok(Some(wrap_project(scan, project_info)));
                }
            }
        }
    }

    Ok(None)
}

fn extract_const_i64(expr: &Expr) -> Option<i64> {
    match expr {
        Expr::Literal(Literal::Int(i)) => Some(*i),
        Expr::Nested(inner) => extract_const_i64(inner),
        _ => None,
    }
}

fn extract_const_f64(expr: &Expr) -> Option<f64> {
    match expr {
        Expr::Literal(Literal::Int(i)) => Some(*i as f64),
        Expr::Literal(Literal::Float(f)) => f.is_finite().then_some(*f),
        Expr::Unary {
            op: UnaryOp::Neg,
            expr,
        } => extract_const_f64(expr).map(|v| -v),
        Expr::Unary {
            op: UnaryOp::Pos,
            expr,
        } => extract_const_f64(expr),
        Expr::Nested(inner) => extract_const_f64(inner),
        _ => None,
    }
}

/// Extracts an inclusive bounding-box overlap query from conjunctive SQL predicates
/// targeting an R-Tree virtual table's `(min_col, max_col)` pairs.
fn extract_rtree_overlap_query(
    predicate: &Expr,
    table: &TableSchema,
    qualifier: &str,
    dim_cols: &[(String, String)],
) -> Option<(Vec<f64>, Vec<f64>, Option<Expr>)> {
    let dims = dim_cols.len();
    let mut query_min = vec![f64::NEG_INFINITY; dims];
    let mut query_max = vec![f64::INFINITY; dims];
    let mut matched_any = false;
    let mut residuals = Vec::new();

    let match_rtree_col = |expr: &Expr| -> Option<(usize, bool)> {
        let Expr::Column(ColumnRef {
            table: col_tbl,
            column,
        }) = unwrap_nested(expr)
        else {
            return None;
        };
        if let Some(t) = col_tbl {
            if !t.eq_ignore_ascii_case(qualifier) && !t.eq_ignore_ascii_case(&table.name) {
                return None;
            }
        }
        for (d, (min_c, max_c)) in dim_cols.iter().enumerate() {
            if column.eq_ignore_ascii_case(min_c) {
                return Some((d, false)); // false => min column
            }
            if column.eq_ignore_ascii_case(max_c) {
                return Some((d, true)); // true => max column
            }
        }
        None
    };

    for c in split_conjuncts(predicate) {
        let mut consumed = false;
        let mut needs_residual = false;
        if let Expr::Binary { left, op, right } = &c {
            let parsed = if let (Some(col_info), Some(val)) =
                (match_rtree_col(left), extract_const_f64(right))
            {
                Some((col_info, *op, val))
            } else if let (Some(val), Some(col_info)) =
                (extract_const_f64(left), match_rtree_col(right))
            {
                Some((col_info, flip_cmp(*op), val))
            } else {
                None
            };

            if let Some(((d, is_max_col), op, val)) = parsed {
                match (is_max_col, op) {
                    // `max_col >= qMin` (exact overlap bound) or `>` (needs strict residual)
                    (true, BinaryOp::GtEq) => {
                        query_min[d] = query_min[d].max(val);
                        matched_any = true;
                        consumed = true;
                    }
                    (true, BinaryOp::Gt) => {
                        query_min[d] = query_min[d].max(val);
                        matched_any = true;
                        consumed = true;
                        needs_residual = true;
                    }
                    // `min_col <= qMax` (exact overlap bound) or `<` (needs strict residual)
                    (false, BinaryOp::LtEq) => {
                        query_max[d] = query_max[d].min(val);
                        matched_any = true;
                        consumed = true;
                    }
                    (false, BinaryOp::Lt) => {
                        query_max[d] = query_max[d].min(val);
                        matched_any = true;
                        consumed = true;
                        needs_residual = true;
                    }
                    // Containment bounds also tighten overlap search box safely (keep residual for exactness).
                    (false, BinaryOp::GtEq | BinaryOp::Gt) => {
                        query_min[d] = query_min[d].max(val);
                        matched_any = true;
                        consumed = true;
                        needs_residual = true;
                    }
                    (true, BinaryOp::LtEq | BinaryOp::Lt) => {
                        query_max[d] = query_max[d].min(val);
                        matched_any = true;
                        consumed = true;
                        needs_residual = true;
                    }
                    _ => {}
                }
            }
        }
        if !consumed || needs_residual {
            residuals.push(c);
        }
    }

    if !matched_any {
        return None;
    }
    Some((query_min, query_max, combine_conjuncts(residuals)))
}

fn extract_pax_pushdowns(
    predicate: &Expr,
    table: &TableSchema,
    qualifier: &str,
) -> (Vec<PaxRangePred>, Vec<PaxLikePred>, Option<Expr>) {
    let conjuncts = split_conjuncts(predicate);
    let mut range_bounds: BTreeMap<usize, (i64, i64)> = BTreeMap::new();
    let mut likes: Vec<PaxLikePred> = Vec::new();
    let mut residuals: Vec<Expr> = Vec::new();

    let lookup_col = |expr: &Expr| -> Option<usize> {
        let Expr::Column(ColumnRef {
            table: col_tbl,
            column,
        }) = unwrap_nested(expr)
        else {
            return None;
        };
        if let Some(t) = col_tbl {
            if !t.eq_ignore_ascii_case(qualifier) && !t.eq_ignore_ascii_case(&table.name) {
                return None;
            }
        }
        let idx = table.column_index(column)?;
        // Never push predicates on VIRTUAL generated columns into PAX segments (stored as NULL).
        if table.columns[idx]
            .generated
            .as_ref()
            .is_some_and(|g| !g.stored)
        {
            return None;
        }
        Some(idx)
    };

    for c in conjuncts {
        match &c {
            // `col BETWEEN a AND b` -> BRIN/Grafite range `[a, b]`
            Expr::Between {
                expr,
                low,
                high,
                negated: false,
            } => {
                if let (Some(col_idx), Some(lo), Some(hi)) = (
                    lookup_col(expr),
                    extract_const_i64(low),
                    extract_const_i64(high),
                ) {
                    if matches!(
                        table.columns[col_idx].data_type,
                        DataType::Int | DataType::Timestamp
                    ) {
                        merge_range_bound(&mut range_bounds, col_idx, lo, hi);
                        continue;
                    }
                }
                residuals.push(c);
            }
            // `col LIKE '<pattern>'` -> compressed DICT-FSST+ LIKE filter
            Expr::Like {
                expr,
                pattern,
                negated: false,
            } => {
                if let (Some(col_idx), Expr::Literal(Literal::Text(pat))) =
                    (lookup_col(expr), unwrap_nested(pattern))
                {
                    if table.columns[col_idx].data_type == DataType::Text {
                        likes.push(PaxLikePred {
                            col_idx,
                            col_name: table.columns[col_idx].name.clone(),
                            pattern: pat.clone(),
                        });
                        continue;
                    }
                }
                residuals.push(c);
            }
            // `col op const` or `const op col` for `=`, `>=`, `>`, `<=`, `<`
            Expr::Binary { left, op, right } => {
                let pushed = if let (Some(col_idx), Some(val)) =
                    (lookup_col(left), extract_const_i64(right))
                {
                    try_push_cmp(table, &mut range_bounds, col_idx, *op, val)
                } else if let (Some(val), Some(col_idx)) =
                    (extract_const_i64(left), lookup_col(right))
                {
                    try_push_cmp(table, &mut range_bounds, col_idx, flip_cmp(*op), val)
                } else {
                    false
                };
                if !pushed {
                    residuals.push(c);
                }
            }
            _ => residuals.push(c),
        }
    }

    let ranges: Vec<PaxRangePred> = range_bounds
        .into_iter()
        .map(|(col_idx, (lo, hi))| PaxRangePred {
            col_idx,
            col_name: table.columns[col_idx].name.clone(),
            lo,
            hi,
        })
        .collect();

    (ranges, likes, combine_conjuncts(residuals))
}

fn unwrap_nested(expr: &Expr) -> &Expr {
    match expr {
        Expr::Nested(inner) => unwrap_nested(inner),
        other => other,
    }
}

fn flip_cmp(op: BinaryOp) -> BinaryOp {
    match op {
        BinaryOp::Lt => BinaryOp::Gt,
        BinaryOp::LtEq => BinaryOp::GtEq,
        BinaryOp::Gt => BinaryOp::Lt,
        BinaryOp::GtEq => BinaryOp::LtEq,
        other => other,
    }
}

fn try_push_cmp(
    table: &TableSchema,
    bounds: &mut BTreeMap<usize, (i64, i64)>,
    col_idx: usize,
    op: BinaryOp,
    val: i64,
) -> bool {
    if !matches!(
        table.columns[col_idx].data_type,
        DataType::Int | DataType::Timestamp
    ) {
        return false;
    }
    match op {
        BinaryOp::Eq => {
            merge_range_bound(bounds, col_idx, val, val);
            true
        }
        BinaryOp::GtEq => {
            merge_range_bound(bounds, col_idx, val, i64::MAX);
            true
        }
        BinaryOp::Gt => {
            if val == i64::MAX {
                merge_range_bound(bounds, col_idx, 1, 0);
            } else {
                merge_range_bound(bounds, col_idx, val + 1, i64::MAX);
            }
            true
        }
        BinaryOp::LtEq => {
            merge_range_bound(bounds, col_idx, i64::MIN, val);
            true
        }
        BinaryOp::Lt => {
            if val == i64::MIN {
                merge_range_bound(bounds, col_idx, 1, 0);
            } else {
                merge_range_bound(bounds, col_idx, i64::MIN, val - 1);
            }
            true
        }
        _ => false,
    }
}

fn merge_range_bound(bounds: &mut BTreeMap<usize, (i64, i64)>, col_idx: usize, lo: i64, hi: i64) {
    bounds
        .entry(col_idx)
        .and_modify(|(cur_lo, cur_hi)| {
            *cur_lo = (*cur_lo).max(lo);
            *cur_hi = (*cur_hi).min(hi);
        })
        .or_insert((lo, hi));
}

fn extract_equi_join_keys(
    on: &Expr,
    left_schema: &RowSchema,
    right_schema: &RowSchema,
) -> (Vec<(Expr, Expr)>, Option<Expr>) {
    let mut pairs = Vec::new();
    let mut residual = Vec::new();
    for c in split_conjuncts(on) {
        if let Expr::Binary {
            left,
            op: BinaryOp::Eq,
            right,
        } = &c
        {
            let l_in_left = expr_refs_subset_of(left, left_schema);
            let r_in_right = expr_refs_subset_of(right, right_schema);
            if l_in_left && r_in_right {
                pairs.push((left.as_ref().clone(), right.as_ref().clone()));
                continue;
            }
            let r_in_left = expr_refs_subset_of(right, left_schema);
            let l_in_right = expr_refs_subset_of(left, right_schema);
            if r_in_left && l_in_right {
                pairs.push((right.as_ref().clone(), left.as_ref().clone()));
                continue;
            }
        }
        residual.push(c);
    }
    (pairs, combine_conjuncts(residual))
}

/// Estimates relation cardinality using exact row counts + `HyperLogLog` selectivity heuristics.
fn estimate_logical_rows(plan: &LogicalPlan, ctx: &OptimizerContext<'_>) -> f64 {
    match plan {
        LogicalPlan::Values { .. } => 1.0,
        LogicalPlan::Scan { table, .. } => ctx
            .stats
            .get(&table.to_ascii_lowercase())
            .map(|s| s.row_count.max(1) as f64)
            .unwrap_or(100.0),
        LogicalPlan::LiveView { .. } => 32.0,
        LogicalPlan::CteScan { .. } => 64.0,
        LogicalPlan::Derived { plan, .. } => estimate_logical_rows(plan, ctx),
        LogicalPlan::Filter { input, predicate } => {
            let base = estimate_logical_rows(input, ctx);
            let sel = estimate_filter_selectivity(input, predicate, ctx);
            (base * sel).max(1.0)
        }
        LogicalPlan::Join {
            left,
            right,
            join_type,
            ..
        } => {
            let l = estimate_logical_rows(left, ctx);
            let r = estimate_logical_rows(right, ctx);
            match join_type {
                JoinType::Cross => l * r,
                JoinType::Left => l.max(1.0),
                JoinType::Right => r.max(1.0),
                JoinType::Full => (l + r).max(1.0),
                JoinType::Inner => l.min(r).max(1.0),
            }
        }
        LogicalPlan::Aggregate {
            input, group_by, ..
        } => {
            if group_by.is_empty() {
                1.0
            } else {
                (estimate_logical_rows(input, ctx) * 0.25).max(1.0)
            }
        }
        LogicalPlan::Limit { input, limit, .. } => {
            let base = estimate_logical_rows(input, ctx);
            if let Some(Expr::Literal(Literal::Int(n))) = limit {
                base.min((*n).max(0) as f64)
            } else {
                base
            }
        }
        LogicalPlan::Window { input, .. }
        | LogicalPlan::Project { input, .. }
        | LogicalPlan::Distinct { input }
        | LogicalPlan::Sort { input, .. } => estimate_logical_rows(input, ctx),
        LogicalPlan::SetOp { left, right, .. } => {
            estimate_logical_rows(left, ctx) + estimate_logical_rows(right, ctx)
        }
    }
}

fn estimate_filter_selectivity(
    input: &LogicalPlan,
    predicate: &Expr,
    ctx: &OptimizerContext<'_>,
) -> f64 {
    let table_name = match input {
        LogicalPlan::Scan { table, .. } => Some(table.to_ascii_lowercase()),
        _ => None,
    };
    let stats_opt = table_name.as_ref().and_then(|t| ctx.stats.get(t));
    let mut sel = 1.0f64;
    for c in split_conjuncts(predicate) {
        let factor = match &c {
            Expr::IsNull { expr, negated } => {
                if let (Some(st), Expr::Column(cr)) = (stats_opt, unwrap_nested(expr)) {
                    let key = cr.column.to_ascii_lowercase();
                    if let Some(cs) = st.col_stats.get(&key) {
                        if st.row_count > 0 {
                            let null_frac = cs.null_count as f64 / st.row_count as f64;
                            let f = if *negated { 1.0 - null_frac } else { null_frac };
                            f.clamp(0.001, 1.0)
                        } else {
                            0.1
                        }
                    } else {
                        0.1
                    }
                } else {
                    0.1
                }
            }
            Expr::Binary {
                left,
                op: BinaryOp::Eq,
                right,
            } => {
                // Use min/max pruning + HyperLogLog NDV estimate for column = constant.
                let col_and_val = match (unwrap_nested(left), unwrap_nested(right)) {
                    (Expr::Column(cr), Expr::Literal(lit)) => Some((&cr.column, lit.to_value())),
                    (Expr::Literal(lit), Expr::Column(cr)) => Some((&cr.column, lit.to_value())),
                    (Expr::Column(cr), rhs) if is_const_or_param(rhs) => {
                        Some((&cr.column, Value::Null))
                    }
                    (lhs, Expr::Column(cr)) if is_const_or_param(lhs) => {
                        Some((&cr.column, Value::Null))
                    }
                    _ => None,
                };
                if let (Some(st), Some((col, val))) = (stats_opt, col_and_val) {
                    let out_of_range = if !matches!(val, Value::Null) {
                        st.col_stats
                            .get(&col.to_ascii_lowercase())
                            .is_some_and(|cs| {
                                let below_min = cs.min_val.as_ref().is_some_and(|mn| {
                                    crate::expr::compare_values_for_sort(&val, mn)
                                        == std::cmp::Ordering::Less
                                });
                                let above_max = cs.max_val.as_ref().is_some_and(|mx| {
                                    crate::expr::compare_values_for_sort(&val, mx)
                                        == std::cmp::Ordering::Greater
                                });
                                below_min || above_max
                            })
                    } else {
                        false
                    };
                    if out_of_range {
                        0.001
                    } else {
                        st.estimated_ndv(col)
                            .map(|ndv| (1.0 / ndv).clamp(0.001, 0.5))
                            .unwrap_or(0.1)
                    }
                } else {
                    0.1
                }
            }
            Expr::Between {
                expr, low, high, ..
            } => {
                if let (Some(st), Expr::Column(cr), Expr::Literal(lo_l), Expr::Literal(hi_l)) = (
                    stats_opt,
                    unwrap_nested(expr),
                    unwrap_nested(low),
                    unwrap_nested(high),
                ) {
                    interpolate_range_selectivity(
                        st,
                        &cr.column,
                        Some(&lo_l.to_value()),
                        Some(&hi_l.to_value()),
                    )
                    .unwrap_or(0.25)
                } else {
                    0.25
                }
            }
            Expr::Binary {
                left,
                op: op @ (BinaryOp::Lt | BinaryOp::LtEq | BinaryOp::Gt | BinaryOp::GtEq),
                right,
            } => {
                if let Some(st) = stats_opt {
                    let (col, lo, hi) = match (unwrap_nested(left), unwrap_nested(right)) {
                        (Expr::Column(cr), Expr::Literal(lit)) => match op {
                            BinaryOp::Lt | BinaryOp::LtEq => {
                                (Some(&cr.column), None, Some(lit.to_value()))
                            }
                            _ => (Some(&cr.column), Some(lit.to_value()), None),
                        },
                        (Expr::Literal(lit), Expr::Column(cr)) => match op {
                            BinaryOp::Lt | BinaryOp::LtEq => {
                                (Some(&cr.column), Some(lit.to_value()), None)
                            }
                            _ => (Some(&cr.column), None, Some(lit.to_value())),
                        },
                        _ => (None, None, None),
                    };
                    if let Some(col_name) = col {
                        interpolate_range_selectivity(st, col_name, lo.as_ref(), hi.as_ref())
                            .unwrap_or(0.3)
                    } else {
                        0.3
                    }
                } else {
                    0.3
                }
            }
            Expr::Like { .. } => 0.25,
            _ => 0.5,
        };
        sel *= factor;
    }
    sel.clamp(0.001, 1.0)
}

fn value_as_numeric_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Int(i) | Value::Timestamp(i) => Some(*i as f64),
        Value::Float(f) => Some(*f),
        Value::Decimal(m, s) => Some(dinkydb_core::decimal_to_f64(*m, *s)),
        _ => None,
    }
}

fn interpolate_range_selectivity(
    stats: &TableStats,
    column: &str,
    lo: Option<&Value>,
    hi: Option<&Value>,
) -> Option<f64> {
    let cs = stats.col_stats.get(&column.to_ascii_lowercase())?;
    let mn = value_as_numeric_f64(cs.min_val.as_ref()?)?;
    let mx = value_as_numeric_f64(cs.max_val.as_ref()?)?;
    let span = mx - mn;
    if !span.is_finite() || span <= 0.0 {
        return None;
    }
    let a = lo.and_then(value_as_numeric_f64).unwrap_or(mn).max(mn);
    let b = hi.and_then(value_as_numeric_f64).unwrap_or(mx).min(mx);
    if b < a {
        return Some(0.001);
    }
    Some(((b - a) / span).clamp(0.001, 1.0))
}

fn expr_contains_subquery(expr: &Expr) -> bool {
    match expr {
        Expr::Exists { .. } | Expr::InSubquery { .. } | Expr::Subquery(_) => true,
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::Cast { expr, .. }
        | Expr::Collate { expr, .. }
        | Expr::Nested(expr) => expr_contains_subquery(expr),
        Expr::Binary { left, right, .. } => {
            expr_contains_subquery(left) || expr_contains_subquery(right)
        }
        Expr::InList { expr, list, .. } => {
            expr_contains_subquery(expr) || list.iter().any(expr_contains_subquery)
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            expr_contains_subquery(expr)
                || expr_contains_subquery(low)
                || expr_contains_subquery(high)
        }
        Expr::Like { expr, pattern, .. } => {
            expr_contains_subquery(expr) || expr_contains_subquery(pattern)
        }
        Expr::Case {
            operand,
            when_clauses,
            else_clause,
        } => {
            operand.as_deref().is_some_and(expr_contains_subquery)
                || when_clauses
                    .iter()
                    .any(|(w, t)| expr_contains_subquery(w) || expr_contains_subquery(t))
                || else_clause.as_deref().is_some_and(expr_contains_subquery)
        }
        Expr::FunctionCall { args, .. } => args.iter().any(|a| match a {
            FunctionArg::Wildcard => false,
            FunctionArg::Expr(e) => expr_contains_subquery(e),
        }),
        Expr::Literal(_) | Expr::Column(_) | Expr::Param(_) => false,
    }
}

fn collect_project_needed_cols(items: &[SelectItem]) -> Option<HashSet<String>> {
    let mut set = HashSet::new();
    for item in items {
        match item {
            SelectItem::Wildcard | SelectItem::QualifiedWildcard(_) => return None,
            SelectItem::Expr { expr, .. } => {
                if expr_contains_subquery(expr) {
                    return None;
                }
                let mut refs = Vec::new();
                collect_column_refs(expr, &mut refs);
                for r in refs {
                    set.insert(r.column.to_ascii_lowercase());
                }
            }
        }
    }
    Some(set)
}

fn collect_aggregate_needed_cols(
    group_by: &[Expr],
    agg_exprs: &[Expr],
    having: Option<&Expr>,
    projection: &[SelectItem],
) -> Option<HashSet<String>> {
    let mut set = HashSet::new();
    for g in group_by {
        let mut refs = Vec::new();
        collect_column_refs(g, &mut refs);
        for r in refs {
            set.insert(r.column.to_ascii_lowercase());
        }
    }
    for a in agg_exprs {
        let mut refs = Vec::new();
        collect_column_refs(a, &mut refs);
        for r in refs {
            set.insert(r.column.to_ascii_lowercase());
        }
    }
    if let Some(h) = having {
        let mut refs = Vec::new();
        collect_column_refs(h, &mut refs);
        for r in refs {
            set.insert(r.column.to_ascii_lowercase());
        }
    }
    for item in projection {
        match item {
            SelectItem::Wildcard | SelectItem::QualifiedWildcard(_) => return None,
            SelectItem::Expr { expr, .. } => {
                let mut refs = Vec::new();
                collect_column_refs(expr, &mut refs);
                for r in refs {
                    set.insert(r.column.to_ascii_lowercase());
                }
            }
        }
    }
    Some(set)
}

fn fold_select_items(items: &[SelectItem]) -> Vec<SelectItem> {
    items
        .iter()
        .map(|item| match item {
            SelectItem::Wildcard => SelectItem::Wildcard,
            SelectItem::QualifiedWildcard(t) => SelectItem::QualifiedWildcard(t.clone()),
            SelectItem::Expr { expr, alias } => SelectItem::Expr {
                expr: fold_constants(expr),
                alias: alias.clone(),
            },
        })
        .collect()
}

pub fn derive_projection_schema(
    input_schema: &RowSchema,
    items: &[SelectItem],
) -> Result<RowSchema, ExecError> {
    let mut cols = Vec::new();
    for item in items {
        match item {
            SelectItem::Wildcard => {
                cols.extend(input_schema.columns.iter().cloned());
            }
            SelectItem::QualifiedWildcard(tbl) => {
                let matched: Vec<_> = input_schema
                    .columns
                    .iter()
                    .filter(|c| {
                        c.table
                            .as_deref()
                            .is_some_and(|t| t.eq_ignore_ascii_case(tbl))
                    })
                    .cloned()
                    .collect();
                if matched.is_empty() {
                    return Err(ExecError::TableNotFound(tbl.clone()));
                }
                cols.extend(matched);
            }
            SelectItem::Expr { expr, alias } => {
                let name = alias.clone().unwrap_or_else(|| default_expr_name(expr));
                let tbl = match (alias, expr) {
                    (None, Expr::Column(ColumnRef { table, .. })) => table.clone(),
                    _ => None,
                };
                let collation =
                    crate::expr::infer_expr_collation(expr, input_schema).map(|s| s.to_string());
                cols.push(ColumnBinding::new(tbl, name).with_collation(collation));
            }
        }
    }
    Ok(RowSchema::new(cols))
}

/// Collects distinct un-windowed aggregate function call ASTs inside `expr`.
pub fn collect_agg_calls(expr: &Expr, out: &mut Vec<Expr>) {
    match expr {
        Expr::FunctionCall {
            name, args, over, ..
        } => {
            if over.is_none() && crate::expr::is_aggregate_function_name(name) {
                if !out.contains(expr) {
                    out.push(expr.clone());
                }
                return;
            }
            for a in args {
                if let FunctionArg::Expr(e) = a {
                    collect_agg_calls(e, out);
                }
            }
        }
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::Cast { expr, .. }
        | Expr::Collate { expr, .. }
        | Expr::Nested(expr) => collect_agg_calls(expr, out),
        Expr::Binary { left, right, .. } => {
            collect_agg_calls(left, out);
            collect_agg_calls(right, out);
        }
        Expr::InList { expr, list, .. } => {
            collect_agg_calls(expr, out);
            for item in list {
                collect_agg_calls(item, out);
            }
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            collect_agg_calls(expr, out);
            collect_agg_calls(low, out);
            collect_agg_calls(high, out);
        }
        Expr::Like { expr, pattern, .. } => {
            collect_agg_calls(expr, out);
            collect_agg_calls(pattern, out);
        }
        Expr::Case {
            operand,
            when_clauses,
            else_clause,
        } => {
            if let Some(op) = operand {
                collect_agg_calls(op, out);
            }
            for (w, t) in when_clauses {
                collect_agg_calls(w, out);
                collect_agg_calls(t, out);
            }
            if let Some(el) = else_clause {
                collect_agg_calls(el, out);
            }
        }
        _ => {}
    }
}

/// Collects distinct window function call ASTs (`OVER (...)`) inside `expr`.
pub fn collect_window_calls(expr: &Expr, out: &mut Vec<Expr>) {
    match expr {
        Expr::FunctionCall { args, over, .. } => {
            if over.is_some() {
                if !out.contains(expr) {
                    out.push(expr.clone());
                }
                return;
            }
            for a in args {
                if let FunctionArg::Expr(e) = a {
                    collect_window_calls(e, out);
                }
            }
        }
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::Cast { expr, .. }
        | Expr::Collate { expr, .. }
        | Expr::Nested(expr) => collect_window_calls(expr, out),
        Expr::Binary { left, right, .. } => {
            collect_window_calls(left, out);
            collect_window_calls(right, out);
        }
        Expr::InList { expr, list, .. } => {
            collect_window_calls(expr, out);
            for item in list {
                collect_window_calls(item, out);
            }
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            collect_window_calls(expr, out);
            collect_window_calls(low, out);
            collect_window_calls(high, out);
        }
        Expr::Like { expr, pattern, .. } => {
            collect_window_calls(expr, out);
            collect_window_calls(pattern, out);
        }
        Expr::Case {
            operand,
            when_clauses,
            else_clause,
        } => {
            if let Some(op) = operand {
                collect_window_calls(op, out);
            }
            for (w, t) in when_clauses {
                collect_window_calls(w, out);
                collect_window_calls(t, out);
            }
            if let Some(el) = else_clause {
                collect_window_calls(el, out);
            }
        }
        _ => {}
    }
}

/// Renders a human-readable indented `EXPLAIN` tree annotated with physical execution strategies.
pub fn explain(plan: &PhysicalPlan) -> String {
    let mut lines = Vec::new();
    format_plan(plan, 0, &mut lines);
    lines.join("\n")
}

fn format_plan(plan: &PhysicalPlan, depth: usize, out: &mut Vec<String>) {
    let indent = "  ".repeat(depth);
    match plan {
        PhysicalPlan::SingleEmptyRow { .. } => {
            out.push(format!("{indent}SingleEmptyRow"));
        }
        PhysicalPlan::PointGet {
            table,
            pk_column,
            pk_value,
            residual_filter,
            schema,
            ..
        } => {
            let cols = schema.output_names().join(", ");
            let mut line = format!(
                "{indent}PointGet [OLTP FastPath] table={table} pk={pk_column}={} cols=[{cols}]",
                fmt_expr_short(pk_value)
            );
            if let Some(f) = residual_filter {
                line.push_str(&format!(" residual={}", fmt_expr_short(f)));
            }
            out.push(line);
        }
        PhysicalPlan::LiveViewScan {
            view_name,
            residual_filter,
            schema,
            ..
        } => {
            let cols = schema.output_names().join(", ");
            let mut line =
                format!("{indent}LiveViewScan [LiveView] view={view_name} cols=[{cols}]");
            if let Some(f) = residual_filter {
                line.push_str(&format!(" filter={}", fmt_expr_short(f)));
            }
            out.push(line);
        }
        PhysicalPlan::RTreeScan {
            table,
            query_min,
            query_max,
            residual_filter,
            schema,
            ..
        } => {
            let cols = schema.output_names().join(", ");
            let dims: Vec<String> = query_min
                .iter()
                .zip(query_max.iter())
                .enumerate()
                .map(|(d, (lo, hi))| format!("d{d}:[{lo}..={hi}]"))
                .collect();
            let mut line = format!(
                "{indent}RTreeScan [RTreeOverlap] table={table} query=[{}] cols=[{cols}]",
                dims.join(", ")
            );
            if let Some(f) = residual_filter {
                line.push_str(&format!(" residual={}", fmt_expr_short(f)));
            }
            out.push(line);
        }
        PhysicalPlan::IndexScan {
            index_name,
            table,
            eq_predicates,
            range_bound,
            residual_filter,
            schema,
            ..
        } => {
            let cols = schema.output_names().join(", ");
            let mut parts = Vec::new();
            for (_, cname, _, val) in eq_predicates {
                parts.push(format!("{cname}={}", fmt_expr_short(val)));
            }
            if let Some(rb) = range_bound {
                let lo = rb
                    .low
                    .as_ref()
                    .map(fmt_expr_short)
                    .unwrap_or_else(|| "-inf".into());
                let hi = rb
                    .high
                    .as_ref()
                    .map(fmt_expr_short)
                    .unwrap_or_else(|| "+inf".into());
                let lb = if rb.low_inclusive { "[" } else { "(" };
                let rb_ch = if rb.high_inclusive { "]" } else { ")" };
                parts.push(format!("{} IN {lb}{lo}..{hi}{rb_ch}", rb.col_name));
            }
            let mut line = format!(
                "{indent}IndexScan [IndexScan {index_name}] table={table} keys=[{}] cols=[{cols}]",
                parts.join(", ")
            );
            if let Some(f) = residual_filter {
                line.push_str(&format!(" residual={}", fmt_expr_short(f)));
            }
            out.push(line);
        }
        PhysicalPlan::VamanaIndexScan {
            index_name,
            table,
            column,
            metric,
            limit,
            residual_filter,
            schema,
            ..
        } => {
            let cols = schema.output_names().join(", ");
            let mut line = format!(
                "{indent}VamanaIndexScan [VamanaIndexScan {index_name}] table={table} col={column} metric={metric:?} limit={} cols=[{cols}]",
                fmt_expr_short(limit)
            );
            if let Some(f) = residual_filter {
                line.push_str(&format!(" residual={}", fmt_expr_short(f)));
            }
            out.push(line);
        }
        PhysicalPlan::Bm25IndexScan {
            index_name,
            table,
            column,
            query_text,
            limit,
            residual_filter,
            schema,
            ..
        } => {
            let cols = schema.output_names().join(", ");
            let lim = limit
                .as_ref()
                .map(fmt_expr_short)
                .unwrap_or_else(|| "ALL".into());
            let mut line = format!(
                "{indent}Bm25IndexScan [Bm25IndexScan {index_name}] table={table} col={column} query={} limit={lim} cols=[{cols}]",
                fmt_expr_short(query_text)
            );
            if let Some(f) = residual_filter {
                line.push_str(&format!(" residual={}", fmt_expr_short(f)));
            }
            out.push(line);
        }
        PhysicalPlan::PaxScan {
            table,
            pushed_ranges,
            pushed_likes,
            residual_filter,
            batch_size,
            schema,
            ..
        } => {
            let cols = schema.output_names().join(", ");
            let mut line = format!(
                "{indent}PaxScan [PaxScan (BRIN/Grafite/FSST+)] [VectorBatch({batch_size})] table={table} cols=[{cols}]"
            );
            if !pushed_ranges.is_empty() {
                let rs: Vec<String> = pushed_ranges
                    .iter()
                    .map(|r| format!("{} IN [{}..={}]", r.col_name, r.lo, r.hi))
                    .collect();
                line.push_str(&format!(" brin_grafite=[{}]", rs.join(", ")));
            }
            if !pushed_likes.is_empty() {
                let ls: Vec<String> = pushed_likes
                    .iter()
                    .map(|l| format!("{} LIKE '{}'", l.col_name, l.pattern))
                    .collect();
                line.push_str(&format!(" fsst_like=[{}]", ls.join(", ")));
            }
            if let Some(f) = residual_filter {
                line.push_str(&format!(" residual={}", fmt_expr_short(f)));
            }
            out.push(line);
        }
        PhysicalPlan::SeqScan {
            db_schema,
            table,
            pushed_filter,
            batch_size,
            schema,
            ..
        } => {
            let cols = schema.output_names().join(", ");
            let tbl_disp = match db_schema {
                Some(s) => format!("{s}.{table}"),
                None => table.clone(),
            };
            let mut line = format!(
                "{indent}SeqScan [VectorBatch({batch_size})] table={tbl_disp} cols=[{cols}]"
            );
            if let Some(f) = pushed_filter {
                line.push_str(&format!(" filter={}", fmt_expr_short(f)));
            }
            out.push(line);
        }
        PhysicalPlan::CteScan {
            cte_name,
            pushed_filter,
            schema,
            ..
        } => {
            let cols = schema.output_names().join(", ");
            let mut line = format!("{indent}CteScan cte={cte_name} cols=[{cols}]");
            if let Some(f) = pushed_filter {
                line.push_str(&format!(" filter={}", fmt_expr_short(f)));
            }
            out.push(line);
        }
        PhysicalPlan::DerivedScan {
            plan,
            alias,
            pushed_filter,
            ..
        } => {
            let mut line = format!(
                "{indent}DerivedScan alias={}",
                alias.as_deref().unwrap_or("<subquery>")
            );
            if let Some(f) = pushed_filter {
                line.push_str(&format!(" filter={}", fmt_expr_short(f)));
            }
            out.push(line);
            format_plan(plan, depth + 1, out);
        }
        PhysicalPlan::Filter { input, predicate } => {
            out.push(format!(
                "{indent}Filter predicate={}",
                fmt_expr_short(predicate)
            ));
            format_plan(input, depth + 1, out);
        }
        PhysicalPlan::HashJoin {
            build,
            probe,
            join_type,
            build_keys,
            probe_keys,
            rpt_enabled,
            build_est_rows,
            probe_est_rows,
            ..
        } => {
            let tag = if *rpt_enabled {
                "[HashJoin + RPT BinaryFuse8]"
            } else {
                "[HashJoin]"
            };
            let keys: Vec<String> = build_keys
                .iter()
                .zip(probe_keys.iter())
                .map(|(b, p)| format!("{} = {}", fmt_expr_short(b), fmt_expr_short(p)))
                .collect();
            out.push(format!(
                "{indent}HashJoin {tag} type={join_type:?} on=[{}] build_est={build_est_rows:.0} probe_est={probe_est_rows:.0}",
                keys.join(", ")
            ));
            out.push(format!("{indent}  -> Build:"));
            format_plan(build, depth + 2, out);
            out.push(format!("{indent}  -> Probe:"));
            format_plan(probe, depth + 2, out);
        }
        PhysicalPlan::NestedLoopJoin {
            left,
            right,
            join_type,
            on,
            ..
        } => {
            let mut line = format!("{indent}NestedLoopJoin type={join_type:?}");
            if let Some(o) = on {
                line.push_str(&format!(" on={}", fmt_expr_short(o)));
            }
            out.push(line);
            format_plan(left, depth + 1, out);
            format_plan(right, depth + 1, out);
        }
        PhysicalPlan::HashAggregate {
            input,
            group_by,
            agg_exprs,
            having,
            ..
        } => {
            let gbs: Vec<String> = group_by.iter().map(fmt_expr_short).collect();
            let aggs: Vec<String> = agg_exprs.iter().map(fmt_expr_short).collect();
            let mut line = format!(
                "{indent}HashAggregate group_by=[{}] aggs=[{}]",
                gbs.join(", "),
                aggs.join(", ")
            );
            if let Some(h) = having {
                line.push_str(&format!(" having={}", fmt_expr_short(h)));
            }
            out.push(line);
            format_plan(input, depth + 1, out);
        }
        PhysicalPlan::Window {
            input,
            window_exprs,
            ..
        } => {
            let ws: Vec<String> = window_exprs.iter().map(fmt_expr_short).collect();
            out.push(format!("{indent}Window exprs=[{}]", ws.join(", ")));
            format_plan(input, depth + 1, out);
        }
        PhysicalPlan::Project { input, schema, .. } => {
            let cols = schema.output_names().join(", ");
            out.push(format!("{indent}Project cols=[{cols}]"));
            format_plan(input, depth + 1, out);
        }
        PhysicalPlan::Distinct { input } => {
            out.push(format!("{indent}Distinct"));
            format_plan(input, depth + 1, out);
        }
        PhysicalPlan::Sort { input, order_by } => {
            let keys: Vec<String> = order_by
                .iter()
                .map(|o| {
                    format!(
                        "{} {:?}",
                        fmt_expr_short(&o.expr),
                        o.order.unwrap_or(dinkydb_sql::SortOrder::Asc)
                    )
                })
                .collect();
            out.push(format!("{indent}Sort keys=[{}]", keys.join(", ")));
            format_plan(input, depth + 1, out);
        }
        PhysicalPlan::Limit {
            input,
            limit,
            offset,
        } => {
            let l = limit
                .as_ref()
                .map(fmt_expr_short)
                .unwrap_or_else(|| "ALL".into());
            let o = offset
                .as_ref()
                .map(fmt_expr_short)
                .unwrap_or_else(|| "0".into());
            out.push(format!("{indent}Limit limit={l} offset={o}"));
            format_plan(input, depth + 1, out);
        }
        PhysicalPlan::SetOp {
            op,
            all,
            left,
            right,
            ..
        } => {
            out.push(format!(
                "{indent}SetOp {op:?}{}",
                if *all { " ALL" } else { "" }
            ));
            format_plan(left, depth + 1, out);
            format_plan(right, depth + 1, out);
        }
    }
}

fn fmt_expr_short(expr: &Expr) -> String {
    match expr {
        Expr::Literal(Literal::Null) => "NULL".into(),
        Expr::Literal(Literal::Bool(b)) => b.to_string(),
        Expr::Literal(Literal::Int(i)) => i.to_string(),
        Expr::Literal(Literal::Float(f)) => f.to_string(),
        Expr::Literal(Literal::Text(s)) => format!("'{s}'"),
        Expr::Literal(Literal::Blob(b)) => format!("BLOB({}B)", b.len()),
        Expr::Column(ColumnRef {
            table: Some(t),
            column,
        }) => format!("{t}.{column}"),
        Expr::Column(ColumnRef {
            table: None,
            column,
        }) => column.clone(),
        Expr::Param(dinkydb_sql::ParamRef::Positional) => "?".into(),
        Expr::Param(dinkydb_sql::ParamRef::Indexed(i)) => format!("${i}"),
        Expr::Binary { left, op, right } => {
            let sym = match op {
                BinaryOp::Or => "OR",
                BinaryOp::And => "AND",
                BinaryOp::Eq => "=",
                BinaryOp::NotEq => "!=",
                BinaryOp::Lt => "<",
                BinaryOp::LtEq => "<=",
                BinaryOp::Gt => ">",
                BinaryOp::GtEq => ">=",
                BinaryOp::Add => "+",
                BinaryOp::Sub => "-",
                BinaryOp::Mul => "*",
                BinaryOp::Div => "/",
                BinaryOp::Mod => "%",
                BinaryOp::Concat => "||",
                BinaryOp::JsonGet => "->",
                BinaryOp::JsonGetText => "->>",
                BinaryOp::JsonContains => "@>",
            };
            format!("({} {sym} {})", fmt_expr_short(left), fmt_expr_short(right))
        }
        Expr::Unary { op, expr } => format!("{op:?}({})", fmt_expr_short(expr)),
        Expr::Like {
            expr,
            pattern,
            negated,
        } => format!(
            "{} {}LIKE {}",
            fmt_expr_short(expr),
            if *negated { "NOT " } else { "" },
            fmt_expr_short(pattern)
        ),
        Expr::Between {
            expr,
            low,
            high,
            negated,
        } => format!(
            "{} {}BETWEEN {} AND {}",
            fmt_expr_short(expr),
            if *negated { "NOT " } else { "" },
            fmt_expr_short(low),
            fmt_expr_short(high)
        ),
        Expr::FunctionCall {
            name, args, over, ..
        } => {
            let a: Vec<String> = args
                .iter()
                .map(|arg| match arg {
                    FunctionArg::Wildcard => "*".into(),
                    FunctionArg::Expr(e) => fmt_expr_short(e),
                })
                .collect();
            if over.is_some() {
                format!("{name}({}) OVER (...)", a.join(", "))
            } else {
                format!("{name}({})", a.join(", "))
            }
        }
        Expr::Collate { expr, collation } => {
            format!("{} COLLATE {collation}", fmt_expr_short(expr))
        }
        Expr::Nested(inner) => fmt_expr_short(inner),
        other => format!("{other:?}"),
    }
}
