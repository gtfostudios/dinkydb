#![forbid(unsafe_code)]
//! Rule & cost-based RPT query optimizer and hybrid OLTP fast-path + 1024-row vectorized execution engine
//! for `dinkydb`.

pub mod batch;
pub mod collation;
pub mod engine;
pub mod error;
pub mod expr;
pub mod index_key;
pub mod multimodal;
pub mod optimizer;
pub mod rtree;
pub mod spill;

#[cfg(test)]
mod tests;

pub use batch::{ColumnBinding, RowSchema, VectorBatch, VECTOR_BATCH_SIZE};
pub use collation::{CollationFn, CollationRegistry};
pub use engine::{
    ExecResult, QueryEngine, SharedCatalog, SqlSession, CATALOG_TABLE, MAX_TRIGGER_DEPTH,
    STATS_TABLE,
};
pub use error::ExecError;
pub use expr::{
    bind_statement_params, eval_expr_batch, eval_expr_row, eval_predicate_batch,
    eval_predicate_row, fold_constants, sql_like_match,
};
pub use multimodal::{format_unix_utc, parse_iso_datetime_secs, parse_timestamp_value_secs};
pub use optimizer::{
    build_logical_query, explain, optimize_query, ColumnStats, IndexInfo, IndexRangeBound,
    LogicalPlan, OptimizerContext, PaxLikePred, PaxRangePred, PhysicalPlan, TableStats,
    VectorMetric,
};
pub use rtree::{BBox, RTreeIndex, MAX_ENTRIES, MIN_ENTRIES};
