#![forbid(unsafe_code)]
//! Embedded Z-set incremental view maintenance (`CREATE LIVE VIEW`) for `dinkydb`.

pub mod agg;
pub mod engine;
pub mod zset;

pub use agg::{AggSpec, AggState, GroupKey, OrderedValue};
pub use engine::{LiveJoinView, LiveJoinViewDef, LiveViewDef, LiveViewEngine, RowFilter};
pub use zset::ZSet;

use thiserror::Error;

/// Errors returned by incremental view maintenance operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IvmError {
    #[error("live view already exists: {0}")]
    ViewAlreadyExists(String),

    #[error("live view not found: {0}")]
    ViewNotFound(String),

    #[error("invalid retraction in view '{view}' on column {column}")]
    InvalidRetraction { view: String, column: usize },

    #[error("aggregate state does not match spec in view '{view}'")]
    SpecStateMismatch { view: String },

    #[error("signed weight or accumulator overflow")]
    WeightOverflow,
}
