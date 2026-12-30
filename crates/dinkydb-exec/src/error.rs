//! Execution, planning, and runtime error definitions for `dinkydb-exec`.

use dinkydb_core::{CoreError, TxError};
use dinkydb_ivm::IvmError;
use dinkydb_pax::PaxError;
use dinkydb_sql::SqlError;
use thiserror::Error;

/// Unified error type returned by SQL planning, optimization, and query execution.
#[derive(Debug, Error)]
pub enum ExecError {
    #[error("SQL error: {0}")]
    Sql(#[from] SqlError),

    #[error("core storage error: {0}")]
    Core(#[from] CoreError),

    #[error("transaction error: {0}")]
    Tx(#[from] TxError),

    #[error("PAX columnar error: {0}")]
    Pax(#[from] PaxError),

    #[error("live view IVM error: {0}")]
    Ivm(#[from] IvmError),

    #[error("table or view not found: {0}")]
    TableNotFound(String),

    #[error("column not found: {0}")]
    ColumnNotFound(String),

    #[error("ambiguous column reference: {0}")]
    AmbiguousColumn(String),

    #[error("constraint violation: {0}")]
    Constraint(String),

    #[error("type error: {0}")]
    TypeError(String),

    #[error("division by zero")]
    DivisionByZero,

    #[error("missing SQL parameter at 1-based index {0}")]
    ParameterMissing(usize),

    #[error("transaction state error: {0}")]
    TxState(String),

    #[error("lock conflict: {0}")]
    LockConflict(String),

    #[error("unsupported SQL feature: {0}")]
    Unsupported(String),

    #[error("execution error: {0}")]
    Runtime(String),
}

impl From<dinkydb_math::SpatialError> for ExecError {
    fn from(err: dinkydb_math::SpatialError) -> Self {
        match err {
            dinkydb_math::SpatialError::InvertedBounds { .. } => Self::Constraint(err.to_string()),
            other => Self::Runtime(other.to_string()),
        }
    }
}
