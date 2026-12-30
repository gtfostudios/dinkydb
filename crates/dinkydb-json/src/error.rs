//! Error types returned by `dinkydb-json` shredding, filtering, and reconstruction.

use thiserror::Error;

/// Errors produced when parsing, validating, shredding, or querying JSONB columns.
#[derive(Debug, Error)]
pub enum JsonError {
    #[error("JSON parse error: {0}")]
    Parse(#[from] dinkydb_json_tape::JsonError),
    #[error("JSON nesting depth exceeds maximum allowed ({max_depth})")]
    MaxDepthExceeded { max_depth: usize },
    #[error("invalid shredding configuration: {0}")]
    InvalidConfig(&'static str),
}
