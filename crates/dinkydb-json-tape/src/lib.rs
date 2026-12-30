//! `jarrah-json`: hardened, zero-copy SWAR/SIMD RFC 8259 JSON, NDJSON, JSON5, RFC 6901 Pointer,
//! RFC 9535 JSONPath core, RFC 8785 JCS canonicalization, and JSON Schema engine.
//!
//! All core modules forbid `unsafe` code; only the SIMD scanning (`simd`) and optional C-ABI
//! (`ffi`) modules contain strictly isolated `unsafe` blocks with explicit `// SAFETY:` invariants.

#![deny(unsafe_code)]

pub mod error;
pub mod number;
pub mod options;
#[allow(unsafe_code)]
pub mod simd;
pub mod string;
pub mod validate;

#[cfg(feature = "canonical")]
pub mod canonical;
#[cfg(feature = "ffi")]
#[allow(unsafe_code)]
pub mod ffi;
#[cfg(feature = "tape")]
pub mod lazy;
#[cfg(feature = "pointer")]
pub mod pointer;
#[cfg(feature = "schema")]
pub mod schema;
#[cfg(feature = "tape")]
pub mod tape;

pub use error::{ErrorKind, JsonError};
pub use number::{format_jcs_number, ParsedNumber};
pub use options::{ParseMode, ParseOptions, SecurityLimits};
pub use validate::{validate_with_options, ValidateStats};

#[cfg(feature = "canonical")]
pub use canonical::to_canonical_jcs;
#[cfg(feature = "tape")]
pub use lazy::{LazyDocument, LazyValue};
#[cfg(feature = "pointer")]
pub use pointer::{
    eval_jsonpath, eval_jsonpath_with_limit, eval_path, eval_pointer, project_ndjson,
    project_ndjson_reader, project_value, WhereFilter, DEFAULT_JSONPATH_MAX_RESULTS,
};
#[cfg(feature = "schema")]
pub use schema::{validate_schema, SchemaViolation};
#[cfg(feature = "tape")]
pub use tape::{Document, TapeBuf, ValueKind, ValueRef};

/// C-ABI version exported by `jarrah_json_abi_version()`.
pub const JARRAH_JSON_ABI_VERSION: u32 = 1;
