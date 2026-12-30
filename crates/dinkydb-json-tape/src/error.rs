//! Error types and SIMD line/column location tracking for `jarrah-json`.

use std::fmt;

/// Category of JSON parsing, limit, pointer, schema, or IO failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    Syntax,
    UnexpectedEof,
    TrailingData,
    InvalidEscape,
    InvalidUnicode,
    InvalidNumber,
    NumberOverflow,
    DuplicateKey,
    MaxDepthExceeded,
    MaxBytesExceeded,
    MaxValuesExceeded,
    MaxKeysExceeded,
    PointerSyntax,
    SchemaError,
    Io,
}

/// Structured error with byte offset and optional 1-based line/column position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError {
    pub kind: ErrorKind,
    pub offset: usize,
    pub line: usize,
    pub col: usize,
    pub message: String,
}

impl JsonError {
    /// Construct an error at a known byte offset inside `input`.
    pub fn at(kind: ErrorKind, input: &str, offset: usize, message: impl Into<String>) -> Self {
        let clamped = offset.min(input.len());
        let (line, col) = compute_line_col(input.as_bytes(), clamped);
        Self {
            kind,
            offset: clamped,
            line,
            col,
            message: message.into(),
        }
    }

    /// Construct an error without source text (byte caps, pointers, schema, IO).
    pub fn simple(kind: ErrorKind, offset: usize, message: impl Into<String>) -> Self {
        Self {
            kind,
            offset,
            line: 0,
            col: 0,
            message: message.into(),
        }
    }

    /// Return whether this error came from an enforced resource/security limit.
    pub fn is_limit(&self) -> bool {
        matches!(
            self.kind,
            ErrorKind::MaxDepthExceeded
                | ErrorKind::MaxBytesExceeded
                | ErrorKind::MaxValuesExceeded
                | ErrorKind::MaxKeysExceeded
        )
    }
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line > 0 {
            write!(
                f,
                "{:?} at line {}, col {} (byte {}): {}",
                self.kind, self.line, self.col, self.offset, self.message
            )
        } else {
            write!(f, "{:?}: {}", self.kind, self.message)
        }
    }
}

impl std::error::Error for JsonError {}

impl From<std::io::Error> for JsonError {
    fn from(err: std::io::Error) -> Self {
        Self::simple(ErrorKind::Io, 0, err.to_string())
    }
}

/// Compute 1-based `(line, col)` using fast `memchr` newline scanning.
pub(crate) fn compute_line_col(bytes: &[u8], offset: usize) -> (usize, usize) {
    let prefix = &bytes[..offset.min(bytes.len())];
    let mut line = 1usize;
    let mut last_nl = 0usize;
    let mut pos = 0usize;
    while let Some(rel) = memchr::memchr2(b'\n', b'\r', &prefix[pos..]) {
        let idx = pos + rel;
        line += 1;
        pos = if prefix[idx] == b'\r' && prefix.get(idx + 1) == Some(&b'\n') {
            idx + 2
        } else {
            idx + 1
        };
        last_nl = pos;
    }
    let col = prefix[last_nl..]
        .iter()
        .filter(|&&b| (b & 0xC0) != 0x80)
        .count()
        + 1;
    (line, col)
}
