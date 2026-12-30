//! Error types and source spans for the `dinkydb` SQL lexer, parser, and schema binder.

use std::fmt;

use thiserror::Error;

/// 1-indexed line and column location in a SQL input string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Span {
    pub line: usize,
    pub col: usize,
}

impl Span {
    #[inline]
    pub const fn new(line: usize, col: usize) -> Self {
        Self { line, col }
    }
}

impl fmt::Display for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.line, self.col)
    }
}

/// Errors produced while lexing, parsing, or validating SQL against a schema catalog.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SqlError {
    #[error("lexer error at {span}: {message}")]
    Lex { span: Span, message: String },

    #[error("syntax error at {span}: {message}")]
    Parse { span: Span, message: String },

    #[error("schema error: {0}")]
    Schema(String),

    #[error("type error: {0}")]
    Type(String),
}

impl SqlError {
    #[inline]
    pub(crate) fn lex(span: Span, message: impl Into<String>) -> Self {
        Self::Lex {
            span,
            message: message.into(),
        }
    }

    #[inline]
    pub(crate) fn parse(span: Span, message: impl Into<String>) -> Self {
        Self::Parse {
            span,
            message: message.into(),
        }
    }

    /// Returns the source span for lexer and syntax errors, if present.
    #[inline]
    pub fn span(&self) -> Option<Span> {
        match self {
            Self::Lex { span, .. } | Self::Parse { span, .. } => Some(*span),
            Self::Schema(_) | Self::Type(_) => None,
        }
    }
}
