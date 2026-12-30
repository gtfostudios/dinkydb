//! Parser mode and defensive resource ceilings for `jarrah-json`.

/// Grammar profile for JSON parsing and validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseMode {
    /// Strict RFC 8259 JSON.
    Strict,
    /// JSON5 (comments, trailing commas, single-quoted strings, unquoted keys, hex/leading-dot numbers).
    Json5,
}

/// Resource and strictness limits protecting against deeply nested or oversized payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityLimits {
    pub max_bytes: usize,
    pub max_depth: usize,
    pub max_values: usize,
    pub max_keys_per_object: usize,
    pub reject_duplicate_keys: bool,
}

impl Default for SecurityLimits {
    fn default() -> Self {
        Self {
            max_bytes: 128 * 1024 * 1024,
            max_depth: 256,
            max_values: 4_000_000,
            max_keys_per_object: 100_000,
            reject_duplicate_keys: false,
        }
    }
}

/// Combined parser configuration shared by `validate`, `tape`, `ffi`, and CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseOptions {
    pub mode: ParseMode,
    pub limits: SecurityLimits,
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self::strict()
    }
}

impl ParseOptions {
    /// Strict RFC 8259 defaults.
    pub fn strict() -> Self {
        Self {
            mode: ParseMode::Strict,
            limits: SecurityLimits::default(),
        }
    }

    /// JSON5 / JSONC recovery defaults.
    pub fn json5() -> Self {
        Self {
            mode: ParseMode::Json5,
            limits: SecurityLimits::default(),
        }
    }

    /// Return true when operating in JSON5 mode.
    #[inline]
    pub fn is_json5(&self) -> bool {
        self.mode == ParseMode::Json5
    }
}
