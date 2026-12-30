//! Collation registry supporting built-in `BINARY`, `NOCASE`, `RTRIM`, `UNICODE`,
//! caller-registered custom collations, and optional pure-Rust ICU4X locale collations
//! (`--features locale-icu`, e.g. `de-DE`, `sv-SE`, `tr-TR`).

use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, RwLock};

use crate::ExecError;

/// Thread-safe custom string comparator registered via [`crate::QueryEngine::register_collation`].
pub type CollationFn = Arc<dyn Fn(&str, &str) -> Ordering + Send + Sync>;

/// Maps common charset-prefixed collation names onto built-in collation semantics
/// so imported DDL preserves case-sensitivity/insensitivity cleanly.
pub(crate) fn canonical_collation_name(upper: &str) -> &str {
    const CHARSET_COLLATION_PREFIXES: &[&str] =
        &["UTF8MB4_", "UTF8MB3_", "UTF8_", "LATIN1_", "ASCII_"];
    if CHARSET_COLLATION_PREFIXES
        .iter()
        .any(|p| upper.starts_with(p))
    {
        if upper.ends_with("_BIN") || upper.ends_with("_CS") {
            return "BINARY";
        }
        if upper.ends_with("_CI") {
            return "NOCASE";
        }
    }
    upper
}

/// Compares two strings using built-in zero-dependency collations.
pub fn compare_builtin_collation(name_upper: &str, a: &str, b: &str) -> Option<Ordering> {
    match canonical_collation_name(name_upper) {
        "BINARY" => Some(a.cmp(b)),
        "NOCASE" => {
            if a.is_ascii() && b.is_ascii() {
                Some(cmp_ascii_ci(a.as_bytes(), b.as_bytes()))
            } else {
                Some(a.to_lowercase().cmp(&b.to_lowercase()))
            }
        }
        "RTRIM" => Some(a.trim_end_matches(' ').cmp(b.trim_end_matches(' '))),
        "UNICODE" => Some(a.to_lowercase().cmp(&b.to_lowercase())),
        _ => None,
    }
}

/// Returns `true` when `collation` supports prefix-order-preserving text normalization
/// in secondary B+Tree index keys.
///
/// Under `locale-icu`, `UNICODE` uses full ICU4X UCA ordering rather than simple lowercase
/// folding, so index pushdown is skipped to preserve exact collation semantics.
pub fn supports_index_normalization(collation: Option<&str>) -> bool {
    let upper = collation.map(|c| c.to_ascii_uppercase());
    let canonical = upper.as_deref().map(canonical_collation_name);
    #[cfg(not(feature = "locale-icu"))]
    {
        matches!(
            canonical,
            None | Some("BINARY" | "NOCASE" | "RTRIM" | "UNICODE")
        )
    }
    #[cfg(feature = "locale-icu")]
    {
        matches!(canonical, None | Some("BINARY" | "NOCASE" | "RTRIM"))
    }
}

/// Normalizes text for B+Tree secondary index keys when a collation supports prefix-order mapping.
pub fn normalize_index_text(collation: Option<&str>, text: &str) -> String {
    if !supports_index_normalization(collation) {
        return text.to_string();
    }
    let upper = collation.map(|c| c.to_ascii_uppercase());
    match upper.as_deref().map(canonical_collation_name) {
        Some("NOCASE") | Some("UNICODE") => {
            if text.is_ascii() {
                text.to_ascii_lowercase()
            } else {
                text.to_lowercase()
            }
        }
        Some("RTRIM") => text.trim_end_matches(' ').to_string(),
        _ => text.to_string(),
    }
}

#[inline]
fn cmp_ascii_ci(a: &[u8], b: &[u8]) -> Ordering {
    for (&x, &y) in a.iter().zip(b.iter()) {
        let ord = x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase());
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

/// Registry holding custom collators and (when `locale-icu` is enabled) cached ICU4X collators.
#[derive(Default)]
pub struct CollationRegistry {
    has_custom: AtomicBool,
    custom: RwLock<HashMap<String, CollationFn>>,
    #[cfg(feature = "locale-icu")]
    icu_cache: RwLock<HashMap<String, Arc<icu_collator::CollatorBorrowed<'static>>>>,
}

impl CollationRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or replaces a custom collation (matched case-insensitively).
    pub fn register(&self, name: &str, cmp: CollationFn) {
        self.custom
            .write()
            .unwrap()
            .insert(name.trim().to_ascii_uppercase(), cmp);
        self.has_custom.store(true, AtomicOrdering::Release);
    }

    /// Validates that `collation_name` is registered, built-in, or (with `locale-icu`) a valid
    /// BCP-47 ICU4X locale without performing string comparison.
    pub fn validate(&self, collation_name: &str) -> Result<(), ExecError> {
        let upper = collation_name.trim().to_ascii_uppercase();
        let canonical = canonical_collation_name(&upper);
        if self.custom.read().unwrap().contains_key(&upper) {
            return Ok(());
        }
        if matches!(canonical, "BINARY" | "NOCASE" | "RTRIM" | "UNICODE") {
            return Ok(());
        }
        #[cfg(feature = "locale-icu")]
        {
            let _ = self.get_or_build_icu(collation_name.trim())?;
            Ok(())
        }
        #[cfg(not(feature = "locale-icu"))]
        {
            Err(ExecError::Unsupported(format!(
                "collation '{collation_name}' requires --features locale-icu or register_collation()"
            )))
        }
    }

    /// Compares `a` and `b` using `collation_name`, checking custom registrations, built-ins,
    /// and (when compiled with `locale-icu`) BCP-47 ICU4X locales.
    ///
    /// Zero-allocation, lock-free fast path for built-in collations when no custom collator is registered.
    #[inline]
    pub fn compare(&self, collation_name: &str, a: &str, b: &str) -> Result<Ordering, ExecError> {
        let trimmed = collation_name.trim();
        if !self.has_custom.load(AtomicOrdering::Acquire) {
            if trimmed.eq_ignore_ascii_case("BINARY") {
                return Ok(a.cmp(b));
            }
            if trimmed.eq_ignore_ascii_case("NOCASE") {
                return Ok(if a.is_ascii() && b.is_ascii() {
                    cmp_ascii_ci(a.as_bytes(), b.as_bytes())
                } else {
                    a.to_lowercase().cmp(&b.to_lowercase())
                });
            }
            if trimmed.eq_ignore_ascii_case("RTRIM") {
                return Ok(a.trim_end_matches(' ').cmp(b.trim_end_matches(' ')));
            }
            #[cfg(not(feature = "locale-icu"))]
            if trimmed.eq_ignore_ascii_case("UNICODE") {
                return Ok(a.to_lowercase().cmp(&b.to_lowercase()));
            }
        }
        let upper = trimmed.to_ascii_uppercase();
        if self.has_custom.load(AtomicOrdering::Acquire) {
            if let Some(func) = self.custom.read().unwrap().get(&upper).cloned() {
                return Ok(func(a, b));
            }
        }
        #[cfg(feature = "locale-icu")]
        if upper == "UNICODE" {
            return self.compare_icu("und", a, b);
        }
        if let Some(ord) = compare_builtin_collation(&upper, a, b) {
            return Ok(ord);
        }
        #[cfg(feature = "locale-icu")]
        {
            self.compare_icu(trimmed, a, b)
        }
        #[cfg(not(feature = "locale-icu"))]
        {
            Err(ExecError::Unsupported(format!(
                "collation '{collation_name}' requires --features locale-icu or register_collation()"
            )))
        }
    }

    #[cfg(feature = "locale-icu")]
    fn get_or_build_icu(
        &self,
        tag: &str,
    ) -> Result<Arc<icu_collator::CollatorBorrowed<'static>>, ExecError> {
        let key = tag.to_ascii_lowercase();
        if let Some(c) = self.icu_cache.read().unwrap().get(&key).cloned() {
            return Ok(c);
        }
        let locale: icu_locale_core::Locale = tag.parse().map_err(|_| {
            ExecError::Unsupported(format!("invalid BCP-47 locale collation '{tag}'"))
        })?;
        let prefs = icu_collator::CollatorPreferences::from(&locale);
        let built = icu_collator::Collator::try_new(
            prefs,
            icu_collator::options::CollatorOptions::default(),
        )
        .map_err(|e| {
            ExecError::Runtime(format!("failed initializing ICU collator '{tag}': {e}"))
        })?;
        let arc = Arc::new(built);
        self.icu_cache.write().unwrap().insert(key, arc.clone());
        Ok(arc)
    }

    #[cfg(feature = "locale-icu")]
    fn compare_icu(&self, tag: &str, a: &str, b: &str) -> Result<Ordering, ExecError> {
        let collator = self.get_or_build_icu(tag)?;
        Ok(collator.compare(a, b))
    }
}

impl std::fmt::Debug for CollationRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CollationRegistry").finish()
    }
}
