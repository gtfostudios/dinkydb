//! Typed `<APP>_*` environment overrides with strict unknown-key detection.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;

/// Error returned while parsing or checking `<APP>_*` environment overrides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvError {
    InvalidValue {
        key: String,
        value: String,
        expected: &'static str,
    },
    UnknownKeys {
        prefix: String,
        keys: Vec<String>,
    },
}

impl fmt::Display for EnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidValue {
                key,
                value,
                expected,
            } => write!(f, "invalid env var {key}={value:?}: expected {expected}"),
            Self::UnknownKeys { prefix, keys } => write!(
                f,
                "unrecognized {prefix}* environment variable(s): {}",
                keys.join(", ")
            ),
        }
    }
}

impl std::error::Error for EnvError {}

/// Snapshot of `<PREFIX>_*` environment variables that tracks every consumed key so callers
/// can reject mistyped overrides (e.g. `MYAPP_PORTT=8080`) with [`EnvOverrides::finish_strict`].
#[derive(Debug, Clone)]
pub struct EnvOverrides {
    prefix: String,
    vars: BTreeMap<String, String>,
    consumed: BTreeSet<String>,
}

impl EnvOverrides {
    /// Capture all current process environment variables starting with `<prefix>_`.
    pub fn from_env(prefix: &str) -> Self {
        Self::from_iter(prefix, std::env::vars())
    }

    /// Capture matching variables from an explicit iterator (ideal for deterministic tests).
    pub fn from_iter<I, K, V>(prefix: &str, iter: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let normalized = if prefix.ends_with('_') {
            prefix.to_ascii_uppercase()
        } else {
            format!("{}_", prefix.to_ascii_uppercase().replace('-', "_"))
        };
        let mut vars = BTreeMap::new();
        for (k, v) in iter {
            let key = k.into();
            if key.starts_with(&normalized) {
                vars.insert(key, v.into());
            }
        }
        Self {
            prefix: normalized,
            vars,
            consumed: BTreeSet::new(),
        }
    }

    fn full_key(&self, suffix: &str) -> String {
        format!(
            "{}{}",
            self.prefix,
            suffix.to_ascii_uppercase().replace('-', "_")
        )
    }

    /// Mark an auxiliary env var suffix (such as `CONFIG_DIR` or `LOG_LEVEL`) as recognized
    /// without parsing it here.
    pub fn allow(&mut self, suffix: &str) {
        let key = self.full_key(suffix);
        self.consumed.insert(key);
    }

    /// Read a non-empty trimmed string override.
    pub fn get_string(&mut self, suffix: &str) -> Option<String> {
        let key = self.full_key(suffix);
        self.consumed.insert(key.clone());
        self.vars
            .get(&key)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    }

    /// Read a filesystem path override.
    pub fn get_path(&mut self, suffix: &str) -> Option<PathBuf> {
        self.get_string(suffix).map(PathBuf::from)
    }

    /// Read a strict boolean override (`1`/`true`/`yes`/`on` or `0`/`false`/`no`/`off`).
    pub fn get_bool(&mut self, suffix: &str) -> Result<Option<bool>, EnvError> {
        let key = self.full_key(suffix);
        self.consumed.insert(key.clone());
        let Some(raw) = self.vars.get(&key) else {
            return Ok(None);
        };
        let val = raw.trim();
        if val.is_empty() {
            return Ok(None);
        }
        match val.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(Some(true)),
            "0" | "false" | "no" | "off" => Ok(Some(false)),
            _ => Err(EnvError::InvalidValue {
                key,
                value: val.to_string(),
                expected: "boolean (true/false/1/0/yes/no/on/off)",
            }),
        }
    }

    /// Read a `u16` override (e.g. ports).
    pub fn get_u16(&mut self, suffix: &str) -> Result<Option<u16>, EnvError> {
        self.parse_num(suffix, "u16")
    }

    /// Read a `u32` override.
    pub fn get_u32(&mut self, suffix: &str) -> Result<Option<u32>, EnvError> {
        self.parse_num(suffix, "u32")
    }

    /// Read a `u64` override (e.g. `*_ms`, `*_secs`, `*_bytes`).
    pub fn get_u64(&mut self, suffix: &str) -> Result<Option<u64>, EnvError> {
        self.parse_num(suffix, "u64")
    }

    /// Read a `usize` override.
    pub fn get_usize(&mut self, suffix: &str) -> Result<Option<usize>, EnvError> {
        self.parse_num(suffix, "usize")
    }

    /// Read a finite `f64` override.
    pub fn get_f64(&mut self, suffix: &str) -> Result<Option<f64>, EnvError> {
        let key = self.full_key(suffix);
        self.consumed.insert(key.clone());
        let Some(raw) = self.vars.get(&key) else {
            return Ok(None);
        };
        let val = raw.trim();
        if val.is_empty() {
            return Ok(None);
        }
        match val.parse::<f64>() {
            Ok(n) if n.is_finite() => Ok(Some(n)),
            _ => Err(EnvError::InvalidValue {
                key,
                value: val.to_string(),
                expected: "finite f64",
            }),
        }
    }

    /// Read a comma-separated list override, trimming whitespace and dropping empty items.
    pub fn get_csv(&mut self, suffix: &str) -> Option<Vec<String>> {
        self.get_string(suffix).map(|s| {
            s.split(',')
                .map(|part| part.trim().to_string())
                .filter(|part| !part.is_empty())
                .collect()
        })
    }

    fn parse_num<T: std::str::FromStr>(
        &mut self,
        suffix: &str,
        expected: &'static str,
    ) -> Result<Option<T>, EnvError> {
        let key = self.full_key(suffix);
        self.consumed.insert(key.clone());
        let Some(raw) = self.vars.get(&key) else {
            return Ok(None);
        };
        let val = raw.trim();
        if val.is_empty() {
            return Ok(None);
        }
        // Allow TOML-style underscore separators in numeric env vars (e.g. 16_777_216).
        let cleaned = val.replace('_', "");
        cleaned
            .parse::<T>()
            .map(Some)
            .map_err(|_| EnvError::InvalidValue {
                key,
                value: val.to_string(),
                expected,
            })
    }

    /// Return any `<PREFIX>_*` variables that were set in the environment but never read.
    pub fn unknown_keys(&self) -> Vec<String> {
        self.vars
            .keys()
            .filter(|k| !self.consumed.contains(*k))
            .cloned()
            .collect()
    }

    /// Fail if any `<PREFIX>_*` variables were present but not consumed by the config loader.
    pub fn finish_strict(&self) -> Result<(), EnvError> {
        let unknown = self.unknown_keys();
        if unknown.is_empty() {
            Ok(())
        } else {
            Err(EnvError::UnknownKeys {
                prefix: self.prefix.clone(),
                keys: unknown,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_typed_values_and_catches_typos() {
        let mut env = EnvOverrides::from_iter(
            "demo",
            [
                ("DEMO_PORT", "8443"),
                ("DEMO_MAX_BYTES", "16_777_216"),
                ("DEMO_DEBUG", "true"),
                ("DEMO_HOSTS", "127.0.0.1, ::1"),
                ("DEMO_PORTT", "9999"),
                ("UNRELATED_VAR", "ignored"),
            ],
        );

        assert_eq!(env.get_u16("port").unwrap(), Some(8443));
        assert_eq!(env.get_u64("max_bytes").unwrap(), Some(16_777_216));
        assert_eq!(env.get_bool("debug").unwrap(), Some(true));
        assert_eq!(
            env.get_csv("hosts").unwrap(),
            vec!["127.0.0.1".to_string(), "::1".to_string()]
        );

        let err = env.finish_strict().unwrap_err();
        assert_eq!(
            err,
            EnvError::UnknownKeys {
                prefix: "DEMO_".to_string(),
                keys: vec!["DEMO_PORTT".to_string()],
            }
        );
    }

    #[test]
    fn rejects_invalid_bool_and_non_finite_float() {
        let mut env = EnvOverrides::from_iter("app", [("APP_TLS", "maybe"), ("APP_RATIO", "NaN")]);
        assert!(matches!(
            env.get_bool("tls"),
            Err(EnvError::InvalidValue { .. })
        ));
        assert!(matches!(
            env.get_f64("ratio"),
            Err(EnvError::InvalidValue { .. })
        ));
    }
}
