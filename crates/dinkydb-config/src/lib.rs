#![forbid(unsafe_code)]
//! # `gtfo-config` — 4-Tier TOML Config Discovery, Strict Env Overrides & Secret Hygiene
//!
//! Zero-dependency, `#![forbid(unsafe_code)]` building blocks for daemon and CLI
//! configuration loading following the 4-tier precedence model:
//!
//! 1. **CLI flags** (caller-supplied explicit overrides)
//! 2. **Environment variables** (`<APP>_*` via [`EnvOverrides`], with strict unknown-key detection)
//! 3. **TOML file** (resolved via [`discover_config_file`]: explicit `--config` → `./<app>.toml` →
//!    user XDG/AppData config → `/etc/<app>/config.toml`)
//! 4. **Compiled-in `Default::default()`**
//!
//! ## Core Guarantees
//! - **Fail-closed validation**: accumulate all startup config errors in one pass with
//!   [`ValidationReport`] before binding sockets or spawning workers.
//! - **Secret hygiene**: [`read_secret`] resolves `systemd` `$CREDENTIALS_DIRECTORY/<name>`,
//!   explicit `*_file` paths (rejecting world-readable modes on Unix), and `<APP>_*` env vars;
//!   [`redact_toml_secrets`] masks sensitive values for safe `--dump-config` diagnostics.
//! - **Typo detection**: [`audit_toml_keys`] scans raw TOML text against an allowlist of known
//!   keys and suggests the closest match via Levenshtein distance.
//! - **Atomic write-back**: [`atomic_write_config`] writes to a unique sibling temp file,
//!   applies restrictive permissions, fsyncs, and renames atomically.

pub mod audit;
pub mod env;
pub mod paths;
pub mod redact;
pub mod secret;
pub mod validate;

pub use audit::{audit_toml_keys, UnknownKey};
pub use env::{EnvError, EnvOverrides};
pub use paths::{
    atomic_write_config, discover_config_file, user_cache_dir, user_config_dir, user_data_dir,
    user_home_dir, ConfigSource,
};
pub use redact::redact_toml_secrets;
pub use secret::{
    check_secret_file_mode, read_credential_file, read_secret, SecretError, SecretOrigin,
    SecretValue,
};
pub use validate::{ValidationError, ValidationReport};
