//! TOML v1.1 client configuration (`~/.config/dinky-client/dinky-client.toml`) with 4-tier
//! precedence (`CLI flags > DINKY_* env > TOML > defaults`), named connection profiles (`@name`),
//! secret file resolution, and fail-closed validation via `dinkydb-config`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use dinkydb_config::{
    discover_config_file, read_secret, ConfigSource, EnvOverrides, ValidationReport,
};
use dinkydb_server::DEFAULT_DINKY_RPC_PORT;
use serde::{Deserialize, Serialize};

use crate::format::OutputFormat;
use crate::ShellError;

/// Top-level `dinky-client` TOML v1.1 configuration (`<= 2` nesting levels, explicit units).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientConfig {
    pub host: String,
    pub port: u16,
    pub socket: Option<PathBuf>,
    pub database: Option<String>,
    pub password_file: Option<PathBuf>,
    pub format: String,
    pub color: bool,
    pub timing: bool,
    pub connect_timeout_ms: u64,
    pub io_timeout_ms: u64,
    pub history_max_entries: usize,
    pub profiles: BTreeMap<String, ProfileConfig>,
}

/// Named connection profile selectable via `@profile` on the CLI.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileConfig {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub socket: Option<PathBuf>,
    pub file: Option<PathBuf>,
    pub database: Option<String>,
    pub password_file: Option<PathBuf>,
    pub format: Option<String>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: DEFAULT_DINKY_RPC_PORT,
            socket: None,
            database: None,
            password_file: None,
            format: "box".to_string(),
            color: true,
            timing: true,
            connect_timeout_ms: 3_000,
            io_timeout_ms: 30_000,
            history_max_entries: 1_000,
            profiles: BTreeMap::new(),
        }
    }
}

impl ClientConfig {
    /// Loads configuration with 4-tier discovery + `DINKY_*` env overrides and validates invariants.
    pub fn load(explicit_path: Option<&Path>) -> Result<(Self, Option<ConfigSource>), ShellError> {
        let cwd = std::env::current_dir().ok();
        let source = discover_config_file("dinky-client", explicit_path, cwd.as_deref());
        let mut cfg = match &source {
            Some(src) => {
                let p = src.path();
                let raw = std::fs::read_to_string(p).map_err(|e| {
                    ShellError::Config(format!("failed to read {}: {e}", p.display()))
                })?;
                toml::from_str::<Self>(&raw).map_err(|e| {
                    ShellError::Config(format!("invalid TOML in {}: {e}", p.display()))
                })?
            }
            None => Self::default(),
        };

        // Apply environment overrides (`DINKY_HOST`, `DINKY_PORT`, `DINKY_DB`, `DINKY_SOCKET`, etc.).
        let mut env = EnvOverrides::from_env("DINKY");
        if let Some(h) = env.get_string("host") {
            cfg.host = h;
        }
        if let Some(p) = env
            .get_u16("port")
            .map_err(|e| ShellError::Config(e.to_string()))?
        {
            cfg.port = p;
        }
        if let Some(sock) = env.get_path("socket") {
            cfg.socket = Some(sock);
        }
        if let Some(db) = env.get_string("db").or_else(|| env.get_string("database")) {
            cfg.database = Some(db);
        }
        if let Some(pf) = env.get_path("password_file") {
            cfg.password_file = Some(pf);
        }
        if let Some(fmt) = env.get_string("format") {
            cfg.format = fmt;
        }
        if let Some(t) = env
            .get_u64("connect_timeout_ms")
            .map_err(|e| ShellError::Config(e.to_string()))?
        {
            cfg.connect_timeout_ms = t;
        }
        if let Some(t) = env
            .get_u64("io_timeout_ms")
            .map_err(|e| ShellError::Config(e.to_string()))?
        {
            cfg.io_timeout_ms = t;
        }
        // Note: `DINKY_PASSWORD` is read directly via `resolve_password` below; skip strict unknown
        // check here so shared `DINKY_*` server vars (e.g. `DINKY_NO_ARENA_TUNE`) don't break CLI.

        cfg.validate()?;
        Ok((cfg, source))
    }

    /// Validates all numeric bounds and format enums fail-closed.
    pub fn validate(&self) -> Result<(), ShellError> {
        let mut v = ValidationReport::new();
        v.require_range_u64("port", u64::from(self.port), 1, 65_535);
        v.require_range_u64("connect_timeout_ms", self.connect_timeout_ms, 100, 120_000);
        v.require_range_u64("io_timeout_ms", self.io_timeout_ms, 500, 3_600_000);
        v.require_range_u64(
            "history_max_entries",
            self.history_max_entries as u64,
            0,
            100_000,
        );
        if OutputFormat::parse(&self.format).is_none() {
            v.push(
                "format",
                format!(
                    "unknown output format '{}' (expected box|ascii|expanded|csv|tsv|json|ndjson|ai)",
                    self.format
                ),
            );
        }
        v.finish().map_err(|e| ShellError::Config(e.to_string()))
    }

    /// Resolves password from CLI flag, password file, systemd credential, or `DINKY_PASSWORD`.
    pub fn resolve_password(
        cli_password: Option<&str>,
        password_file: Option<&Path>,
    ) -> Result<Option<String>, ShellError> {
        if let Some(pw) = cli_password {
            return Ok(Some(pw.to_string()));
        }
        let secret = read_secret(
            Some("dinky_password"),
            password_file,
            Some("DINKY_PASSWORD"),
            None,
            true,
        )
        .map_err(|e| ShellError::Config(e.to_string()))?;
        Ok(secret.map(|s| s.value))
    }
}
