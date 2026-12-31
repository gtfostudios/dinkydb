//! Hardened secret loading (`$CREDENTIALS_DIRECTORY` → `*_file` → env var → inline fallback).

use std::env;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

/// Hard cap on credential files (64 KiB) to prevent OOM if pointed at a huge file or FIFO.
const MAX_SECRET_BYTES: u64 = 64 * 1024;

/// Where a resolved secret came from (useful for startup logs without printing the secret).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretOrigin {
    SystemdCredential(PathBuf),
    SecretFile(PathBuf),
    EnvVar(String),
    InlineConfig,
}

/// Resolved secret value paired with its provenance.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue {
    pub value: String,
    pub origin: SecretOrigin,
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretValue")
            .field("value", &"[REDACTED]")
            .field("origin", &self.origin)
            .finish()
    }
}

/// Errors returned while reading or validating a secret file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretError {
    InvalidCredentialName(String),
    SymlinkRefused(PathBuf),
    InsecurePermissions { path: PathBuf, mode: u32 },
    TooLarge { path: PathBuf, len: u64, max: u64 },
    Io { path: PathBuf, message: String },
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCredentialName(name) => {
                write!(f, "invalid systemd credential name {name:?}")
            }
            Self::SymlinkRefused(p) => {
                write!(f, "refusing to read secret through symlink {}", p.display())
            }
            Self::InsecurePermissions { path, mode } => write!(
                f,
                "secret file {} has insecure mode {:04o} (must not be world-accessible)",
                path.display(),
                mode
            ),
            Self::TooLarge { path, len, max } => write!(
                f,
                "secret file {} is {len} bytes (exceeds {max}-byte cap)",
                path.display()
            ),
            Self::Io { path, message } => {
                write!(
                    f,
                    "failed reading secret file {}: {message}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for SecretError {}

/// Reject world-readable/writable/executable permission bits (`mode & 0o007 != 0`) on Unix.
pub fn check_secret_file_mode(path: &Path) -> Result<(), SecretError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::symlink_metadata(path).map_err(|e| SecretError::Io {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
        if meta.file_type().is_symlink() {
            return Err(SecretError::SymlinkRefused(path.to_path_buf()));
        }
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o007) != 0 {
            return Err(SecretError::InsecurePermissions {
                path: path.to_path_buf(),
                mode,
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Read a secret from a regular file, enforcing non-symlink, size cap, and optional Unix mode checks.
pub fn read_credential_file(path: &Path, enforce_mode: bool) -> Result<String, SecretError> {
    let meta = fs::symlink_metadata(path).map_err(|e| SecretError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    if meta.file_type().is_symlink() {
        return Err(SecretError::SymlinkRefused(path.to_path_buf()));
    }
    if enforce_mode {
        check_secret_file_mode(path)?;
    }
    if meta.len() > MAX_SECRET_BYTES {
        return Err(SecretError::TooLarge {
            path: path.to_path_buf(),
            len: meta.len(),
            max: MAX_SECRET_BYTES,
        });
    }
    let raw = fs::read_to_string(path).map_err(|e| SecretError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    Ok(raw.trim_end_matches(&['\r', '\n'][..]).to_string())
}

/// Resolve a secret following hardened precedence:
/// 1. `systemd` `$CREDENTIALS_DIRECTORY/<cred_name>` (if `cred_name` is `Some` and file exists)
/// 2. Explicit `*_file` path (`file_path`, enforcing `0640`/`0600` when `enforce_file_mode` is true)
/// 3. Environment variable `env_var`
/// 4. Inline config string fallback
pub fn read_secret(
    cred_name: Option<&str>,
    file_path: Option<&Path>,
    env_var: Option<&str>,
    inline_fallback: Option<&str>,
    enforce_file_mode: bool,
) -> Result<Option<SecretValue>, SecretError> {
    // 1. systemd LoadCredential / SetCredentialEncrypted
    if let Some(name) = cred_name {
        if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
            return Err(SecretError::InvalidCredentialName(name.to_string()));
        }
        if let Ok(dir) = env::var("CREDENTIALS_DIRECTORY") {
            if !dir.trim().is_empty() {
                let candidate = PathBuf::from(dir).join(name);
                if candidate.exists() {
                    let val = read_credential_file(&candidate, false)?;
                    if !val.is_empty() {
                        return Ok(Some(SecretValue {
                            value: val,
                            origin: SecretOrigin::SystemdCredential(candidate),
                        }));
                    }
                }
            }
        }
    }

    // 2. Explicit *_file reference in TOML config
    if let Some(path) = file_path {
        let val = read_credential_file(path, enforce_file_mode)?;
        if !val.is_empty() {
            return Ok(Some(SecretValue {
                value: val,
                origin: SecretOrigin::SecretFile(path.to_path_buf()),
            }));
        }
    }

    // 3. Environment variable
    if let Some(key) = env_var {
        if let Ok(raw) = env::var(key) {
            let trimmed = raw.trim().to_string();
            if !trimmed.is_empty() {
                return Ok(Some(SecretValue {
                    value: trimmed,
                    origin: SecretOrigin::EnvVar(key.to_string()),
                }));
            }
        }
    }

    // 4. Inline fallback
    if let Some(val) = inline_fallback {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Ok(Some(SecretValue {
                value: trimmed.to_string(),
                origin: SecretOrigin::InlineConfig,
            }));
        }
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_secret_file_and_enforces_mode_on_unix() {
        let tmp = env::temp_dir().join(format!("gtfo-cfg-sec-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let file = tmp.join("token.txt");
        fs::write(&file, "s3cr3t-value\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                read_secret(None, Some(&file), None, None, true),
                Err(SecretError::InsecurePermissions { .. })
            ));
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let resolved = read_secret(None, Some(&file), None, None, true)
            .unwrap()
            .unwrap();
        assert_eq!(resolved.value, "s3cr3t-value");
        assert!(format!("{resolved:?}").contains("[REDACTED]"));
        assert!(!format!("{resolved:?}").contains("s3cr3t-value"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rejects_path_traversal_in_credential_name() {
        assert!(matches!(
            read_secret(Some("../etc/passwd"), None, None, None, true),
            Err(SecretError::InvalidCredentialName(_))
        ));
    }
}
