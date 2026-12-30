//! Atomic, symlink-safe filesystem write helper (sibling temp file + `O_CREAT|O_EXCL` + `fsync` + `rename`).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Refuses to operate on `path` if it is an existing symbolic link (prevents symlink
/// overwrite attacks when writing into shared or service-owned directories).
pub fn refuse_symlink(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to follow symlink at {}", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Creates a unique sibling temp file using `O_CREAT | O_EXCL` (`create_new(true)`) with
/// restrictive POSIX `mode` applied atomically at open time (zero umask race window).
pub fn create_unique_temp(dir: &Path, prefix: &str, mode: u32) -> io::Result<(File, PathBuf)> {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    for attempt in 0..32u32 {
        let candidate = dir.join(format!("{prefix}{pid}-{nanos}-{attempt}"));
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        opts.mode(mode);
        match opts.open(&candidate) {
            Ok(file) => {
                #[cfg(unix)]
                fs::set_permissions(&candidate, fs::Permissions::from_mode(mode))?;
                #[cfg(not(unix))]
                let _ = mode;
                return Ok((file, candidate));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("exhausted temp file attempts in {}", dir.display()),
    ))
}

/// Atomically writes `content` to `dest` with POSIX permissions `mode` (e.g. `0o640`).
///
/// Refuses to overwrite a symlink at `dest`, writes to a unique sibling hidden temp file
/// (`O_CREAT | O_EXCL`), calls `sync_all()`, applies `mode`, and atomically replaces `dest`
/// via `rename()`. Removes the temp file on any write/sync/rename failure.
pub fn atomic_write_file(dest: &Path, content: &[u8], mode: u32) -> io::Result<()> {
    refuse_symlink(dest)?;
    let parent = dest.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("destination path has no parent: {}", dest.display()),
        )
    })?;
    fs::create_dir_all(parent)?;
    let fname = dest.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let (mut file, tmp_path) = create_unique_temp(parent, &format!(".{fname}.tmp."), mode)?;

    let res = (|| -> io::Result<()> {
        file.write_all(content)?;
        file.sync_all()?;
        drop(file);
        #[cfg(unix)]
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode))?;
        refuse_symlink(dest)?;
        fs::rename(&tmp_path, dest)?;
        Ok(())
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_creates_and_replaces_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("config.toml");
        atomic_write_file(&target, b"v1=true\n", 0o640).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"v1=true\n");

        atomic_write_file(&target, b"v2=true\n", 0o600).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"v2=true\n");

        #[cfg(unix)]
        {
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_refuses_symlink_destination() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("protected.txt");
        fs::write(&victim, b"untouched").unwrap();
        let planted = dir.path().join("target.list");
        std::os::unix::fs::symlink(&victim, &planted).unwrap();

        let err = atomic_write_file(&planted, b"overwrite", 0o640).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
    }
}
