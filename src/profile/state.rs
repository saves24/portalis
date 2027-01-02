//! Shared sidecar state files for profiles: trusted reads and atomic 0644 writes.

use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::de::DeserializeOwned;

use crate::util;

/// Sidecar must be a regular file owned by euid, not group/other writable.
pub fn check_trusted_meta(path: &Path, meta: &fs::Metadata) -> Result<()> {
    if !meta.is_file() {
        bail!(
            "{}: not a regular file ({:?})",
            path.display(),
            meta.file_type()
        );
    }
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        bail!(
            "{}: untrusted owner (uid {}, expected euid {})",
            path.display(),
            meta.uid(),
            euid
        );
    }
    if meta.mode() & 0o022 != 0 {
        bail!(
            "{}: group/other writable (mode {:o})",
            path.display(),
            meta.mode() & 0o7777
        );
    }
    Ok(())
}

/// Reads a trusted sidecar JSON file; None when it does not exist.
pub fn read_state_file<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("stat {}", path.display()));
        }
    };
    check_trusted_meta(path, &meta)?;
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let opened_meta = file
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?;
    check_trusted_meta(path, &opened_meta)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    let state: T =
        serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))?;
    Ok(Some(state))
}

/// Writes sidecar JSON atomically: temp create_new, write, sync, rename,
/// chmod 0644, then syncs the parent directory.
pub fn write_state_file(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = util::atomic_temp_path(path, "state");
    util::write_atomic(path, &tmp, data, 0o644, "state file")
}

/// Removes a sidecar file and syncs the parent directory.
pub fn remove_state_file(path: &Path) -> Result<()> {
    util::remove_file_synced(path)
}
