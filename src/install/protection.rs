//! Checks that keep a user-edited systemd unit from being treated as pristine
//! package content during upgrade, rollback and removal.

use anyhow::Result;
use std::fs;
use std::path::Path;

use crate::links::live_path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnitState {
    Missing,
    Pristine,
    Modified,
    Unknown,
}

/// Compares a unit's live entry with the link and digest recorded when the
/// package wrote it. A regular file is not a pristine package link even when
/// its bytes happen to match.
pub(crate) fn unit_state(
    target_root: &Path,
    path: &str,
    recorded_sha: &str,
    recorded_link: &str,
) -> UnitState {
    let live = live_path(target_root, path);
    let meta = match fs::symlink_metadata(&live) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return UnitState::Missing,
        Err(_) => return UnitState::Unknown,
    };
    if !meta.file_type().is_symlink() {
        return UnitState::Modified;
    }
    let current = match fs::read_link(&live) {
        Ok(current) => current,
        Err(_) => return UnitState::Unknown,
    };
    if current.to_string_lossy() != recorded_link {
        return UnitState::Modified;
    }
    if recorded_sha.is_empty() {
        return UnitState::Unknown;
    }
    let target = if current.is_absolute() {
        current
    } else {
        live.parent().unwrap_or(Path::new("/")).join(current)
    };
    match fs::metadata(&target) {
        Ok(meta) if meta.is_file() => {}
        _ => return UnitState::Unknown,
    }
    match crate::util::sha256_file(&target) {
        Ok(hash) if hash == recorded_sha => UnitState::Pristine,
        Ok(_) => UnitState::Modified,
        Err(_) => UnitState::Unknown,
    }
}

/// Replaces a preserved unit link with the bytes it currently resolves to.
/// The content is retained as a regular live file; the package no longer owns
/// the path. A link that no longer names the recorded target is left alone.
pub(crate) fn detach_unit_link(
    target_root: &Path,
    path: &str,
    recorded_link: &str,
) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let live = live_path(target_root, path);
    let Ok(meta) = fs::symlink_metadata(&live) else {
        return Ok(());
    };
    if !meta.file_type().is_symlink() {
        return Ok(());
    }
    let current = fs::read_link(&live)?;
    if current.to_string_lossy() != recorded_link {
        return Ok(());
    }
    let target = if current.is_absolute() {
        current
    } else {
        live.parent().unwrap_or(Path::new("/")).join(current)
    };
    let Ok(meta) = fs::metadata(&target) else {
        return Ok(());
    };
    if !meta.is_file() {
        return Ok(());
    }
    let bytes = fs::read(&target)?;
    let Some(parent) = live.parent() else {
        return Ok(());
    };
    fs::create_dir_all(parent)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(&bytes)?;
    temporary.as_file().sync_all()?;
    fs::set_permissions(
        temporary.path(),
        fs::Permissions::from_mode(meta.permissions().mode()),
    )?;
    temporary.persist(&live)?;
    Ok(())
}
