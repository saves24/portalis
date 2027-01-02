//! Process, owner, group and private-directory helpers.

use anyhow::{bail, Context, Result};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::Path;

use super::fs::normalize_relative;
use crate::paths::Paths;

fn running_as_root() -> bool {
    // Safety: getuid and geteuid read the process credentials.
    unsafe { libc::getuid() == 0 && libc::geteuid() == 0 }
}

/// True when the process has real and effective uid zero.
pub(crate) fn is_root() -> bool {
    running_as_root()
}

/// Root, or the invoking account when running unprivileged (user scope).
pub(crate) fn trusted_owner(uid: u32) -> bool {
    if uid == 0 {
        return true;
    }
    let euid = unsafe { libc::geteuid() };
    euid != 0 && uid == euid
}

/// Refuses to fork when other threads are running.
pub(crate) fn require_single_threaded() -> anyhow::Result<()> {

        {
        let count = std::fs::read_dir("/proc/self/task")
            .context("counting process threads in /proc/self/task")?
            .count();
        require_single_threaded_with_count(count)
    }
}

pub(crate) fn require_single_threaded_with_count(count: usize) -> anyhow::Result<()> {
    if count > 1 {
        anyhow::bail!("refusing to fork with {count} threads running");
    }
    Ok(())
}

pub(crate) fn private_dir() -> Result<std::path::PathBuf> {
    let base = std::env::temp_dir();
    for attempt in 0..64u32 {
        let path = base.join(format!("portalis-{}-{attempt}", std::process::id()));
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("creating {}", path.display()));
            }
        }
    }
    bail!("no free temporary directory name under {}", base.display())
}

/// Removes `portalis-<pid>-<attempt>` directories left by dead processes.
pub(crate) fn cleanup_private_dirs() {
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    let current = std::process::id();
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Some((pid, _)) = private_dir_name(&name) else {
            continue;
        };
        if pid == current || process_is_alive(pid) {
            continue;
        }
        let path = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !metadata.file_type().is_dir() {
            continue;
        }
        if metadata.uid() != unsafe { libc::geteuid() } {
            continue;
        }
        let _ = std::fs::remove_dir_all(&path);
    }
}

pub(crate) fn private_dir_name(name: &str) -> Option<(u32, u32)> {
    let rest = name.strip_prefix("portalis-")?;
    let (pid, attempt) = rest.split_once('-')?;
    if attempt.is_empty() || attempt.contains('-') {
        return None;
    }
    Some((pid.parse().ok()?, attempt.parse().ok()?))
}

fn process_is_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    if unsafe { libc::kill(pid as i32, 0) } == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

pub(crate) fn chown_tree(path: &Path, uid: u32, gid: u32) -> Result<()> {
    if std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
    {
        bail!("refusing to chown symlink {}", path.display());
    }
    if let Err(error) = std::os::unix::fs::lchown(path, Some(uid), Some(gid)) {
        if error.kind() != std::io::ErrorKind::NotFound {
            return Err(error).with_context(|| format!("chown {}", path.display()));
        }
    }
    for entry in walkdir::WalkDir::new(path)
        .follow_links(false)
        .follow_root_links(false)
    {
        let entry = entry?;
        let metadata = entry.path().symlink_metadata()?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.uid() != uid || metadata.gid() != gid {
            if let Err(error) = std::os::unix::fs::lchown(entry.path(), Some(uid), Some(gid)) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    return Err(error).with_context(|| format!("chown {}", entry.path().display()));
                }
            }
        }
        if entry.file_type().is_dir() {
            let mode = metadata.permissions().mode() | 0o700;
            std::fs::set_permissions(entry.path(), std::fs::Permissions::from_mode(mode))
                .with_context(|| format!("setting the mode of {}", entry.path().display()))?;
        }
    }
    Ok(())
}

pub(crate) fn chown_dir(path: &Path, uid: u32, gid: u32) -> Result<()> {
    let metadata =
        std::fs::symlink_metadata(path).with_context(|| format!("reading {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("refusing to chown non-directory {}", path.display());
    }
    let name = CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("invalid path {}", path.display()))?;
    // Safety: the C string is valid for the duration of the call.
    if unsafe { libc::chown(name.as_ptr(), uid, gid) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("chown {}", path.display()));
    }
    Ok(())
}

pub(crate) fn declared_groups(
    paths: &Paths,
    allowed_setgid: &[String],
) -> Result<std::collections::HashMap<String, u32>> {
    let mut groups = std::collections::HashMap::new();
    for entry in allowed_setgid {
        let (path, group) = entry
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("install.setgid entry {entry} names no group"))?;
        let gid = if group.chars().all(|character| character.is_ascii_digit()) {
            group
                .parse::<u32>()
                .with_context(|| format!("install.setgid gid {group} does not fit in 32 bits"))?
        } else {
            resolve_group(paths, group)?
        };
        groups.insert(normalize_relative(path), gid);
    }
    Ok(groups)
}

pub(crate) fn check_setgid_groups(paths: &Paths, allowed_setgid: &[String]) -> Result<()> {
    declared_groups(paths, allowed_setgid)?;
    Ok(())
}

fn resolve_group(paths: &Paths, name: &str) -> Result<u32> {
    let file = paths.target_root().join("etc/group");
    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            bail!(
                "the system has no group named {name} ({} is missing)",
                file.display()
            )
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", file.display())),
    };
    for line in text.lines() {
        let mut fields = line.split(':');
        if fields.next() != Some(name) {
            continue;
        }
        let _password = fields.next();
        let gid = fields
            .next()
            .ok_or_else(|| anyhow::anyhow!("{} has a short line for {name}", file.display()))?;
        return gid
            .trim()
            .parse::<u32>()
            .with_context(|| format!("gid for {name} in {}", file.display()));
    }
    bail!("the system has no group named {name} in {}", file.display())
}
