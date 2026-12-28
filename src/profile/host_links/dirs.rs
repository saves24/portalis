use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::paths::Paths;

pub(super) fn create_host_dir_safe(paths: &Paths, host: &Path) -> Result<bool> {
    let rest = host.strip_prefix(&paths.root).unwrap_or(host);
    let mut current = paths.root.to_path_buf();
    for component in rest.components() {
        current = current.join(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                crate::util::warn(format_args!(
                    "not creating {}: ancestor {} is a symlink",
                    host.display(),
                    current.display()
                ));
                return Ok(false);
            }
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                crate::util::warn(format_args!(
                    "not creating {}: ancestor {} is not a directory",
                    host.display(),
                    current.display()
                ));
                return Ok(false);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if let Err(error) = fs::create_dir(&current) {
                    if fs::symlink_metadata(&current).is_ok_and(|meta| meta.is_dir()) {
                        continue;
                    }
                    crate::util::warn(format_args!(
                        "failed to create host directory {}: {}",
                        current.display(),
                        error
                    ));
                    return Ok(false);
                }
            }
            Err(error) => {
                crate::util::warn(format_args!(
                    "cannot inspect host directory {}: {}",
                    current.display(),
                    error
                ));
                return Ok(false);
            }
        }
    }
    Ok(true)
}

pub(crate) fn managed_dir_key(paths: &Paths, key: &str) -> String {
    let path = Path::new(key);
    if path.starts_with(&paths.root) {
        key.to_string()
    } else {
        paths.under_path(path).to_string_lossy().into_owned()
    }
}

pub(super) fn managed_dir_host_path(paths: &Paths, key: &str) -> PathBuf {
    let path = Path::new(key);
    if path.starts_with(&paths.root) {
        path.to_path_buf()
    } else {
        paths.under_path(path)
    }
}

pub(crate) fn sync_host_dirs(
    paths: &Paths,
    desired: &[PathBuf],
    previous: &BTreeSet<String>,
) -> Result<(bool, BTreeSet<String>)> {
    let mut dirs: Vec<PathBuf> = desired.to_vec();
    dirs.sort();
    dirs.dedup();
    dirs.sort_by_key(|path| path.components().count());
    let mut changed = false;
    let mut managed = BTreeSet::new();
    for dir in &dirs {
        let host = paths.under_path(dir);
        let key = host.to_string_lossy().into_owned();
        match fs::symlink_metadata(&host) {
            Ok(meta) if meta.is_dir() => {
                // Only keep tracking directories Portalis created before.
                if previous.contains(&key) {
                    managed.insert(key);
                }
            }
            Ok(_) => {
                crate::util::warn(format_args!(
                    "host directory path exists but is not a real directory; skipping: {}",
                    host.display()
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if create_host_dir_safe(paths, &host)? {
                    managed.insert(key);
                    changed = true;
                }
            }
            Err(error) => {
                crate::util::warn(format_args!(
                    "cannot inspect host directory {}: {}",
                    host.display(),
                    error
                ));
            }
        }
    }

    Ok((changed, managed))
}

/// Removes host directories Portalis used to manage that are no longer in
/// `desired`. Runs after link creation/removal so stale links inside old
/// directories are gone first. Non-recursive: directories that cannot be
/// removed (e.g. non-empty) simply lose tracking.
pub(crate) fn cleanup_stale_host_dirs(
    paths: &Paths,
    previous: &BTreeSet<String>,
    desired: &[PathBuf],
) -> Result<bool> {
    let desired_keys: BTreeSet<String> = desired
        .iter()
        .map(|path| paths.under_path(path).to_string_lossy().into_owned())
        .collect();

    let mut stale: Vec<String> = previous
        .iter()
        .filter(|key| !desired_keys.contains(*key))
        .cloned()
        .collect();
    stale.sort_by_key(|key| std::cmp::Reverse(Path::new(key).components().count()));

    let mut changed = false;
    for key in stale {
        let host = managed_dir_host_path(paths, &key);
        let meta = match fs::symlink_metadata(&host) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                changed = true;
                continue;
            }
            Err(error) => {
                crate::util::warn(format_args!(
                    "cannot inspect managed host directory {}: {}; dropping tracking",
                    host.display(),
                    error
                ));
                changed = true;
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            crate::util::warn(format_args!(
                "managed host directory {} is now a symlink; dropping tracking",
                host.display()
            ));
            changed = true;
            continue;
        }
        if !meta.is_dir() {
            crate::util::warn(format_args!(
                "managed host directory {} is now not a directory; dropping tracking",
                host.display()
            ));
            changed = true;
            continue;
        }
        match fs::remove_dir(&host) {
            Ok(()) => {
                changed = true;
            }
            Err(error) if error.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
                crate::util::warn(format_args!(
                    "managed host directory {} is not empty; keeping its contents and dropping tracking",
                    host.display()
                ));
                changed = true;
            }
            Err(error) => {
                crate::util::warn(format_args!(
                    "failed to remove managed host directory {}: {}; dropping tracking",
                    host.display(),
                    error
                ));
                changed = true;
            }
        }
    }

    Ok(changed)
}
