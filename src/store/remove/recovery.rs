//! Removal recovery and stale temporary cleanup.

use anyhow::{Context, Result};
use std::fs;
use std::path::Path;

use crate::paths::Paths;
use crate::store::layout;

const STAGING_PREFIX: &str = ".portalis-staging-";
const LEGACY_TRANSACTION_PREFIX: &str = ".remove-tx-";

/// Cleans stale staging, legacy removal leftovers and store temporaries.
pub(crate) fn recover_pending(paths: &Paths) -> Result<()> {
    let directory = layout::stores(paths);
    let mut stale = Vec::new();
    let mut stores = Vec::new();
    match fs::read_dir(&directory) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                if name.starts_with(STAGING_PREFIX)
                    || name.starts_with(".tmp")
                    || name.starts_with(LEGACY_TRANSACTION_PREFIX)
                {
                    stale.push(entry.path());
                } else if !name.starts_with('.') {
                    stores.push(entry.path());
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", directory.display()))
        }
    }
    crate::store::install::recover_publish(paths)?;
    stale.sort();
    for path in stale {
        remove_stale_staging(&path)?;
    }
    stores.sort();
    for store in stores {
        cleanup_store_temporaries(&store)?;
    }
    crate::util::cleanup_private_dirs();
    Ok(())
}

/// Removes a stale temporary directory (staging or publish transaction) if
/// present. Shared by removal recovery and publication rollback.
pub(crate) fn remove_stale_staging(path: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("inspecting {}", path.display())),
    };
    if !metadata.file_type().is_dir() {
        return Ok(());
    }
    let _ = crate::util::make_tree_writable(path);
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
    }
}

fn cleanup_store_temporaries(group: &Path) -> Result<()> {
    cleanup_manifest_temporaries(group)?;
    let entries = match fs::read_dir(group) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            crate::util::warn(format_args!(
                "store group {} could not be inspected ({error}); skipping temporary cleanup",
                group.display()
            ));
            return Ok(());
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", group.display())),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("inspecting {}", path.display()))
            }
        };
        if metadata.file_type().is_dir() {
            cleanup_manifest_temporaries(&path)?;
        }
    }
    Ok(())
}

fn cleanup_manifest_temporaries(directory: &Path) -> Result<()> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            crate::util::warn(format_args!(
                "store directory {} could not be inspected ({error}); skipping temporary cleanup",
                directory.display()
            ));
            return Ok(());
        }
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", directory.display()))
        }
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("inspecting {}", path.display()))
            }
        };
        if !metadata.file_type().is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Some(pid) = name
            .strip_prefix("manifest.json.")
            .or_else(|| name.strip_prefix(".manifest.json."))
            .and_then(|name| name.strip_suffix(".tmp"))
        else {
            continue;
        };
        let pid = pid.strip_prefix("bak.").unwrap_or(pid);
        if pid.is_empty() || !pid.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("removing {}", path.display()))
            }
        }
    }
    Ok(())
}
