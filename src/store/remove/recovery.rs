//! Removal recovery and stale temporary cleanup.

use anyhow::{Context, Result};
use std::fs;
use std::path::Path;

use super::model::*;
use super::transaction::*;
use crate::paths::Paths;
use crate::store::layout;

/// Restores or finishes any transaction interrupted by a process or system failure.
pub(crate) fn recover_pending(paths: &Paths) -> Result<()> {
    crate::install::operations::recover_store_operations(paths)?;
    let directory = layout::stores(paths);
    let mut transactions = Vec::new();
    let mut staging = Vec::new();
    let mut stores = Vec::new();
    match fs::read_dir(&directory) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                if name.starts_with(TRANSACTION_PREFIX) {
                    transactions.push(entry.path());
                } else if name.starts_with(STAGING_PREFIX) || name.starts_with(".tmp") {
                    staging.push(entry.path());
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
    transactions.sort();
    for transaction in transactions {
        recover_transaction(paths, &transaction)?;
    }
    crate::store::install::recover_publish(paths)?;
    staging.sort();
    for staging in staging {
        remove_stale_staging(&staging)?;
    }
    stores.sort();
    for store in stores {
        cleanup_store_temporaries(&store)?;
    }
    crate::store::cas::cleanup_temporaries(&layout::cas(paths))?;
    crate::util::cleanup_private_dirs();
    Ok(())
}

pub(super) fn remove_stale_staging(path: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("inspecting {}", path.display())),
    };
    if !metadata.file_type().is_dir() {
        return Ok(());
    }
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
    }
}

pub(super) fn cleanup_store_temporaries(group: &Path) -> Result<()> {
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

pub(super) fn cleanup_manifest_temporaries(directory: &Path) -> Result<()> {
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
