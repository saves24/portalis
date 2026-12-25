//! Store directory discovery.

use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;

use super::types::*;
use super::{read_manifest_file, stores};
use crate::paths::Paths;

/// Reads every published store.
fn ensure_child_directory(base: &Path, parent: &Path, label: &str) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    if parent.parent() != Some(base) {
        bail!(
            "{label} {} is not a direct child of {}",
            parent.display(),
            base.display()
        );
    }
    let expected = unsafe { libc::geteuid() };
    let check_dir = |path: &Path| -> Result<()> {
        let metadata = std::fs::symlink_metadata(path)
            .with_context(|| format!("reading {label} {}", path.display()))?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("{label} is not a real directory: {}", path.display());
        }
        if metadata.uid() != expected {
            bail!(
                "{label} {} must be owned by uid {expected}, found {}",
                path.display(),
                metadata.uid()
            );
        }
        let mode = metadata.permissions().mode() & 0o7777;
        if mode & 0o022 != 0 {
            bail!(
                "{label} {} must not be group/other writable (mode {mode:o})",
                path.display()
            );
        }
        Ok(())
    };
    check_dir(base)?;
    match std::fs::symlink_metadata(parent) {
        Ok(_) => check_dir(parent),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o755);
            builder
                .create(parent)
                .with_context(|| format!("creating {label} {}", parent.display()))?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755))
                .with_context(|| format!("setting permissions on {}", parent.display()))?;
            check_dir(parent)
        }
        Err(error) => Err(error).with_context(|| format!("reading {}", parent.display())),
    }
}

pub(crate) fn ensure_store_parent(paths: &Paths, parent: &Path) -> Result<()> {
    ensure_child_directory(&stores(paths), parent, "store parent")
}

pub(crate) fn list_entries(paths: &Paths) -> Result<Vec<StoreEntry>> {
    let mut found = Vec::new();
    collect_entries(&stores(paths), &mut found)?;
    sort_entries(&mut found);
    Ok(found)
}

/// Reads active stores from the stores root.
pub(crate) fn list_active_entries(paths: &Paths) -> Result<Vec<StoreEntry>> {
    let mut found = Vec::new();
    collect_entries(&stores(paths), &mut found)?;
    sort_entries(&mut found);
    Ok(found)
}

pub(super) fn sort_entries(found: &mut [StoreEntry]) {
    found.sort_by(|left, right| {
        left.manifest
            .plan
            .metadata
            .name
            .cmp(&right.manifest.plan.metadata.name)
            .then_with(|| left.id.cmp(&right.id))
    });
}

fn collect_entries(root: &Path, found: &mut Vec<StoreEntry>) -> Result<()> {
    let groups = match fs::read_dir(root) {
        Ok(groups) => groups,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", root.display())),
    };
    for group in groups {
        let group = group?;
        let group_path = group.path();
        let Some(group_name) = group_path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if group_name.starts_with('.') || !group.file_type()?.is_dir() {
            continue;
        }
        let versions = match fs::read_dir(&group_path) {
            Ok(versions) => versions,
            Err(error) => {
                crate::util::warn(format_args!(
                    "store group {} could not be read ({error:#}); skipping it",
                    group_path.display()
                ));
                continue;
            }
        };
        for version in versions {
            let version = version?;
            let path = version.path();
            if !version.file_type()?.is_dir() {
                continue;
            }
            let Some(dir_name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if dir_name.starts_with('.') {
                continue;
            }
            let manifest_path = path.join("manifest.json");
            if !manifest_path.exists() {
                continue;
            }
            match read_manifest_file(&manifest_path) {
                Ok(manifest) => {
                    if manifest.plan.metadata.name != group_name {
                        crate::util::warn(format_args!(
                            "store {} is stored under {}, but its manifest names {}; skipping it",
                            manifest.id,
                            group_path.display(),
                            manifest.plan.metadata.name
                        ));
                        continue;
                    }
                    found.push(StoreEntry {
                        id: manifest.id.clone(),
                        manifest,
                        path,
                    });
                }
                Err(error) => {
                    crate::util::warn(format_args!(
                        "store {} could not be read ({error:#}); skipping it",
                        path.display()
                    ));
                }
            }
        }
    }
    Ok(())
}
