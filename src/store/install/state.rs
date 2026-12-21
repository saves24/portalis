use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;

use super::super::layout;
use crate::paths::Paths;

pub(crate) fn preserve_store_state(
    paths: &Paths,
    previous: &layout::StoreEntry,
    next: &Path,
) -> Result<Vec<String>> {
    let mut warnings = Vec::new();
    let mut hardlinks = BTreeMap::new();
    for dir in ["etc", "var"] {
        let target = next.join(dir);
        if let Ok(metadata) = fs::symlink_metadata(&target) {
            if metadata.file_type().is_symlink() {
                anyhow::bail!(
                    "refusing to preserve configuration through a symlinked store directory: {}",
                    target.display()
                );
            }
        }
    }
    let etc = previous.path.join("etc");
    if etc.is_dir() {
        let baseline = paths
            .archive_configs()
            .join(&previous.manifest.plan.metadata.name)
            .join(&previous.id)
            .join("etc");
        merge_tree(
            &etc,
            &next.join("etc"),
            Path::new("etc"),
            Some(&baseline),
            &mut warnings,
            &mut hardlinks,
        )?;
    }
    let var = previous.path.join("var");
    if var.is_dir() {
        copy_tree_over(&var, &next.join("var"), &mut hardlinks)?;
    }
    Ok(warnings)
}

/// Saves the package-default configuration of a published store.
pub(crate) fn write_config_baseline(
    paths: &Paths,
    name: &str,
    id: &str,
    root: &Path,
) -> Result<()> {
    let etc = root.join("etc");
    if !etc.is_dir() {
        return Ok(());
    }
    let target = paths.archive_configs().join(name).join(id).join("etc");
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    if target.exists() {
        fs::remove_dir_all(&target)?;
    }
    copy_tree_over(&etc, &target, &mut BTreeMap::new())
}

fn copy_regular_file(
    source: &Path,
    target: &Path,
    meta: &fs::Metadata,
    hardlinks: &mut BTreeMap<(u64, u64), PathBuf>,
) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let key = (meta.nlink() > 1).then(|| (meta.dev(), meta.ino()));
    if let Some(key) = key {
        if let Some(prior) = hardlinks.get(&key).cloned() {
            if fs::symlink_metadata(target).is_ok() {
                fs::remove_file(target)?;
            }
            fs::hard_link(&prior, target)?;
            return Ok(());
        }
    }
    if fs::symlink_metadata(target).is_ok() {
        fs::remove_file(target)?;
    }
    fs::copy(source, target)?;
    fs::set_permissions(target, fs::Permissions::from_mode(meta.mode() & 0o1777))?;
    crate::archive::apply_metadata(target, meta.uid(), meta.gid(), meta.mtime() as u32, false)?;
    if let Some(key) = key {
        hardlinks.insert(key, target.to_path_buf());
    }
    Ok(())
}

fn merge_tree(
    source: &Path,
    target: &Path,
    relative: &Path,
    baseline: Option<&Path>,
    warnings: &mut Vec<String>,
    hardlinks: &mut BTreeMap<(u64, u64), PathBuf>,
) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = fs::symlink_metadata(source)?;
    let baseline_path =
        baseline.map(|baseline| baseline.join(relative.strip_prefix("etc").unwrap_or(relative)));
    if meta.file_type().is_symlink() {
        let source_link = fs::read_link(source)?;
        let unchanged = baseline_path
            .as_deref()
            .and_then(|path| fs::read_link(path).ok())
            .is_some_and(|link| link == source_link);
        if fs::symlink_metadata(target).is_ok() {
            if unchanged {
                return Ok(());
            }
            warnings.push(format!(
                "configuration {} retains the old version over the new default",
                relative.display()
            ));
            fs::remove_file(target)?;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        std::os::unix::fs::symlink(source_link, target)?;
        return Ok(());
    }
    if meta.is_dir() {
        if let Ok(metadata) = fs::symlink_metadata(target) {
            if metadata.file_type().is_symlink() {
                anyhow::bail!(
                    "refusing to merge configuration through a symlinked path: {}",
                    target.display()
                );
            }
            if !metadata.is_dir() {
                warnings.push(format!(
                    "configuration {} is a directory in the old store but not the new one; kept the new default",
                    relative.display()
                ));
                return Ok(());
            }
        }
        fs::create_dir_all(target)?;
        if !target.exists() {
            fs::set_permissions(target, fs::Permissions::from_mode(meta.mode() & 0o1777))?;
        }
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            merge_tree(
                &entry.path(),
                &target.join(entry.file_name()),
                &relative.join(entry.file_name()),
                baseline,
                warnings,
                hardlinks,
            )?;
        }
        return Ok(());
    }
    if !meta.is_file() {
        return Ok(());
    }
    if !target.exists() {
        copy_regular_file(source, target, &meta, hardlinks)?;
        return Ok(());
    }
    let current = fs::read(source)?;
    let unchanged = baseline_path
        .as_deref()
        .and_then(|path| fs::read(path).ok())
        .is_some_and(|old| old == current);
    if unchanged {
        if meta.nlink() > 1 {
            let key = (meta.dev(), meta.ino());
            let target_is_file = fs::symlink_metadata(target)
                .map(|metadata| metadata.file_type().is_file())
                .unwrap_or(false);
            if let Some(prior) = hardlinks.get(&key).cloned() {
                if prior != target && target_is_file {
                    fs::remove_file(target)?;
                    fs::hard_link(&prior, target)?;
                }
            } else if target_is_file {
                hardlinks.insert(key, target.to_path_buf());
            }
        }
        return Ok(());
    }
    warnings.push(format!(
        "configuration {} was kept from the old store over the new default",
        relative.display()
    ));
    copy_regular_file(source, target, &meta, hardlinks)?;
    Ok(())
}

fn copy_tree_over(
    source: &Path,
    target: &Path,
    hardlinks: &mut BTreeMap<(u64, u64), PathBuf>,
) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = fs::symlink_metadata(source)?;
    if meta.file_type().is_symlink() {
        let link = fs::read_link(source)?;
        if fs::symlink_metadata(target).is_ok() {
            fs::remove_file(target)?;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        std::os::unix::fs::symlink(link, target)?;
        crate::archive::apply_metadata(target, meta.uid(), meta.gid(), meta.mtime() as u32, true)?;
        return Ok(());
    }
    if meta.is_dir() {
        if let Ok(metadata) = fs::symlink_metadata(target) {
            if metadata.file_type().is_symlink() {
                anyhow::bail!(
                    "refusing to copy state through a symlinked path: {}",
                    target.display()
                );
            }
            if !metadata.is_dir() {
                anyhow::bail!("state target is not a directory: {}", target.display());
            }
        }
        fs::create_dir_all(target)?;
        fs::set_permissions(target, fs::Permissions::from_mode(meta.mode() & 0o1777))?;
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            copy_tree_over(&entry.path(), &target.join(entry.file_name()), hardlinks)?;
        }
        return Ok(());
    }
    if !meta.is_file() {
        return Ok(());
    }
    copy_regular_file(source, target, &meta, hardlinks)
}

#[cfg(test)]
mod tests;
