use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;

use super::super::layout;
use super::super::plan::PlanEntryKind;

/// The package-default value of a path from the previous store's plan.
#[derive(Clone, Copy)]
enum DefaultValue<'a> {
    FileSha(&'a str),
    SymlinkTarget(&'a str),
}

pub(crate) fn preserve_store_state(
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
        let defaults: BTreeMap<String, DefaultValue<'_>> = previous
            .manifest
            .plan
            .entries
            .iter()
            .filter_map(|entry| {
                let default = match &entry.kind {
                    PlanEntryKind::File { sha256 } => DefaultValue::FileSha(sha256),
                    PlanEntryKind::Symlink { target } => DefaultValue::SymlinkTarget(target),
                    PlanEntryKind::Directory => return None,
                };
                Some((entry.target.clone(), default))
            })
            .collect();
        merge_tree(
            &etc,
            &next.join("etc"),
            Path::new("etc"),
            &defaults,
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
    fs::set_permissions(
        target,
        fs::Permissions::from_mode((meta.mode() & 0o1777) | 0o200),
    )?;
    crate::store::root::normalize_store_owner(target)?;
    if let Some(key) = key {
        hardlinks.insert(key, target.to_path_buf());
    }
    Ok(())
}

fn merge_tree(
    source: &Path,
    target: &Path,
    relative: &Path,
    defaults: &BTreeMap<String, DefaultValue<'_>>,
    warnings: &mut Vec<String>,
    hardlinks: &mut BTreeMap<(u64, u64), PathBuf>,
) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = fs::symlink_metadata(source)?;
    // The previous store's plan records package defaults by absolute target
    // path; relative store paths ("etc/...") map to "/etc/...".
    let default = {
        let text = relative.to_string_lossy();
        let key = if text.starts_with('/') {
            text.into_owned()
        } else {
            format!("/{text}")
        };
        defaults.get(&key).copied()
    };
    if meta.file_type().is_symlink() {
        let source_link = fs::read_link(source)?;
        let unchanged = matches!(default, Some(DefaultValue::SymlinkTarget(default)) if default == source_link.to_string_lossy().as_ref());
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
            fs::set_permissions(
                target,
                fs::Permissions::from_mode((meta.mode() & 0o1777) | 0o700),
            )?;
        }
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            merge_tree(
                &entry.path(),
                &target.join(entry.file_name()),
                &relative.join(entry.file_name()),
                defaults,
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
    let unchanged = match default {
        Some(DefaultValue::FileSha(expected)) => {
            crate::util::sha256_file(source).is_ok_and(|sha| sha == expected)
        }
        _ => false,
    };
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
        crate::store::root::normalize_store_owner(target)?;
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
        fs::set_permissions(
            target,
            fs::Permissions::from_mode((meta.mode() & 0o1777) | 0o700),
        )?;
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

