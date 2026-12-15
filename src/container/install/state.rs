use std::fs;
use std::path::Path;

use anyhow::Result;

use super::super::layout;
use super::super::permission_data::PermissionSet;
use crate::paths::Paths;

pub(super) fn inherited_permissions(paths: &Paths, name: &str) -> PermissionSet {
    let Ok(Some(id)) = layout::active_id(paths, name) else {
        return PermissionSet::default();
    };
    layout::read_manifest(paths, &id)
        .map(|manifest| manifest.permissions)
        .unwrap_or_default()
}

pub(crate) fn preserve_container_state(
    paths: &Paths,
    previous: &layout::ContainerEntry,
    next: &Path,
) -> Result<Vec<String>> {
    let mut warnings = Vec::new();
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
        )?;
    }
    let var = previous.path.join("var");
    if var.is_dir() {
        copy_tree_over(&var, &next.join("var"))?;
    }
    Ok(warnings)
}

/// Saves the package-default configuration of a published container.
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
    copy_tree_over(&etc, &target)
}

fn merge_tree(
    source: &Path,
    target: &Path,
    relative: &Path,
    baseline: Option<&Path>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = fs::symlink_metadata(source)?;
    let baseline_path = baseline.map(|baseline| {
        baseline.join(relative.strip_prefix("etc").unwrap_or(relative))
    });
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
        if fs::symlink_metadata(target).is_ok() && !target.is_dir() {
            warnings.push(format!(
                "configuration {} is a directory in the old container but not the new one; kept the new default",
                relative.display()
            ));
            return Ok(());
        }
        fs::create_dir_all(target)?;
        if !target.exists() {
            fs::set_permissions(target, fs::Permissions::from_mode(meta.mode() & 0o7777))?;
        }
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            merge_tree(
                &entry.path(),
                &target.join(entry.file_name()),
                &relative.join(entry.file_name()),
                baseline,
                warnings,
            )?;
        }
        return Ok(());
    }
    if !meta.is_file() {
        return Ok(());
    }
    if !target.exists() {
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(source, target)?;
        fs::set_permissions(target, fs::Permissions::from_mode(meta.mode() & 0o7777))?;
        return Ok(());
    }
    let current = fs::read(source)?;
    let unchanged = baseline_path
        .as_deref()
        .and_then(|path| fs::read(path).ok())
        .is_some_and(|old| old == current);
    if unchanged {
        return Ok(());
    }
    warnings.push(format!(
        "configuration {} was kept from the old container over the new default",
        relative.display()
    ));
    fs::copy(source, target)?;
    fs::set_permissions(target, fs::Permissions::from_mode(meta.mode() & 0o7777))?;
    Ok(())
}

fn copy_tree_over(source: &Path, target: &Path) -> Result<()> {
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
        return Ok(());
    }
    if meta.is_dir() {
        fs::create_dir_all(target)?;
        fs::set_permissions(target, fs::Permissions::from_mode(meta.mode() & 0o7777))?;
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            copy_tree_over(&entry.path(), &target.join(entry.file_name()))?;
        }
        return Ok(());
    }
    if !meta.is_file() {
        return Ok(());
    }
    if fs::symlink_metadata(target).is_ok() {
        fs::remove_file(target)?;
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(source, target)?;
    fs::set_permissions(target, fs::Permissions::from_mode(meta.mode() & 0o7777))?;
    Ok(())
}
