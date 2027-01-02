//! Store tree inspection orchestration.

use anyhow::Result;

use crate::paths::Paths;
use crate::store::layout;

use super::entry::*;

pub(super) fn symlink_store_root_problems(paths: &Paths) -> Vec<String> {
    let mut problems = Vec::new();
    for base in [layout::stores(paths)] {
        let groups = match std::fs::read_dir(&base) {
            Ok(groups) => groups,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                problems.push(format!(
                    "store store-root scan could not read {}: {error}",
                    layout::printable(&base.display().to_string())
                ));
                continue;
            }
        };
        for group in groups.flatten() {
            let group_path = group.path();
            let Ok(metadata) = std::fs::symlink_metadata(&group_path) else {
                continue;
            };
            if metadata.file_type().is_symlink() {
                problems.push(format!(
                    "store store root {} is a symbolic link; refusing verification",
                    layout::printable(&group_path.display().to_string())
                ));
                continue;
            }
            if !metadata.is_dir() {
                continue;
            }
            let Ok(versions) = std::fs::read_dir(&group_path) else {
                continue;
            };
            for version in versions.flatten() {
                let version_path = version.path();
                let Ok(metadata) = std::fs::symlink_metadata(&version_path) else {
                    continue;
                };
                if metadata.file_type().is_symlink() {
                    let label = version
                        .file_name()
                        .into_string()
                        .unwrap_or_else(|_| "store".into());
                    problems.push(format!(
                        "STORE {} store root {} is a symbolic link; refusing verification",
                        label,
                        layout::printable(&version_path.display().to_string())
                    ));
                }
            }
        }
    }
    problems
}

/// Structured store integrity check. The returned messages use the same
/// `STORE ...` shape as the CLI verifier.
pub(crate) fn inspect(paths: &Paths) -> Result<Vec<String>> {
    inspect_inner(paths)
}

/// Returns the integrity problems for a single store entry: root symlink/dir
/// checks plus per-entry payload validation.
pub(crate) fn store_problems(store: &crate::store::layout::StoreEntry) -> Result<Vec<String>> {
    let mut problems = Vec::new();
    let root = store.path.as_path();
    match std::fs::symlink_metadata(root) {
        Ok(metadata) if metadata.file_type().is_dir() => {}
        Ok(metadata) if metadata.file_type().is_symlink() => {
            problems.push(format!(
                "STORE {} store root {} is a symbolic link; refusing verification",
                store.id,
                layout::printable(&root.display().to_string())
            ));
            return Ok(problems);
        }
        Ok(_) => {
            problems.push(format!(
                "STORE {} store root {} is not a directory; refusing verification",
                store.id,
                layout::printable(&root.display().to_string())
            ));
            return Ok(problems);
        }
        Err(error) => {
            problems.push(format!(
                "STORE {} store root {} could not be inspected: {error}",
                store.id,
                layout::printable(&root.display().to_string())
            ));
            return Ok(problems);
        }
    }
    let mut validated_parents = std::collections::BTreeMap::new();
    for entry in &store.manifest.plan.entries {
        if is_root_target(&entry.target) {
            continue;
        }
        let Some(path) = target_path(root, entry) else {
            problems.push(format!(
                "STORE {} has an invalid target {}",
                store.id,
                layout::printable(&entry.target)
            ));
            continue;
        };
        if let Some(problem) = check_entry(Some(root), &path, &mut validated_parents, entry)? {
            problems.push(format!(
                "STORE {}: {}",
                store.id,
                layout::printable(&problem)
            ));
        }
    }
    Ok(problems)
}

fn inspect_inner(paths: &Paths) -> Result<Vec<String>> {
    let stores = layout::list_entries(paths)?;
    let mut problems = symlink_store_root_problems(paths);
    problems.extend(layout::store_manifest_problems(paths));
    for store in &stores {
        problems.extend(store_problems(store)?);
    }
    Ok(problems)
}
