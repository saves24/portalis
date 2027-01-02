//! Tree-wide capability checks for package payloads and store roots.

use super::{ensure_absent, inspect_regular_path, FileCapabilityState, FILE_CAPABILITY_XATTR};
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn walk_regular_files(root: &Path, mut visit: impl FnMut(&Path) -> Result<()>) -> Result<()> {
    let metadata =
        fs::symlink_metadata(root).with_context(|| format!("inspecting {}", root.display()))?;
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        bail!(
            "refusing symbolic-link root {}: file capability state is unknown",
            root.display()
        );
    }
    if file_type.is_file() {
        return visit(root);
    }
    if !file_type.is_dir() {
        bail!(
            "root {} is not a directory; file capability state is unknown",
            root.display()
        );
    }
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let entries = fs::read_dir(&directory)
            .with_context(|| format!("cannot inspect directory {}", directory.display()))?;
        for entry in entries {
            let entry = entry
                .with_context(|| format!("cannot inspect an entry in {}", directory.display()))?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)
                .with_context(|| format!("cannot inspect {}", path.display()))?;
            let file_type = metadata.file_type();
            if file_type.is_dir() {
                pending.push(path);
            } else if file_type.is_file() {
                visit(&path)?;
            }
        }
    }
    Ok(())
}

/// Rejects any regular file under `root` whose capability state is not absent.
pub(crate) fn ensure_tree_absent(root: &Path, context: &str) -> Result<()> {
    walk_regular_files(root, |path| ensure_absent(path, context))
}

/// Verifies that `root` carries exactly the declared capability values.
pub(crate) fn ensure_tree_capabilities(
    root: &Path,
    expected: &BTreeMap<PathBuf, Vec<u8>>,
    context: &str,
) -> Result<()> {
    let mut remaining = expected.clone();
    for (path, state) in scan_tree(root)? {
        let relative = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
        let Some(raw) = remaining.remove(&relative) else {
            bail!(
                "{context}: {}: undeclared {}",
                path.display(),
                state.description()
            );
        };
        match &state {
            FileCapabilityState::Present { raw: actual } if actual.as_slice() == raw.as_slice() => {
            }
            other => bail!(
                "{context}: {}: expected a {FILE_CAPABILITY_XATTR} of {} bytes, found {}",
                path.display(),
                raw.len(),
                other.description()
            ),
        }
    }
    if let Some((relative, raw)) = remaining.into_iter().next() {
        bail!(
            "{context}: {}: expected a {FILE_CAPABILITY_XATTR} of {} bytes, found {}",
            root.join(relative).display(),
            raw.len(),
            FileCapabilityState::Absent.description()
        );
    }
    Ok(())
}

/// Reports regular files under `root` whose capability state is not absent.
pub(crate) fn scan_tree(root: &Path) -> Result<Vec<(PathBuf, FileCapabilityState)>> {
    let mut findings = Vec::new();
    walk_regular_files(root, |path| {
        let state = inspect_regular_path(path);
        if !state.is_absent() {
            findings.push((path.to_path_buf(), state));
        }
        Ok(())
    })?;
    Ok(findings)
}
