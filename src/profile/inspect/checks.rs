//! Profile link health checks.

use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};

/// Returns true when `candidate` is inside (or equal to) `root`.
pub(super) fn is_within(candidate: &Path, root: &Path) -> bool {
    crate::util::path_is_within(candidate, root)
}

/// Walks `dir` and checks every symlink resolves inside the generation directory or a store root.
pub(super) fn check_sw_links(
    dir: &Path,
    generation_root: &Path,
    store_roots: &[PathBuf],
    problems: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let entries = match fs::read_dir(&current) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(err).with_context(|| format!("reading {}", current.display()));
            }
        };
        for entry in entries {
            let entry = entry.with_context(|| format!("reading entry in {}", current.display()))?;
            let path = entry.path();
            let file_type = entry
                .file_type()
                .with_context(|| format!("reading type of {}", path.display()))?;
            if file_type.is_symlink() {
                let target = fs::read_link(&path)
                    .with_context(|| format!("reading symlink {}", path.display()))?;
                // Resolve relative targets against the link's directory.
                let resolved = if target.is_absolute() {
                    target.clone()
                } else {
                    path.parent().unwrap_or(dir).join(&target)
                };
                // Reject `..` escapes beyond the generation directory.
                let mut normalized = PathBuf::new();
                for component in resolved.components() {
                    match component {
                        Component::ParentDir => {
                            if !normalized.pop() {
                                problems.push(format!(
                                    "sw symlink {} escapes via parent directory: {}",
                                    path.display(),
                                    target.display()
                                ));
                                continue;
                            }
                        }
                        component => normalized.push(component),
                    }
                }
                if !is_within(&normalized, generation_root)
                    && !store_roots
                        .iter()
                        .any(|root| root.exists() && is_within(&normalized, root))
                {
                    problems.push(format!(
                        "sw symlink {} points outside generation or store roots: {}",
                        path.display(),
                        target.display()
                    ));
                }
                for root in store_roots
                    .iter()
                    .filter(|root| root.exists() && is_within(&normalized, root))
                {
                    if let Err(error) =
                        crate::store::root::validate_store_path_parents(root, &normalized)
                    {
                        problems.push(format!(
                            "sw symlink {} resolves through an unsafe store path: {error:#}",
                            path.display()
                        ));
                    }
                }
                if fs::metadata(&normalized).is_err() {
                    warnings.push(format!(
                        "sw symlink {} has a missing target {} (the target may be missing from the package or its dependency files)",
                        path.display(),
                        target.display()
                    ));
                }
            } else if file_type.is_dir() {
                stack.push(path);
            }
        }
    }
    Ok(())
}
