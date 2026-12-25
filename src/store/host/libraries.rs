//! Host library discovery and library-only host index.

use anyhow::Result;
use std::path::{Path, PathBuf};

use super::types::{HostIndex, HostPackage};
use crate::store::depends::VersionConstraint;

pub(crate) struct HostLibraryIndex;

/// Host libraries discovered through `ldconfig` and the common library
/// directories.
pub(crate) fn host_libraries() -> Result<Vec<PathBuf>> {
    let mut paths = std::collections::BTreeSet::new();
    for candidate_paths in crate::elf::ldconfig_library_candidates().into_values() {
        for path in candidate_paths {
            if let Some(path) = canonical_library_path(Path::new(&path)) {
                paths.insert(path);
            }
        }
    }
    for directory in ["/lib", "/usr/lib", "/lib64", "/usr/lib64", "/usr/local/lib"] {
        let Ok(entries) = std::fs::read_dir(directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !entry.file_name().to_string_lossy().contains(".so") {
                continue;
            }
            if let Some(path) = canonical_library_path(&path) {
                paths.insert(path);
            }
        }
    }
    Ok(paths.into_iter().collect())
}

/// Resolves a symlinked directory such as `/lib -> /usr/lib` without
/// resolving the library symlink itself.
fn canonical_library_path(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?;
    let parent = path.parent()?.canonicalize().ok()?;
    let path = parent.join(name);
    if path.is_file() || std::fs::symlink_metadata(&path).is_ok() {
        Some(path)
    } else {
        None
    }
}

impl HostIndex for HostLibraryIndex {
    fn package(
        &self,
        _name: &str,
        _constraint: Option<&VersionConstraint>,
    ) -> Result<Option<HostPackage>> {
        Ok(None)
    }

    fn uses_packages(&self) -> bool {
        false
    }

    fn libraries(&self) -> Result<Vec<PathBuf>> {
        host_libraries()
    }
}
