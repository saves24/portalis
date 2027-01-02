//! Lifecycle stage ownership and host toolchain helpers.

mod account;
mod host;
pub(super) use account::*;
use anyhow::{Context, Result};
pub(super) use host::*;
use std::fs;
use std::path::Path;

pub(super) fn relax_stage_ownership(
    stage_root: &Path,
) -> Result<Vec<(std::path::PathBuf, u32, u32)>> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    fn walk(directory: &Path, saved: &mut Vec<(std::path::PathBuf, u32, u32)>) -> Result<()> {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.uid() != 0 {
                saved.push((path.clone(), metadata.uid(), metadata.gid()));
                let c_path = CString::new(path.as_os_str().as_bytes())?;
                if unsafe { libc::lchown(c_path.as_ptr(), 0, metadata.gid()) } != 0 {
                    anyhow::bail!(
                        "cannot prepare staged ownership for scripts at {}: {}",
                        path.display(),
                        std::io::Error::last_os_error()
                    );
                }
            }
            if metadata.is_dir() && !metadata.file_type().is_symlink() {
                walk(&path, saved)?;
            }
        }
        Ok(())
    }
    let mut saved = Vec::new();
    if unsafe { libc::geteuid() } == 0 {
        walk(stage_root, &mut saved)?;
    }
    Ok(saved)
}

pub(super) fn ensure_stage_parent_confined(stage_root: &Path, path: &Path) -> Result<()> {
    let root = fs::canonicalize(stage_root)
        .with_context(|| format!("resolving stage root {}", stage_root.display()))?;
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("staged path has no parent: {}", path.display()))?;
    let canonical_parent = fs::canonicalize(parent)
        .with_context(|| format!("resolving staged parent {}", parent.display()))?;
    if !canonical_parent.starts_with(&root) {
        anyhow::bail!(
            "staged ownership path {} escapes the stage root through a symlink",
            path.display()
        );
    }
    Ok(())
}

pub(super) fn restore_stage_ownership(
    stage_root: &Path,
    saved: &[(std::path::PathBuf, u32, u32)],
) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    for (path, uid, gid) in saved {
        if fs::symlink_metadata(path).is_err() {
            continue;
        }
        if ensure_stage_parent_confined(stage_root, path).is_err() {
            continue;
        }
        let c_path = CString::new(path.as_os_str().as_bytes())?;
        if unsafe { libc::lchown(c_path.as_ptr(), *uid, *gid) } != 0 {
            anyhow::bail!(
                "cannot restore staged ownership after script at {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            );
        }
    }
    Ok(())
}
