//! Store root copying for lifecycle operations.

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;

use anyhow::{bail, Context, Result};

pub(crate) fn copy_store_root(source: &Path, destination: &Path) -> Result<()> {
    let source_meta = fs::symlink_metadata(source)?;
    if source_meta.file_type().is_symlink() {
        if fs::symlink_metadata(destination).is_ok() {
            fs::remove_file(destination)?;
        }
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        std::os::unix::fs::symlink(fs::read_link(source)?, destination)?;
        crate::store::root::normalize_store_owner(destination)?;
        return Ok(());
    }
    if !source_meta.is_dir() {
        bail!("store copy source is not a directory: {}", source.display());
    }
    fs::create_dir_all(destination)?;
    fs::set_permissions(
        destination,
        fs::Permissions::from_mode(source_meta.permissions().mode() & 0o7777),
    )?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let from = entry.path();
        let to = destination.join(entry.file_name());
        let metadata = fs::symlink_metadata(&from)?;
        if metadata.file_type().is_symlink() {
            std::os::unix::fs::symlink(fs::read_link(&from)?, &to)?;
            crate::store::root::normalize_store_owner(&to)?;
        } else if metadata.is_dir() {
            copy_store_root(&from, &to)?;
        } else if metadata.is_file() {
            fs::copy(&from, &to)?;
            fs::set_permissions(
                &to,
                fs::Permissions::from_mode(metadata.permissions().mode() & 0o7777),
            )?;
            crate::store::root::normalize_store_owner(&to)?;
        } else if metadata.file_type().is_fifo() {
            let target = CString::new(to.as_os_str().as_bytes())?;
            if unsafe { libc::mkfifo(target.as_ptr(), metadata.mode() & 0o7777) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("creating fifo {}", to.display()));
            }
            crate::archive::apply_metadata(
                &to,
                metadata.uid(),
                metadata.gid(),
                metadata.mtime() as u32,
                false,
            )?;
        }
    }
    crate::archive::apply_metadata(
        destination,
        source_meta.uid(),
        source_meta.gid(),
        source_meta.mtime() as u32,
        false,
    )?;
    Ok(())
}
