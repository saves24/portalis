//! Internal helpers shared by store installation and recovery.

use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;

pub(crate) mod journal;
mod links;
pub(crate) mod operations;

pub(crate) fn ensure_private_dir(root: &Path, path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    match fs::symlink_metadata(root) {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!("refusing to use symlinked backup root {}", root.display())
        }
        Ok(meta) if !meta.is_dir() => bail!("{} is not a directory", root.display()),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(root)?;
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", root.display())),
    }
    fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
    let relative = path.strip_prefix(root)?;
    let mut current = root.to_path_buf();
    for component in relative.components() {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                bail!("refusing to traverse backup symlink {}", current.display())
            }
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => bail!("{} is not a directory", current.display()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current)
                    .with_context(|| format!("creating {}", current.display()))?;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", current.display()));
            }
        }
        fs::set_permissions(&current, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("closing {}", current.display()))?;
    }
    Ok(())
}
