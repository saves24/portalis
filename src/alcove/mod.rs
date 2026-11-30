//! Alcoves: persistent rootfs instances created from the embedded image.

use anyhow::{bail, Context, Result};
use std::fs;
use std::path::PathBuf;

use crate::paths::Paths;

pub(crate) mod landlock;
pub(crate) mod launcher;
pub(crate) mod policy;

/// The alcove used when none is named.
pub(crate) const DEFAULT: &str = "work";

fn valid_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 32 {
        bail!("an alcove name holds 1 to 32 characters: {name:?}");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        bail!("an alcove name may only hold letters, digits, '-', '_' and '.': {name}");
    }
    if name == "." || name == ".." {
        bail!("an alcove name may not be {name}");
    }
    Ok(())
}

fn parent_dir() -> Result<PathBuf> {
    Ok(Paths::new().state_dir().join("alcoves"))
}

pub(crate) fn path(name: &str) -> Result<PathBuf> {
    valid_name(name)?;
    Ok(parent_dir()?.join(name))
}

pub(crate) fn exists(name: &str) -> Result<bool> {
    Ok(path(name)?.join(".complete").exists())
}

/// Names of the alcoves that were created on this host.
pub(crate) fn list() -> Result<Vec<String>> {
    let mut names = Vec::new();
    let Ok(entries) = fs::read_dir(parent_dir()?) else {
        return Ok(names);
    };
    for entry in entries.flatten() {
        if !entry.path().join(".complete").exists() {
            continue;
        }
        names.push(entry.file_name().to_string_lossy().to_string());
    }
    names.sort();
    Ok(names)
}

/// Creates the alcove from the embedded image and prepares the package layout.
///
/// Repeating the call on an existing alcove only checks it.
pub(crate) fn ensure(name: &str) -> Result<PathBuf> {
    let root = path(name)?;
    if root.join(".complete").exists() {
        return Ok(root);
    }
    if !crate::rootfs::embedded() {
        bail!("this build carries no rootfs image; an alcove cannot be created");
    }
    if root.exists() {
        bail!(
            "{} exists without a completion marker; remove it and try again",
            root.display()
        );
    }
    let parent = root
        .parent()
        .ok_or_else(|| anyhow::anyhow!("alcove path has no parent: {}", root.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    let temporary = tempfile::Builder::new()
        .prefix("alcove-")
        .tempdir_in(parent)
        .context("creating the alcove directory")?;
    crate::rootfs::unpack_to(temporary.path())?;
    prepare_mountpoints(temporary.path())?;
    fs::create_dir_all(temporary.path().join("apps")).context("creating the policy directory")?;
    Paths::at(temporary.path()).ensure_layout()?;
    fs::write(temporary.path().join(".complete"), b"")
        .context("writing the alcove completion marker")?;
    crate::util::sync_dir(parent)?;
    match fs::rename(temporary.path(), &root) {
        Ok(()) => {}
        Err(error) if root.exists() && root.join(".complete").exists() => {
            let _ = error;
        }
        Err(error) => return Err(error).context("moving the alcove into place"),
    }
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("opening {} to the launcher", root.display()))?;
    crate::util::sync_dir(parent)?;
    Ok(root)
}

/// Creates the empty paths the host binds onto at run time.
fn prepare_mountpoints(root: &std::path::Path) -> Result<()> {
    let etc = root.join("etc");
    fs::create_dir_all(etc.join("ssl/certs"))
        .with_context(|| format!("creating {}/etc/ssl/certs", root.display()))?;
    for name in ["resolv.conf", "hosts", "nsswitch.conf"] {
        let path = etc.join(name);
        if !path.exists() {
            fs::write(&path, b"").with_context(|| format!("creating {}", path.display()))?;
        }
    }
    Ok(())
}
