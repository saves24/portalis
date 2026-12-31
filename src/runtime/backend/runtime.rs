use anyhow::{bail, Context, Result};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use crate::paths::Paths;

use super::{
    ensure_system_apparmor_profile, read_pstratum_marker, select_for, validate_pstratum,
    validate_pstratum_integrity, validate_user_pstratum_metadata, RuntimeSelection,
};

/// Restores the runtime for the current scope: user scope relinks to the
/// shared sandbox binary, system scope restores the shared sandbox copy.
pub(crate) fn ensure_runtime(paths: &Paths) -> Result<()> {
    if paths.is_user() {
        ensure_user_runtime(paths)
    } else {
        ensure_system_runtime(paths)
    }
}

/// Restores `/portalis/runtime/pstratum-sandbox` in system scope so user
/// scopes can relink to it. System layouts rooted elsewhere (tests,
/// sandboxes) are left untouched.
pub(crate) fn ensure_system_runtime(paths: &Paths) -> Result<()> {
    if paths.is_user() || paths.root != Path::new("/") {
        return Ok(());
    }
    let Some(selection) = select_for(paths)? else {
        bail!(
            "system-scope pstratum runtime {} is missing",
            paths.pstratum().display()
        );
    };
    let source = selection.path;
    let (_, digest) = read_pstratum_marker(paths)
        .ok_or_else(|| anyhow::anyhow!("pstratum version marker is missing"))?;

    let target = Path::new(crate::paths::RUNTIME_PSTRATUM_SANDBOX);
    if target_valid(target, &digest)? {
        ensure_system_apparmor_profile()?;
        return Ok(());
    }

    let parent = target
        .parent()
        .ok_or_else(|| anyhow::anyhow!("{} has no parent", target.display()))?;
    std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    let temp = parent.join(format!(".pstratum-sandbox.new.{}", std::process::id()));
    let temp_path = temp.clone();
    let result = copy_pstratum_to_target(&source, &temp_path, target);
    if let Err(error) = result {
        let _ = std::fs::remove_file(&temp_path);
        return Err(error);
    }
    let metadata = std::fs::symlink_metadata(target)
        .with_context(|| format!("inspecting {}", target.display()))?;
    validate_pstratum(target, &metadata, false)?;
    if metadata.uid() != 0 {
        bail!("{} must be owned by root", target.display());
    }
    if metadata.mode() & 0o6000 != 0 {
        bail!("{} must not carry setuid/setgid bits", target.display());
    }
    ensure_system_apparmor_profile()?;
    Ok(())
}

pub(crate) fn target_valid(target: &Path, digest: &str) -> Result<bool> {
    let metadata = match std::fs::symlink_metadata(target) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| format!("inspecting {}", target.display()))
        }
    };
    if !metadata.file_type().is_file() {
        return Ok(false);
    }
    if metadata.uid() != 0 || metadata.mode() & 0o6000 != 0 {
        return Ok(false);
    }
    if validate_pstratum(target, &metadata, false).is_err() {
        return Ok(false);
    }
    if validate_pstratum_integrity(target, digest).is_err() {
        return Ok(false);
    }
    Ok(true)
}

pub(crate) fn copy_pstratum_to_target(source: &Path, temp: &Path, target: &Path) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut input = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(source)
        .with_context(|| format!("opening {}", source.display()))?;
    let mut output = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(temp)
        .with_context(|| format!("creating {}", temp.display()))?;
    std::io::copy(&mut input, &mut output)
        .with_context(|| format!("copying {} to {}", source.display(), temp.display()))?;
    output
        .sync_all()
        .with_context(|| format!("syncing {}", temp.display()))?;
    drop(output);
    std::fs::set_permissions(temp, std::fs::Permissions::from_mode(0o755))
        .with_context(|| format!("setting permissions on {}", temp.display()))?;
    std::fs::rename(temp, target)
        .with_context(|| format!("renaming {} to {}", temp.display(), target.display()))?;
    if let Some(parent) = target.parent() {
        crate::util::sync_dir(parent).with_context(|| format!("syncing {}", parent.display()))?;
    }
    Ok(())
}

/// Restores the user-scope pstratum symlink to the shared sandbox runtime
/// binary when the runtime is installed; user scope without a host runtime
/// stays usable (the link simply is not created).
pub(crate) fn ensure_user_runtime(paths: &Paths) -> Result<()> {
    if !paths.is_user() {
        return Ok(());
    }
    ensure_user_runtime_at(paths, Path::new(crate::paths::RUNTIME_PSTRATUM_SANDBOX))
}

pub(crate) fn ensure_user_runtime_at(paths: &Paths, target: &Path) -> Result<()> {
    let metadata = match std::fs::symlink_metadata(target) {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(error).with_context(|| format!("inspecting {}", target.display()))
        }
    };
    let Some(metadata) = metadata else {
        crate::util::warn(format_args!(
            "user-scope pstratum runtime {} is not installed; user-scope runtime operations will remain unavailable",
            target.display()
        ));
        return Ok(());
    };
    validate_user_pstratum_metadata(target, &metadata)?;

    let link = paths.pstratum();
    if let Some(parent) = link.parent() {
        if !parent.exists() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
    }
    match std::fs::symlink_metadata(&link) {
        Ok(link_metadata) if link_metadata.file_type().is_symlink() => {
            let current = std::fs::read_link(&link)
                .with_context(|| format!("reading symlink {}", link.display()))?;
            if current != target {
                crate::util::replace_symlink_atomic(target.as_os_str(), &link)?;
            }
        }
        Ok(link_metadata) if link_metadata.is_file() => {
            validate_user_pstratum_metadata(&link, &link_metadata).with_context(|| {
                format!("existing user pstratum {} is invalid", link.display())
            })?;
        }
        Ok(_) => bail!(
            "{} is not a symbolic link; remove it so Portalis can restore the user-scope pstratum link",
            link.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            crate::util::replace_symlink_atomic(target.as_os_str(), &link)?;
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("inspecting {}", link.display()))
        }
    }
    Ok(())
}

/// Whether any runtime file exists, including a damaged pstratum.
pub(crate) fn available_for(paths: &Paths) -> bool {
    if paths.is_user() {
        return std::fs::symlink_metadata(paths.pstratum()).is_ok()
            || std::fs::symlink_metadata(paths.pstratum_source()).is_ok();
    }
    std::fs::symlink_metadata(paths.pstratum()).is_ok()
}


pub(crate) fn status_for(paths: &Paths) -> Result<Option<RuntimeSelection>> {
    select_for(paths)
}
