//! /etc target path validation helpers.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Result};

use crate::paths::Paths;

pub(super) fn normalize_etc_target(path: &Path) -> Result<PathBuf> {
    let mut out = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(part) => out.push(part),
            Component::ParentDir => {
                if !out.pop() {
                    bail!("path escapes root");
                }
            }
            Component::Prefix(_) => bail!("unsupported path prefix"),
        }
    }
    let text = out.to_string_lossy();
    if !text.starts_with("/etc/") {
        bail!("path is outside /etc");
    }
    Ok(out)
}

pub(super) fn validate_etc_target(target: &str) -> Result<()> {
    if !target.starts_with("/etc/") || target == "/etc" {
        bail!("target is outside /etc");
    }
    if target.contains('\0') || target.chars().any(char::is_control) {
        bail!("target contains control characters");
    }
    let path = Path::new(target);
    if !path.is_absolute() {
        bail!("target is not absolute");
    }
    if path
        .components()
        .any(|component| !matches!(component, Component::Normal(_) | Component::RootDir))
    {
        bail!("target has invalid components");
    }
    Ok(())
}

pub(super) fn validate_etc_link_target(paths: &Paths, link_path: &str, target: &str) -> Result<()> {
    if target.is_empty() || target.contains('\0') || target.chars().any(char::is_control) {
        bail!("invalid symlink target");
    }
    let link = Path::new(link_path);
    let parent = link
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing link parent"))?;
    let resolved = if Path::new(target).is_absolute() {
        PathBuf::from(target)
    } else {
        parent.join(target)
    };
    let normalized = normalize_etc_target(&resolved)?;
    let etc_root = paths.under_path(Path::new("/etc"));
    let host_target = paths.under_path(&normalized);
    let etc_canon = fs::canonicalize(&etc_root)?;
    let mut probe = host_target.as_path();
    while fs::symlink_metadata(probe).is_err() {
        let Some(parent) = probe.parent() else {
            bail!("target parent is missing");
        };
        probe = parent;
    }
    let target_exists = fs::symlink_metadata(&host_target).is_ok();
    let probe_canon = fs::canonicalize(probe)?;
    if !probe_canon.starts_with(&etc_canon) || (!target_exists && !probe_canon.is_dir()) {
        bail!("target parent escapes /etc");
    }
    if target_exists {
        let target_canon = fs::canonicalize(&host_target)?;
        if !target_canon.starts_with(&etc_canon) {
            bail!("target escapes /etc");
        }
    }
    Ok(())
}

pub(super) fn ensure_etc_parent(paths: &Paths, target: &str) -> Result<PathBuf> {
    validate_etc_target(target)?;
    let etc_root = paths.under_path(Path::new("/etc"));
    let meta = fs::symlink_metadata(&etc_root)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!("host /etc is not a real directory");
    }
    let host = paths.under_path(Path::new(target));
    let parent = host
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing host parent"))?;
    let mut current = etc_root;
    let rel = parent.strip_prefix(&current)?;
    for component in rel.components() {
        let Component::Normal(part) = component else {
            bail!("invalid parent component");
        };
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
            Ok(_) => bail!("{} is not a real directory", current.display()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current)?;
                fs::set_permissions(&current, fs::Permissions::from_mode(0o755))?;
                crate::util::sync_dir(&current)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(host)
}
