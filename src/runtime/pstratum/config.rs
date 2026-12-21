use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Component, Path, PathBuf};

use super::protocol::{PstratumConfig, PROTOCOL};

pub(super) fn validate_config(config: &PstratumConfig, target: &str) -> Result<()> {
    if config.protocol != PROTOCOL {
        bail!(
            "unsupported pstratum protocol {} (this pstratum supports {})",
            config.protocol,
            PROTOCOL
        );
    }
    if config.target != target {
        bail!("pstratum target does not match the launcher configuration");
    }
    let root = absolute(&config.root, "store root")?;
    let base = store_base()?;
    let root_canonical = fs::canonicalize(&root)
        .with_context(|| format!("resolving store root {}", root.display()))?;
    let base_canonical = fs::canonicalize(&base)
        .with_context(|| format!("resolving store base {}", base.display()))?;
    if !base_canonical.ends_with("portalis/stores")
        || base_canonical
            .components()
            .filter(|component| component.as_os_str() == "stores")
            .count()
            != 1
    {
        bail!(
            "store base {} is not a top-level Portalis stores directory",
            base_canonical.display()
        );
    }
    let archive_base = archive_store_base();
    if fs::canonicalize(&archive_base)
        .ok()
        .is_some_and(|base| root_canonical.starts_with(base))
    {
        bail!(
            "store root {} is archived; switch to it before running",
            root_canonical.display()
        );
    }
    if root_canonical == base_canonical || !root_canonical.starts_with(&base_canonical) {
        bail!(
            "store root {} is outside {}",
            root_canonical.display(),
            base_canonical.display()
        );
    }
    validate_ancestor_chain(&base_canonical)?;
    validate_managed_directory(&base_canonical, "store base")?;
    let relative = root_canonical
        .strip_prefix(&base_canonical)
        .expect("checked prefix");
    let mut current = base_canonical.clone();
    for component in relative.components() {
        let Component::Normal(part) = component else {
            bail!(
                "store root {} contains a non-normal component",
                root_canonical.display()
            );
        };
        current.push(part);
        validate_managed_directory(&current, "store root component")?;
    }
    absolute(target, "target")?;
    Ok(())
}

fn validate_ancestor_chain(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let mut ancestors: Vec<&Path> = path.ancestors().collect();
    ancestors.reverse();
    for ancestor in ancestors {
        let metadata = fs::symlink_metadata(ancestor)
            .with_context(|| format!("inspecting {}", ancestor.display()))?;
        if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
            bail!(
                "store base ancestor is not a real directory: {}",
                ancestor.display()
            );
        }
        if metadata.uid() != 0 {
            bail!(
                "store base ancestor must be root-owned: {} (uid {})",
                ancestor.display(),
                metadata.uid()
            );
        }
        if metadata.mode() & 0o022 != 0 && metadata.mode() & 0o1000 == 0 {
            bail!(
                "store base ancestor must not be writable by group or other: {}",
                ancestor.display()
            );
        }
    }
    Ok(())
}

fn validate_managed_directory(path: &Path, what: &str) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting {what} {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
        bail!("{what} is not a real directory: {}", path.display());
    }
    if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        bail!(
            "{what} must be root-owned and not group/other writable: {}",
            path.display()
        );
    }
    Ok(())
}

fn root_override() -> Option<PathBuf> {
    let real_uid = unsafe { libc::getuid() };
    let effective_uid = unsafe { libc::geteuid() };
    if effective_uid != real_uid && real_uid != 0 {
        return None;
    }
    std::env::var_os("PORTALIS_ROOT")
        .filter(|root| !root.is_empty())
        .map(PathBuf::from)
}

pub(super) fn archive_store_base() -> PathBuf {
    match root_override() {
        Some(root) => root.join("portalis/archive/stores"),
        None => PathBuf::from("/portalis/archive/stores"),
    }
}

pub(super) fn store_base() -> Result<PathBuf> {
    match root_override() {
        Some(root) => {
            if !root.is_absolute() {
                bail!("PORTALIS_ROOT must be absolute");
            }
            Ok(root.join("portalis/stores"))
        }
        _ => Ok(PathBuf::from("/portalis/stores")),
    }
}

pub(super) fn absolute(value: &str, what: &str) -> Result<PathBuf> {
    if value.is_empty() || value.contains('\0') {
        bail!("{what} is empty or contains a NUL byte");
    }
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        bail!("{what} must be absolute: {value}");
    }
    for component in path.components() {
        if !matches!(component, Component::RootDir | Component::Normal(_)) {
            bail!("{what} contains a non-normal path component: {value}");
        }
    }
    Ok(path)
}
