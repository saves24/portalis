use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Component, Path, PathBuf};

use super::protocol::{Mount, PwrapConfig, PROTOCOL};

pub(super) fn validate_config(config: &PwrapConfig, target: &str) -> Result<()> {
    if config.protocol != PROTOCOL {
        bail!(
            "unsupported pwrap protocol {} (this pwrap supports {})",
            config.protocol,
            PROTOCOL
        );
    }
    if config.target != target {
        bail!("pwrap target does not match the launcher configuration");
    }
    let root = absolute(&config.root, "container root")?;
    let base = container_base()?;
    let root_canonical = fs::canonicalize(&root)
        .with_context(|| format!("resolving container root {}", root.display()))?;
    let base_canonical = fs::canonicalize(&base)
        .with_context(|| format!("resolving container base {}", base.display()))?;
    let archive_base = archive_container_base();
    if fs::canonicalize(&archive_base)
        .ok()
        .is_some_and(|base| root_canonical.starts_with(base))
    {
        bail!(
            "container root {} is archived; switch to it before running",
            root_canonical.display()
        );
    }
    if !root_canonical.starts_with(&base_canonical) {
        bail!(
            "container root {} is outside {}",
            root_canonical.display(),
            base_canonical.display()
        );
    }
    absolute(target, "target")?;
    for mount in &config.mounts {
        validate_mount(mount, &root_canonical)?;
    }
    if let Some(chdir) = &config.process.chdir {
        let path = expand(chdir)?;
        absolute(&path, "chdir")?;
    }
    for (name, value) in &config.env {
        if name.is_empty()
            || name.contains('=')
            || name.contains('\0')
            || name.contains('\n')
            || name.contains('\r')
        {
            bail!("invalid pwrap environment name");
        }
        if value.contains('\0') || value.contains('\n') || value.contains('\r') {
            bail!("invalid pwrap environment value for {name}");
        }
    }
    Ok(())
}

fn archive_container_base() -> PathBuf {
    match std::env::var_os("PORTALIS_ROOT") {
        Some(root) if !root.is_empty() => PathBuf::from(root).join("portalis/archive/containers"),
        _ => PathBuf::from("/portalis/archive/containers"),
    }
}

fn container_base() -> Result<PathBuf> {
    let base = match std::env::var_os("PORTALIS_ROOT") {
        Some(root) if !root.is_empty() => PathBuf::from(root).join("portalis/containers"),
        _ => PathBuf::from("/portalis/containers"),
    };
    Ok(base)
}

fn validate_mount(mount: &Mount, root: &Path) -> Result<()> {
    match mount {
        Mount::ReadOnlyBind { source, target } => {
            let source = expand(source)?;
            let source = absolute(&source, "bind source")?;
            let target = expand(target)?;
            let target = absolute(&target, "bind target")?;
            validate_mount_target(&target)?;
            validate_bind_source(&source, root, false)?;
        }
        Mount::ReadWriteBind { source, target } => {
            let source = expand(source)?;
            let source = absolute(&source, "bind source")?;
            let target = expand(target)?;
            let target = absolute(&target, "bind target")?;
            validate_mount_target(&target)?;
            validate_bind_source(&source, root, true)?;
        }
        Mount::DevBind { source, target } => {
            let source = absolute(&expand(source)?, "device source")?;
            let target = absolute(&expand(target)?, "device target")?;
            validate_mount_target(&target)?;
            if !safe_device(&source) {
                bail!("pwrap device binds may only use safe /dev devices");
            }
            if target == Path::new("/dev") || !target.starts_with("/dev/") {
                bail!("refusing to bind a device outside /dev");
            }
        }
        Mount::Tmpfs { target, .. } => {
            let target = expand_path(target)?;
            validate_mount_target(&target)?;
            if target == Path::new("/") {
                bail!("the root tmpfs is configured separately");
            }
        }
        Mount::Dev { target } => {
            let target = expand_path(target)?;
            validate_mount_target(&target)?;
            if target != Path::new("/dev") {
                bail!("pwrap may only mount its managed device tree at /dev");
            }
        }
        Mount::Proc { target } => {
            let target = expand_path(target)?;
            validate_mount_target(&target)?;
            if target != Path::new("/proc") {
                bail!("pwrap may only mount procfs at /proc");
            }
        }
        Mount::Symlink { target, link } => {
            if target.is_empty()
                || target.contains('\0')
                || target.contains('\n')
                || target.contains('\r')
            {
                bail!("invalid pwrap symlink target");
            }
            let link = expand_path(link)?;
            validate_mount_target(&link)?;
        }
    }
    Ok(())
}

pub(super) fn validate_bind_source(source: &Path, root: &Path, writable: bool) -> Result<()> {
    if source == Path::new("/") {
        bail!("refusing to bind the host root");
    }
    let resolved = fs::canonicalize(source).unwrap_or_else(|_| source.to_path_buf());
    if resolved == Path::new("/") {
        bail!("refusing to bind the host root");
    }
    if resolved.starts_with("/proc") || resolved.starts_with("/sys") {
        bail!("refusing to bind kernel pseudo-filesystems");
    }
    if resolved.starts_with("/boot") || resolved.starts_with("/portalis/runtime") {
        bail!(
            "refusing to bind a host boot or runtime path: {}",
            resolved.display()
        );
    }
    if resolved.starts_with("/etc/portalis") {
        bail!(
            "refusing to bind Portalis configuration: {}",
            resolved.display()
        );
    }
    if writable && !resolved.starts_with(root) {
        for protected in [
            "/boot",
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/etc",
            "/var",
            "/run",
            "/dev",
            "/proc",
            "/sys",
            "/root",
            "/portalis",
        ] {
            if resolved.starts_with(protected) {
                bail!(
                    "refusing to bind host path writable into the container: {}",
                    resolved.display()
                );
            }
        }
    }
    Ok(())
}

pub(super) fn safe_device(path: &Path) -> bool {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    resolved.starts_with("/dev/") && resolved != Path::new("/dev")
}

pub(super) fn validate_mount_target(target: &Path) -> Result<()> {
    if !target.is_absolute() {
        bail!("pwrap mount targets must be absolute");
    }
    for component in target.components() {
        if !matches!(component, Component::RootDir | Component::Normal(_)) {
            bail!("pwrap mount target contains a non-normal component");
        }
    }
    Ok(())
}

pub(super) fn expand(value: &str) -> Result<String> {
    if value == "$HOME" {
        return std::env::var("HOME").context("HOME is not set for a pwrap mount");
    }
    if let Some(rest) = value.strip_prefix("$HOME/") {
        let home = std::env::var("HOME").context("HOME is not set for a pwrap mount")?;
        return Ok(format!("{home}/{rest}"));
    }
    if value == "$PWD" {
        return std::env::var("PWD").context("PWD is not set for a pwrap mount");
    }
    if let Some(rest) = value.strip_prefix("$PWD/") {
        let pwd = std::env::var("PWD").context("PWD is not set for a pwrap mount")?;
        return Ok(format!("{pwd}/{rest}"));
    }
    Ok(value.to_string())
}

pub(super) fn expand_path(value: &str) -> Result<PathBuf> {
    absolute(&expand(value)?, "mount target")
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
