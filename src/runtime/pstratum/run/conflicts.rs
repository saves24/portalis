use crate::cli::resolve_link;
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

pub(super) fn resolve_target(root: &Path, target: &str) -> Result<(PathBuf, String)> {
    let relative = target
        .strip_prefix('/')
        .with_context(|| format!("store target is not absolute: {target}"))?;
    let candidate = root.join(relative);
    let executable = resolve_link(root, &candidate)?;
    if !executable.starts_with(root) {
        bail!("store target escapes its root: {target}");
    }
    if !executable.is_file() {
        bail!(
            "store target is not a regular file: {}",
            executable.display()
        );
    }
    let relative = format!(
        "/{}",
        executable
            .strip_prefix(root)
            .with_context(|| "locating executable within store root")?
            .to_string_lossy()
    );
    Ok((executable, relative))
}

pub(crate) fn host_path_target_conflicts(target: &Path) -> bool {
    if target == Path::new("/") {
        return true;
    }
    match target.components().nth(1) {
        Some(std::path::Component::Normal(name)) => matches!(
            name.to_string_lossy().as_ref(),
            "proc"
                | "sys"
                | "dev"
                | "usr"
                | "etc"
                | "home"
                | "tmp"
                | "bin"
                | "sbin"
                | "lib"
                | "lib64"
                | "run"
        ),
        _ => false,
    }
}

pub(crate) fn runtime_dir_target_conflicts(target: &Path) -> bool {
    match target.components().nth(1) {
        Some(std::path::Component::Normal(name)) => matches!(
            name.to_string_lossy().as_ref(),
            "proc"
                | "sys"
                | "dev"
                | "usr"
                | "etc"
                | "home"
                | "tmp"
                | "bin"
                | "sbin"
                | "lib"
                | "lib64"
        ),
        _ => false,
    }
}

pub(crate) fn overlaps_portalis_data(source: &Path, portalis_root: &Path) -> bool {
    source.starts_with(portalis_root) || portalis_root.starts_with(source)
}
