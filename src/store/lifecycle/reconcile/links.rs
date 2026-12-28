use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

pub(super) fn collect_paths(
    root: &Path,
    current: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<()> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        if path == root.join("manifest.json") {
            continue;
        }
        let rel = path.strip_prefix(root)?;
        let target = format!("/{}", rel.to_string_lossy());
        let metadata = fs::symlink_metadata(&path)?;
        out.push((target, path.clone()));
        if metadata.is_dir() && !metadata.file_type().is_symlink() {
            collect_paths(root, &path, out)?;
        }
    }
    Ok(())
}

pub(crate) fn ensure_real_dir(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!(
                "refusing a symlinked directory in the store root: {}",
                path.display()
            )
        }
        Ok(metadata) if !metadata.is_dir() => {
            bail!("store root entry is not a directory: {}", path.display())
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path).with_context(|| format!("creating {}", path.display()))?;
            let metadata = fs::symlink_metadata(path)?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                bail!("store root entry is not a directory: {}", path.display());
            }
            Ok(())
        }
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}

pub(crate) fn add_host_tool_link(
    stage_root: &Path,
    relative: &str,
    target: &str,
    links: &mut Vec<PathBuf>,
    dirs: &mut Vec<PathBuf>,
) -> Result<()> {
    let root_metadata = fs::symlink_metadata(stage_root)
        .with_context(|| format!("inspecting lifecycle stage root {}", stage_root.display()))?;
    if root_metadata.file_type().is_symlink() {
        bail!(
            "refusing lifecycle tool link through a symlinked stage root: {}",
            stage_root.display()
        );
    }
    if !root_metadata.is_dir() {
        bail!(
            "lifecycle stage root is not a directory: {}",
            stage_root.display()
        );
    }
    let relative_path = Path::new(relative);
    if relative_path.is_absolute() {
        bail!("lifecycle tool link path must be relative: {relative}");
    }
    if relative_path.as_os_str().is_empty() {
        bail!("lifecycle tool link path is empty");
    }
    if relative_path
        .components()
        .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        bail!("lifecycle tool link path contains invalid components: {relative}");
    }
    let mut current = stage_root.to_path_buf();
    for component in relative_path.components() {
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if current == stage_root.join(relative_path) {
                    return Ok(());
                }
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    bail!(
                        "refusing lifecycle tool link through symlink or non-directory: {}",
                        current.display()
                    );
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if current == stage_root.join(relative_path) {
                    std::os::unix::fs::symlink(target, &current)?;
                    links.push(current);
                    return Ok(());
                }
                fs::create_dir(&current)
                    .with_context(|| format!("creating {}", current.display()))?;
                dirs.push(current.clone());
            }
            Err(error) => {
                return Err(error).with_context(|| format!("inspecting {}", current.display()))
            }
        }
    }
    std::os::unix::fs::symlink(target, stage_root.join(relative_path))?;
    links.push(stage_root.join(relative_path));
    Ok(())
}

pub(crate) fn command_compat_links(plan: &crate::store::plan::StorePlan) -> Vec<(String, String)> {
    let mut links = Vec::new();
    for entry in &plan.entries {
        if entry.origin != crate::store::plan::PlanEntryOrigin::Package
            || !crate::store::command_paths::is_command_entry(
                &entry.kind,
                entry.mode,
                &entry.target,
            )
        {
            continue;
        }
        let Some(host_path) = entry.host_path.as_deref() else {
            continue;
        };
        if host_path == entry.target
            || !host_path.starts_with('/')
            || !entry.target.starts_with('/')
        {
            continue;
        }
        let relative = host_path.trim_start_matches('/').to_string();
        if relative.is_empty()
            || Path::new(&relative)
                .components()
                .any(|component| !matches!(component, std::path::Component::Normal(_)))
        {
            continue;
        }
        links.push((relative, entry.target.clone()));
    }
    links
}
