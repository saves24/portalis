//! Assembles a store root from a plan and the CAS.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use super::cas::CasStore;
use super::plan::{PlanEntryKind, StorePlan};

pub(crate) fn assemble(plan: &StorePlan, cas: &CasStore, root: &Path) -> Result<()> {
    assemble_scope(plan, cas, root, false)
}

pub(crate) fn assemble_scope(
    plan: &StorePlan,
    cas: &CasStore,
    root: &Path,
    user_scope: bool,
) -> Result<()> {
    super::permissions::validate_plan_permissions_scope(plan, user_scope)?;
    cas.ensure_private_storage()?;
    let mut verified_dirs = std::collections::HashSet::new();
    ensure_directory_tree_cached(root, &mut verified_dirs)?;
    let mut entries_by_target: std::collections::HashMap<&str, &super::plan::PlanEntry> =
        std::collections::HashMap::new();
    for entry in &plan.entries {
        entries_by_target
            .entry(entry.target.as_str())
            .or_insert(entry);
    }
    for entry in &plan.entries {
        let target_components = Path::new(&entry.target).components();
        if target_components
            .clone()
            .all(|component| matches!(component, Component::RootDir | Component::CurDir))
        {
            if matches!(entry.kind, PlanEntryKind::Directory) {
                continue;
            }
            bail!("store root entry is not a directory: {}", entry.target);
        }
        if entry.mode & 0o6000 != 0 {
            bail!(
                "store entry has a privileged mode {:o}: {}",
                entry.mode,
                entry.target
            );
        }
        if plan.hardlinks.contains_key(&entry.target) {
            if !matches!(entry.kind, PlanEntryKind::File { .. }) {
                bail!("hardlink target is not a regular file: {}", entry.target);
            }
            continue;
        }
        let destination = destination(root, &entry.target, &mut verified_dirs)?;
        match &entry.kind {
            PlanEntryKind::Directory => {
                ensure_directory_tree_cached(&destination, &mut verified_dirs)?;
                fs::set_permissions(&destination, fs::Permissions::from_mode(entry.mode))
                    .with_context(|| format!("setting permissions on {}", destination.display()))?;
            }
            PlanEntryKind::File { sha256 } => {
                ensure_destination_absent(&destination)?;
                let source = cas.root().join(sha256);
                if !source.is_file() {
                    bail!("CAS entry is missing: {}", source.display());
                }
                crate::file_capability::ensure_absent(&source, "CAS entry before store copy")?;
                cas.copy_verified_to(sha256, &destination, entry.mode)?;
            }
            PlanEntryKind::Symlink { target } => {
                validate_link(&entry.target, target)?;
                ensure_destination_absent(&destination)?;
                symlink(target, &destination)
                    .with_context(|| format!("creating symlink {}", destination.display()))?;
            }
        }
    }
    for (alias, representative) in &plan.hardlinks {
        if alias == representative {
            bail!("hardlink group points at itself: {}", alias);
        }
        let Some(alias_entry) = entries_by_target.get(alias.as_str()).copied() else {
            bail!("hardlink alias has no plan entry: {}", alias);
        };
        let Some(representative_entry) = entries_by_target.get(representative.as_str()).copied()
        else {
            bail!(
                "hardlink representative has no plan entry: {}",
                representative
            );
        };
        if !matches!(alias_entry.kind, PlanEntryKind::File { .. })
            || !matches!(representative_entry.kind, PlanEntryKind::File { .. })
        {
            bail!("hardlink group contains a non-file entry: {}", alias);
        }
        if alias_entry.mode != representative_entry.mode {
            bail!("hardlink entries disagree on mode: {}", alias);
        }
        let source = destination(root, representative, &mut verified_dirs)?;
        let metadata = fs::symlink_metadata(&source)
            .with_context(|| format!("reading hardlink representative {}", source.display()))?;
        if !metadata.file_type().is_file() {
            bail!(
                "hardlink representative is not a regular file: {}",
                source.display()
            );
        }
        let target = destination(root, alias, &mut verified_dirs)?;
        ensure_destination_absent(&target)?;
        fs::hard_link(&source, &target)
            .with_context(|| format!("creating hardlink {}", target.display()))?;
        crate::file_capability::ensure_absent(&target, "hardlinked store file")?;
    }
    let mut owner_entries: Vec<(&String, &(u32, u32, u32))> = plan.owners.iter().collect();
    owner_entries.sort_by_key(|(target, _)| std::cmp::Reverse(target.matches('/').count()));
    for (target, (uid, gid, mtime)) in owner_entries {
        if !entries_by_target.contains_key(target.as_str()) {
            continue;
        }
        if Path::new(target)
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::CurDir))
        {
            continue;
        }
        let destination = destination(root, target, &mut verified_dirs)?;
        let Ok(metadata) = fs::symlink_metadata(&destination) else {
            continue;
        };
        crate::archive::apply_metadata(
            &destination,
            *uid,
            *gid,
            *mtime,
            metadata.file_type().is_symlink(),
        )?;
    }
    super::permissions::validate_assembled_permissions_scope(plan, root, user_scope)?;
    crate::file_capability::ensure_tree_absent(root, "assembled store")?;
    Ok(())
}

pub(crate) fn validate_link(target_path: &str, target: &str) -> Result<()> {
    let path = Path::new(target_path);
    let top = target_path.trim_start_matches('/');
    if !top.contains('/')
        && matches!(
            top,
            "usr"
                | "etc"
                | "opt"
                | "srv"
                | "var"
                | "home"
                | "root"
                | "boot"
                | "run"
                | "proc"
                | "sys"
                | "dev"
        )
    {
        bail!("store root would replace a system directory with a symlink: {target_path}");
    }
    if target.is_empty() || target == "/" {
        bail!("store symlink has an unsafe target: {target_path} -> {target}");
    }
    let mut resolved = if target.starts_with('/') {
        PathBuf::from("/")
    } else {
        path.parent().unwrap_or(Path::new("/")).to_path_buf()
    };
    for component in Path::new(target).components() {
        match component {
            Component::RootDir => resolved = PathBuf::from("/"),
            Component::CurDir => {}
            Component::Normal(name) => resolved.push(name),
            Component::ParentDir => {
                if !resolved.pop() {
                    bail!("store symlink climbs out of the root: {target_path} -> {target}");
                }
            }
            Component::Prefix(_) => {
                bail!("store symlink has an unsupported target: {target_path} -> {target}")
            }
        }
    }
    Ok(())
}

pub(crate) fn ensure_directory_tree(path: &Path) -> Result<()> {
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut current = PathBuf::from("/");
    for component in path.components() {
        let name = match component {
            Component::RootDir => continue,
            Component::Normal(name) => name,
            Component::CurDir => continue,
            Component::ParentDir => bail!("refusing parent component in {}", path.display()),
            Component::Prefix(_) => bail!("unsupported path prefix in {}", path.display()),
        };
        current.push(name);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                bail!("refusing to traverse symlink {}", current.display());
            }
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => bail!("{} is not a directory", current.display()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match fs::create_dir(&current) {
                    Ok(()) => {
                        fs::set_permissions(&current, fs::Permissions::from_mode(0o755))
                            .with_context(|| {
                                format!("setting permissions on {}", current.display())
                            })?;
                    }
                    Err(create) if create.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(create) => {
                        return Err(create)
                            .with_context(|| format!("creating {}", current.display()));
                    }
                }
                let metadata = fs::symlink_metadata(&current)
                    .with_context(|| format!("reading {}", current.display()))?;
                if metadata.file_type().is_symlink()
                    || !metadata.is_dir()
                    || metadata.permissions().mode() & 0o7777 != 0o755
                {
                    bail!(
                        "refusing to traverse unverified directory {}",
                        current.display()
                    );
                }
            }
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", current.display()))
            }
        }
    }
    Ok(())
}

/// Rejects special files and symlinks that do not resolve safely inside the
/// store root before a staging tree is published.
pub(crate) fn validate_store_tree(root: &Path) -> Result<()> {
    let root_metadata =
        fs::symlink_metadata(root).with_context(|| format!("inspecting {}", root.display()))?;
    if root_metadata.file_type().is_symlink() || !root_metadata.is_dir() {
        bail!(
            "store tree root is not a real directory: {}",
            root.display()
        );
    }
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let entries =
            fs::read_dir(&directory).with_context(|| format!("reading {}", directory.display()))?;
        for entry in entries {
            let entry =
                entry.with_context(|| format!("reading an entry in {}", directory.display()))?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)
                .with_context(|| format!("reading {}", path.display()))?;
            let file_type = metadata.file_type();
            if file_type.is_dir() {
                pending.push(path);
            } else if file_type.is_file() {
            } else if file_type.is_symlink() {
                let target = fs::read_link(&path)
                    .with_context(|| format!("reading symlink {}", path.display()))?;
                let Some(target_text) = target.to_str() else {
                    bail!("store symlink target is not UTF-8: {}", path.display());
                };
                let relative = path
                    .strip_prefix(root)
                    .with_context(|| format!("locating {}", path.display()))?;
                let target_path = format!("/{}", relative.to_string_lossy());
                validate_link(&target_path, target_text)
                    .with_context(|| format!("validating store symlink {}", path.display()))?;
            } else {
                bail!(
                    "unsupported special file in store tree: {} (mode {:o})",
                    path.display(),
                    metadata.permissions().mode() & 0o170000
                );
            }
        }
    }
    Ok(())
}

fn ensure_destination_absent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => bail!("store destination already exists: {}", path.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}

fn resolve_usrmerge(root: &Path, relative: PathBuf) -> PathBuf {
    let mut components = relative.components();
    let Some(Component::Normal(first)) = components.next() else {
        return relative;
    };
    let Some(name) = first.to_str() else {
        return relative;
    };
    if !matches!(name, "bin" | "sbin" | "lib" | "lib64") {
        return relative;
    }
    let mut rest = components.peekable();
    if rest.peek().is_none() {
        return relative;
    }
    let alias = root.join(name);
    let Ok(metadata) = fs::symlink_metadata(&alias) else {
        return relative;
    };
    if !metadata.file_type().is_symlink() {
        return relative;
    }
    let Ok(target) = fs::read_link(&alias) else {
        return relative;
    };
    let target = target.to_string_lossy();
    let normalized = target.trim_start_matches('/').trim_end_matches('/');
    if normalized != format!("usr/{name}") {
        return relative;
    }
    let mut mapped = PathBuf::from(normalized);
    mapped.extend(rest);
    mapped
}

fn ensure_directory_tree_cached(
    path: &Path,
    verified: &mut std::collections::HashSet<PathBuf>,
) -> Result<()> {
    if verified.contains(path) {
        return Ok(());
    }
    ensure_directory_tree(path)?;
    verified.insert(path.to_path_buf());
    Ok(())
}

fn destination(
    root: &Path,
    target: &str,
    verified_dirs: &mut std::collections::HashSet<PathBuf>,
) -> Result<PathBuf> {
    let target = Path::new(target);
    if !target.is_absolute() {
        bail!("store target is not absolute: {}", target.display());
    }
    if target
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        bail!("store target has an unsafe component: {}", target.display());
    }
    let relative: PathBuf = target
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect();
    if relative.as_os_str().is_empty() {
        bail!("store target is empty");
    }
    let destination = root.join(resolve_usrmerge(root, relative));
    if let Some(parent) = destination.parent() {
        ensure_directory_tree_cached(parent, verified_dirs)?;
    }
    Ok(destination)
}

#[cfg(test)]
mod tests;
