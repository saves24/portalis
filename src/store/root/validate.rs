//! Store tree and symlink validation.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

pub(crate) fn validate_link(target_path: &str, target: &str) -> Result<()> {
    validate_link_for_origin(
        target_path,
        target,
        crate::store::plan::PlanEntryOrigin::Package,
    )
}

pub(crate) fn validate_link_for_origin(
    target_path: &str,
    target: &str,
    origin: crate::store::plan::PlanEntryOrigin,
) -> Result<()> {
    let path = Path::new(target_path);
    let top = target_path.trim_start_matches('/');
    if !top.contains('/') && crate::policy::is_store_root_system_path(top) {
        bail!("store root would replace a system directory with a symlink: {target_path}");
    }
    if target.is_empty() || target == "/" {
        bail!("store symlink has an unsafe target: {target_path} -> {target}");
    }
    let absolute = target.starts_with('/');
    let mut resolved = if absolute {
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
    if absolute && origin != crate::store::plan::PlanEntryOrigin::Host {
        crate::policy::validate_package_absolute_target(target_path, &resolved.to_string_lossy())?;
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

/// Validates that `path` stays within `store_root`; missing components are allowed.
pub(crate) fn validate_store_path(store_root: &Path, path: &Path) -> Result<()> {
    validate_store_path_inner(store_root, path, true)
}

/// Like `validate_store_path`, but the final component may be a symlink.
pub(crate) fn validate_store_path_parents(store_root: &Path, path: &Path) -> Result<()> {
    validate_store_path_inner(store_root, path, false)
}

pub(crate) fn validate_store_path_inner(
    store_root: &Path,
    path: &Path,
    check_final: bool,
) -> Result<()> {
    let root_meta = match fs::symlink_metadata(store_root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Store root does not exist yet.
            return Ok(());
        }
        other => other.with_context(|| format!("store root {}", store_root.display()))?,
    };
    if !root_meta.is_dir() {
        bail!(
            "store root {} is not a real directory",
            store_root.display()
        );
    }
    let relative = path
        .strip_prefix(store_root)
        .with_context(|| format!("{} is not under {}", path.display(), store_root.display()))?;
    let components: Vec<Component> = relative.components().collect();
    validate_walk(store_root, store_root, &components, 0, check_final)
}

pub(crate) fn validate_walk(
    store_root: &Path,
    current: &Path,
    components: &[Component],
    depth: usize,
    check_final: bool,
) -> Result<()> {
    if depth > 40 {
        bail!(
            "store path symlink resolution exceeds depth limit at {}",
            store_root.display()
        );
    }
    let Some((component, rest)) = components.split_first() else {
        return Ok(());
    };
    let next = current.join(component.as_os_str());
    let meta = match fs::symlink_metadata(&next) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // Missing component: allowed (possibly a dangling package link).
            return Ok(());
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", next.display())),
        Ok(meta) => meta,
    };
    if meta.is_symlink() {
        if !check_final && rest.is_empty() {
            // The final component may be a symlink; its target is validated
            // separately by the caller's link policy.
            return Ok(());
        }
        let target =
            fs::read_link(&next).with_context(|| format!("reading symlink {}", next.display()))?;
        if target.is_absolute() {
            bail!("store path traverses absolute symlink: {}", next.display());
        }
        let base = next.parent().unwrap_or(store_root);
        let resolved = lexical_store_resolve(store_root, base, &target.to_string_lossy())
            .with_context(|| format!("symlink {} -> {}", next.display(), target.display()))?;
        let resolved_components: Vec<Component> = resolved
            .strip_prefix(store_root)
            .unwrap_or(resolved.as_path())
            .components()
            .collect();
        if resolved == next {
            if rest.is_empty() {
                // Final self-referential symlink inside the store: allowed.
                return Ok(());
            }
            bail!("symlink loop at {}", next.display());
        }
        let mut remaining: Vec<Component> = resolved_components;
        remaining.extend_from_slice(rest);
        validate_walk(store_root, store_root, &remaining, depth + 1, check_final)?;
        return Ok(());
    }
    if meta.is_dir() {
        validate_walk(store_root, &next, rest, depth, check_final)?;
    } else if !rest.is_empty() {
        bail!("store path component {} is not a directory", next.display());
    }
    Ok(())
}

/// Resolves `target` inside `store_root` relative to `base`, normalizing
/// `.`/`..` components lexically; the result must stay within `store_root`.
pub(crate) fn lexical_store_resolve(
    store_root: &Path,
    base: &Path,
    target: &str,
) -> Result<PathBuf> {
    let relative = target.trim_start_matches('/');
    if relative.is_empty() {
        bail!("empty store target: {target}");
    }
    let joined = if target.starts_with('/') {
        store_root.join(relative)
    } else {
        base.join(relative)
    };
    // Normalize lexically, keeping the store root prefix intact.
    let root_components: Vec<_> = store_root.components().collect();
    let mut resolved: Vec<Component> = Vec::new();
    for component in joined.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                // Pop the last component after the store root prefix; bail
                // when the pop escapes the root.
                if resolved.len() <= root_components.len() {
                    bail!("store target escapes store root: {target}");
                }
                resolved.pop();
            }
            other => resolved.push(other),
        }
    }
    if resolved[..root_components.len()] != root_components[..] {
        bail!("store target escapes store root: {target}");
    }
    let mut out = PathBuf::new();
    for component in resolved {
        out.push(component.as_os_str());
    }
    Ok(out)
}
