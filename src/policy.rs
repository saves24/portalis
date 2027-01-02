//! Static checks applied to a built package before it is activated.
use crate::build::BuildOutcome;
use crate::recipe::Recipe;
use anyhow::{bail, Context, Result};
use std::path::{Component, Path};

mod targets;
mod trust;
mod walk;


use targets::is_forbidden_package_path;

use targets::validate_sensitive_path;
use trust::check_store_boundary;
use walk::{
    absolute_target, finish_target_validation, normalize, resolve_target_root,
    walk_target_components,
};

/// True when a package path names a host-sensitive or manager location.
pub(crate) fn is_reserved_or_sensitive(path: &str) -> bool {
    targets::is_forbidden_package_path(path)
}

/// Validates an absolute package symlink target against the package namespace
/// and the host-sensitive path table. `/dev/null` is also accepted (used for
/// systemd masking); this is the single authoritative rule for absolute
/// targets outside the package store.
pub(crate) fn validate_package_absolute_target(
    target_path: &str,
    resolved: &str,
) -> anyhow::Result<()> {
    if resolved == "/dev/null" {
        return Ok(());
    }
    let top = resolved
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or("");
    if !matches!(
        top,
        "usr"
            | "etc"
            | "opt"
            | "srv"
            | "var"
            | "lib"
            | "lib32"
            | "lib64"
            | "libx32"
            | "bin"
            | "sbin"
    ) {
        anyhow::bail!("store symlink target leaves the package tree: {target_path} -> {resolved}");
    }
    if is_reserved_or_sensitive(resolved) {
        anyhow::bail!("store symlink points at a host-sensitive path: {target_path} -> {resolved}");
    }
    Ok(())
}

/// Validates a manifest against the live root it will be installed into.
pub fn validate_at(recipe: &Recipe, outcome: &BuildOutcome, target_root: &Path) -> Result<()> {
    for file in &outcome.manifest.files {
        validate_path(&file.path)?;
        validate_sensitive_path(&file.path, Some(&recipe.package.name))?;
        if let Some(target) = &file.link {
            validate_link(
                &file.path,
                target,
                target_root,
                &outcome.store_path,
                &recipe.package.name,
            )?;
        }
    }
    for dir in &outcome.manifest.dirs {
        validate_directory_path(&dir.path)?;
        validate_sensitive_path(&dir.path, Some(&recipe.package.name))?;
    }
    Ok(())
}

/// Validates a directory entry: the same component rules as a file path, but a
/// directory may name a system directory.
pub(crate) fn validate_directory_path(path: &str) -> Result<()> {
    validate_path_components(path)
}

const TOP_LEVEL: [&str; 20] = [
    "etc", "usr", "bin", "sbin", "lib", "lib32", "lib64", "libx32", "boot", "var", "opt", "srv",
    "mnt", "media", "root", "home", "proc", "sys", "dev", "run",
];

/// Normalizes a path for top-level system directory comparisons.
pub(crate) fn normalize_target(path: &str) -> String {
    normalize(path)
}

/// True when `path` names a top-level system directory after normalization.
pub(crate) fn is_system_top_level_path(path: &str) -> bool {
    TOP_LEVEL.contains(&normalize_target(path).as_str())
}

/// True when a single-component store root name is one of the classic
/// system top-level directories (no normalization applied).
pub(crate) fn is_store_root_system_path(top: &str) -> bool {
    matches!(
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
}

fn validate_path(path: &str) -> Result<()> {
    validate_path_components(path)?;
    if is_system_top_level_path(path) {
        bail!("manifest path names a system directory: {path}");
    }
    Ok(())
}

fn validate_path_components(path: &str) -> Result<()> {
    if path.chars().any(char::is_control) {
        bail!("manifest path holds a control character: {path:?}");
    }
    let parsed = Path::new(path);
    if !parsed.is_absolute() {
        bail!("manifest path is not absolute: {path}");
    }
    for component in parsed.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => {
                if name.is_empty() {
                    bail!("manifest path has an empty component: {path}");
                }
            }
            _ => bail!("manifest path has an invalid component: {path}"),
        }
    }
    Ok(())
}

/// Checks a link target against the live root and the package store.
pub(crate) fn validate_link_target(
    target_root: &Path,
    live_path: &str,
    target: &str,
    store_path: Option<&Path>,
    package: Option<&str>,
) -> Result<()> {
    if target.is_empty() || target.chars().any(char::is_control) {
        bail!("link target is empty or holds a control character: {target:?}");
    }
    let target_path = Path::new(target);
    if target_path.is_absolute() && !store_path.is_some_and(|store| target_path.starts_with(store))
    {
        // Absolute targets outside the package store are governed by the
        // shared package absolute-target rule (which also accepts /dev/null).
        return validate_package_absolute_target(live_path, target);
    }
    let target_root = std::fs::canonicalize(target_root)
        .with_context(|| format!("resolving {}", target_root.display()))?;
    let mut walk = resolve_target_root(&target_root, target_path, live_path)?;
    let store =
        store_path.map(|path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()));
    let store_root = store
        .as_ref()
        .and_then(|path| path.parent().map(Path::to_path_buf));
    let require_own_store = check_store_boundary(
        &walk.lexical_target()?,
        store.as_deref(),
        store_root.as_deref(),
        false,
    )?;
    walk_target_components(&mut walk)?;
    finish_target_validation(
        &walk,
        &target_root,
        store.as_deref(),
        store_root.as_deref(),
        require_own_store,
        package,
    )
}

fn validate_link(
    path: &str,
    target: &str,
    target_root: &Path,
    store_path: &Path,
    package: &str,
) -> Result<()> {
    let raw_target = target;
    if target.is_empty() || target.chars().any(char::is_control) {
        bail!("manifest link has an invalid target: {path} -> {target:?}");
    }
    let parsed = Path::new(target);
    let resolved = if parsed.is_absolute() {
        absolute_target(target)
    } else {
        let parent = Path::new(path).parent().unwrap_or(Path::new("/"));
        absolute_target(&format!("{}/{}", parent.display(), target))
    };
    let Some(target) = resolved else {
        bail!("manifest link climbs out of the live root: {path} -> {target}");
    };
    if target == "/" {
        bail!("manifest link points at the live root: {path}");
    }
    let inside_own_store = Path::new(&target).starts_with(store_path);
    if !inside_own_store && is_forbidden_package_path(&target) {
        bail!("manifest link points at a host-sensitive path: {path} -> {target}");
    }
    validate_link_target(
        target_root,
        path,
        raw_target,
        Some(store_path),
        Some(package),
    )?;
    Ok(())
}
