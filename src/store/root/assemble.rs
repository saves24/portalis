//! Store root assembly and source copying.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::{lchown, symlink, MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use super::*;
use crate::store::plan::{PlanEntryKind, StorePlan};


/// Hard-links a verified dependency-layer file from its provider store.
/// Returns false when the source cannot be shared (mode or content mismatch,
/// or the filesystem refused the link) so the caller falls back to copying.
fn link_verified_file(source: &Path, sha256: &str, destination: &Path, mode: u32) -> Result<bool> {
    let metadata = match fs::symlink_metadata(source) {
        Ok(metadata) if metadata.is_file() => metadata,
        _ => return Ok(false),
    };
    if metadata.permissions().mode() & 0o7777 != mode {
        return Ok(false);
    }
    if crate::util::sha256_file(source)? != sha256 {
        return Ok(false);
    }
    Ok(fs::hard_link(source, destination).is_ok())
}

pub(crate) fn assemble_scope(plan: &StorePlan, root: &Path, user_scope: bool) -> Result<()> {
    crate::store::permissions::validate_plan_permissions_scope(plan, user_scope)?;
    let mut verified_dirs = std::collections::HashSet::new();
    ensure_directory_tree_cached(root, &mut verified_dirs)?;
    for entry in &plan.entries {
        let dependency_layer = entry
            .package
            .as_deref()
            .is_some_and(|package| package != plan.metadata.name);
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
        let destination = destination(root, &entry.target, &mut verified_dirs)?;
        match &entry.kind {
            PlanEntryKind::Directory => {
                ensure_directory_tree_cached(&destination, &mut verified_dirs)?;
                fs::set_permissions(
                    &destination,
                    fs::Permissions::from_mode(if dependency_layer {
                        entry.mode | 0o700
                    } else {
                        entry.mode
                    }),
                )
                .with_context(|| format!("setting permissions on {}", destination.display()))?;
                normalize_store_owner(&destination)?;
            }
            PlanEntryKind::File { sha256 } => {
                ensure_destination_absent(&destination)?;
                // Dependency-layer files served by another store are shared by
                // hard link instead of copied; /etc and /var stay private so
                // lifecycle scripts cannot mutate the provider store.
                let shared_layer = dependency_layer
                    && entry.origin == crate::store::plan::PlanEntryOrigin::Package
                    && entry.original_capability.is_none()
                    && !entry.target.starts_with("/etc")
                    && !entry.target.starts_with("/var");
                if !(shared_layer
                    && link_verified_file(&entry.source, sha256, &destination, entry.mode)?)
                {
                    copy_verified_source_to(
                        &entry.source,
                        sha256,
                        &destination,
                        if dependency_layer {
                            entry.mode | 0o200
                        } else {
                            entry.mode
                        },
                        entry.original_capability.as_deref(),
                    )?;
                }
                normalize_store_owner(&destination)?;
            }
            PlanEntryKind::Symlink { target } => {
                validate_link_for_origin(&entry.target, target, entry.origin)?;
                ensure_destination_absent(&destination)?;
                symlink(target, &destination)
                    .with_context(|| format!("creating symlink {}", destination.display()))?;
                normalize_store_owner(&destination)?;
            }
        }
    }
    let mut capability_dirs = std::collections::HashSet::new();
    for entry in &plan.entries {
        let Some(hex) = entry.original_capability.as_deref() else {
            continue;
        };
        let raw = crate::file_capability::decode_capability_hex(hex)
            .with_context(|| format!("decoding the capability for store entry {}", entry.target))?;
        let destination = destination(root, &entry.target, &mut capability_dirs)?;
        crate::file_capability::set_file_capability(&destination, &raw)
            .with_context(|| format!("applying the capability to {}", destination.display()))?;
    }
    let expected = plan.expected_capabilities()?;
    crate::file_capability::ensure_tree_capabilities(root, &expected, "assembled store")?;
    if !user_scope {
        restore_privilege_modes(plan, root)?;
    }
    crate::store::permissions::validate_assembled_permissions_scope(plan, root, user_scope)?;
    Ok(())
}

/// Restore the original setuid/setgid bits recorded in the manifest
/// only after ownership and capabilities have been applied. Track
/// already-restored inodes so aliases share one permission update.
pub(crate) fn restore_privilege_modes(plan: &StorePlan, root: &Path) -> Result<()> {
    let mut verified_dirs = std::collections::HashSet::new();
    let mut restored_inodes: std::collections::HashSet<(u64, u64)> =
        std::collections::HashSet::new();
    for entry in &plan.entries {
        let Some(original_mode) = entry.original_mode else {
            continue;
        };
        if matches!(entry.kind, PlanEntryKind::Symlink { .. }) {
            continue;
        }
        if Path::new(&entry.target)
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::CurDir))
        {
            continue;
        }
        let destination = destination(root, &entry.target, &mut verified_dirs)?;
        let metadata = fs::symlink_metadata(&destination)
            .with_context(|| format!("reading assembled store entry {}", destination.display()))?;
        if !metadata.file_type().is_file() && !metadata.file_type().is_dir() {
            continue;
        }
        if !restored_inodes.insert((metadata.dev(), metadata.ino())) {
            continue;
        }
        fs::set_permissions(
            &destination,
            fs::Permissions::from_mode(original_mode & 0o7777),
        )
        .with_context(|| format!("restoring permissions on {}", destination.display()))?;
    }
    Ok(())
}

pub(crate) fn normalize_store_owner(path: &Path) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting ownership on {}", path.display()))?;
    if metadata.uid() == 0 && metadata.gid() == 0 {
        return Ok(());
    }
    lchown(path, Some(0), Some(0))
        .with_context(|| format!("normalizing ownership on {}", path.display()))
}

pub(crate) fn copy_verified_source_to(
    source: &Path,
    expected_hash: &str,
    destination: &Path,
    mode: u32,
    expected_capability: Option<&str>,
) -> Result<()> {
    use sha2::{Digest, Sha256};
    use std::io::{Read, Write};
    use std::os::unix::fs::OpenOptionsExt;
    if expected_hash.len() != 64 || !expected_hash.chars().all(crate::util::is_lower_hex_digit) {
        bail!("invalid CAS content hash");
    }
    if source.as_os_str().is_empty() {
        bail!("package payload source is missing");
    }
    let mut input = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(source)
        .with_context(|| format!("opening package payload source {}", source.display()))?;
    if !input.metadata()?.is_file() {
        bail!(
            "package payload source is not a regular file: {}",
            source.display()
        );
    }
    match crate::file_capability::inspect_open_file(&input) {
        crate::file_capability::FileCapabilityState::Absent => {}
        crate::file_capability::FileCapabilityState::Present { raw } => {
            let allowed = expected_capability
                .and_then(|encoded| crate::file_capability::decode_capability_hex(encoded).ok())
                .is_some_and(|expected| expected == raw);
            if !allowed {
                bail!(
                    "package payload source {} carries undeclared security.capability",
                    source.display()
                );
            }
        }
        other => bail!(
            "package payload source {} could not be inspected safely: {}",
            source.display(),
            other.description()
        ),
    }
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(destination)
        .with_context(|| format!("creating store file {}", destination.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = input.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        output.write_all(&buffer[..read])?;
    }
    let actual = format!("{:x}", hasher.finalize());
    if actual != expected_hash {
        drop(output);
        let _ = fs::remove_file(destination);
        bail!(
            "package payload source {} does not match its content hash (expected {expected_hash}, got {actual})",
            source.display()
        );
    }
    drop(output);
    fs::set_permissions(destination, fs::Permissions::from_mode(mode))
        .with_context(|| format!("setting permissions on {}", destination.display()))?;
    crate::file_capability::ensure_absent(destination, "store file")?;
    Ok(())
}

pub(crate) fn ensure_destination_absent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => bail!("store destination already exists: {}", path.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}

pub(crate) fn resolve_usrmerge(root: &Path, relative: PathBuf) -> PathBuf {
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

pub(crate) fn destination(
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

pub(crate) fn ensure_directory_tree_cached(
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
