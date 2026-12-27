//! Assembles a store root from a plan and the CAS.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use super::cas::CasStore;
use super::plan::{PlanEntryKind, StorePlan};

pub(crate) fn assemble_scope(
    plan: &StorePlan,
    cas: &CasStore,
    root: &Path,
    user_scope: bool,
    payload_cas: bool,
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
                if payload_cas {
                    let source = cas.root().join(sha256);
                    if !source.is_file() {
                        bail!("CAS entry is missing: {}", source.display());
                    }
                    crate::file_capability::ensure_absent(&source, "CAS entry before store copy")?;
                    cas.copy_verified_to(sha256, &destination, entry.mode)?;
                } else {
                    copy_verified_source_to(
                        &entry.source,
                        sha256,
                        &destination,
                        entry.mode,
                        entry.original_capability.as_deref(),
                    )?;
                }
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
    super::permissions::validate_assembled_permissions_scope(plan, root, user_scope)?;
    Ok(())
}

pub(crate) fn validate_link(target_path: &str, target: &str) -> Result<()> {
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
    if absolute {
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

fn validate_store_path_inner(store_root: &Path, path: &Path, check_final: bool) -> Result<()> {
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

fn validate_walk(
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

fn copy_verified_source_to(
    source: &Path,
    expected_hash: &str,
    destination: &Path,
    mode: u32,
    expected_capability: Option<&str>,
) -> Result<()> {
    use sha2::{Digest, Sha256};
    use std::io::{Read, Write};
    use std::os::unix::fs::OpenOptionsExt;
    if expected_hash.len() != 64
        || !expected_hash
            .chars()
            .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase())
    {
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
