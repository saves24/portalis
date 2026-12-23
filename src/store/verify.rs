//! Verifying files materialized inside application stores.
//!
//! Store manifests already carry the plan and its file digests. This
//! module checks those manifests without creating a second database; it is
//! the store counterpart to the host package verifier.

use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use crate::paths::Paths;
use crate::store::layout;
use crate::store::plan::{PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan};

fn target_path(root: &Path, entry: &PlanEntry) -> Option<PathBuf> {
    let target = Path::new(&entry.target);
    let relative = target.strip_prefix("/").ok()?;
    if relative.components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return None;
    }
    Some(root.join(relative))
}

fn normalized_target(target: &str) -> Option<String> {
    let path = Path::new(target);
    if !path.is_absolute() {
        return None;
    }
    let mut normalized = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => normalized.push(name),
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    Some(normalized.to_string_lossy().into_owned())
}

fn file_capability_state_problem(
    path: &Path,
    state: crate::file_capability::FileCapabilityState,
) -> Option<String> {
    use crate::file_capability::FileCapabilityState;
    match state {
        FileCapabilityState::Absent => None,
        FileCapabilityState::Present { raw } => Some(format!(
            "{}: unauthorized file capability: {} ({} bytes); \
             default-deny policy blocks execution; remove the xattr or reinstall the package",
            path.display(),
            crate::file_capability::FILE_CAPABILITY_XATTR,
            raw.len()
        )),
        other => Some(format!(
            "{}: file capability check failed: {}; execution is blocked; \
             repair the filesystem or store permissions before retrying",
            path.display(),
            other.description()
        )),
    }
}

fn file_capability_problem(path: &Path) -> Option<String> {
    file_capability_state_problem(path, crate::file_capability::inspect_regular_path(path))
}

fn relative_target_str(target: &str) -> Option<PathBuf> {
    let target = Path::new(target);
    let relative = target.strip_prefix("/").ok()?;
    if relative.components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return None;
    }
    Some(relative.to_path_buf())
}

fn relative_target(entry: &PlanEntry) -> Option<PathBuf> {
    relative_target_str(&entry.target)
}

fn is_root_target(target: &str) -> bool {
    normalized_target(target).as_deref() == Some("/")
}

fn sha256_open_file(file: &mut std::fs::File) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn check_entry(root: Option<&Path>, path: &Path, entry: &PlanEntry) -> Result<Option<String>> {
    use crate::file_capability::open_any_in_root;
    use crate::file_capability::open_regular_in_root;
    use crate::file_capability::readlink_fd;
    let mutable_state = entry.target.starts_with("/etc/") || entry.target.starts_with("/var/");
    let mut confined_file = None;
    let mut confined_any = None;
    let metadata = if let Some(root) = root {
        let Some(relative) = relative_target(entry) else {
            return Ok(Some(format!(
                "{} has an invalid store target {}",
                path.display(),
                entry.target
            )));
        };
        match &entry.kind {
            PlanEntryKind::File { .. } => match open_regular_in_root(root, &relative) {
                Ok(file) => {
                    let state = crate::file_capability::inspect_open_file(&file);
                    if let Some(problem) = file_capability_state_problem(path, state) {
                        return Ok(Some(problem));
                    }
                    let metadata = match file.metadata() {
                        Ok(metadata) => metadata,
                        Err(error) => {
                            return Ok(Some(format!(
                                "{} could not be inspected: {error}",
                                path.display()
                            )));
                        }
                    };
                    confined_file = Some(file);
                    metadata
                }
                Err(state) => {
                    if state == crate::file_capability::FileCapabilityState::NotFound
                        && mutable_state
                    {
                        return Ok(None);
                    }
                    return Ok(Some(
                        file_capability_state_problem(path, state).unwrap_or_else(|| {
                            format!("{} could not be inspected", path.display())
                        }),
                    ));
                }
            },
            PlanEntryKind::Symlink { .. } | PlanEntryKind::Directory => {
                match open_any_in_root(root, &relative) {
                    Ok(file) => {
                        let metadata = match file.metadata() {
                            Ok(metadata) => metadata,
                            Err(error) => {
                                return Ok(Some(format!(
                                    "{} could not be inspected: {error}",
                                    path.display()
                                )));
                            }
                        };
                        confined_any = Some(file);
                        metadata
                    }
                    Err(state) => {
                        if state == crate::file_capability::FileCapabilityState::NotFound
                            && mutable_state
                        {
                            return Ok(None);
                        }
                        return Ok(Some(format!(
                            "{} could not be inspected securely: {}",
                            path.display(),
                            state.description()
                        )));
                    }
                }
            }
        }
    } else {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if mutable_state {
                    return Ok(None);
                }
                return Ok(Some(format!("{} is missing", path.display())));
            }
            Err(error) => {
                return Ok(Some(format!(
                    "{} could not be inspected: {error}",
                    path.display()
                )));
            }
        }
    };
    if !matches!(entry.kind, PlanEntryKind::Symlink { .. }) {
        let actual = metadata.mode() & 0o7777;
        let expected = entry.mode & 0o7777;
        if actual != expected {
            return Ok(Some(format!(
                "{} has mode {:o}, manifest requires {:o}",
                path.display(),
                actual,
                expected
            )));
        }
    }
    match &entry.kind {
        PlanEntryKind::File { sha256 } => {
            if !metadata.file_type().is_file() {
                return Ok(Some(format!("{} is not a regular file", path.display())));
            }
            if confined_file.is_none() {
                if let Some(problem) = file_capability_problem(path) {
                    return Ok(Some(problem));
                }
            }
            if entry.target.starts_with("/var/") || entry.target.starts_with("/etc/") {
                return Ok(None);
            }
            let actual = if let Some(mut file) = confined_file {
                sha256_open_file(&mut file).map_err(anyhow::Error::from)
            } else {
                crate::util::sha256_file(path)
            };
            match actual {
                Ok(actual) if actual.eq_ignore_ascii_case(sha256) => Ok(None),
                Ok(actual) => Ok(Some(format!(
                    "{} has sha256 {actual}, manifest requires {sha256}",
                    path.display()
                ))),
                Err(error) => Ok(Some(format!(
                    "{} could not be hashed: {error}",
                    path.display()
                ))),
            }
        }
        PlanEntryKind::Symlink { target } => {
            if !metadata.file_type().is_symlink() {
                return Ok(Some(format!("{} is not a symbolic link", path.display())));
            }
            let actual = if let Some(file) = confined_any.as_ref() {
                match readlink_fd(file) {
                    Ok(actual) => actual,
                    Err(state) => {
                        return Ok(Some(format!(
                            "{} could not be read: {}",
                            path.display(),
                            state.description()
                        )));
                    }
                }
            } else {
                match std::fs::read_link(path) {
                    Ok(actual) => actual,
                    Err(error) => {
                        return Ok(Some(format!(
                            "{} could not be read: {error}",
                            path.display()
                        )));
                    }
                }
            };
            let Some(actual_text) = actual.to_str() else {
                return Ok(Some(format!(
                    "{} has a non-UTF-8 symlink target",
                    path.display()
                )));
            };
            if let Err(error) = crate::store::root::validate_link(&entry.target, actual_text) {
                return Ok(Some(format!(
                    "{} has an unsafe symlink target {}: {error:#}",
                    path.display(),
                    actual.display()
                )));
            }
            if actual == Path::new(target) {
                Ok(None)
            } else {
                Ok(Some(format!(
                    "{} points to {}, manifest requires {}",
                    path.display(),
                    actual.display(),
                    target
                )))
            }
        }
        PlanEntryKind::Directory => {
            if metadata.file_type().is_dir() {
                Ok(None)
            } else {
                Ok(Some(format!("{} is not a directory", path.display())))
            }
        }
    }
}

fn expected_targets(plan: &StorePlan) -> BTreeSet<String> {
    let mut expected = BTreeSet::new();
    for entry in &plan.entries {
        let Some(target) = normalized_target(&entry.target) else {
            continue;
        };
        let mut current = PathBuf::from("/");
        for component in Path::new(&target).components() {
            if let Component::Normal(name) = component {
                current.push(name);
                expected.insert(current.to_string_lossy().into_owned());
            }
        }
    }
    expected
}

fn extra_files(root: &Path, plan: &StorePlan, store_id: &str, problems: &mut Vec<String>) {
    let mut expected = expected_targets(plan);
    if root.join("etc").exists() {
        expected.insert("/etc".into());
    }
    let walker = walkdir::WalkDir::new(root)
        .follow_links(false)
        .follow_root_links(false)
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            let relative = entry.path().strip_prefix(root).unwrap_or(Path::new(""));
            if relative == Path::new("manifest.json")
                || relative == Path::new("manifest.json.bak")
                || relative == Path::new("etc/os-release")
                || crate::store::plan::is_runtime_path(relative)
            {
                return false;
            }
            true
        });
    for entry in walker {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                problems.push(format!(
                    "STORE {store_id}: could not inspect {}: {error}",
                    root.display()
                ));
                continue;
            }
        };
        if entry.depth() == 0 {
            continue;
        }
        let relative = entry.path().strip_prefix(root).unwrap_or(Path::new(""));
        let Some(target) = normalized_target(&format!("/{}", relative.to_string_lossy())) else {
            continue;
        };
        if expected.contains(&target) {
            continue;
        }
        let kind = if entry.file_type().is_dir() {
            "unrecorded directory"
        } else {
            "unrecorded file"
        };
        problems.push(format!(
            "STORE {store_id} has an {kind}: {}",
            layout::printable(&target)
        ));
    }
}

fn extra_capability_problems(root: &Path, plan: &StorePlan, store_label: &str) -> Vec<String> {
    let mut expected = expected_targets(plan);
    expected.insert("/manifest.json".into());
    expected.insert("/manifest.json.bak".into());
    let mut problems = Vec::new();
    let walker = walkdir::WalkDir::new(root)
        .follow_links(false)
        .follow_root_links(false)
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            let relative = entry.path().strip_prefix(root).unwrap_or(Path::new(""));
            let first = relative
                .components()
                .next()
                .and_then(|component| component.as_os_str().to_str());
            !matches!(first, Some("proc" | "sys" | "dev"))
        });
    for entry in walker {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                problems.push(format!(
                    "{store_label} could not inspect for file capabilities: {error}"
                ));
                continue;
            }
        };
        if entry.depth() == 0 || !entry.file_type().is_file() {
            continue;
        }
        let relative = entry.path().strip_prefix(root).unwrap_or(Path::new(""));
        let Some(target) = normalized_target(&format!("/{}", relative.to_string_lossy())) else {
            continue;
        };
        if expected.contains(&target) {
            continue;
        }
        let state = crate::file_capability::inspect_regular_path(entry.path());
        if let Some(problem) = file_capability_state_problem(Path::new(&target), state) {
            problems.push(format!("{store_label} {problem}"));
        }
    }
    problems
}

fn check_metadata(
    root: &Path,
    plan: &StorePlan,
    store_id: &str,
    problems: &mut Vec<String>,
    user_scope: bool,
) {
    for (target, (uid, gid, mtime)) in &plan.owners {
        if is_root_target(target) {
            continue;
        }
        let Some(relative) = relative_target_str(target) else {
            problems.push(format!(
                "STORE {store_id}: {} has an invalid owner target",
                layout::printable(target)
            ));
            continue;
        };
        let metadata = match crate::file_capability::metadata_in_root(root, &relative) {
            Ok(metadata) => metadata,
            Err(state) => {
                problems.push(format!(
                    "STORE {store_id}: {} could not be inspected securely: {}",
                    layout::printable(target),
                    state.description()
                ));
                continue;
            }
        };
        let owner_matches = if user_scope {
            metadata.uid() == unsafe { libc::geteuid() }
                && metadata.gid() == unsafe { libc::getegid() }
        } else {
            metadata.uid() == *uid && metadata.gid() == *gid
        };
        if !owner_matches {
            problems.push(format!(
                "STORE {store_id}: {} has owner {}:{}, manifest requires {}:{}",
                layout::printable(target),
                metadata.uid(),
                metadata.gid(),
                uid,
                gid
            ));
        }
        let mutable_mtime = target.starts_with("/etc/") || target.starts_with("/var/");
        if !mutable_mtime && metadata.mtime() != *mtime as i64 {
            problems.push(format!(
                "STORE {store_id}: {} has mtime {}, manifest requires {}",
                layout::printable(target),
                metadata.mtime(),
                mtime
            ));
        }
    }
    let mut groups: BTreeMap<(u64, u64), BTreeMap<String, Vec<String>>> = BTreeMap::new();
    for entry in &plan.entries {
        let Some(entry_target) = normalized_target(&entry.target) else {
            continue;
        };
        if entry_target == "/" {
            continue;
        }
        let group = plan
            .hardlinks
            .get(&entry_target)
            .cloned()
            .unwrap_or_else(|| entry_target.clone());
        let Some(relative) = relative_target(entry) else {
            continue;
        };
        let metadata = match crate::file_capability::metadata_in_root(root, &relative) {
            Ok(metadata) => metadata,
            Err(state) => {
                problems.push(format!(
                    "STORE {store_id}: {} hardlink metadata could not be inspected securely: {}",
                    layout::printable(&entry_target),
                    state.description()
                ));
                continue;
            }
        };
        if metadata.file_type().is_file() {
            groups
                .entry((metadata.dev(), metadata.ino()))
                .or_default()
                .entry(group)
                .or_default()
                .push(entry_target);
        }
    }
    for (alias, representative) in &plan.hardlinks {
        if is_root_target(alias) || is_root_target(representative) {
            continue;
        }
        let Some(alias_relative) = relative_target_str(alias) else {
            problems.push(format!(
                "STORE {store_id}: invalid hardlink alias {}",
                layout::printable(alias)
            ));
            continue;
        };
        let Some(representative_relative) = relative_target_str(representative) else {
            problems.push(format!(
                "STORE {store_id}: invalid hardlink representative {}",
                layout::printable(representative)
            ));
            continue;
        };
        let alias_meta = match crate::file_capability::metadata_in_root(root, &alias_relative) {
            Ok(metadata) => metadata,
            Err(state) => {
                problems.push(format!(
                    "STORE {store_id}: hardlink {} could not be inspected securely: {}",
                    layout::printable(alias),
                    state.description()
                ));
                continue;
            }
        };
        let representative_meta =
            match crate::file_capability::metadata_in_root(root, &representative_relative) {
                Ok(metadata) => metadata,
                Err(state) => {
                    problems.push(format!(
                        "STORE {store_id}: hardlink {} could not be inspected securely: {}",
                        layout::printable(representative),
                        state.description()
                    ));
                    continue;
                }
            };
        if alias_meta.dev() != representative_meta.dev()
            || alias_meta.ino() != representative_meta.ino()
        {
            problems.push(format!(
                "STORE {store_id}: hardlink {} does not share an inode with {}",
                layout::printable(alias),
                layout::printable(representative)
            ));
        }
    }
    for inode_group in groups.values() {
        if inode_group.len() > 1 {
            let names: Vec<String> = inode_group.values().flatten().cloned().collect();
            problems.push(format!(
                "STORE {store_id}: unexpected hardlink between {}",
                names
                    .iter()
                    .map(|name| layout::printable(name))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
}

fn check_host_integration(
    paths: &Paths,
    store_id: &str,
    entry: &layout::HostIntegrationEntry,
    problems: &mut Vec<String>,
) -> Result<()> {
    let Some(target) = normalized_target(&entry.path) else {
        problems.push(format!(
            "STORE {store_id} has an invalid host integration path {}",
            layout::printable(&entry.path)
        ));
        return Ok(());
    };
    if target == "/" {
        problems.push(format!(
            "STORE {store_id} has an invalid host integration path /"
        ));
        return Ok(());
    }
    let live = paths.under_path(Path::new(&target));
    if let Ok(metadata) = std::fs::symlink_metadata(&live) {
        if !paths.is_user() && metadata.uid() != 0 {
            problems.push(format!(
                "STORE {} host integration {} must be owned by root",
                store_id,
                layout::printable(&target)
            ));
        }
    }
    // A systemd unit owned by the store's Application Group integration
    // replaces the store-level symlink; that is valid as long as the
    // group snapshot still references this store and unit.
    if crate::group::store_unit_takeover(paths, store_id, &target) {
        return Ok(());
    }
    let expected = PlanEntry {
        source: PathBuf::new(),
        target: target.clone(),
        host_path: None,
        package: None,
        original_mode: None,
        original_capability: None,
        identity: None,
        mode: entry.mode,
        kind: entry.kind.clone(),
        origin: PlanEntryOrigin::Package,
    };
    if let Some(problem) = check_entry(None, &live, &expected)? {
        problems.push(format!(
            "STORE {store_id} host integration {}: {}",
            layout::printable(&target),
            layout::printable(&problem)
        ));
    }
    Ok(())
}

fn check_archived_host_integration(
    paths: &Paths,
    store: &layout::StoreEntry,
    problems: &mut Vec<String>,
) {
    let old_active = store
        .path
        .file_name()
        .and_then(|name| name.to_str())
        .map(|directory| {
            layout::active_store_path(paths, &store.manifest.plan.metadata.name, directory)
        });
    for entry in &store.manifest.host_integration {
        if !super::host_integration::is_managed_host_integration_path(&entry.path) {
            continue;
        }
        let Some(target) = normalized_target(&entry.path) else {
            problems.push(format!(
                "STORE {} archived host integration has an invalid path {}",
                store.id,
                layout::printable(&entry.path)
            ));
            continue;
        };
        let live = paths.under_path(Path::new(&target));
        let metadata = match std::fs::symlink_metadata(&live) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                problems.push(format!(
                    "STORE {} could not inspect archived host integration {}: {error}",
                    store.id,
                    layout::printable(&target)
                ));
                continue;
            }
        };
        if !metadata.file_type().is_symlink() {
            continue;
        }
        let Ok(link) = std::fs::read_link(&live) else {
            problems.push(format!(
                "STORE {} could not read archived host integration symlink {}",
                store.id,
                layout::printable(&target)
            ));
            continue;
        };
        if link.starts_with(&store.path)
            || old_active
                .as_ref()
                .is_some_and(|active| link.starts_with(active))
        {
            problems.push(format!(
                "STORE {} archived host integration {} still points into archived store {}",
                store.id,
                layout::printable(&target),
                layout::printable(&link.to_string_lossy())
            ));
        }
    }
}

fn symlink_store_root_problems(paths: &Paths) -> Vec<String> {
    let mut problems = Vec::new();
    for base in [layout::stores(paths), layout::archive_stores(paths)] {
        let groups = match std::fs::read_dir(&base) {
            Ok(groups) => groups,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                problems.push(format!(
                    "store store-root scan could not read {}: {error}",
                    layout::printable(&base.display().to_string())
                ));
                continue;
            }
        };
        for group in groups.flatten() {
            let group_path = group.path();
            let Ok(metadata) = std::fs::symlink_metadata(&group_path) else {
                continue;
            };
            if metadata.file_type().is_symlink() {
                problems.push(format!(
                    "store store root {} is a symbolic link; refusing verification",
                    layout::printable(&group_path.display().to_string())
                ));
                continue;
            }
            if !metadata.is_dir() {
                continue;
            }
            let Ok(versions) = std::fs::read_dir(&group_path) else {
                continue;
            };
            for version in versions.flatten() {
                let version_path = version.path();
                let Ok(metadata) = std::fs::symlink_metadata(&version_path) else {
                    continue;
                };
                if metadata.file_type().is_symlink() {
                    let label = version
                        .file_name()
                        .into_string()
                        .unwrap_or_else(|_| "store".into());
                    problems.push(format!(
                        "STORE {} store root {} is a symbolic link; refusing verification",
                        label,
                        layout::printable(&version_path.display().to_string())
                    ));
                }
            }
        }
    }
    problems
}

/// Checks only `security.capability` state for manifest-managed files and
/// returns diagnostics with store, package version, path and remedy.
pub(crate) fn file_capability_problems(paths: &Paths) -> Result<Vec<String>> {
    let mut problems = symlink_store_root_problems(paths);
    problems.extend(layout::store_manifest_problems(paths));
    for store in layout::list_entries(paths)? {
        let root = store.path.as_path();
        let name = &store.manifest.plan.metadata.name;
        match std::fs::symlink_metadata(root) {
            Ok(metadata) if metadata.file_type().is_dir() => {}
            Ok(metadata) if metadata.file_type().is_symlink() => {
                problems.push(format!(
                    "STORE {} ({name} {}): store root {} is a symbolic link; refusing verification",
                    store.id,
                    store.manifest.plan.metadata.version,
                    layout::printable(&root.display().to_string())
                ));
                continue;
            }
            Ok(_) => {
                problems.push(format!(
                    "STORE {} ({name} {}): store root {} is not a directory; refusing verification",
                    store.id,
                    store.manifest.plan.metadata.version,
                    layout::printable(&root.display().to_string())
                ));
                continue;
            }
            Err(error) => {
                problems.push(format!(
                    "STORE {} ({name} {}): store root {} could not be inspected: {error}",
                    store.id,
                    store.manifest.plan.metadata.version,
                    layout::printable(&root.display().to_string())
                ));
                continue;
            }
        }
        let version = &store.manifest.plan.metadata.version;
        for entry in &store.manifest.plan.entries {
            if !matches!(entry.kind, PlanEntryKind::File { .. }) {
                continue;
            }
            let Some(relative) = relative_target(entry) else {
                continue;
            };
            let state = crate::file_capability::inspect_regular_in_root(root, &relative);
            if state.is_absent() {
                continue;
            }
            problems.push(format!(
                "STORE {} ({name} {version}): {}: {}; execution blocked: yes; {}",
                store.id,
                entry.target,
                state.description(),
                match state {
                    crate::file_capability::FileCapabilityState::Present { .. } =>
                        "remove unauthorized xattr or reinstall package",
                    crate::file_capability::FileCapabilityState::FileSystemUnsupported =>
                        "move store storage to an xattr-capable filesystem",
                    crate::file_capability::FileCapabilityState::PermissionDenied =>
                        "run diagnostics with sufficient permissions or repair ownership",
                    crate::file_capability::FileCapabilityState::InvalidFormat { .. } =>
                        "repair or remove the malformed xattr",
                    _ => "inspect the path and repair the store",
                }
            ));
        }
        let label = format!("STORE {} ({name} {version})", store.id);
        problems.extend(extra_capability_problems(
            root,
            &store.manifest.plan,
            &label,
        ));
    }
    Ok(problems)
}

/// Structured store integrity check. The returned messages use the same
/// `STORE ...` shape as the CLI verifier and can be consumed by portalisd
/// without printing them from inside the library.
pub(crate) fn inspect(paths: &Paths) -> Result<Vec<String>> {
    let stores = layout::list_entries(paths)?;
    let mut problems = symlink_store_root_problems(paths);
    problems.extend(layout::store_manifest_problems(paths));
    for store in &stores {
        let root = store.path.as_path();
        match std::fs::symlink_metadata(root) {
            Ok(metadata) if metadata.file_type().is_dir() => {}
            Ok(metadata) if metadata.file_type().is_symlink() => {
                problems.push(format!(
                    "STORE {} store root {} is a symbolic link; refusing verification",
                    store.id,
                    layout::printable(&root.display().to_string())
                ));
                continue;
            }
            Ok(_) => {
                problems.push(format!(
                    "STORE {} store root {} is not a directory; refusing verification",
                    store.id,
                    layout::printable(&root.display().to_string())
                ));
                continue;
            }
            Err(error) => {
                problems.push(format!(
                    "STORE {} store root {} could not be inspected: {error}",
                    store.id,
                    layout::printable(&root.display().to_string())
                ));
                continue;
            }
        }
        if let Err(error) = crate::store::permissions::validate_plan_permissions_scope(
            &store.manifest.plan,
            paths.is_user(),
        ) {
            problems.push(format!(
                "STORE {} has unsafe install permissions: {error:#}",
                store.id
            ));
        }
        if let Err(error) = layout::validate_dependency_layers(
            paths,
            Some(&store.id),
            &store.manifest.dependency_layers,
        ) {
            problems.push(format!(
                "STORE {} has invalid dependency layers: {error:#}",
                store.id
            ));
        }
        let tracks_packages = store
            .manifest
            .plan
            .entries
            .iter()
            .any(|entry| entry.package.is_some());
        for entry in &store.manifest.plan.entries {
            if is_root_target(&entry.target) {
                continue;
            }
            if entry.mode & 0o6000 != 0 && tracks_packages {
                problems.push(format!(
                    "STORE {} entry {} has a privileged mode {:o}",
                    store.id,
                    layout::printable(&entry.target),
                    entry.mode
                ));
            }
            let Some(path) = target_path(root, entry) else {
                problems.push(format!(
                    "STORE {} has an invalid target {}",
                    store.id,
                    layout::printable(&entry.target)
                ));
                continue;
            };
            if let Some(problem) = check_entry(Some(root), &path, entry)? {
                problems.push(format!(
                    "STORE {}: {}",
                    store.id,
                    layout::printable(&problem)
                ));
            }
        }
        check_metadata(root, &store.manifest.plan, &store.id, &mut problems, paths.is_user());
        if !store.archived {
            let active = layout::active_id(paths, &store.manifest.plan.metadata.name)?;
            let shared_launcher = layout::launcher_path(paths, &store.manifest);
            for entry in &store.manifest.host_integration {
                let Some(target) = normalized_target(&entry.path) else {
                    check_host_integration(paths, &store.id, entry, &mut problems)?;
                    continue;
                };
                let is_shared_launcher = paths.under_path(Path::new(&target)) == shared_launcher;
                if is_shared_launcher && active.as_deref() != Some(store.id.as_str()) {
                    // A bare/shared launcher belongs to the current active
                    // store.
                    continue;
                }
                check_host_integration(paths, &store.id, entry, &mut problems)?;
            }
        } else {
            check_archived_host_integration(paths, store, &mut problems);
        }
        extra_files(root, &store.manifest.plan, &store.id, &mut problems);
        problems.extend(extra_capability_problems(
            root,
            &store.manifest.plan,
            &format!(
                "STORE {} ({} {})",
                store.id, store.manifest.plan.metadata.name, store.manifest.plan.metadata.version
            ),
        ));
    }
    problems.extend(cas_integrity_problems(paths, &stores));
    Ok(problems)
}

fn cas_integrity_problems(paths: &Paths, stores: &[layout::StoreEntry]) -> Vec<String> {
    use std::collections::BTreeMap;
    let root = layout::cas(paths);
    let mut references: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for store in stores {
        for entry in &store.manifest.plan.entries {
            if !super::cas::manifest_path_tracks_cas(&entry.target) {
                continue;
            }
            if let PlanEntryKind::File { sha256 } = &entry.kind {
                references
                    .entry(sha256.clone())
                    .or_default()
                    .entry(store.id.clone())
                    .or_insert_with(|| entry.target.clone());
            }
        }
    }
    let mut problems = Vec::new();
    let root_issue = match std::fs::symlink_metadata(&root) {
        Ok(metadata) if metadata.file_type().is_dir() && !metadata.file_type().is_symlink() => None,
        Ok(metadata) if metadata.file_type().is_symlink() => Some("is a symbolic link".to_string()),
        Ok(_) => Some("is not a directory".to_string()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Some("is missing".to_string())
        }
        Err(error) => Some(format!("could not be inspected: {error}")),
    };
    if let Some(issue) = root_issue {
        for store in stores {
            if references
                .values()
                .any(|items| items.contains_key(&store.id))
            {
                problems.push(format!(
                    "STORE {} CAS root {} {issue}",
                    store.id,
                    layout::printable(&root.display().to_string())
                ));
            }
        }
        return problems;
    }
    for (hash, owners) in references {
        if hash.len() != 64
            || !hash
                .chars()
                .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase())
        {
            for (id, target) in owners {
                problems.push(format!(
                    "STORE {id} has invalid CAS content hash {:?} for {}",
                    layout::printable(&hash),
                    layout::printable(&target)
                ));
            }
            continue;
        }
        let object = root.join(&hash);
        let issue = match std::fs::symlink_metadata(&object) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Some("is missing".to_string())
            }
            Err(error) => Some(format!("could not be inspected: {error}")),
            Ok(_) => match super::cas::inspect_object(&object, &hash) {
                Ok(()) => None,
                Err(error) => Some(format!("is invalid: {error:#}")),
            },
        };
        if let Some(issue) = issue {
            for (id, target) in owners {
                problems.push(format!(
                    "STORE {id} CAS object {} for {} {issue}",
                    layout::printable(&object.display().to_string()),
                    layout::printable(&target)
                ));
            }
        }
    }
    problems
}

/// Checks every file, directory and symlink recorded by every store
/// manifest, including mode and type changes, and reports unrecorded files
/// outside the runtime-data directories.
pub(crate) fn verify(paths: &Paths) -> Result<usize> {
    let problems = inspect(paths)?;
    for problem in &problems {
        crate::say!("{problem}");
    }
    Ok(problems.len())
}

#[cfg(test)]
mod tests;
