//! Store entry target, capability and integrity checks.

use anyhow::Result;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use crate::store::plan::{PlanEntry, PlanEntryKind};

pub(super) fn target_path(root: &Path, entry: &PlanEntry) -> Option<PathBuf> {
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

pub(super) fn normalized_target(target: &str) -> Option<String> {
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

pub(super) fn file_capability_state_problem(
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

pub(super) fn file_capability_problem(path: &Path) -> Option<String> {
    file_capability_state_problem(path, crate::file_capability::inspect_regular_path(path))
}

pub(super) fn relative_target_str(target: &str) -> Option<PathBuf> {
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

pub(super) fn relative_target(entry: &PlanEntry) -> Option<PathBuf> {
    relative_target_str(&entry.target)
}

pub(super) fn is_root_target(target: &str) -> bool {
    normalized_target(target).as_deref() == Some("/")
}

pub(super) fn sha256_open_file(file: &mut std::fs::File) -> std::io::Result<String> {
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

pub(super) fn check_entry(
    root: Option<&Path>,
    path: &Path,
    mut cache: Option<&mut super::hash_cache::HashCache>,
    validated_parents: &mut std::collections::BTreeMap<PathBuf, Option<String>>,
    entry: &PlanEntry,
) -> Result<Option<String>> {
    use crate::file_capability::open_any_in_root;
    use crate::file_capability::open_regular_in_root;
    use crate::file_capability::readlink_fd;
    let mutable_state = entry.target.starts_with("/etc/") || entry.target.starts_with("/var/");
    let mut confined_file = None;
    let mut confined_any = None;
    let metadata = if let Some(root) = root {
        let parent = path.parent().unwrap_or(path);
        let parent_problem = if let Some(problem) = validated_parents.get(parent) {
            problem.clone()
        } else {
            let problem = crate::store::root::validate_store_path_parents(root, path)
                .err()
                .map(|error| format!("{error:#}"));
            validated_parents.insert(parent.to_path_buf(), problem.clone());
            problem
        };
        if let Some(error) = parent_problem {
            return Ok(Some(format!(
                "{} traverses an unsafe store path: {error}",
                path.display()
            )));
        }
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
            if let Some(hit) = cache.as_mut().and_then(|slot| slot.lookup(path, &metadata)) {
                return Ok(if hit.eq_ignore_ascii_case(sha256) {
                    None
                } else {
                    Some(format!(
                        "{} has sha256 {hit}, manifest requires {sha256}",
                        path.display()
                    ))
                });
            }
            let actual = if let Some(mut file) = confined_file {
                sha256_open_file(&mut file).map_err(anyhow::Error::from)
            } else {
                crate::util::sha256_file(path)
            };
            if let Ok(digest) = actual.as_ref() {
                if let Some(slot) = cache.as_mut() {
                    slot.insert(path, &metadata, digest);
                }
            }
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
