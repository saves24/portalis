use anyhow::{Context, Result};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use super::symlink::canonical_usrmerge_target;

use super::{PlanEntry, PlanEntryKind, PlanEntryOrigin};

pub(crate) fn normalized_symlink_target(link: &str, target: &str) -> String {
    let target_path = Path::new(target);
    let resolved = if target_path.is_absolute() {
        target_path.to_path_buf()
    } else {
        Path::new(link)
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join(target_path)
    };
    let mut normalized = std::path::PathBuf::from("/");
    for component in resolved.components() {
        match component {
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::Normal(name) => normalized.push(name),
            std::path::Component::Prefix(_) => {}
        }
    }
    normalized.to_string_lossy().into_owned()
}

pub(crate) fn is_host_identity_target(target: &str) -> bool {
    matches!(
        target,
        "/etc/passwd"
            | "/etc/group"
            | "/etc/shadow"
            | "/etc/gshadow"
            | "/etc/subuid"
            | "/etc/subgid"
            | "/etc/nsswitch.conf"
            | "/etc/hosts"
            | "/etc/hostname"
            | "/etc/resolv.conf"
    )
}

pub(super) fn plan_entry(
    source: &Path,
    root: Option<&Path>,
    package_origin: bool,
) -> Result<Option<PlanEntry>> {
    let metadata = match fs::symlink_metadata(source) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            crate::util::warn(format_args!(
                "host file {} is listed by the package database but is missing; skipping it",
                source.display()
            ));
            return Ok(None);
        }
        Err(error) => return Err(anyhow::anyhow!("reading {}: {error}", source.display())),
    };
    if root.is_none() && host_source_is_portalis_owned(source) {
        return Ok(None);
    }
    let target = match root {
        Some(root) => {
            let relative = source.strip_prefix(root).with_context(|| {
                format!("mapping {} under {}", source.display(), root.display())
            })?;
            let relative = relative.to_string_lossy();
            if relative.is_empty() {
                return Ok(None);
            }
            format!("/{}", relative.trim_start_matches('/'))
        }
        None => source.to_string_lossy().to_string(),
    };
    let mode = metadata.permissions().mode() & 0o7777;
    let mut original_capability = None;
    let kind = if metadata.is_dir() {
        PlanEntryKind::Directory
    } else if metadata.file_type().is_symlink() {
        let target = fs::read_link(source)
            .map_err(|error| anyhow::anyhow!("reading link {}: {error}", source.display()))?;
        PlanEntryKind::Symlink {
            target: target.to_string_lossy().to_string(),
        }
    } else if metadata.is_file() {
        let capability = match crate::file_capability::inspect_regular_path(source) {
            crate::file_capability::FileCapabilityState::Absent => None,
            crate::file_capability::FileCapabilityState::Present { raw } => {
                Some(crate::file_capability::encode_capability_hex(&raw))
            }
            other => anyhow::bail!(
                "cannot inspect package source {}: {}",
                source.display(),
                other.description()
            ),
        };
        let sha256 = if capability.is_some() {
            crate::store::cas::hash_verified_source_allow_capability(source)?
        } else {
            crate::store::cas::hash_verified_source(source)?
        };
        if capability.is_some() {
            original_capability = capability;
        }
        PlanEntryKind::File { sha256 }
    } else {
        anyhow::bail!("unsupported host file type: {}", source.display());
    };
    let identity = if metadata.file_type().is_file() {
        Some((metadata.dev(), metadata.ino()))
    } else if metadata.file_type().is_symlink() {
        fs::metadata(source)
            .ok()
            .map(|target| (target.dev(), target.ino()))
    } else {
        None
    };
    let target = canonical_usrmerge_target(target);
    Ok(Some(PlanEntry {
        source: source.to_path_buf(),
        target,
        host_path: None,
        package: None,
        original_mode: None,
        original_capability,
        identity,
        mode,
        kind,
        origin: if package_origin {
            PlanEntryOrigin::Package
        } else {
            PlanEntryOrigin::Host
        },
    }))
}

pub(super) fn host_source_is_portalis_owned(source: &Path) -> bool {
    let var_root = Path::new(crate::paths::VAR_ROOT);
    if source.starts_with(var_root) {
        return true;
    }
    let Ok(symlink) = fs::symlink_metadata(source) else {
        return false;
    };
    if !symlink.file_type().is_symlink() {
        return false;
    }
    if let Ok(resolved) = fs::canonicalize(source) {
        return resolved.starts_with(var_root);
    }
    let Ok(link_target) = fs::read_link(source) else {
        return false;
    };
    let joined = if link_target.is_absolute() {
        link_target
    } else {
        source.parent().unwrap_or(Path::new("/")).join(link_target)
    };
    let mut normalized = PathBuf::from("/");
    for component in joined.components() {
        match component {
            Component::ParentDir => {
                normalized.pop();
            }
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => normalized.push(name),
            Component::Prefix(_) => {}
        }
    }
    normalized.starts_with(var_root)
}
