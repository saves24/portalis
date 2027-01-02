//! Debian host package lookup helpers.

use super::super::types::HostPackage;
use crate::paths::Paths;
use crate::store::depends::VersionConstraint;
use crate::store::layout;
use anyhow::{bail, Result};
use std::path::Path;

use super::{DownloadCache, DownloadedArchive};

use crate::store::depends::version_satisfies;

/// Finds a dependency provider among installed Portalis stores. Package names
/// are matched on the bare name (before any `:` suffix), preferring the store
/// active in the current profile, and the version constraint (when present)
/// must be satisfied. Performs no downloads and no writes.
pub(crate) fn installed_store_package(
    paths: &Paths,
    name: &str,
    constraint: Option<&VersionConstraint>,
) -> Result<Option<HostPackage>> {
    let requested = crate::store::depends::base_package_name(name);
    let mut entries = layout::named_entries(paths, requested)?;
    if entries.is_empty() {
        entries = layout::provides_entries(paths, requested)?;
    }
    let Some(entry) = entries.into_iter().next() else {
        return Ok(None);
    };
    if let Some(constraint) = constraint {
        let Some(format) = entry
            .manifest
            .plan
            .package_lifecycle
            .first()
            .map(|lifecycle| lifecycle.format)
        else {
            bail!(
                "store {} has no recorded package format; cannot evaluate version constraint",
                entry.id
            );
        };
        if !version_satisfies(format, &entry.manifest.plan.metadata.version, constraint)? {
            return Ok(None);
        }
    }
    let root = entry.path.clone();
    let mut files = Vec::new();
    for item in entry.manifest.package_entries() {
        if !item.target.starts_with('/') || item.target == "/" {
            continue;
        }
        files.push(root.join(item.target.trim_start_matches('/')));
    }
    Ok(Some(HostPackage {
        name: entry.manifest.plan.metadata.name.clone(),
        version: entry.manifest.plan.metadata.version.clone(),
        depends: entry.manifest.plan.metadata.depends.clone(),
        files,
        root: Some(root),
    }))
}

pub(crate) fn cached_archive<'a>(
    cache: &'a DownloadCache,
    name: &str,
    constraint: Option<&VersionConstraint>,
) -> Result<Option<&'a DownloadedArchive>> {
    for item in &cache.archives {
        if item.name == name {
            if let Some(constraint) = constraint {
                if !version_satisfies(item.format, &item.version, constraint)? {
                    continue;
                }
            }
            return Ok(Some(item));
        }
        let mut matched = false;
        for dependency in &item.provides {
            if crate::store::depends::alternatives_provide(
                dependency, name, constraint, item.format,
            )? {
                matched = true;
                break;
            }
        }
        if matched {
            return Ok(Some(item));
        }
    }
    Ok(None)
}

pub(super) fn looks_like_package(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("");
    name.ends_with(".deb")
        || name.ends_with(".rpm")
        || name.ends_with(".pkg.tar")
        || name.ends_with(".pkg.tar.zst")
        || name.ends_with(".pkg.tar.xz")
        || name.ends_with(".pkg.tar.gz")
        || name.ends_with(".pkg.tar.bz2")
}

pub(super) fn missing_package_error(error: &anyhow::Error) -> bool {
    let message = format!("{error:#}").to_ascii_lowercase();
    [
        "unable to locate package",
        "has no installation candidate",
        "no match for argument",
        "no packages marked for download",
        "target not found",
        "unable to select packages",
        "no such package",
        "no package \"",
    ]
    .iter()
    .any(|needle| message.contains(needle))
}

