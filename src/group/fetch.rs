//! Fetching missing required Application Group members through the existing
//! distribution package-manager download path.

use anyhow::{bail, Context, Result};
use std::path::PathBuf;

use crate::paths::Paths;

/// Names of required group members recorded as missing in the current snapshot
/// of any group on disk, sorted and de-duplicated.
pub(crate) fn missing_required(paths: &Paths) -> Result<Vec<String>> {
    let mut names: Vec<String> = Vec::new();
    let root = super::model::app_groups_root(paths);
    let entries = match std::fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(names),
        Err(error) => return Err(error).with_context(|| format!("reading {}", root.display())),
    };
    for entry in entries.flatten() {
        let Some(group) = entry.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };
        if !super::model::validate_group_name(&group) {
            continue;
        }
        let Some(snapshot) = super::model::current_snapshot(paths, &group) else {
            continue;
        };
        for member in &snapshot.members {
            if member.required && member.missing && !names.contains(&member.software) {
                names.push(member.software.clone());
            }
        }
    }
    names.sort();
    Ok(names)
}

pub(crate) struct Fetched {
    pub(crate) archives: Vec<PathBuf>,
    /// Keeps the download directory alive while the archives are installed.
    _directory: tempfile::TempDir,
}

/// Downloads archives for the requested member names using the existing
/// distribution backend (apt/dnf/pacman/apk) and verifies that the downloaded
/// package identity matches the requested software name. Nothing is installed
/// on the host.
pub(crate) fn download_members(paths: &Paths, names: &[String]) -> Result<Fetched> {
    let parent = paths.state_dir();
    std::fs::create_dir_all(&parent).with_context(|| format!("creating {}", parent.display()))?;
    let directory = tempfile::tempdir_in(&parent)
        .with_context(|| format!("creating a download directory in {}", parent.display()))?;
    let mut archives = Vec::new();
    for name in names {
        if !crate::recipe::valid_package_name(name) {
            bail!("invalid required Application Group member name: {name}");
        }
        let target = directory.path().join(name);
        let downloaded = crate::distro::acquire::download(name, None, &target)
            .with_context(|| format!("downloading required Application Group member {name}"))?;
        let mut matches: Vec<(String, PathBuf)> = Vec::new();
        for path in downloaded {
            if !crate::commands::install::is_store_archive(&path) {
                continue;
            }
            let Ok(metadata) = crate::store::install::archive_metadata(&path) else {
                continue;
            };
            if metadata.name == *name {
                matches.push((metadata.version, path));
            }
        }
        let Some((_, archive)) = matches.into_iter().max_by(|left, right| {
            crate::resolve::compare_versions(&left.0, &right.0).unwrap_or(std::cmp::Ordering::Equal)
        }) else {
            bail!(
                "required Application Group member {name} was not found in the distribution repositories: no downloaded archive matches the package name"
            );
        };
        archives.push(archive);
    }
    Ok(Fetched {
        archives,
        _directory: directory,
    })
}

#[cfg(test)]
mod tests;
