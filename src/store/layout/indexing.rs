//! Store index, CAS references and layout path helpers.

use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

use super::entries::sort_entries;
use super::manifest::read_manifest_file;
use super::types::*;
use super::{list_entries, printable, stores};

use crate::paths::Paths;

/// Reads every published store manifest, failing on the first unreadable,
/// invalid or misplaced store.
pub(crate) fn list_entries_strict(paths: &Paths) -> Result<Vec<StoreEntry>> {
    let mut found = Vec::new();
    collect_entries_strict(&stores(paths), &mut found)?;
    sort_entries(&mut found);
    Ok(found)
}

fn collect_entries_strict(root: &Path, found: &mut Vec<StoreEntry>) -> Result<()> {
    let groups = match fs::read_dir(root) {
        Ok(groups) => groups,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", root.display())),
    };
    for group in groups {
        let group = group?;
        let group_path = group.path();
        let Some(group_name) = group_path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if group_name.starts_with('.') || !group.file_type()?.is_dir() {
            continue;
        }
        let versions = fs::read_dir(&group_path)
            .with_context(|| format!("reading {}", group_path.display()))?;
        for version in versions {
            let version = version?;
            let path = version.path();
            let Some(dir_name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if dir_name.starts_with('.') || !version.file_type()?.is_dir() {
                continue;
            }
            let manifest_path = path.join("manifest.json");
            let manifest = read_manifest_file(&manifest_path).with_context(|| {
                format!(
                    "store manifest {} could not be read while collecting CAS references",
                    manifest_path.display()
                )
            })?;
            if manifest.plan.metadata.name != group_name {
                bail!(
                    "store {} is stored under {}, but its manifest names {}",
                    manifest.id,
                    group_path.display(),
                    manifest.plan.metadata.name
                );
            }
            found.push(StoreEntry {
                id: manifest.id.clone(),
                manifest,
                path,
            });
        }
    }
    Ok(())
}

/// Lists store manifest errors without hiding the valid stores.
pub(crate) fn store_manifest_problems(paths: &Paths) -> Vec<String> {
    let mut problems = Vec::new();
    let mut seen_ids: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    for base in [stores(paths)] {
        let groups = match fs::read_dir(&base) {
            Ok(groups) => groups,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                problems.push(format!(
                    "store manifest scan could not read {}: {error}",
                    printable(&base.display().to_string())
                ));
                continue;
            }
        };
        for group in groups.flatten() {
            let group_path = group.path();
            let Some(group_name) = group_path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if group_name.starts_with('.') {
                continue;
            }
            let Ok(metadata) = fs::symlink_metadata(&group_path) else {
                continue;
            };
            if !metadata.file_type().is_dir() {
                continue;
            }
            let Ok(versions) = fs::read_dir(&group_path) else {
                continue;
            };
            for version in versions.flatten() {
                let path = version.path();
                let Some(dir_name) = path.file_name().and_then(|name| name.to_str()) else {
                    continue;
                };
                if dir_name.starts_with('.') {
                    continue;
                }
                let Ok(metadata) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    continue;
                }
                let manifest_path = path.join("manifest.json");
                match read_manifest_file(&manifest_path) {
                    Ok(manifest) => {
                        if manifest.plan.metadata.name != group_name {
                            problems.push(format!(
                                "STORE {} manifest {} names {}, but is stored under {}",
                                printable(&manifest.id),
                                printable(&manifest_path.display().to_string()),
                                printable(&manifest.plan.metadata.name),
                                printable(&group_path.display().to_string())
                            ));
                        }
                        if let Some(first) = seen_ids
                            .insert(manifest.id.clone(), manifest_path.display().to_string())
                        {
                            problems.push(format!(
                                "STORE {} appears in multiple store locations: {} and {}",
                                printable(&manifest.id),
                                printable(&first),
                                printable(&manifest_path.display().to_string())
                            ));
                        }
                    }
                    Err(error) => problems.push(format!(
                        "STORE {} manifest {} could not be read: {error:#}",
                        printable(dir_name),
                        printable(&manifest_path.display().to_string())
                    )),
                }
            }
        }
    }
    problems
}

/// Resolves a published store's version directory by its full ID.
pub(crate) fn directory(paths: &Paths, id: &str) -> PathBuf {
    if let Ok(entries) = list_entries(paths) {
        if let Some(entry) = entries.into_iter().find(|entry| entry.id == id) {
            return entry.path;
        }
    }
    stores(paths).join(id)
}

pub(crate) fn root(paths: &Paths, id: &str) -> PathBuf {
    directory(paths, id)
}


/// Resolves the active store for `name` from the current profile manifest.
pub(crate) fn active_id(paths: &Paths, name: &str) -> Result<Option<String>> {
    crate::profile::active_store_id(paths, name)
}

/// Entries for one software name: the active store first, then the rest
/// from the highest version down, breaking ties by store id.
pub(crate) fn named_entries(paths: &Paths, name: &str) -> Result<Vec<StoreEntry>> {
    let requested = crate::store::depends::base_package_name(name);
    let entries: Vec<StoreEntry> = list_entries(paths)?
        .into_iter()
        .filter(|entry| entry.manifest.plan.metadata.name == requested)
        .collect();
    Ok(sort_ranked_entries(paths, requested, entries))
}

/// Entries whose manifest provides `name`, ordered like `named_entries`.
pub(crate) fn provides_entries(paths: &Paths, name: &str) -> Result<Vec<StoreEntry>> {
    let entries: Vec<StoreEntry> = list_entries(paths)?
        .into_iter()
        .filter(|entry| {
            crate::store::depends::package_provides(
                &entry.manifest.plan.metadata.provides,
                name,
            )
        })
        .collect();
    Ok(sort_ranked_entries(paths, name, entries))
}

fn sort_ranked_entries(paths: &Paths, name: &str, mut entries: Vec<StoreEntry>) -> Vec<StoreEntry> {
    let requested = crate::store::depends::base_package_name(name);
    let active = crate::profile::active_store_id(paths, requested)
        .ok()
        .flatten();
    entries.sort_by(|left, right| {
        let left_active = active.as_deref() == Some(left.id.as_str());
        let right_active = active.as_deref() == Some(right.id.as_str());
        right_active
            .cmp(&left_active)
            .then_with(|| {
                let format = right
                    .manifest
                    .plan
                    .package_lifecycle
                    .first()
                    .map(|lifecycle| lifecycle.format)
                    .unwrap_or(crate::store::PackageFormat::Deb);
                crate::store::depends::version_order(
                    format,
                    &right.manifest.plan.metadata.version,
                    &left.manifest.plan.metadata.version,
                )
                .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| left.id.cmp(&right.id))
    });
    entries
}

/// Finds one store by its user-facing selector.
pub(crate) fn find_selector(paths: &Paths, value: &str) -> Result<StoreEntry> {
    let (name, short) = parse_selector(value)?;
    let matches = |entry: &&StoreEntry| entry.name() == name && short_id(&entry.id) == short;
    let entries = list_entries(paths)?;
    let active: Vec<_> = entries.iter().filter(matches).collect();
    match active.len() {
        1 => Ok(active[0].clone()),
        0 => anyhow::bail!("no store for {value}"),
        _ => anyhow::bail!("store selector is ambiguous: {value}"),
    }
}
