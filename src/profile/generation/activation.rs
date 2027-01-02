//! Activation and host-side effects for profile generations.

mod build;
mod host_sync;
use build::build_generation;
pub(super) use build::rebuild_generation_tree;

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::paths::Paths;
use crate::store::layout;
use crate::util::WriteLock;

use super::super::model::{
    current_generation, current_path, generation_dir, generations_dir, list_generations,
    manifest_path_in_generation, now_unix, profile_dir, profile_name, profiles_root,
    read_current_manifest, write_manifest, ProfileManifest, ProfileMember, PROFILE_SCHEMA,
};
use super::super::tree::build_tree;
use super::generation_target;
pub(crate) use host_sync::{reconcile_host_state, sync_host_state};

/// Points `current` at `generation`; no-op if already active.
pub(super) fn activate_generation(paths: &Paths, name: &str, generation: u64) -> Result<()> {
    if current_generation(paths, name) == Some(generation) {
        return Ok(());
    }
    crate::util::replace_symlink_atomic(
        OsStr::new(&generation_target(generation)),
        &current_path(paths, name),
    )
}

/// Activates `generation`, then syncs host state best-effort.
pub(super) fn activate_and_sync(paths: &Paths, name: &str, generation: u64) -> Result<()> {
    activate_generation(paths, name, generation)?;
    sync_host_state(paths);
    Ok(())
}

fn members_equal(a: &ProfileMember, b: &ProfileMember) -> bool {
    a.name == b.name
        && a.store_id == b.store_id
        && a.version == b.version
        && a.active == b.active
}

pub(crate) fn sync_after_store_change(paths: &Paths, _lock: &WriteLock) -> Result<()> {
    sync_profile(paths, &[], &BTreeSet::new(), _lock)
}

pub(crate) fn sync_after_store_removal(
    paths: &Paths,
    removed: &[String],
    _lock: &WriteLock,
) -> Result<()> {
    let removed: BTreeSet<String> = removed.iter().cloned().collect();
    sync_profile(paths, &[], &removed, _lock)
}

pub(crate) fn reconcile(paths: &Paths, _lock: &WriteLock) -> Result<()> {
    let name = profile_name(paths);
    let current = read_current_manifest(paths, &name)?;
    let entries = crate::store::layout::list_entries(paths)?;

    let has_missing = current.as_ref().is_some_and(|m| {
        m.members
            .iter()
            .any(|member| !entries.iter().any(|e| e.id == member.store_id.as_str()))
    });
    let needs_initial = current.is_none() && !entries.is_empty();

    if has_missing || needs_initial {
        sync_after_store_change(paths, _lock)?;
    } else {
        reconcile_host_state(paths);
    }
    Ok(())
}

pub(crate) fn sync_after_store_change_with(
    paths: &Paths,
    preferred: &[(String, String)],
    _lock: &WriteLock,
) -> Result<()> {
    sync_profile(paths, preferred, &BTreeSet::new(), _lock)
}

fn sync_profile(
    paths: &Paths,
    preferred: &[(String, String)],
    removed: &BTreeSet<String>,
    _lock: &WriteLock,
) -> Result<()> {
    let name = profile_name(paths);
    let dir = profile_dir(paths, &name);

    let current = read_current_manifest(paths, &name)?;
    let all_entries: Vec<layout::StoreEntry> = layout::list_entries(paths)?
        .into_iter()
        .filter(|entry| !removed.contains(&entry.id))
        .collect();

    // Dependency versions follow the application switch: each preferred store's
    // resolved packages are added as preferred stores too, but a dependency
    // another active application pins to a different (or unknown) version is
    // left alone so switching does not override the version in use there.
    // Only pure libraries (no command entries) follow automatically; a
    // dependency that is itself an application keeps its active version.
    let mut effective_preferred: Vec<(String, String)> = preferred.to_vec();
    let explicit_names: BTreeSet<&str> = preferred.iter().map(|(name, _)| name.as_str()).collect();
    let mut pins: Vec<(String, String, String, String)> = Vec::new();
    for (name, store_id) in preferred {
        let Some(store) = all_entries.iter().find(|entry| entry.id == *store_id) else {
            continue;
        };
        for package in &store.manifest.plan.packages {
            let bare = crate::store::depends::base_package_name(&package.name);
            if bare == name
                || explicit_names.contains(bare)
                || pins.iter().any(|(_, b, _, _)| b == bare)
            {
                continue;
            }
            let candidates: Vec<&layout::StoreEntry> = all_entries
                .iter()
                .filter(|entry| {
                    entry.manifest.plan.metadata.name == bare
                        && entry.manifest.plan.metadata.version == package.version
                })
                .collect();
            let Some(chosen) = candidates
                .iter()
                .copied()
                .find(|entry| {
                    layout::active_id(paths, bare)
                        .ok()
                        .flatten()
                        .is_some_and(|active| active == entry.id)
                })
                .or_else(|| candidates.first().copied())
            else {
                continue;
            };
            // Pure-library condition: only follow dependency stores that expose
            // no command entries; application-like dependencies keep their own
            // active version.
            if !layout::launcher_commands(&chosen.manifest).is_empty() {
                continue;
            }
            // If the currently active member for this bare name is itself an
            // application (its store has command entries), do not switch it.
            if let Some(manifest) = &current {
                let active_bare_store = manifest.members.iter().find_map(|member| {
                    if member.active && member.name == bare {
                        all_entries
                            .iter()
                            .find(|entry| entry.id == member.store_id.as_str())
                    } else {
                        None
                    }
                });
                if active_bare_store
                    .is_some_and(|entry| !layout::launcher_commands(&entry.manifest).is_empty())
                {
                    continue;
                }
            }
            pins.push((
                name.clone(),
                bare.to_string(),
                package.version.clone(),
                chosen.id.clone(),
            ));
        }
    }

    // Conflict checks against other active members happen after collection: a
    // dependency another active application pins to a different (or records as
    // a bare entry) version is left alone.
    let pin_names: BTreeSet<&str> = pins.iter().map(|(_, bare, _, _)| bare.as_str()).collect();
    let mut followed_names: BTreeSet<String> = BTreeSet::new();
    for (name, bare, version, store_id) in &pins {
        let mut conflict = false;
        if let Some(manifest) = &current {
            for member in &manifest.members {
                if !member.active
                    || member.name == *name
                    || member.name == *bare
                    || pin_names.contains(member.name.as_str())
                    || explicit_names.contains(member.name.as_str())
                {
                    continue;
                }
                let Some(other) = all_entries
                    .iter()
                    .find(|entry| entry.id == member.store_id.as_str())
                else {
                    continue;
                };
                let recorded = other.manifest.plan.packages.iter().find(|package| {
                    crate::store::depends::base_package_name(&package.name) == bare
                });
                let conflicts = match recorded {
                    Some(recorded) => recorded.version != *version,
                    None => other
                        .manifest
                        .plan
                        .entries
                        .iter()
                        .any(|entry| entry.package.as_deref() == Some(bare.as_str())),
                };
                if conflicts {
                    conflict = true;
                    break;
                }
            }
        }
        if conflict {
            continue;
        }
        if followed_names.insert(bare.clone()) {
            effective_preferred.push((bare.clone(), store_id.clone()));
        }
    }


    let mut names: Vec<String> = Vec::new();
    for entry in &all_entries {
        names.push(entry.manifest.plan.metadata.name.clone());
    }
    if let Some(manifest) = &current {
        for member in &manifest.members {
            names.push(member.name.clone());
        }
    }
    for (name, _) in &effective_preferred {
        names.push(name.clone());
    }
    names.sort();
    names.dedup();

    let mut members: Vec<ProfileMember> = Vec::new();
    let mut entries: Vec<layout::StoreEntry> = Vec::new();
    for name in names {
        let preferred_id = effective_preferred
            .iter()
            .find(|(candidate, _)| candidate == &name)
            .map(|(_, store_id)| store_id);
        let store_id = if let Some(store_id) = preferred_id {
            Some(crate::store::layout::StoreId::parse(store_id)?)
        } else if let Some(manifest) = &current {
            match manifest
                .members
                .iter()
                .find(|member| member.name == name && member.active)
            {
                Some(member) if removed.contains(member.store_id.as_str()) => continue,
                Some(member) => Some(member.store_id.clone()),
                None => continue,
            }
        } else {
            let same_name: Vec<&layout::StoreEntry> = all_entries
                .iter()
                .filter(|entry| entry.manifest.plan.metadata.name == name)
                .collect();
            match same_name.len() {
                0 => continue,
                1 => Some(crate::store::layout::StoreId::parse(&same_name[0].id)?),
                _ => bail!(
                    "ambiguous stores for {}: multiple stores exist; specify a preferred store",
                    name
                ),
            }
        };
        let Some(store_id) = store_id else {
            continue;
        };
        let entry = match all_entries
            .iter()
            .find(|entry| entry.id == store_id.as_str())
        {
            Some(entry) => entry,
            None => {
                if preferred_id.is_some() {
                    bail!("preferred store {} for {} does not exist", store_id, name);
                }
                let has_same_name = all_entries
                    .iter()
                    .any(|entry| entry.manifest.plan.metadata.name == name);
                if has_same_name {
                    bail!("active store {} for {} is missing", store_id, name);
                }
                continue;
            }
        };
        let member_name = entry.manifest.plan.metadata.name.clone();
        entries.push(entry.clone());
        members.push(ProfileMember {
            name: member_name,
            store_id: crate::store::layout::StoreId::parse(&entry.id)?,
            version: entry.manifest.plan.metadata.version.clone(),
            active: true,
        });
    }

    members.sort_by(|a, b| a.name.cmp(&b.name));

    if members.is_empty() {
        if let Err(error) = crate::profile::host_links::cleanup_for_empty_profile(paths) {
            crate::util::warn(format_args!(
                "host link cleanup failed: {error:#}; continuing"
            ));
        }
        if let Err(error) = super::super::cleanup_empty_profile(paths, &name) {
            crate::util::warn(format_args!(
                "profile var directory cleanup failed: {error:#}"
            ));
        }
        match fs::remove_dir_all(&dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("removing {}", dir.display()));
            }
        }
        reconcile_host_state(paths);
        let _ = fs::remove_dir(profiles_root(paths));
        return Ok(());
    }

    let unchanged = match &current {
        Some(manifest) => {
            manifest.members.len() == members.len()
                && manifest
                    .members
                    .iter()
                    .zip(&members)
                    .all(|(a, b)| members_equal(a, b))
        }
        None => false,
    };
    if unchanged {
        reconcile_host_state(paths);
        return Ok(());
    }
    if entries.is_empty() && current.is_none() && !dir.is_dir() {
        return Ok(());
    }

    let mut generations = list_generations(paths, &name)?;
    let mut generation = generations.pop().map_or(1, |max| max + 1);
    while generation_dir(paths, &name, generation).exists() {
        generation += 1;
    }

    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let staging = dir.join(format!(".staging-{}-{generation}", std::process::id()));
    let result = build_generation(paths, &staging, &name, generation, members, entries);
    if let Err(error) = result {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }

    fs::create_dir_all(generations_dir(paths, &name))
        .with_context(|| format!("creating {}", generations_dir(paths, &name).display()))?;
    let target = generation_dir(paths, &name, generation);
    if target.exists() {
        let _ = fs::remove_dir_all(&staging);
        bail!("generation directory {} already exists", target.display());
    }
    fs::rename(&staging, &target)
        .with_context(|| format!("renaming {} to {}", staging.display(), target.display()))?;
    let generations_parent = generations_dir(paths, &name);
    crate::util::sync_dir(&generations_parent)
        .with_context(|| format!("syncing directory {}", generations_parent.display()))?;

    activate_and_sync(paths, &name, generation)?;
    Ok(())
}
