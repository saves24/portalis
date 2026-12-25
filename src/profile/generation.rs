//! Generation lifecycle for the default profile.
//!
//! Layout: `generations/<n>/` holds immutable snapshots (`manifest.json`,
//! `sw/` tree); `current` -> `generations/<n>` selects the active generation.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::paths::Paths;
use crate::store::layout;
use crate::util::WriteLock;

use super::model::{
    current_generation, current_path, generation_dir, generations_dir, list_generations,
    manifest_path_in_generation, now_unix, profile_dir, profile_name, profiles_root,
    read_current_manifest, read_manifest, scope, write_manifest, ProfileManifest, ProfileMember,
    PROFILE_SCHEMA,
};
use super::tree::build_tree;

/// Returns the store id of the active member named `name`; `None` if none is
/// active. Bails on duplicate active members.
pub(crate) fn active_store_id(paths: &Paths, name: &str) -> Result<Option<String>> {
    let current = read_current_manifest(paths, &profile_name(paths))?;
    let mut active = current
        .into_iter()
        .flat_map(|manifest| manifest.members)
        .filter(|member| member.name == name && member.active);
    let first = active.next();
    if active.next().is_some() {
        bail!("multiple active profile members for {name}");
    }
    Ok(first.map(|member| member.store_id))
}

/// Returns the store ids of all active members.
pub(crate) fn active_store_ids(paths: &Paths) -> Result<std::collections::BTreeSet<String>> {
    let current = read_current_manifest(paths, &profile_name(paths))?;
    let ids = current
        .into_iter()
        .flat_map(|manifest| manifest.members)
        .filter(|member| member.active)
        .map(|member| member.store_id)
        .collect();
    Ok(ids)
}

/// Atomically replaces the symlink at `link` with one pointing at `target`
/// via a temporary symlink and rename.
fn write_symlink_atomic(target: &OsStr, link: &Path) -> Result<()> {
    let tmp = link.with_file_name(format!(
        ".{}.tmp-{}",
        link.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "link".to_string()),
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp);
    symlink(target, &tmp).with_context(|| format!("creating symlink {}", tmp.display()))?;
    fs::rename(&tmp, link)
        .with_context(|| format!("renaming {} to {}", tmp.display(), link.display()))?;
    if let Some(parent) = link.parent() {
        crate::util::sync_dir(parent)
            .with_context(|| format!("syncing directory {}", parent.display()))?;
    }
    Ok(())
}

fn generation_target(generation: u64) -> String {
    format!("generations/{generation}")
}

/// Points `current` at `generation`; no-op if already active.
fn activate_generation(paths: &Paths, name: &str, generation: u64) -> Result<()> {
    if current_generation(paths, name) == Some(generation) {
        return Ok(());
    }
    write_symlink_atomic(
        OsStr::new(&generation_target(generation)),
        &current_path(paths, name),
    )
}

/// Returns the largest generation number below `current`, or `None` if none.
fn previous_generation_number(
    paths: &Paths,
    name: &str,
    current: Option<u64>,
) -> Result<Option<u64>> {
    let Some(current) = current else {
        return Ok(None);
    };
    let generations = list_generations(paths, name)?;
    Ok(generations.iter().rev().find(|n| **n < current).copied())
}

/// One row of the generation listing.
#[derive(Debug, Clone)]
pub(crate) struct GenerationRow {
    pub(crate) number: u64,
    pub(crate) current: bool,
    pub(crate) previous: bool,
    pub(crate) created_at: Option<u64>,
}

/// Restores `link` to the given generation, or removes it when `None`.
fn restore_symlink(link: &Path, generation: Option<u64>) -> Result<()> {
    match generation {
        Some(generation) => {
            write_symlink_atomic(OsStr::new(&generation_target(generation)), link)?;
        }
        None => match fs::remove_file(link) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("removing {}", link.display()));
            }
        },
    }
    Ok(())
}

fn members_equal(a: &ProfileMember, b: &ProfileMember) -> bool {
    a.name == b.name
        && a.store_id == b.store_id
        && a.version == b.version
        && a.active == b.active
        && a.priority == b.priority
}

/// Rebuilds the default profile from all active stores and commits a new
/// generation when content changed.
pub(crate) fn sync_after_store_change(paths: &Paths, _lock: &WriteLock) -> Result<()> {
    sync_after_store_change_with(paths, &[], _lock)
}

/// Reconciles the profile with the store: rebuilds when stores are missing
/// or the profile is uninitialized, otherwise repairs host links.
pub(crate) fn reconcile(paths: &Paths, _lock: &WriteLock) -> Result<()> {
    let name = profile_name(paths);
    let current = read_current_manifest(paths, &name)?;
    let entries = crate::store::layout::list_entries(paths)?;

    let has_missing = current.as_ref().is_some_and(|m| {
        m.members
            .iter()
            .any(|member| !entries.iter().any(|e| e.id == member.store_id))
    });
    let needs_initial = current.is_none() && !entries.is_empty();

    if has_missing || needs_initial {
        sync_after_store_change(paths, _lock)?;
    } else {
        crate::profile::host_links::sync(paths)?;
    }
    Ok(())
}

/// Like `sync_after_store_change`, with preferred `(name, store_id)`
/// overrides; missing preferred or vanished current stores bail.
pub(crate) fn sync_after_store_change_with(
    paths: &Paths,
    preferred: &[(String, String)],
    _lock: &WriteLock,
) -> Result<()> {
    let name = profile_name(paths);
    let dir = profile_dir(paths, &name);

    let current = read_current_manifest(paths, &name)?;
    let all_entries = layout::list_entries(paths)?;

    // Collect software names from store entries, manifest members, and
    // preferred pairs, sorted and deduplicated.
    let mut names: Vec<String> = Vec::new();
    for entry in &all_entries {
        names.push(entry.manifest.plan.metadata.name.clone());
    }
    if let Some(manifest) = &current {
        for member in &manifest.members {
            names.push(member.name.clone());
        }
    }
    for (name, _) in preferred {
        names.push(name.clone());
    }
    names.sort();
    names.dedup();

    let mut members: Vec<ProfileMember> = Vec::new();
    let mut entries: Vec<layout::StoreEntry> = Vec::new();
    for name in names {
        let preferred_id = preferred
            .iter()
            .find(|(candidate, _)| candidate == &name)
            .map(|(_, store_id)| store_id);
        let store_id = if let Some(store_id) = preferred_id {
            Some(store_id.clone())
        } else if let Some(manifest) = &current {
            match manifest
                .members
                .iter()
                .find(|member| member.name == name && member.active)
            {
                Some(member) => Some(member.store_id.clone()),
                None => continue,
            }
        } else {
            // Initial profile: the sole store with this name establishes the
            // generation; zero skips, multiple bail as ambiguous.
            let same_name: Vec<&layout::StoreEntry> = all_entries
                .iter()
                .filter(|entry| entry.manifest.plan.metadata.name == name)
                .collect();
            match same_name.len() {
                0 => continue,
                1 => Some(same_name[0].id.clone()),
                _ => bail!(
                    "ambiguous stores for {}: multiple stores exist; specify a preferred store",
                    name
                ),
            }
        };
        let Some(store_id) = store_id else {
            continue;
        };
        let entry = match all_entries.iter().find(|entry| entry.id == store_id) {
            Some(entry) => entry,
            None => {
                if preferred_id.is_some() {
                    bail!("preferred store {} for {} does not exist", store_id, name);
                }
                // Drops vanished active members; bails if another store shares the name.
                let has_same_name = all_entries
                    .iter()
                    .any(|entry| entry.manifest.plan.metadata.name == name);
                if has_same_name {
                    bail!("active store {} for {} is missing", store_id, name);
                }
                continue;
            }
        };
        entries.push(entry.clone());
        members.push(ProfileMember {
            name: entry.manifest.plan.metadata.name.clone(),
            store_id: entry.id.clone(),
            version: entry.manifest.plan.metadata.version.clone(),
            active: true,
            priority: 0,
        });
    }

    members.sort_by(|a, b| a.name.cmp(&b.name));

    if members.is_empty() {
        // Empty profile: remove the profile directory, then re-sync host
        // links and opportunistically remove an empty profiles root.
        match fs::remove_dir_all(&dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("removing {}", dir.display()));
            }
        }
        crate::profile::host_links::sync(paths)?;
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
        crate::profile::host_links::sync(paths)?;
        return Ok(());
    }
    if entries.is_empty() && current.is_none() && !dir.is_dir() {
        return Ok(());
    }

    // Next generation number: one past the highest existing one.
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

    let old_current = current_generation(paths, &name);
    activate_generation(paths, &name, generation)?;
    if let Err(error) = crate::profile::host_links::sync(paths) {
        let restore = restore_symlink(&current_path(paths, &name), old_current);
        if let Err(sync_error) = crate::profile::host_links::sync(paths) {
            crate::util::warn(format_args!(
                "profile rollback could not restore host links: {sync_error:#}"
            ));
        }
        match restore {
            Ok(()) => {
                // Remove the orphaned newly created generation directory.
                if current_generation(paths, &name) != Some(generation) {
                    let _ = fs::remove_dir_all(&target);
                }
                return Err(error).context("profile activation was rolled back");
            }
            Err(restore_error) => {
                // Current may still point at the new generation; do not
                // remove it here.
                return Err(anyhow::anyhow!(
                    "profile activation rollback failed: restoring the current symlink failed: {restore_error}; host links sync failed: {error}; current may still point at generation {generation}"
                ));
            }
        }
    }
    Ok(())
}

/// Rebuilds a generation's `sw` tree from current on-disk stores, staging
/// and swapping it in; on failure the old tree is left untouched.
fn rebuild_generation_tree(
    paths: &Paths,
    name: &str,
    generation: u64,
    manifest: &ProfileManifest,
) -> Result<()> {
    let entries = layout::list_entries(paths)?;
    let mut tree_members = Vec::new();
    for member in &manifest.members {
        let entry = entries.iter().find(|entry| entry.id == member.store_id);
        let Some(entry) = entry else {
            bail!(
                "profile member {} store_id {} is missing",
                member.name,
                member.store_id
            );
        };
        let store_root = entry.path.clone();
        tree_members.push((member.clone(), store_root, entry.manifest.clone()));
    }

    let gen = generation_dir(paths, name, generation);
    let staging = gen.join(format!(".sw-rebuild-{}", std::process::id()));
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging).with_context(|| format!("creating {}", staging.display()))?;
    if let Err(error) = build_tree(paths, &staging, &tree_members) {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }
    let new_sw = staging.join("sw");
    let old_sw = gen.join("sw");
    let old_backup = gen.join(format!(".sw-old-{}", std::process::id()));
    let had_old = old_sw.symlink_metadata().is_ok();
    let swap = (|| -> Result<()> {
        if had_old {
            fs::rename(&old_sw, &old_backup).with_context(|| {
                format!("renaming {} to {}", old_sw.display(), old_backup.display())
            })?;
        }
        if let Err(error) = fs::rename(&new_sw, &old_sw) {
            let error = anyhow::anyhow!(
                "renaming {} to {}: {error}",
                new_sw.display(),
                old_sw.display()
            );
            if had_old {
                // Restore the old tree from backup; report both errors and
                // keep the backup when restoration fails.
                match fs::rename(&old_backup, &old_sw) {
                    Ok(()) => return Err(error),
                    Err(restore_error) => {
                        return Err(anyhow::anyhow!(
                            "sw tree swap failed and restoring the old tree from {} also failed ({restore_error}); {} was left in place; swap error: {error}",
                            old_backup.display(),
                            old_backup.display()
                        ));
                    }
                }
            }
            return Err(error);
        }
        Ok(())
    })();
    if let Err(error) = swap {
        // Remove the staging tree; keep the old backup when restore failed.
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }
    if let Err(error) = crate::util::sync_dir(&gen) {
        // Sync failure: clean up staging, keep the old backup.
        let error = anyhow::anyhow!("syncing directory {}: {error}", gen.display());
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }
    let _ = fs::remove_dir_all(&staging);
    if had_old {
        let _ = fs::remove_dir_all(&old_backup);
    }
    Ok(())
}

/// Switches the active generation to `generation`. The target manifest must
/// exist, match the profile name and generation number, and have a real `sw`
/// directory; broken trees are repaired via repair_current.
pub(crate) fn switch_generation(paths: &Paths, generation: u64, _lock: &WriteLock) -> Result<()> {
    let name = profile_name(paths);
    let dir = generation_dir(paths, &name, generation);
    if !dir.is_dir() {
        bail!("generation directory {} does not exist", dir.display());
    }
    let manifest = read_manifest(&manifest_path_in_generation(&dir))?;
    if manifest.profile != name {
        bail!(
            "manifest {} belongs to profile {}, not {}",
            dir.display(),
            manifest.profile,
            name
        );
    }
    if manifest.generation != generation {
        bail!(
            "manifest {} records generation {}, not {}",
            dir.display(),
            manifest.generation,
            generation
        );
    }

    // Verify every member store still exists on disk.
    let entries = crate::store::layout::list_entries_strict(paths)?;
    for member in &manifest.members {
        if !entries.iter().any(|entry| entry.id == member.store_id) {
            bail!(
                "generation {generation} member {} store_id {} is missing from the store",
                member.name,
                member.store_id
            );
        }
    }

    // Validate the target generation's `sw` directory without rebuilding it.
    let sw = dir.join("sw");
    match fs::symlink_metadata(&sw) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => bail!(
            "{} is not a directory; run profile repair to rebuild the sw tree",
            sw.display()
        ),
        Err(_) => bail!(
            "{} is missing; run profile repair to rebuild the sw tree",
            sw.display()
        ),
    }

    let old_current = current_generation(paths, &name);
    activate_generation(paths, &name, generation)?;
    if let Err(error) = crate::profile::host_links::sync(paths) {
        let restore = restore_symlink(&current_path(paths, &name), old_current);
        if let Err(sync_error) = crate::profile::host_links::sync(paths) {
            crate::util::warn(format_args!(
                "profile rollback could not restore host links: {sync_error:#}"
            ));
        }
        match restore {
            Ok(()) => {
                return Err(error).context("profile activation was rolled back");
            }
            Err(restore_error) => {
                return Err(anyhow::anyhow!(
                    "profile activation rollback failed: restoring the current symlink failed: {restore_error}; host links sync failed: {error}; current may still point at generation {generation}"
                ));
            }
        }
    }
    Ok(())
}

/// Rebuilds the current generation's `sw` tree and re-syncs host links.
/// Bails when no generation is active or the manifest mismatches.
pub(crate) fn repair_current(paths: &Paths, _lock: &WriteLock) -> Result<u64> {
    let name = profile_name(paths);
    let current =
        current_generation(paths, &name).context("no current profile generation exists")?;
    let dir = generation_dir(paths, &name, current);
    let manifest = read_manifest(&manifest_path_in_generation(&dir))?;
    if manifest.profile != name {
        bail!(
            "manifest {} belongs to profile {}, not {}",
            dir.display(),
            manifest.profile,
            name
        );
    }
    if manifest.generation != current {
        bail!(
            "manifest {} records generation {}, not {}",
            dir.display(),
            manifest.generation,
            current
        );
    }
    rebuild_generation_tree(paths, &name, current, &manifest)?;
    crate::profile::host_links::sync(paths)?;
    let health = super::inspect::inspect(paths)?;
    let entry = health
        .iter()
        .find(|entry| entry.profile == name && entry.generation == Some(current));
    let Some(entry) = entry else {
        bail!("profile repair incomplete: current profile health missing");
    };
    if !entry.problems.is_empty() {
        bail!("profile repair incomplete: {}", entry.problems.join("; "));
    }
    Ok(current)
}

/// Rolls back to the generation before the current one and returns it.
pub(crate) fn rollback_generation(paths: &Paths, _lock: &WriteLock) -> Result<u64> {
    let name = profile_name(paths);
    let current = current_generation(paths, &name);
    let target = previous_generation_number(paths, &name, current)?
        .context("no previous profile generation exists")?;
    switch_generation(paths, target, _lock)?;
    Ok(target)
}

/// Lists all generations with their activation state.
pub(crate) fn generation_rows(paths: &Paths) -> Result<Vec<GenerationRow>> {
    let name = profile_name(paths);
    let current = current_generation(paths, &name);
    let previous = previous_generation_number(paths, &name, current)?;
    let mut rows = Vec::new();
    for number in list_generations(paths, &name)? {
        let created_at = read_manifest(&manifest_path_in_generation(&generation_dir(
            paths, &name, number,
        )))
        .ok()
        .map(|manifest| manifest.created_at);
        rows.push(GenerationRow {
            number,
            current: current == Some(number),
            previous: previous == Some(number),
            created_at,
        });
    }
    Ok(rows)
}

/// Removes old generations, keeping `current` and the newest `keep_old`
/// non-current generations; returns the sorted numbers of removed ones.
pub(crate) fn wipe_generations(
    paths: &Paths,
    keep_old: usize,
    _lock: &WriteLock,
) -> Result<Vec<u64>> {
    let name = profile_name(paths);
    let generations = list_generations(paths, &name)?;
    let current = current_generation(paths, &name);

    let mut keep_set: Vec<u64> = Vec::new();
    if let Some(number) = current {
        keep_set.push(number);
    }
    for number in generations
        .iter()
        .rev()
        .filter(|n| Some(**n) != current)
        .take(keep_old)
    {
        keep_set.push(*number);
    }

    let mut removed = Vec::new();
    for number in generations {
        if keep_set.contains(&number) {
            continue;
        }
        let dir = generation_dir(paths, &name, number);
        fs::remove_dir_all(&dir)
            .with_context(|| format!("removing generation directory {}", dir.display()))?;
        removed.push(number);
    }
    removed.sort_unstable();
    Ok(removed)
}

fn build_generation(
    paths: &Paths,
    staging: &Path,
    name: &str,
    generation: u64,
    members: Vec<ProfileMember>,
    entries: Vec<layout::StoreEntry>,
) -> Result<()> {
    fs::create_dir_all(staging).with_context(|| format!("creating {}", staging.display()))?;

    let mut tree_members = Vec::new();
    for (member, entry) in members.iter().zip(&entries) {
        let store_root = entry.path.clone();
        tree_members.push((member.clone(), store_root, entry.manifest.clone()));
    }
    build_tree(paths, staging, &tree_members)?;

    let manifest = ProfileManifest {
        schema: PROFILE_SCHEMA,
        profile: name.to_string(),
        scope: scope(paths),
        generation,
        created_at: now_unix(),
        members,
    };
    write_manifest(&manifest_path_in_generation(staging), &manifest)?;
    Ok(())
}
