//! Activation and host-side effects for profile generations.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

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

/// Activates `generation`, syncs host state, and rolls back to `old_current`
/// on failure. When `orphan_dir` is `Some`, removes it after a successful
/// rollback if `current` no longer points at `generation`.
pub(super) fn activate_and_sync(
    paths: &Paths,
    name: &str,
    generation: u64,
    old_current: Option<u64>,
    orphan_dir: Option<&Path>,
) -> Result<()> {
    activate_generation(paths, name, generation)?;
    if let Err(error) = sync_host_state(paths, old_current) {
        let restore = restore_symlink(&current_path(paths, name), old_current);
        if let Err(sync_error) = crate::profile::host_links::sync(paths) {
            crate::util::warn(format_args!(
                "profile rollback could not restore host links: {sync_error:#}"
            ));
        }
        match restore {
            Ok(()) => {
                if let Some(orphan_dir) = orphan_dir {
                    // Remove the orphaned newly created generation directory.
                    if current_generation(paths, name) != Some(generation) {
                        let _ = fs::remove_dir_all(orphan_dir);
                    }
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

/// Sidecar marker recording a host sync that failed after host integration
/// took effect; the current sync_host_state always runs the full sync
/// sequence, and the marker is removed only after every sync stage in the
/// current run succeeds.
const HOST_SYNC_PENDING: &str = "host-sync-pending";

fn host_sync_pending_path(paths: &Paths) -> PathBuf {
    profile_dir(paths, &profile_name(paths)).join(HOST_SYNC_PENDING)
}

/// Syncs host links, host integration, /var directories, and /etc defaults.
///
/// The full sync sequence below is always executed (never skipped by
/// cached/unchanged paths); when a `host-sync-pending` marker exists it is
/// removed only after every sync stage in the current run succeeds.
pub(super) fn sync_host_state(paths: &Paths, old_generation: Option<u64>) -> Result<()> {
    let pending_marker = host_sync_pending_path(paths);
    let pending = matches!(
        crate::profile::state::read_state_file::<u64>(&pending_marker),
        Ok(Some(_))
    );
    let links = crate::profile::host_links::sync(paths)?;
    crate::runtime::backend::ensure_runtime(paths)?;
    crate::profile::var_dirs::preflight(paths)?;
    let integrated = crate::profile::host_integration::apply(paths, &links)?;
    let var_dirs_result = crate::profile::var_dirs::sync(paths);
    if let Err(error) = var_dirs_result {
        if integrated {
            let generation = current_generation(paths, &profile_name(paths))
                .or(old_generation)
                .unwrap_or(0);
            if let Err(write_error) = crate::profile::state::write_state_file(
                &pending_marker,
                generation.to_string().as_bytes(),
            ) {
                crate::util::warn(format_args!(
                    "failed to write {HOST_SYNC_PENDING} marker: {write_error:#}"
                ));
            }
            return Err(error).context(
                "var directory sync failed; sysusers/tmpfiles host registration may have already taken effect and will not be rolled back",
            );
        }
        return Err(error).context("var directory sync failed");
    }
    let etc_ok = match crate::profile::host_integration::sync_etc(paths, old_generation) {
        Ok(()) => true,
        Err(error) => {
            crate::util::warn(format_args!(
                "/etc configuration sync failed: {error:#}; continuing"
            ));
            false
        }
    };
    if pending && etc_ok {
        if let Err(error) = crate::profile::state::remove_state_file(&pending_marker) {
            crate::util::warn(format_args!(
                "failed to remove {HOST_SYNC_PENDING} marker: {error:#}"
            ));
        }
    }
    Ok(())
}

/// Syncs host links, host integration, /var directories, and /etc defaults.
pub(super) fn reconcile_host_state(paths: &Paths) -> Result<()> {
    sync_host_state(paths, None)
}

fn restore_symlink(link: &Path, generation: Option<u64>) -> Result<()> {
    match generation {
        Some(generation) => {
            crate::util::replace_symlink_atomic(OsStr::new(&generation_target(generation)), link)?;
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

pub(crate) fn sync_after_store_change(paths: &Paths, _lock: &WriteLock) -> Result<()> {
    sync_after_store_change_with(paths, &[], _lock)
}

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
        reconcile_host_state(paths)?;
    }
    Ok(())
}

pub(crate) fn sync_after_store_change_with(
    paths: &Paths,
    preferred: &[(String, String)],
    _lock: &WriteLock,
) -> Result<()> {
    let name = profile_name(paths);
    let dir = profile_dir(paths, &name);

    let current = read_current_manifest(paths, &name)?;
    let all_entries = layout::list_entries(paths)?;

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
        crate::profile::host_integration::remove_recorded_selinux_modules(paths)?;
        crate::profile::host_links::cleanup_for_empty_profile(paths)?;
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
        reconcile_host_state(paths)?;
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
        reconcile_host_state(paths)?;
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

    let old_current = current_generation(paths, &name);
    activate_and_sync(paths, &name, generation, old_current, Some(&target))?;
    Ok(())
}

pub(super) fn rebuild_generation_tree(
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
                // Keep the old backup if restore fails.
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
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }
    if let Err(error) = crate::util::sync_dir(&gen) {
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
        generation,
        created_at: now_unix(),
        members,
    };
    write_manifest(&manifest_path_in_generation(staging), &manifest)?;
    Ok(())
}
