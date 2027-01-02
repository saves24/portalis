//! Store removal implementation: switch the profile, then delete old stores.

use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use super::model::*;
use crate::paths::Paths;
use crate::store::layout::{self, StoreEntry};
use crate::util::WriteLock;

pub(crate) fn remove_entries(
    paths: &Paths,
    entries: &[StoreEntry],
    _lock: &WriteLock,
) -> Result<()> {
    diagnose_file_capabilities(entries);
    if entries.is_empty() {
        return Ok(());
    }

    let store_paths: Vec<&Path> = entries.iter().map(|entry| entry.path.as_path()).collect();
    let usage = crate::proc::processes_using_many_scoped(&store_paths, paths.is_user())?;
    let mut ids = BTreeSet::new();
    for (index, entry) in entries.iter().enumerate() {
        let name = &entry.manifest.plan.metadata.name;
        if !layout::is_valid_removal_id(&entry.id) {
            bail!("invalid store id for removal: {:?}", entry.id);
        }
        if !ids.insert(entry.id.clone()) {
            bail!("duplicate store in removal: {}", entry.id);
        }
        if entry.path != layout::directory(paths, &entry.id) {
            bail!("store path does not match its id: {}", entry.path.display());
        }
        let metadata = fs::symlink_metadata(&entry.path)
            .with_context(|| format!("inspecting {}", entry.path.display()))?;
        if !metadata.file_type().is_dir() {
            bail!("store path is not a directory: {}", entry.path.display());
        }
        if crate::recipe::PackageName::parse(name).is_err() {
            bail!("invalid package name in store manifest: {name}");
        }
        let users = &usage[index];
        if !users.is_empty() {
            let who: Vec<String> = users
                .iter()
                .take(5)
                .map(|(pid, command)| format!("{command}({pid})"))
                .collect();
            bail!(
                "{} {} is in use by {}; close the running processes before removing",
                name,
                entry.manifest.plan.metadata.version,
                who.join(", ")
            );
        }
    }

    for entry in entries {
        if let Some(lifecycle) = entry.manifest.plan.package_lifecycle.first() {
            if !lifecycle.scripts.is_empty() || !lifecycle.triggers.is_empty() {
                let work = tempfile::tempdir_in(paths.state_dir())
                    .context("creating a removal script directory")?;
                let root = work.path().join("root");
                crate::store::lifecycle::copy_store_root(&entry.path, &root)?;
                crate::store::lifecycle::run_remove_lifecycle(paths, lifecycle, &root)?;
            }
        }
    }

    // Drop the stores from the active profile while they are still present so a
    // failed profile switch leaves the installed state untouched.
    let removed_ids: Vec<String> = entries.iter().map(|entry| entry.id.clone()).collect();
    crate::profile::sync_after_store_removal(paths, &removed_ids, _lock)?;

    let mut parents = BTreeSet::new();
    for entry in entries {
        if let Some(parent) = entry.path.parent() {
            parents.insert(parent.to_path_buf());
        }
        let _ = crate::util::make_tree_writable(&entry.path);
        match fs::remove_dir_all(&entry.path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("removing store {}", entry.path.display()));
            }
        }
    }
    for parent in parents {
        if parent.is_dir() {
            crate::util::sync_dir(&parent)
                .with_context(|| format!("syncing {}", parent.display()))?;
        }
    }

    if paths.db_file().exists() {
        match crate::db::Db::open(paths, crate::db::Access::Write) {
            Ok(db) => {
                if let Err(error) = db.prune_missing_build_dependencies() {
                    crate::util::warn(format_args!(
                        "build dependency references were not pruned: {error:#}"
                    ));
                }
            }
            Err(error) => crate::util::warn(format_args!(
                "build dependency references were not pruned: {error:#}"
            )),
        }
    }
    if let Err(error) = crate::profile::cleanup_unused(paths) {
        crate::util::warn(format_args!(
            "profile var directory cleanup failed: {error:#}"
        ));
    }
    Ok(())
}
