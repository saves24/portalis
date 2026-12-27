//! Removes inactive application stores.

use anyhow::{bail, Context, Result};

use super::layout;
use crate::paths::Paths;
use crate::util::WriteLock;
use std::path::{Path, PathBuf};

// Stores with no running processes, shared by clean and doctor.
pub(crate) struct InactiveStores {
    pub(crate) reclaimable: Vec<layout::StoreEntry>,
    pub(crate) in_use: Vec<(layout::StoreEntry, Vec<(u32, String)>)>,
}

pub(crate) fn inactive_stores(paths: &Paths) -> Result<InactiveStores> {
    let entries = layout::list_entries(paths)?;
    let roots = super::gc::roots(paths)?;
    let mut result = InactiveStores {
        reclaimable: Vec::new(),
        in_use: Vec::new(),
    };
    let candidates: Vec<layout::StoreEntry> = entries
        .into_iter()
        .filter(|entry| !roots.store_ids.contains(&entry.id))
        .collect();
    if candidates.is_empty() {
        return Ok(result);
    }
    if roots.pending_transaction {
        for entry in candidates {
            result
                .in_use
                .push((entry, vec![(0, "pending store transaction".to_string())]));
        }
        return Ok(result);
    }
    let store_paths: Vec<&Path> = candidates
        .iter()
        .map(|entry| entry.path.as_path())
        .collect();
    let usage = crate::proc::processes_using_many_scoped(&store_paths, paths.is_user())?;
    for (entry, users) in candidates.into_iter().zip(usage) {
        if users.is_empty() {
            result.reclaimable.push(entry);
        } else {
            result.in_use.push((entry, users));
        }
    }
    Ok(result)
}

fn describe_users(users: &[(u32, String)]) -> String {
    let mut parts: Vec<String> = users
        .iter()
        .take(5)
        .map(|(pid, command)| format!("{command}({pid})"))
        .collect();
    if users.len() > 5 {
        parts.push(format!("and {} more", users.len() - 5));
    }
    parts.join(", ")
}

/// Temporary source-build store caches under `paths.store()`.
pub(crate) struct InactiveBuildCache {
    pub(crate) reclaimable: Vec<PathBuf>,
    pub(crate) in_use: Vec<(PathBuf, Vec<(u32, String)>)>,
}

pub(crate) fn inactive_build_cache(paths: &Paths) -> Result<InactiveBuildCache> {
    let mut result = InactiveBuildCache {
        reclaimable: Vec::new(),
        in_use: Vec::new(),
    };
    let root = paths.store();
    let read = match std::fs::read_dir(&root) {
        Ok(read) => read,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(result),
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", root.display()));
        }
    };
    let mut candidates: Vec<PathBuf> = Vec::new();
    for entry in read {
        let entry = entry.with_context(|| format!("reading an entry of {}", root.display()))?;
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(String::from) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("reading metadata of {}", path.display()));
            }
        };
        if !metadata.is_dir() || metadata.is_symlink() {
            continue;
        }
        candidates.push(path);
    }
    if candidates.is_empty() {
        return Ok(result);
    }
    let store_paths: Vec<&Path> = candidates.iter().map(|path| path.as_path()).collect();
    let usage = crate::proc::processes_using_many_scoped(&store_paths, paths.is_user())?;
    for (path, users) in candidates.into_iter().zip(usage) {
        if users.is_empty() {
            result.reclaimable.push(path);
        } else {
            result.in_use.push((path, users));
        }
    }
    Ok(result)
}

/// Reports and removes temporary build caches; shared by the clean flow.
fn clean_build_cache(
    paths: &Paths,
    yes: bool,
    _lock: Option<&WriteLock>,
    cache: &InactiveBuildCache,
) -> Result<()> {
    for (path, users) in &cache.in_use {
        say!(
            "in use   build cache {} (skipped: used by {})",
            path.display(),
            describe_users(users)
        );
    }
    if cache.reclaimable.is_empty() {
        if cache.in_use.is_empty() {
            say!("no inactive build caches");
        }
        return Ok(());
    }
    if yes {
        let lock = _lock.context("clean --yes requires a write lock")?;
        for path in &cache.reclaimable {
            std::fs::remove_dir_all(path)
                .with_context(|| format!("removing {}", path.display()))?;
            if let Some(parent) = path.parent() {
                crate::util::sync_dir(parent)
                    .with_context(|| format!("syncing {}", parent.display()))?;
            }
            say!("removed  build cache {}", path.display());
        }
        say!("removed {} build cache(s)", cache.reclaimable.len());
        if paths.db_file().exists() {
            match crate::db::Db::open(paths, crate::db::Access::Write)
                .and_then(|db| db.prune_missing_build_dependencies())
            {
                Ok(removed) if removed > 0 => {
                    say!("pruned {removed} missing build dependency record(s)");
                }
                Ok(_) => {}
                Err(error) => crate::util::warn(format_args!(
                    "build dependency records were not pruned: {error:#}"
                )),
            }
        }
        let _ = lock;
    } else {
        for path in &cache.reclaimable {
            say!("build cache {}", path.display());
        }
        say!("would remove {} build cache(s)", cache.reclaimable.len());
        say!("re-run with --yes to delete");
    }
    Ok(())
}

pub(crate) fn clean(paths: &Paths, yes: bool, _lock: Option<&WriteLock>) -> Result<()> {
    let manifest_problems = layout::store_manifest_problems(paths);
    if !manifest_problems.is_empty() {
        bail!(
            "refusing to clean while store manifests are unreadable: {}",
            manifest_problems.join("; ")
        );
    }
    let gc_plan = super::gc::plan(paths)?;
    if gc_plan.roots.pending_transaction {
        say!("store transaction pending; skipping store cleanup");
    }
    let stale = super::runtime_status::stale_records(paths)?;
    if stale.is_empty() {
        // nothing stale in this scope
    } else if yes {
        for (path, _) in &stale {
            std::fs::remove_file(path).with_context(|| format!("removing {}", path.display()))?;
            let name = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            say!("removed  stale runtime record {name}");
        }
        say!("removed {} stale runtime record(s)", stale.len());
    } else {
        for (path, reason) in &stale {
            let name = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            say!("stale    {name} ({reason})");
        }
        say!("would remove {} stale runtime record(s)", stale.len());
        say!("re-run with --yes to delete");
    }
    let entries = layout::list_entries(paths)?;
    if entries.is_empty() {
        say!("no stores");
        clean_build_cache(paths, yes, _lock, &gc_plan.build_cache)?;
        if yes {
            reclaim_cas(paths)?;
        }
        return Ok(());
    }
    let candidates = gc_plan.inactive;
    for (entry, users) in &candidates.in_use {
        let selector = layout::selector(entry.name(), &entry.id);
        say!(
            "in use   {selector} {} (skipped: used by {})",
            entry.version(),
            describe_users(users)
        );
    }
    let inactive = candidates.reclaimable;
    if inactive.is_empty() {
        if candidates.in_use.is_empty() {
            say!("no inactive stores");
        }
    } else {
        if yes {
            super::remove::remove_entries(
                paths,
                &inactive,
                _lock.context("clean --yes requires a write lock")?,
            )?;
        }
        for entry in &inactive {
            let selector = layout::selector(entry.name(), &entry.id);
            if yes {
                say!("removed  {selector} {}", entry.version());
            } else {
                say!("inactive {selector} {}", entry.version());
            }
        }
        if yes {
            say!("removed {} store(s)", inactive.len());
        } else {
            say!("would remove {} store(s)", inactive.len());
            say!("re-run with --yes to delete");
        }
    }
    clean_build_cache(paths, yes, _lock, &gc_plan.build_cache)?;
    if yes {
        reclaim_cas(paths)?;
    }
    Ok(())
}

fn reclaim_cas(paths: &Paths) -> Result<()> {
    super::cas::gc(paths).context("reclaiming unreferenced CAS entries")?;
    Ok(())
}
