//! Removes inactive application stores.

use anyhow::{bail, Context, Result};

use super::layout;
use crate::paths::Paths;
use crate::util::WriteLock;

pub(crate) fn clean(paths: &Paths, yes: bool, _lock: Option<&WriteLock>) -> Result<()> {
    let manifest_problems = layout::store_manifest_problems(paths);
    if !manifest_problems.is_empty() {
        bail!(
            "refusing to clean while store manifests are unreadable: {}",
            manifest_problems.join("; ")
        );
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
        if yes {
            reclaim_cas(paths)?;
        }
        return Ok(());
    }
    let profile_refs = crate::profile::referenced_store_ids(paths)?;
    let inactive: Vec<layout::StoreEntry> = entries
        .iter()
        .filter(|entry| !profile_refs.contains(&entry.id))
        .cloned()
        .collect();
    if inactive.is_empty() {
        say!("no inactive stores");
    } else {
        if yes {
            super::remove::remove_entries(
                paths,
                &inactive,
                _lock.context("clean --yes requires a write lock")?,
            )?;
        }
        for entry in &inactive {
            let selector = layout::selector(&entry.manifest.plan.metadata.name, &entry.id);
            if yes {
                say!(
                    "removed  {selector} {}",
                    entry.manifest.plan.metadata.version
                );
            } else {
                say!(
                    "inactive {selector} {}",
                    entry.manifest.plan.metadata.version
                );
            }
        }
        if yes {
            say!("removed {} store(s)", inactive.len());
        } else {
            say!("would remove {} store(s)", inactive.len());
            say!("re-run with --yes to delete");
        }
    }
    if yes {
        reclaim_cas(paths)?;
    }
    Ok(())
}

fn reclaim_cas(paths: &Paths) -> Result<()> {
    super::cas::gc(paths).context("reclaiming unreferenced CAS entries")?;
    Ok(())
}
