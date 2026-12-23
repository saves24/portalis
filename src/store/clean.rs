//! Removes inactive application stores.

use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;

use super::layout;
use crate::paths::Paths;

pub(crate) fn clean(paths: &Paths, yes: bool) -> Result<()> {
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
            std::fs::remove_file(path)
                .with_context(|| format!("removing {}", path.display()))?;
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
    let mut groups: BTreeMap<String, Vec<layout::StoreEntry>> = BTreeMap::new();
    for entry in entries {
        let name = entry.manifest.plan.metadata.name.clone();
        groups.entry(name).or_default().push(entry);
    }
    let mut inactive = Vec::new();
    for (name, candidates) in groups {
        let active_id = super::remove::validate_active_entry(paths, &name, &candidates)?;
        if active_id.is_none() {
            say!("kept    {name}: no active launcher identifies which store to retain");
            continue;
        }
        for entry in candidates {
            if active_id.as_deref() == Some(entry.id.as_str()) {
                continue;
            }
            inactive.push(entry);
        }
    }
    if inactive.is_empty() {
        say!("no inactive stores");
    } else {
        if yes {
            super::remove::remove_entries(paths, &inactive)?;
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
        crate::group::sync_after_store_change(paths);
    }
    Ok(())
}

fn reclaim_cas(paths: &Paths) -> Result<()> {
    super::cas::gc(paths).context("reclaiming unreferenced CAS entries")?;
    Ok(())
}

#[cfg(test)]
mod tests;
