use anyhow::{bail, Result};

use crate::paths::Paths;
use crate::util::WriteLock;

/// Removes an application store. The caller has already taken the state
/// lock and recovered pending work.
pub(crate) fn store_remove(name: &str, paths: &Paths, _lock: &WriteLock) -> Result<()> {
    if name == "all" {
        let removed = crate::store::remove::remove_all(paths, _lock)?;
        if removed.is_empty() {
            say!("no stores");
        } else {
            say!("removed {} store(s)", removed.len());
        }
        return Ok(());
    }
    if name.contains('@') {
        bail!("use the software name without a selector");
    }
    if !crate::recipe::valid_package_name(name) {
        bail!("invalid software name: {name}");
    }
    let entries: Vec<_> = crate::store::layout::list_entries_strict(paths)?
        .into_iter()
        .filter(|entry| entry.manifest.plan.metadata.name == name)
        .collect();
    if entries.is_empty() {
        bail!("no store for {name}");
    }
    crate::store::remove::validate_active_entry(paths, name, &entries)?;
    crate::store::remove::remove_entries(paths, &entries, _lock)?;
    say!("store removed {name}");
    Ok(())
}
