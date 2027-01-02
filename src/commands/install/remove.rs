use anyhow::{bail, Result};

use crate::paths::Paths;
use crate::util::WriteLock;

/// Removes an application store. The caller has already taken the state
/// lock and recovered pending work. Removed store directories are deleted
/// immediately.
pub(crate) fn store_remove(
    name: Option<&str>,
    all: bool,
    paths: &Paths,
    _lock: &WriteLock,
) -> Result<()> {
    match (name, all) {
        (None, true) => {}
        (Some(_), false) => {}
        (None, false) => bail!("provide a software name or use --all"),
        (Some(_), true) => bail!("--all conflicts with a software name"),
    }
    if all {
        let removed = crate::store::remove::remove_all(paths, _lock)?;
        if removed.is_empty() {
            say!("no stores");
        } else {
            say!("removed {} store(s)", removed.len());
        }
        return Ok(());
    }
    let name = name.expect("checked above");
    if name.contains('@') {
        bail!("use the software name without a selector");
    }
    let parsed = crate::recipe::PackageName::parse(name)
        .map_err(|_| anyhow::anyhow!("invalid software name: {name}"))?;
    let name = parsed.as_str();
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
