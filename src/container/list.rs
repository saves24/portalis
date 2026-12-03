//! Lists persisted application containers.

use anyhow::Result;

use super::layout;
use crate::paths::Paths;

pub(crate) fn list(paths: &Paths) -> Result<()> {
    let entries = layout::list_entries(paths)?;
    if entries.is_empty() {
        say!("no containers");
        return Ok(());
    }
    say!(
        "{:<32} {:<24} {:<16} ENTRY",
        "SELECTOR",
        "SOFTWARE",
        "VERSION"
    );
    for entry in entries {
        let name = &entry.manifest.plan.metadata.name;
        say!(
            "{:<32} {:<24} {:<16} {}",
            layout::selector(name, &entry.id),
            layout::printable(name),
            layout::printable(&entry.manifest.plan.metadata.version),
            layout::printable(entry.manifest.entry.as_deref().unwrap_or_default())
        );
    }
    Ok(())
}
