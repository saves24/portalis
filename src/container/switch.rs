//! Selects a container by its `<software>@<id>` selector.

use anyhow::{bail, Result};

use super::layout;
use crate::paths::Paths;

pub(crate) fn switch(paths: &Paths, selector: &str) -> Result<String> {
    let entry = layout::find_selector(paths, selector)?;
    let Some(target) = entry.manifest.entry.as_deref() else {
        bail!("container {} has no application entry", entry.id);
    };
    let name = &entry.manifest.plan.metadata.name;
    let short = layout::short_id(&entry.id);
    let root = layout::root(paths, &entry.id);
    let policy = entry.manifest.permissions.policy()?;
    let qualified = layout::qualified_launcher(paths, name, short);
    let bare = layout::bare_launcher(paths, name);
    super::install::write_entry_pair(&qualified, &bare, name, &root, target, &policy, true)?;
    Ok(layout::selector(name, &entry.id))
}

pub(crate) fn which(paths: &Paths, query: &str) -> Result<Vec<String>> {
    let entries = layout::list_entries(paths)?;
    let selected = if query.contains('@') {
        Some(layout::find_selector(paths, query)?)
    } else {
        if !crate::recipe::valid_package_name(query) {
            bail!("invalid software name: {query}");
        }
        None
    };
    let candidates: Vec<layout::ContainerEntry> = match selected {
        Some(entry) => vec![entry],
        None => entries
            .into_iter()
            .filter(|entry| entry.manifest.plan.metadata.name == query)
            .collect(),
    };
    if candidates.is_empty() {
        bail!("no container for {query}");
    }
    let mut lines = Vec::new();
    for entry in candidates {
        let name = &entry.manifest.plan.metadata.name;
        let marker = match layout::active_id(paths, name)?.as_deref() {
            Some(id) if id == entry.id => "*",
            _ => " ",
        };
        lines.push(format!(
            "{marker} {} {} {}",
            layout::selector(name, &entry.id),
            entry.manifest.plan.metadata.version,
            entry.manifest.entry.unwrap_or_default()
        ));
    }
    Ok(lines)
}
