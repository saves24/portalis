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
    let mut journal = super::mutation::MutationJournal::begin(paths, &format!("switch {name}"))?;
    journal.record(paths, &qualified)?;
    journal.record(paths, &bare)?;
    super::install::write_entry_pair(&qualified, &bare, name, &root, target, &policy, true)?;
    journal.commit()?;
    Ok(layout::selector(name, &entry.id))
}

/// Switches a bare launcher to a container with the requested software version.
pub(crate) fn rollback_version(paths: &Paths, software: &str, version: &str) -> Result<String> {
    if !crate::recipe::valid_package_name(software) {
        bail!("invalid software name: {software}");
    }
    if version.is_empty()
        || version
            .chars()
            .any(|character| matches!(character, '/' | '\\' | '@'))
    {
        bail!("invalid container version: {version}");
    }
    let matches: Vec<layout::ContainerEntry> = layout::list_entries(paths)?
        .into_iter()
        .filter(|entry| {
            entry.manifest.plan.metadata.name == software
                && entry.manifest.plan.metadata.version == version
        })
        .collect();
    match matches.as_slice() {
        [] => bail!("no container for {software} version {version}"),
        [entry] => {
            let selector = layout::selector(&entry.manifest.plan.metadata.name, &entry.id);
            switch(paths, &selector)
        }
        _ => {
            let selectors: Vec<String> = matches
                .iter()
                .map(|entry| layout::selector(&entry.manifest.plan.metadata.name, &entry.id))
                .collect();
            bail!(
                "multiple containers match {software} version {version}: {}; use switch --container <selector>",
                selectors.join(", ")
            )
        }
    }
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
            layout::printable(&entry.manifest.plan.metadata.version),
            layout::printable(entry.manifest.entry.as_deref().unwrap_or_default())
        ));
    }
    Ok(lines)
}
