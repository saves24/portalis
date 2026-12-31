//! Selects a store by its `<software>@<id>` selector.

use anyhow::{bail, Result};

use super::layout;
use crate::paths::Paths;
use crate::util::WriteLock;

pub(crate) fn switch(paths: &Paths, selector: &str, _lock: &WriteLock) -> Result<String> {
    let entry = layout::find_selector(paths, selector)?;
    let name = entry.manifest.plan.metadata.name.clone();
    let commands = layout::launcher_commands(&entry.manifest);
    if commands.is_empty() {
        bail!("store {} has no application entry", entry.id);
    }
    let deferred_selector = layout::selector(&name, &entry.id);
    let active_id = layout::active_id(paths, &name)?;
    if active_id.as_deref() == Some(entry.id.as_str()) {
        return Ok(deferred_selector);
    }
    crate::profile::sync_after_store_change_with(
        paths,
        &[(name.clone(), entry.id.clone())],
        _lock,
    )?;
    Ok(deferred_selector)
}

/// Switches a bare launcher to a store with the requested software version.
pub(crate) fn rollback_version(
    paths: &Paths,
    software: &str,
    version: &str,
    _lock: &WriteLock,
) -> Result<String> {
    if crate::recipe::PackageName::parse(software).is_err() {
        bail!("invalid software name: {software}");
    }
    if version.is_empty()
        || version
            .chars()
            .any(|character| matches!(character, '/' | '\\' | '@'))
    {
        bail!("invalid store version: {version}");
    }
    let matches: Vec<layout::StoreEntry> = layout::list_entries(paths)?
        .into_iter()
        .filter(|entry| {
            entry.manifest.plan.metadata.name == software
                && entry.manifest.plan.metadata.version == version
        })
        .collect();
    match matches.as_slice() {
        [] => bail!("no store for {software} version {version}"),
        [entry] => {
            let selector = layout::selector(&entry.manifest.plan.metadata.name, &entry.id);
            switch(paths, &selector, _lock)
        }
        _ => {
            let selectors: Vec<String> = matches
                .iter()
                .map(|entry| layout::selector(&entry.manifest.plan.metadata.name, &entry.id))
                .collect();
            bail!(
                "multiple stores match {software} version {version}: {}; clean inactive stores and retry",
                selectors.join(", ")
            )
        }
    }
}

pub(crate) fn which(paths: &Paths, query: &str) -> Result<Vec<String>> {
    if query.contains('@') {
        bail!("use the software name without a selector");
    }
    if crate::recipe::PackageName::parse(query).is_err() {
        bail!("invalid software name: {query}");
    }
    let entries = layout::list_entries(paths)?;
    let active_id = layout::active_id(paths, query)?;
    let Some(active_id) = active_id else {
        bail!("no active store for {query}");
    };
    let Some(entry) = entries
        .iter()
        .find(|entry| entry.manifest.plan.metadata.name == query && entry.id == active_id)
    else {
        bail!("no active store for {query}");
    };
    let commands = layout::launcher_commands(&entry.manifest);
    let entry_text = match commands.len() {
        0 => String::new(),
        1 => commands[0].clone(),
        count => format!("{count} commands"),
    };
    Ok(vec![format!(
        "{} {} {}",
        layout::printable(query),
        layout::printable(&entry.manifest.plan.metadata.version),
        layout::printable(&entry_text)
    )])
}
