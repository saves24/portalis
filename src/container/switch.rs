//! Selects a container by its `<software>@<id>` selector.

use anyhow::{bail, Result};

use super::layout;
use crate::paths::Paths;

pub(crate) fn switch(paths: &Paths, selector: &str) -> Result<String> {
    let entry = layout::find_selector(paths, selector)?;
    let name = entry.manifest.plan.metadata.name.clone();
    let commands = layout::launcher_commands(&entry.manifest);
    if commands.is_empty() {
        bail!("container {} has no application entry", entry.id);
    }
    let runtime_available = super::launcher::runtime_available();
    let policy = entry.manifest.permissions.policy()?;
    let deferred_selector = layout::selector(&name, &entry.id);
    let all_entries = layout::list_entries(paths)?;
    let current: Vec<_> = all_entries
        .iter()
        .filter(|item| {
            !item.archived
                && item.manifest.plan.metadata.name == name
                && item.id != entry.id
        })
        .cloned()
        .collect();
    if current.len() > 1 {
        bail!("several active containers for {name}; refusing to switch");
    }
    let previous = current.first().cloned();
    if entry.archived {
        if let Some(previous) = &previous {
            let users = crate::proc::processes_using(&previous.path)?;
            if !users.is_empty() {
                super::pending_switch::record(paths, &deferred_selector)?;
                let who: Vec<String> = users
                    .iter()
                    .take(5)
                    .map(|(pid, command)| format!("{command}({pid})"))
                    .collect();
                crate::util::warn(format_args!(
                    "switch to {deferred_selector} is deferred: previous container {} is in use by {}",
                    previous.id,
                    who.join(", ")
                ));
                return Ok(deferred_selector);
            }
        }
    }

    let active_launchers = super::install::active_command_launchers(
        paths,
        &entry.manifest.plan,
        &name,
        &entry.id,
        &commands,
        &all_entries,
    )?;
    let active_bare_paths: Vec<_> = active_launchers
        .iter()
        .filter(|spec| spec.activate_bare)
        .filter_map(|spec| spec.bare.clone())
        .collect();
    let (archived_launchers, archived_removals, _) = match &previous {
        Some(previous) => {
            super::install::archived_command_launchers(paths, previous, &active_bare_paths)?
        }
        None => (Vec::new(), Vec::new(), Vec::new()),
    };
    let mut touched: Vec<std::path::PathBuf> = Vec::new();
    for spec in &active_launchers {
        touched.push(spec.qualified.clone());
        if spec.activate_bare {
            if let Some(bare) = &spec.bare {
                touched.push(bare.clone());
            }
        }
    }
    touched.extend(archived_launchers.iter().map(|spec| spec.qualified.clone()));
    touched.extend(archived_removals.iter().cloned());
    let mut unique = std::collections::BTreeSet::new();
    touched.retain(|path| unique.insert(path.clone()));
    let mut snapshots = Vec::new();
    for path in &touched {
        snapshots.push((path.clone(), super::install::read_optional_entry(path)?));
    }

    let mut journal = super::mutation::MutationJournal::begin(paths, &format!("switch {name}"))?;
    for path in &touched {
        journal.record(paths, path)?;
    }

    let mut root = layout::root(paths, &entry.id);
    let mut moved_from = None;
    let mut moved_to = None;
    let mut archived_previous: Option<(
        layout::ContainerEntry,
        std::path::PathBuf,
        Vec<u8>,
    )> = None;
    if entry.archived {
        let Some(dir_name) = entry.path.file_name().map(|name| name.to_owned()) else {
            bail!("archived container has no directory name");
        };
        let active_path = layout::active_container_path(paths, &name, &dir_name.to_string_lossy());
        if active_path.exists() {
            bail!("active container path already exists: {}", active_path.display());
        }
        if let Some(previous) = &previous {
            let Some(previous_name) = previous.path.file_name() else {
                bail!("active container has no directory name");
            };
            let archive = layout::archive_container_path(
                paths,
                &name,
                &previous_name.to_string_lossy(),
            );
            if archive.exists() {
                bail!("archive already holds {}", archive.display());
            }
            let previous_manifest_old = std::fs::read(previous.path.join("manifest.json"))?;
            for warning in super::install::preserve_container_state(paths, previous, &entry.path)? {
                crate::util::warn(format_args!("{warning}"));
            }
            if let Some(parent) = archive.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::rename(&previous.path, &archive)?;
            archived_previous = Some((previous.clone(), archive.clone(), previous_manifest_old));
            moved_from = Some((previous.path.clone(), archive.clone()));
        }
        if let Some(parent) = active_path.parent() {
            if let Err(error) = std::fs::create_dir_all(parent) {
                if let Some((from, to)) = moved_from.take() {
                    let _ = std::fs::rename(&to, &from);
                }
                return Err(error.into());
            }
        }
        if let Err(error) = std::fs::rename(&entry.path, &active_path) {
            if let Some((from, to)) = moved_from.take() {
                let _ = std::fs::rename(&to, &from);
            }
            return Err(error.into());
        }
        moved_to = Some((active_path.clone(), entry.path.clone()));
        root = active_path;
    }

    if runtime_available {
        let result = (|| -> Result<()> {
            if let Some((previous, archive_root, _)) = &archived_previous {
                if !archived_launchers.is_empty() || !archived_removals.is_empty() {
                    super::host_integration::write_launchers(
                        paths,
                        &previous.id,
                        archive_root,
                        &previous.manifest.plan.metadata.name,
                        &archived_launchers,
                        &archived_removals,
                        &previous.manifest.permissions.policy()?,
                    )?;
                }
                super::host_integration::release_launcher_ownership(
                    paths,
                    &previous.id,
                    &active_bare_paths,
                )?;
                super::host_integration::carry_runtime_views(paths, &previous.manifest, &entry.id)?;
            }
            if !active_launchers.is_empty() {
                super::host_integration::write_launchers(
                    paths,
                    &entry.id,
                    &root,
                    &name,
                    &active_launchers,
                    &[],
                    &policy,
                )?;
            }
            Ok(())
        })();
        if let Err(error) = result {
            if let Some((from, to)) = moved_to {
                let _ = std::fs::rename(&from, &to);
            }
            if let Some((from, to)) = moved_from {
                let _ = std::fs::rename(&to, &from);
            }
            if let Some((previous, _, old_manifest)) = &archived_previous {
                if let Ok(manifest) = serde_json::from_slice::<layout::Manifest>(old_manifest) {
                    let _ = layout::write_manifest(paths, &previous.id, &manifest);
                }
            }
            for (path, before) in &snapshots {
                let _ = super::install::restore_entry(path, before.as_deref());
            }
            return Err(error);
        }
    } else {
        crate::util::warn(format_args!(
            "no container runtime is available; active container selected without runnable command launchers"
        ));
        if let Some((previous, _, _)) = &archived_previous {
            if let Err(error) =
                super::host_integration::carry_runtime_views(paths, &previous.manifest, &entry.id)
            {
                crate::util::warn(format_args!(
                    "runtime-view ownership was not carried to {}: {error:#}",
                    entry.id
                ));
            }
        }
    }
    layout::mark_active(paths, &entry.id, true)?;
    journal.commit()?;
    super::pending_switch::remove(paths, &deferred_selector)?;
    Ok(deferred_selector)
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
            layout::printable(&{
                let commands = layout::launcher_commands(&entry.manifest);
                match commands.len() {
                    0 => String::new(),
                    1 => commands[0].clone(),
                    count => format!("{count} commands"),
                }
            })
        ));
    }
    Ok(lines)
}
