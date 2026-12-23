//! Selects a store by its `<software>@<id>` selector.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use super::layout;
use crate::paths::Paths;

const SWITCH_TRANSACTION_FILE: &str = "store-switch.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SwitchPrevious {
    id: String,
    from: String,
    to: String,
    manifest_before: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SwitchTransaction {
    phase: String,
    name: String,
    id: String,
    entry_path: String,
    active_path: Option<String>,
    previous: Option<SwitchPrevious>,
    entry_manifest_before: String,
    launcher_journal: String,
}

fn switch_transaction_path(paths: &Paths) -> PathBuf {
    paths.state_dir().join(SWITCH_TRANSACTION_FILE)
}

fn write_switch_transaction(paths: &Paths, transaction: &SwitchTransaction) -> Result<()> {
    let directory = paths.state_dir();
    fs::create_dir_all(&directory).with_context(|| format!("creating {}", directory.display()))?;
    let destination = switch_transaction_path(paths);
    let temporary = directory.join(format!(
        ".{SWITCH_TRANSACTION_FILE}.tmp.{}",
        std::process::id()
    ));
    let _ = fs::remove_file(&temporary);
    let body = serde_json::to_vec(transaction).context("encoding the store switch transaction")?;
    {
        let mut file = crate::util::create_private(&temporary)?;
        file.write_all(&body)
            .with_context(|| format!("writing {}", temporary.display()))?;
        file.write_all(b"\n")
            .with_context(|| format!("writing {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("flushing {}", temporary.display()))?;
    }
    fs::rename(&temporary, &destination)
        .with_context(|| format!("publishing {}", destination.display()))?;
    crate::util::sync_dir(&directory)?;
    Ok(())
}

fn read_switch_transaction(paths: &Paths) -> Result<Option<SwitchTransaction>> {
    let path = switch_transaction_path(paths);
    let bytes = match crate::util::read_regular_nofollow(&path) {
        Ok(bytes) => bytes,
        Err(error)
            if error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            }) =>
        {
            return Ok(None)
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    let transaction: SwitchTransaction =
        serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))?;
    Ok(Some(transaction))
}

fn remove_switch_transaction(paths: &Paths) -> Result<()> {
    let path = switch_transaction_path(paths);
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).with_context(|| format!("removing {}", path.display())),
    }
    if let Some(parent) = path.parent() {
        crate::util::sync_dir(parent)?;
    }
    Ok(())
}

fn restore_switch(paths: &Paths, transaction: &SwitchTransaction) -> Result<()> {
    let entry_path = PathBuf::from(&transaction.entry_path);
    if let Some(active) = transaction.active_path.as_deref().map(PathBuf::from) {
        let active_exists = fs::symlink_metadata(&active).is_ok();
        let entry_exists = fs::symlink_metadata(&entry_path).is_ok();
        match (active_exists, entry_exists) {
            (true, true) => bail!(
                "interrupted switch has both {} and {}; refusing automatic recovery",
                active.display(),
                entry_path.display()
            ),
            (true, false) => {
                fs::rename(&active, &entry_path)
                    .with_context(|| format!("restoring {}", entry_path.display()))?;
            }
            (false, true) => {}
            (false, false) => bail!(
                "interrupted switch lost both {} and {}",
                active.display(),
                entry_path.display()
            ),
        }
    } else if !entry_path.exists() {
        bail!(
            "interrupted switch lost the store directory {}",
            entry_path.display()
        );
    }
    if let Some(previous) = &transaction.previous {
        let from = PathBuf::from(&previous.from);
        let to = PathBuf::from(&previous.to);
        let from_exists = fs::symlink_metadata(&from).is_ok();
        let to_exists = fs::symlink_metadata(&to).is_ok();
        match (from_exists, to_exists) {
            (true, true) => bail!(
                "interrupted switch has both {} and {}; refusing automatic recovery",
                from.display(),
                to.display()
            ),
            (false, true) => {
                fs::rename(&to, &from).with_context(|| format!("restoring {}", from.display()))?;
            }
            (true, false) => {}
            (false, false) => bail!(
                "interrupted switch lost both {} and {}",
                from.display(),
                to.display()
            ),
        }
    }
    let entry_manifest: layout::Manifest = serde_json::from_str(&transaction.entry_manifest_before)
        .context("parsing the saved store manifest before a switch")?;
    layout::write_manifest(paths, &transaction.id, &entry_manifest)?;
    if let Some(previous) = &transaction.previous {
        let previous_manifest: layout::Manifest =
            serde_json::from_str(&previous.manifest_before)
                .context("parsing the saved previous store manifest")?;
        layout::write_manifest(paths, &previous.id, &previous_manifest)?;
    }
    Ok(())
}

fn validate_launcher_journal(paths: &Paths, value: &str) -> Result<PathBuf> {
    let path = PathBuf::from(value);
    let valid_parent = path.parent() == Some(paths.journals_dir().as_path());
    let valid_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("operation-journal-") && name.ends_with(".jsonl"));
    if !valid_parent || !valid_name {
        bail!("switch transaction references an unexpected journal path: {value}");
    }
    Ok(path)
}

impl SwitchTransaction {
    fn mark_committed(&mut self, paths: &Paths) -> Result<()> {
        let mut next = self.clone();
        next.phase = "committed".into();
        write_switch_transaction(paths, &next)?;
        *self = next;
        Ok(())
    }
}

/// Replays or rolls back a switch interrupted between directory renames,
/// launcher rewrites and active-manifest updates.
pub(crate) fn recover_pending(paths: &Paths) -> Result<()> {
    if let Some(transaction) = read_switch_transaction(paths)? {
        match transaction.phase.as_str() {
            "committed" => {
                let journal = validate_launcher_journal(paths, &transaction.launcher_journal)?;
                match fs::remove_file(&journal) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(error)
                            .with_context(|| format!("removing {}", journal.display()))
                    }
                }
                if let Some(parent) = journal.parent() {
                    crate::util::sync_dir(parent)?;
                }
                remove_switch_transaction(paths)?;
            }
            "switching" => {
                restore_switch(paths, &transaction)?;
                remove_switch_transaction(paths)?;
            }
            other => bail!("unknown store switch transaction phase: {other}"),
        }
    }
    crate::install::operations::recover_store_operations(paths)?;
    Ok(())
}

struct ArchivedStateGuard {
    target: std::path::PathBuf,
    backup: std::path::PathBuf,
    _temp: tempfile::TempDir,
    committed: bool,
}

impl ArchivedStateGuard {
    fn new(paths: &Paths, target: &Path) -> Result<Self> {
        let state_dir = paths.state_dir();
        std::fs::create_dir_all(&state_dir)?;
        let temp = tempfile::Builder::new()
            .prefix("switch-archived-state-")
            .tempdir_in(&state_dir)?;
        let backup = temp.path().join("store");
        super::lifecycle::copy_store_root(target, &backup)?;
        Ok(Self {
            target: target.to_path_buf(),
            backup,
            _temp: temp,
            committed: false,
        })
    }

    fn restore(&mut self) -> Result<()> {
        for dir in ["etc", "var"] {
            let destination = self.target.join(dir);
            match std::fs::symlink_metadata(&destination) {
                Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                    std::fs::remove_dir_all(&destination)?;
                }
                Ok(_) => {
                    std::fs::remove_file(&destination)?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            let source = self.backup.join(dir);
            if std::fs::symlink_metadata(&source).is_ok() {
                super::lifecycle::copy_store_root(&source, &destination)?;
            }
        }
        Ok(())
    }

    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for ArchivedStateGuard {
    fn drop(&mut self) {
        if !self.committed {
            if let Err(error) = self.restore() {
                crate::util::warn(format_args!(
                    "failed to restore archived store state at {}: {error:#}",
                    self.target.display()
                ));
            }
        }
    }
}

pub(crate) fn switch(paths: &Paths, selector: &str) -> Result<String> {
    recover_pending(paths)?;
    let mut entry = layout::find_selector(paths, selector)?;
    let name = entry.manifest.plan.metadata.name.clone();
    let commands = layout::launcher_commands(&entry.manifest);
    if commands.is_empty() {
        bail!("store {} has no application entry", entry.id);
    }
    layout::validate_dependency_layers(paths, Some(&entry.id), &entry.manifest.dependency_layers)?;
    let runtime_available = super::launcher::runtime_available(paths);
    let deferred_selector = layout::selector(&name, &entry.id);
    let all_entries = layout::list_entries(paths)?;
    let current: Vec<_> = all_entries
        .iter()
        .filter(|item| {
            !item.archived && item.manifest.plan.metadata.name == name && item.id != entry.id
        })
        .cloned()
        .collect();
    if current.len() > 1 {
        bail!("several active stores for {name}; refusing to switch");
    }
    if !entry.archived && !current.is_empty() {
        bail!("several active stores for {name}; refusing to switch");
    }
    let previous = current.first().cloned();
    crate::file_capability::ensure_tree_absent(
        &entry.path,
        &format!("store {} before switch", entry.id),
    )?;
    if let Some(previous) = &previous {
        crate::file_capability::ensure_tree_absent(
            &previous.path,
            &format!("active store {} before switch", previous.id),
        )?;
    }
    if entry.archived {
        if let Some(previous) = &previous {
            let users = crate::proc::processes_using_scoped(&previous.path, paths.is_user())?;
            if !users.is_empty() {
                super::pending_switch::record(paths, &deferred_selector)?;
                let who: Vec<String> = users
                    .iter()
                    .take(5)
                    .map(|(pid, command)| format!("{command}({pid})"))
                    .collect();
                crate::util::warn(format_args!(
                    "switch to {deferred_selector} is deferred: previous store {} is in use by {}",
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
    let mut touched: Vec<PathBuf> = Vec::new();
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
    if !runtime_available && snapshots.iter().any(|(_, before)| before.is_some()) {
        bail!(
            "no store runtime is available; refusing to switch {name} because existing command launchers would become stale"
        );
    }

    let active_path = if entry.archived {
        let Some(dir_name) = entry.path.file_name().map(|name| name.to_owned()) else {
            bail!("archived store has no directory name");
        };
        let active_path = layout::active_store_path(paths, &name, &dir_name.to_string_lossy());
        if active_path.exists() {
            bail!(
                "active store path already exists: {}",
                active_path.display()
            );
        }
        if let Some(previous) = &previous {
            let Some(previous_name) = previous.path.file_name() else {
                bail!("active store has no directory name");
            };
            let archive =
                layout::archive_store_path(paths, &name, &previous_name.to_string_lossy());
            if archive.exists() {
                bail!("archive already holds {}", archive.display());
            }
        }
        Some(active_path)
    } else {
        None
    };

    let mut previous_plan: Option<(layout::StoreEntry, PathBuf)> = None;
    if entry.archived {
        if let Some(previous) = &previous {
            let previous_name = previous
                .path
                .file_name()
                .context("active store has no directory name")?;
            let archive =
                layout::archive_store_path(paths, &name, &previous_name.to_string_lossy());
            previous_plan = Some((previous.clone(), archive));
        }
    }

    let entry_manifest_before = fs::read_to_string(entry.path.join("manifest.json"))
        .with_context(|| format!("reading {}", entry.path.join("manifest.json").display()))?;
    let previous_transaction = match previous_plan.as_ref() {
        Some((previous, archive)) => Some(SwitchPrevious {
            id: previous.id.clone(),
            from: previous.path.to_string_lossy().to_string(),
            to: archive.to_string_lossy().to_string(),
            manifest_before: fs::read_to_string(previous.path.join("manifest.json")).with_context(
                || format!("reading {}", previous.path.join("manifest.json").display()),
            )?,
        }),
        None => None,
    };
    let mut archived_state = if entry.archived && previous.is_some() {
        Some(ArchivedStateGuard::new(paths, &entry.path)?)
    } else {
        None
    };
    let mut journal_stores = Vec::new();
    journal_stores.push(entry.path.to_string_lossy().to_string());
    if let Some(active) = &active_path {
        journal_stores.push(active.to_string_lossy().to_string());
    }
    if let Some((previous, archive)) = &previous_plan {
        journal_stores.push(previous.path.to_string_lossy().to_string());
        journal_stores.push(archive.to_string_lossy().to_string());
    }
    journal_stores.sort();
    journal_stores.dedup();
    let mut journal =
        super::mutation::MutationJournal::begin(paths, &format!("switch {name}"), &journal_stores)?;
    for path in &touched {
        journal.record(paths, path)?;
    }
    let mut transaction = SwitchTransaction {
        phase: "switching".into(),
        name: name.clone(),
        id: entry.id.clone(),
        entry_path: entry.path.to_string_lossy().to_string(),
        active_path: active_path
            .as_ref()
            .map(|path| path.to_string_lossy().to_string()),
        previous: previous_transaction,
        entry_manifest_before,
        launcher_journal: journal.journal_path().to_string_lossy().to_string(),
    };
    write_switch_transaction(paths, &transaction)?;
    if active_path.is_some() {
        if let Some(previous) = &previous {
            let prepared = (|| -> Result<()> {
                for warning in super::install::preserve_store_state(paths, previous, &entry.path)? {
                    crate::util::warn(format_args!("{warning}"));
                }
                let cas_root = layout::cas(paths);
                crate::store::lifecycle::reconcile_plan(
                    &mut entry.manifest.plan,
                    &entry.path,
                    Some(&cas_root),
                )?;
                layout::write_manifest(paths, &entry.id, &entry.manifest)?;
                Ok(())
            })();
            if let Err(error) = prepared {
                let rollback = restore_switch(paths, &transaction)
                    .and_then(|_| remove_switch_transaction(paths));
                let _ = journal.commit();
                if let Err(rollback) = rollback {
                    return Err(anyhow::anyhow!(
                        "switch preparation failed: {error:#}; rollback is incomplete: {rollback:#}"
                    ));
                }
                return Err(error);
            }
        }
    }

    let root = if let Some(active_path) = active_path.as_ref() {
        let moves = (|| -> Result<()> {
            if let Some((previous, archive)) = previous_plan.as_ref() {
                if let Some(parent) = archive.parent() {
                    layout::ensure_archive_parent(paths, parent)?;
                }
                fs::rename(&previous.path, archive)
                    .with_context(|| format!("archiving {}", previous.path.display()))?;
            }
            if let Some(parent) = active_path.parent() {
                layout::ensure_store_parent(paths, parent)?;
            }
            fs::rename(&entry.path, active_path)
                .with_context(|| format!("activating {}", active_path.display()))?;
            crate::file_capability::ensure_tree_absent(
                active_path,
                &format!("switched store {}", entry.id),
            )?;
            Ok(())
        })();
        if let Err(error) = moves {
            let rollback =
                restore_switch(paths, &transaction).and_then(|_| remove_switch_transaction(paths));
            let _ = journal.commit();
            if let Err(rollback) = rollback {
                return Err(anyhow::anyhow!(
                    "switch failed: {error:#}; rollback is incomplete: {rollback:#}; recovery will retry on the next command"
                ));
            }
            return Err(error);
        }
        active_path.clone()
    } else {
        entry.path.clone()
    };

    let result = (|| -> Result<()> {
        if runtime_available {
            if let Some((previous, archive)) = previous_plan.as_ref() {
                if !archived_launchers.is_empty() || !archived_removals.is_empty() {
                    super::host_integration::write_launchers(
                        paths,
                        &previous.id,
                        archive,
                        &previous.manifest.plan.metadata.name,
                        &archived_launchers,
                        &archived_removals,
                    )?;
                }
                super::host_integration::release_launcher_ownership(
                    paths,
                    &previous.id,
                    &active_bare_paths,
                )?;
            }
            if !active_launchers.is_empty() {
                super::host_integration::write_launchers(
                    paths,
                    &entry.id,
                    &root,
                    &name,
                    &active_launchers,
                    &[],
                )?;
            }
        } else {
            crate::util::warn(format_args!(
                "no store runtime is available; active store selected without runnable command launchers"
            ));
        }
        if let Some((previous, _)) = previous_plan.as_ref() {
            layout::mark_active(paths, &previous.id, false)?;
        }
        layout::mark_active(paths, &entry.id, true)?;
        Ok(())
    })();
    if let Err(error) = result {
        let mut rollback_errors = Vec::new();
        match restore_switch(paths, &transaction) {
            Ok(()) => {
                if let Err(error) = remove_switch_transaction(paths) {
                    rollback_errors.push(format!("removing switch transaction: {error:#}"));
                }
            }
            Err(error) => rollback_errors.push(format!("restoring stores: {error:#}")),
        }
        for (path, before) in &snapshots {
            if let Err(error) = super::install::restore_entry(path, before.as_deref()) {
                rollback_errors.push(format!("restoring {}: {error:#}", path.display()));
            }
        }
        if rollback_errors.is_empty() {
            if let Err(error) = journal.commit() {
                rollback_errors.push(format!("committing rollback journal: {error:#}"));
            }
        }
        if !rollback_errors.is_empty() {
            return Err(anyhow::anyhow!(
                "switch failed: {error:#}; rollback is incomplete: {}; recovery will retry on the next command",
                rollback_errors.join("; ")
            ));
        }
        return Err(error);
    }
    if let Err(error) = transaction.mark_committed(paths) {
        let mut rollback_errors = Vec::new();
        match restore_switch(paths, &transaction) {
            Ok(()) => {
                if let Err(error) = remove_switch_transaction(paths) {
                    rollback_errors.push(format!("removing switch transaction: {error:#}"));
                }
            }
            Err(error) => rollback_errors.push(format!("restoring stores: {error:#}")),
        }
        for (path, before) in &snapshots {
            if let Err(error) = super::install::restore_entry(path, before.as_deref()) {
                rollback_errors.push(format!("restoring {}: {error:#}", path.display()));
            }
        }
        if rollback_errors.is_empty() {
            if let Err(error) = journal.commit() {
                rollback_errors.push(format!("committing rollback journal: {error:#}"));
            }
        }
        if !rollback_errors.is_empty() {
            return Err(anyhow::anyhow!(
                "switch commit failed: {error:#}; rollback is incomplete: {}; recovery will retry on the next command",
                rollback_errors.join("; ")
            ));
        }
        return Err(error);
    }
    if let Some(guard) = archived_state.take() {
        guard.commit();
    }
    journal.commit()?;
    remove_switch_transaction(paths)?;
    super::pending_switch::remove(paths, &deferred_selector)?;
    if let Some(capability) = entry.manifest.runtime_capability.as_ref() {
        if let Err(error) = super::host_integration::integrate_systemd_units(
            paths,
            &entry.id,
            &root,
            &name,
            &capability.services,
        ) {
            crate::util::warn(format_args!(
                "systemd unit integration was not updated for {deferred_selector}: {error:#}"
            ));
        }
        for (targets, host_dir, label) in [
            (
                &capability.sysusers,
                "/usr/local/lib/sysusers.d",
                "sysusers",
            ),
            (
                &capability.tmpfiles,
                "/usr/local/lib/tmpfiles.d",
                "tmpfiles",
            ),
        ] {
            if let Err(error) = super::host_integration::integrate_systemd_configs(
                paths, &entry.id, &root, &name, targets, host_dir,
            ) {
                crate::util::warn(format_args!(
                    "{label} integration was not updated for {deferred_selector}: {error:#}"
                ));
            }
        }
    }
    if entry.archived {
        if let Some(previous) = previous.as_ref() {
            if let Some(previous_name) = previous.path.file_name() {
                let archive =
                    layout::archive_store_path(paths, &name, &previous_name.to_string_lossy());
                if let Err(error) = super::host_integration::release_archived_host_integration(
                    paths,
                    &previous.id,
                    &previous.path,
                    &archive,
                ) {
                    crate::util::warn(format_args!(
                        "host integration cleanup for archived {} was not completed: {error:#}",
                        layout::selector(&name, &previous.id)
                    ));
                }
            }
        }
    }
    crate::group::sync_after_store_change(paths);
    Ok(deferred_selector)
}

/// Switches a bare launcher to a store with the requested software version.
pub(crate) fn rollback_version(paths: &Paths, software: &str, version: &str) -> Result<String> {
    if !crate::recipe::valid_package_name(software) {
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
            switch(paths, &selector)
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
    if !crate::recipe::valid_package_name(query) {
        bail!("invalid software name: {query}");
    }
    let entries = layout::list_active_entries(paths)?;
    let active_id = layout::active_id(paths, query)?;
    let entry = entries
        .iter()
        .filter(|entry| !entry.archived && entry.manifest.plan.metadata.name == query)
        .find(|entry| active_id.as_deref() == Some(entry.id.as_str()))
        .or_else(|| {
            entries
                .iter()
                .filter(|entry| !entry.archived && entry.manifest.plan.metadata.name == query)
                .max_by(|left, right| left.id.cmp(&right.id))
        });
    let Some(entry) = entry else {
        bail!("no store for {query}");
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
