//! Removes persisted application containers selected by selector or `all`.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::layout::{self, ContainerEntry};
use crate::paths::Paths;

const TRANSACTION_PREFIX: &str = ".remove-tx-";
const STAGING_PREFIX: &str = ".tmp";
const JOURNAL_NAME: &str = "journal.json";
const JOURNAL_TEMP: &str = "journal.json.tmp";
static TRANSACTION_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Serialize, Deserialize)]
struct RemovalJournal {
    committed: bool,
    entries: Vec<RemovalRecord>,
}

#[derive(Debug, Serialize, Deserialize)]
struct RemovalRecord {
    id: String,
    name: String,
    qualified: Option<Vec<u8>>,
    removes_bare: bool,
    bare: Option<Vec<u8>>,
}

pub(crate) fn remove(paths: &Paths, selector: &str) -> Result<String> {
    let entry = layout::find_selector(paths, selector)?;
    let entries = layout::list_entries(paths)?;
    validate_active_entry(paths, &entry.manifest.plan.metadata.name, &entries)?;
    let selector = layout::selector(&entry.manifest.plan.metadata.name, &entry.id);
    remove_entries(paths, &[entry])?;
    Ok(selector)
}

/// Removes every published container as one recoverable transaction.
pub(crate) fn remove_all(paths: &Paths) -> Result<Vec<String>> {
    let entries = layout::list_entries(paths)?;
    let names: BTreeSet<_> = entries
        .iter()
        .map(|entry| entry.manifest.plan.metadata.name.clone())
        .collect();
    for name in names {
        validate_active_entry(paths, &name, &entries)?;
    }
    let selectors = entries
        .iter()
        .map(|entry| layout::selector(&entry.manifest.plan.metadata.name, &entry.id))
        .collect();
    remove_entries(paths, &entries)?;
    Ok(selectors)
}

pub(crate) fn validate_active_entry(
    paths: &Paths,
    name: &str,
    entries: &[ContainerEntry],
) -> Result<Option<String>> {
    let active_id = layout::active_id(paths, name)?;
    if active_id.as_ref().is_some_and(|id| {
        !entries
            .iter()
            .any(|entry| entry.manifest.plan.metadata.name == name && &entry.id == id)
    }) {
        bail!(
            "the active launcher for {name} refers to a container that is not present; refusing removal"
        );
    }
    Ok(active_id)
}

pub(crate) fn remove_entries(paths: &Paths, entries: &[ContainerEntry]) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }

    let mut ids = BTreeSet::new();
    let mut active: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut records = Vec::with_capacity(entries.len());
    for entry in entries {
        let name = &entry.manifest.plan.metadata.name;
        if !valid_removal_id(&entry.id) {
            bail!("invalid container id for removal: {:?}", entry.id);
        }
        if !ids.insert(entry.id.clone()) {
            bail!("duplicate container in removal transaction: {}", entry.id);
        }
        if entry.path != layout::directory(paths, &entry.id) {
            bail!(
                "container path does not match its id: {}",
                entry.path.display()
            );
        }
        let metadata = fs::symlink_metadata(&entry.path)
            .with_context(|| format!("inspecting {}", entry.path.display()))?;
        if !metadata.file_type().is_dir() {
            bail!(
                "container path is not a directory: {}",
                entry.path.display()
            );
        }
        if !crate::recipe::valid_package_name(name) {
            bail!("invalid package name in container manifest: {name}");
        }
        let active_id = match active.get(name) {
            Some(id) => id.clone(),
            None => {
                let id = layout::active_id(paths, name)?;
                active.insert(name.clone(), id.clone());
                id
            }
        };
        let removes_bare = active_id.as_deref() == Some(entry.id.as_str());
        let short = layout::short_id(&entry.id);
        let qualified = layout::qualified_launcher(paths, name, short);
        let bare = layout::bare_launcher(paths, name);
        let qualified_body = super::install::read_optional_entry(&qualified)?;
        if qualified_body
            .as_deref()
            .is_some_and(|body| !super::install::is_portalis_launcher(body))
        {
            bail!(
                "refusing to remove {}; it is not a Portalis launcher",
                qualified.display()
            );
        }
        let bare_body = if removes_bare {
            super::install::read_optional_entry(&bare)?
        } else {
            None
        };
        if bare_body
            .as_deref()
            .is_some_and(|body| !super::install::is_portalis_launcher(body))
        {
            bail!(
                "refusing to remove {}; it is not a Portalis launcher",
                bare.display()
            );
        }
        records.push(RemovalRecord {
            id: entry.id.clone(),
            name: name.clone(),
            qualified: qualified_body,
            removes_bare,
            bare: bare_body,
        });
    }

    let transaction = create_transaction_dir(paths)?;
    let mut journal = RemovalJournal {
        committed: false,
        entries: records,
    };
    if let Err(error) = write_journal(&transaction, &journal) {
        let cleanup = remove_empty_transaction(&transaction);
        return match cleanup {
            Ok(()) => Err(error),
            Err(cleanup) => Err(anyhow::anyhow!(
                "preparing container removal failed: {error:#}; cleaning transaction directory failed: {cleanup:#}"
            )),
        };
    }

    let result = (|| -> Result<()> {
        for record in &journal.entries {
            let qualified =
                layout::qualified_launcher(paths, &record.name, layout::short_id(&record.id));
            remove_file_if_present(&qualified)?;
            if record.removes_bare {
                remove_file_if_present(&layout::bare_launcher(paths, &record.name))?;
            }
        }
        for record in &journal.entries {
            let source = layout::directory(paths, &record.id);
            let staged = transaction.join(&record.id);
            fs::rename(&source, &staged)
                .with_context(|| format!("staging container removal {}", source.display()))?;
            crate::util::sync_dir(&layout::containers(paths))?;
            crate::util::sync_dir(&transaction)?;
        }
        crate::util::sync_dir(&layout::containers(paths))?;
        Ok(())
    })();

    if let Err(error) = result {
        if let Err(rollback) = rollback_transaction(paths, &transaction, &journal) {
            return Err(anyhow::anyhow!(
                "container removal failed: {error:#}; rollback is incomplete: {rollback:#}; recovery will retry on the next command"
            ));
        }
        return Err(error);
    }

    journal.committed = true;
    write_journal(&transaction, &journal)
        .context("committing container removal; recovery will reconcile the persisted journal")?;
    cleanup_committed_transaction(paths, &transaction, &journal).with_context(|| {
        "container removal committed, but finalizing transaction cleanup failed; recovery will retry"
    })?;
    if let Err(error) = super::cas::gc(paths) {
        crate::util::warn(format_args!("CAS entries were not reclaimed: {error:#}"));
    }
    Ok(())
}

/// Restores or finishes any transaction interrupted by a process or system failure.
pub(crate) fn recover_pending(paths: &Paths) -> Result<()> {
    crate::install::operations::recover_container_operations(paths)?;
    let directory = layout::containers(paths);
    let mut transactions = Vec::new();
    let mut staging = Vec::new();
    let mut containers = Vec::new();
    match fs::read_dir(&directory) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                if name.starts_with(TRANSACTION_PREFIX) {
                    transactions.push(entry.path());
                } else if name.starts_with(STAGING_PREFIX) {
                    staging.push(entry.path());
                } else if !name.starts_with('.') {
                    containers.push(entry.path());
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", directory.display()))
        }
    }
    transactions.sort();
    for transaction in transactions {
        recover_transaction(paths, &transaction)?;
    }
    super::install::recover_publish(paths)?;
    staging.sort();
    for staging in staging {
        remove_stale_staging(&staging)?;
    }
    containers.sort();
    for container in containers {
        cleanup_container_temporaries(&container)?;
    }
    if let Ok(entries) = layout::list_entries(paths) {
        let mut launchers = BTreeSet::new();
        for entry in entries {
            let name = &entry.manifest.plan.metadata.name;
            launchers.insert(layout::bare_launcher(paths, name));
            launchers.insert(layout::qualified_launcher(
                paths,
                name,
                layout::short_id(&entry.id),
            ));
        }
        for launcher in launchers {
            cleanup_launcher_temporaries(&launcher)?;
        }
    }
    super::cas::cleanup_temporaries(&layout::cas(paths))?;
    crate::util::cleanup_private_dirs();
    Ok(())
}

fn remove_stale_staging(path: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("inspecting {}", path.display())),
    };
    if !metadata.file_type().is_dir() {
        return Ok(());
    }
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
    }
}

fn cleanup_container_temporaries(container: &Path) -> Result<()> {
    let entries = match fs::read_dir(container) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", container.display()))
        }
    };
    for entry in entries {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Some(pid) = name
            .strip_prefix("manifest.json.")
            .and_then(|name| name.strip_suffix(".tmp"))
        else {
            continue;
        };
        if pid.is_empty() || !pid.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let path = entry.path();
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("inspecting {}", path.display()))
            }
        };
        if metadata.file_type().is_file() {
            fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        }
    }
    Ok(())
}

pub(crate) fn cleanup_launcher_temporaries(launcher: &Path) -> Result<()> {
    let Some(parent) = launcher.parent() else {
        return Ok(());
    };
    let Some(stem) = launcher.file_name().and_then(|name| name.to_str()) else {
        return Ok(());
    };
    let prefix = format!("{stem}.");
    let entries = match fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", parent.display())),
    };
    for entry in entries {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Some(suffix) = name.strip_prefix(&prefix) else {
            continue;
        };
        let Some(pid) = suffix
            .strip_suffix(".tmp")
            .or_else(|| suffix.strip_suffix(".rollback"))
        else {
            continue;
        };
        if pid.is_empty() || !pid.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let path = entry.path();
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("inspecting {}", path.display()))
            }
        };
        if metadata.file_type().is_file() {
            fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        }
    }
    Ok(())
}

fn recover_transaction(paths: &Paths, transaction: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(transaction)
        .with_context(|| format!("inspecting {}", transaction.display()))?;
    if !metadata.file_type().is_dir() {
        bail!(
            "container removal transaction is not a directory: {}",
            transaction.display()
        );
    }
    let journal_path = transaction.join(JOURNAL_NAME);
    let journal = match read_journal(transaction) {
        Ok(journal) => journal,
        Err(error)
            if error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            }) =>
        {
            let contents = fs::read_dir(transaction)?
                .map(|entry| entry.map(|entry| entry.file_name()))
                .collect::<std::io::Result<Vec<_>>>()?;
            if contents.is_empty() {
                return remove_empty_transaction(transaction);
            }
            if contents.len() == 1 && contents[0].to_str() == Some(JOURNAL_TEMP) {
                fs::remove_file(transaction.join(JOURNAL_TEMP))?;
                return remove_empty_transaction(transaction);
            }
            bail!(
                "container removal transaction has no journal: {}; refusing automatic recovery",
                transaction.display()
            );
        }
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", journal_path.display()))
        }
    };
    validate_journal(&journal)?;
    if journal.committed {
        cleanup_committed_transaction(paths, transaction, &journal)
    } else {
        rollback_transaction(paths, transaction, &journal)
    }
}

fn validate_journal(journal: &RemovalJournal) -> Result<()> {
    let mut ids = BTreeSet::new();
    for record in &journal.entries {
        if !crate::recipe::valid_package_name(&record.name)
            || !valid_removal_id(&record.id)
            || !ids.insert(&record.id)
            || (!record.removes_bare && record.bare.is_some())
        {
            bail!("invalid container removal journal entry");
        }
    }
    Ok(())
}

fn valid_removal_id(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && !id.starts_with('.')
        && id.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
        })
}

fn rollback_transaction(paths: &Paths, transaction: &Path, journal: &RemovalJournal) -> Result<()> {
    let mut rollback_errors = Vec::new();
    for record in journal.entries.iter().rev() {
        let destination = layout::directory(paths, &record.id);
        let staged = transaction.join(&record.id);
        match fs::symlink_metadata(&staged) {
            Ok(_) => {
                let destination_absent = match fs::symlink_metadata(&destination) {
                    Ok(_) => {
                        rollback_errors.push(format!(
                            "cannot restore staged container {} because {} already exists",
                            record.id,
                            destination.display()
                        ));
                        false
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
                    Err(error) => {
                        rollback_errors
                            .push(format!("inspecting {}: {error}", destination.display()));
                        false
                    }
                };
                if destination_absent {
                    if let Err(error) = fs::rename(&staged, &destination) {
                        rollback_errors.push(format!(
                            "restoring container {}: {error}",
                            destination.display()
                        ));
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match fs::symlink_metadata(&destination) {
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        rollback_errors.push(format!(
                            "container {} is missing from both its published and transaction paths",
                            record.id
                        ));
                    }
                    Err(error) => {
                        rollback_errors
                            .push(format!("inspecting {}: {error}", destination.display()));
                    }
                }
            }
            Err(error) => rollback_errors.push(format!("inspecting {}: {error}", staged.display())),
        }
    }
    if let Err(error) = crate::util::sync_dir(&layout::containers(paths)) {
        rollback_errors.push(format!(
            "syncing {}: {error}",
            layout::containers(paths).display()
        ));
    }

    for record in journal.entries.iter().rev() {
        let qualified =
            layout::qualified_launcher(paths, &record.name, layout::short_id(&record.id));
        if let Err(error) = super::install::restore_entry(&qualified, record.qualified.as_deref()) {
            rollback_errors.push(format!("restoring {}: {error:#}", qualified.display()));
        }
        if record.removes_bare {
            let bare = layout::bare_launcher(paths, &record.name);
            if let Err(error) = super::install::restore_entry(&bare, record.bare.as_deref()) {
                rollback_errors.push(format!("restoring {}: {error:#}", bare.display()));
            }
        }
    }
    if !rollback_errors.is_empty() {
        bail!(
            "container removal rollback was incomplete: {}",
            rollback_errors.join("; ")
        );
    }
    remove_journal_and_transaction(transaction)
}

fn cleanup_committed_transaction(
    paths: &Paths,
    transaction: &Path,
    journal: &RemovalJournal,
) -> Result<()> {
    for record in &journal.entries {
        let staged = transaction.join(&record.id);
        match fs::remove_dir_all(&staged) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "container removal committed, but cleaning {} failed; recovery will retry",
                        staged.display()
                    )
                })
            }
        }
    }
    crate::util::sync_dir(&layout::containers(paths))?;
    remove_journal_and_transaction(transaction)
}

fn create_transaction_dir(paths: &Paths) -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;

    let containers = layout::containers(paths);
    fs::create_dir_all(&containers)
        .with_context(|| format!("creating {}", containers.display()))?;
    for _ in 0..100 {
        let sequence = TRANSACTION_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let transaction = containers.join(format!(
            "{TRANSACTION_PREFIX}{}-{sequence}",
            std::process::id()
        ));
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&transaction) {
            Ok(()) => {
                crate::util::sync_dir(&containers)?;
                return Ok(transaction);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("creating {}", transaction.display()))
            }
        }
    }
    bail!("could not allocate a unique container removal transaction directory")
}

fn write_journal(transaction: &Path, journal: &RemovalJournal) -> Result<()> {
    let journal_path = transaction.join(JOURNAL_NAME);
    let temporary = transaction.join(JOURNAL_TEMP);
    let body = serde_json::to_vec(journal).context("serializing container removal journal")?;
    let mut created = false;
    let result = (|| -> Result<()> {
        let mut file = crate::util::create_private(&temporary)?;
        created = true;
        file.write_all(&body)
            .with_context(|| format!("writing {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("flushing {}", temporary.display()))?;
        fs::rename(&temporary, &journal_path)
            .with_context(|| format!("publishing {}", journal_path.display()))?;
        crate::util::sync_dir(transaction)?;
        Ok(())
    })();
    if result.is_err() && created {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn read_journal(transaction: &Path) -> Result<RemovalJournal> {
    let path = transaction.join(JOURNAL_NAME);
    let body = crate::util::read_regular_nofollow(&path)?;
    serde_json::from_slice(&body).with_context(|| format!("parsing {}", path.display()))
}

fn remove_journal_and_transaction(transaction: &Path) -> Result<()> {
    let journal = transaction.join(JOURNAL_NAME);
    remove_file_if_present(&journal)?;
    remove_file_if_present(&transaction.join(JOURNAL_TEMP))?;
    crate::util::sync_dir(transaction)?;
    remove_empty_transaction(transaction)
}

fn remove_empty_transaction(transaction: &Path) -> Result<()> {
    match fs::remove_dir(transaction) {
        Ok(()) => {
            if let Some(parent) = transaction.parent() {
                crate::util::sync_dir(parent)?;
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", transaction.display())),
    }
}

fn remove_file_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
    }
}

#[cfg(test)]
mod tests;
