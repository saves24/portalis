use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use super::super::super::layout;
use super::mark_profile_synced;
use super::{
    PublishJournal, PUBLISH_JOURNAL, PUBLISH_JOURNAL_TEMP, PUBLISH_PREFIX, PUBLISH_SEQUENCE,
};
use crate::paths::Paths;
use crate::store::remove::remove_stale_staging;

pub(crate) fn create_publish_transaction(
    paths: &Paths,
    record: &PublishJournal,
) -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let stores = layout::stores(paths);
    fs::create_dir_all(&stores).with_context(|| format!("creating {}", stores.display()))?;
    let sequence = PUBLISH_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let transaction = stores.join(format!("{PUBLISH_PREFIX}{}-{sequence}", std::process::id()));
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder
        .create(&transaction)
        .with_context(|| format!("creating {}", transaction.display()))?;
    crate::util::sync_dir(&stores)?;
    if let Err(error) = write_publish_journal(&transaction, record) {
        let _ = remove_publish_transaction(&transaction);
        return Err(error);
    }
    Ok(transaction)
}

pub(crate) fn write_publish_journal(transaction: &Path, record: &PublishJournal) -> Result<()> {
    let journal_path = transaction.join(PUBLISH_JOURNAL);
    let temporary = transaction.join(PUBLISH_JOURNAL_TEMP);
    crate::util::write_json_atomic(&journal_path, &temporary, record, "the publication journal")
}

fn read_publish_journal(transaction: &Path) -> Result<PublishJournal> {
    crate::util::read_json_file(&transaction.join(PUBLISH_JOURNAL))
}

fn remove_path_if_present(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_dir() => {
            let _ = crate::util::make_tree_writable(path);
            fs::remove_dir_all(path).with_context(|| format!("removing {}", path.display()))
        }
        Ok(_) => fs::remove_file(path).with_context(|| format!("removing {}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("inspecting {}", path.display())),
    }
}

fn rollback_publish(paths: &Paths, transaction: &Path, record: &PublishJournal) -> Result<()> {
    if let Some(directory) = &record.store_directory {
        let destination =
            layout::active_store_path(paths, record.name.as_str(), directory.as_str());
        let backup = transaction.join("previous");
        match fs::symlink_metadata(&backup) {
            Ok(meta) if meta.file_type().is_dir() => {
                if let Some(parent) = destination.parent() {
                    layout::ensure_store_parent(paths, parent)?;
                }
                remove_path_if_present(&destination)?;
                fs::rename(&backup, &destination).with_context(|| {
                    format!("restoring the previous store to {}", destination.display())
                })?;
                fs::set_permissions(&destination, fs::Permissions::from_mode(0o555)).with_context(
                    || format!("restoring permissions on {}", destination.display()),
                )?;
                if let Some(parent) = destination.parent() {
                    crate::util::sync_dir(parent)?;
                }
            }
            Ok(_) => bail!(
                "previous store backup is not a directory: {}",
                backup.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("inspecting {}", backup.display()))
            }
        }
        crate::util::sync_dir(&layout::stores(paths))?;
        return remove_publish_transaction(transaction);
    }
    let destination = if let Some(entry) = layout::list_active_entries(paths)?
        .into_iter()
        .find(|entry| entry.id == record.id.as_str())
    {
        Some(entry.path)
    } else {
        let group = layout::stores(paths).join(record.name.as_str());
        let suffix = format!("@{}", layout::short_id(record.id.as_str()));
        let mut matches = Vec::new();
        if let Ok(entries) = fs::read_dir(&group) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name.to_string_lossy().ends_with(&suffix) {
                    matches.push(entry.path());
                }
            }
        }
        if matches.len() == 1 {
            matches.pop()
        } else {
            None
        }
    };
    if let Some(destination) = destination {
        remove_path_if_present(&destination)?;
    }
    let legacy = layout::stores(paths).join(record.id.as_str());
    if legacy.exists() {
        remove_path_if_present(&legacy)?;
    }
    crate::util::sync_dir(&layout::stores(paths))?;
    remove_publish_transaction(transaction)
}

pub(crate) fn fail_publish(
    paths: &Paths,
    transaction: &Path,
    record: &PublishJournal,
    cause: anyhow::Error,
) -> anyhow::Error {
    match rollback_publish(paths, transaction, record) {
        Ok(()) => cause,
        Err(rollback) => anyhow::anyhow!(
            "store publication failed: {cause:#}; rollback of {} failed: {rollback:#}",
            layout::directory(paths, record.id.as_str()).display()
        ),
    }
}

pub(crate) fn commit_publish(
    paths: &Paths,
    transaction: &Path,
    record: &PublishJournal,
) -> Result<()> {
    let committed = PublishJournal {
        committed: true,
        profile_synced: false,
        ..record.clone()
    };
    if let Err(error) = write_publish_journal(transaction, &committed) {
        return Err(fail_publish(
            paths,
            transaction,
            record,
            anyhow::anyhow!("committing store publication: {error:#}"),
        ));
    }
    Ok(())
}

pub(crate) fn remove_publish_transaction(transaction: &Path) -> Result<()> {
    remove_stale_staging(transaction)?;
    if let Some(parent) = transaction.parent() {
        crate::util::sync_dir(parent)?;
    }
    Ok(())
}

/// Replays publication transactions left by a process or system failure.
pub(crate) fn recover_publish(paths: &Paths) -> Result<()> {
    let directory = layout::stores(paths);
    let entries = match fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", directory.display()))
        }
    };
    let mut transactions = Vec::new();
    for entry in entries {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if name.starts_with(PUBLISH_PREFIX) {
            transactions.push(entry.path());
        }
    }
    transactions.sort();
    for transaction in transactions {
        recover_publish_transaction(paths, &transaction)?;
    }
    Ok(())
}

fn recover_publish_transaction(paths: &Paths, transaction: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(transaction)
        .with_context(|| format!("inspecting {}", transaction.display()))?;
    if !metadata.file_type().is_dir() {
        bail!(
            "store publication transaction is not a directory: {}",
            transaction.display()
        );
    }
    let record = match read_publish_journal(transaction) {
        Ok(record) => record,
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
                return remove_publish_transaction(transaction);
            }
            if contents.len() == 1 && contents[0].to_str() == Some(PUBLISH_JOURNAL_TEMP) {
                fs::remove_file(transaction.join(PUBLISH_JOURNAL_TEMP))?;
                return remove_publish_transaction(transaction);
            }
            bail!(
                "store publication transaction has no journal: {}; refusing automatic recovery",
                transaction.display()
            );
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!("reading {}", transaction.join(PUBLISH_JOURNAL).display())
            })
        }
    };
    if record.committed {
        if record.profile_synced {
            remove_publish_transaction(transaction)
        } else {
            Ok(())
        }
    } else {
        rollback_publish(paths, transaction, &record)
    }
}

/// Reconciles transactions that committed the store publication but failed
/// before profile activation succeeded.
pub(crate) fn reconcile_pending_profile(
    paths: &Paths,
    lock: &crate::util::WriteLock,
) -> Result<()> {
    let stores = layout::stores(paths);
    let entries = match fs::read_dir(&stores) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", stores.display())),
    };
    let mut transactions = Vec::new();
    for entry in entries {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if name.starts_with(PUBLISH_PREFIX) {
            transactions.push(entry.path());
        }
    }
    transactions.sort();
    for transaction in transactions {
        let Ok(record) = read_publish_journal(&transaction) else {
            continue;
        };
        if !record.committed || record.profile_synced {
            continue;
        }
        crate::profile::sync_after_store_change_with(
            paths,
            &[(
                record.name.as_str().to_string(),
                record.id.as_str().to_string(),
            )],
            lock,
        )?;
        mark_profile_synced(paths, &transaction, &record)?;
    }
    Ok(())
}
