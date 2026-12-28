use anyhow::{bail, Context, Result};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use super::super::super::layout;
use super::mark_profile_synced;
use super::{
    PublishJournal, PUBLISH_JOURNAL, PUBLISH_JOURNAL_TEMP, PUBLISH_PREFIX, PUBLISH_SEQUENCE,
};
use crate::paths::Paths;

fn valid_publish_id(id: &str) -> bool {
    !id.is_empty() && id != "." && id != ".." && !id.contains('/') && !id.contains('\0')
}

fn valid_journal_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains('\0')
}

pub(crate) fn create_publish_transaction(
    paths: &Paths,
    record: &PublishJournal,
) -> Result<PathBuf> {
    validate_publish_journal(record)?;
    use std::os::unix::fs::DirBuilderExt;
    let stores = layout::stores(paths);
    fs::create_dir_all(&stores).with_context(|| format!("creating {}", stores.display()))?;
    for _ in 0..100 {
        let sequence = PUBLISH_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let transaction = stores.join(format!("{PUBLISH_PREFIX}{}-{sequence}", std::process::id()));
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&transaction) {
            Ok(()) => {
                crate::util::sync_dir(&stores)?;
                match write_publish_journal(&transaction, record) {
                    Ok(()) => return Ok(transaction),
                    Err(error) => {
                        let _ = remove_publish_transaction(&transaction);
                        return Err(error);
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("creating {}", transaction.display()))
            }
        }
    }
    bail!("could not allocate a unique store publication transaction directory")
}

pub(crate) fn write_publish_journal(transaction: &Path, record: &PublishJournal) -> Result<()> {
    let journal_path = transaction.join(PUBLISH_JOURNAL);
    let temporary = transaction.join(PUBLISH_JOURNAL_TEMP);
    let body = serde_json::to_vec(record).context("serializing the publication journal")?;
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

fn read_publish_journal(transaction: &Path) -> Result<PublishJournal> {
    let path = transaction.join(PUBLISH_JOURNAL);
    let body = crate::util::read_regular_nofollow(&path)?;
    serde_json::from_slice(&body).with_context(|| format!("parsing {}", path.display()))
}

fn validate_publish_journal(record: &PublishJournal) -> Result<()> {
    if !valid_publish_id(&record.id) {
        bail!("invalid store id in publication journal: {:?}", record.id);
    }
    if !valid_journal_name(&record.name) {
        bail!(
            "invalid package name in publication journal: {:?}",
            record.name
        );
    }
    if let Some(dir) = &record.store_directory {
        if !valid_publish_id(dir) {
            bail!("invalid store directory in publication journal: {:?}", dir);
        }
    }
    Ok(())
}

fn remove_path_if_present(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_dir() => {
            fs::remove_dir_all(path).with_context(|| format!("removing {}", path.display()))
        }
        Ok(_) => fs::remove_file(path).with_context(|| format!("removing {}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("inspecting {}", path.display())),
    }
}

fn rollback_publish(paths: &Paths, transaction: &Path, record: &PublishJournal) -> Result<()> {
    validate_publish_journal(record)?;
    if let Some(directory) = &record.store_directory {
        let destination = layout::active_store_path(paths, &record.name, directory);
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
        .find(|entry| entry.id == record.id)
    {
        Some(entry.path)
    } else {
        let group = layout::stores(paths).join(&record.name);
        let suffix = format!("@{}", layout::short_id(&record.id));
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
    let legacy = layout::stores(paths).join(&record.id);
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
            layout::directory(paths, &record.id).display()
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
    match fs::remove_dir_all(transaction) {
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
    validate_publish_journal(&record)?;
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
            &[(record.name.clone(), record.id.clone())],
            lock,
        )?;
        mark_profile_synced(paths, &transaction, &record)?;
    }
    Ok(())
}
