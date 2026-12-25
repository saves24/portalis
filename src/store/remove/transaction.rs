//! Removal transaction journal, rollback and committed cleanup.

use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use super::model::*;
use crate::paths::Paths;
use crate::store::layout;

pub(super) fn recover_transaction(paths: &Paths, transaction: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(transaction)
        .with_context(|| format!("inspecting {}", transaction.display()))?;
    if !metadata.file_type().is_dir() {
        bail!(
            "store removal transaction is not a directory: {}",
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
                "store removal transaction has no journal: {}; refusing automatic recovery",
                transaction.display()
            );
        }
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", journal_path.display()))
        }
    };
    validate_journal(&journal)?;
    if journal.committed {
        cleanup_committed_removal(paths, transaction, &journal)
    } else {
        rollback_transaction(paths, transaction, &journal)
    }
}

pub(super) fn validate_journal(journal: &RemovalJournal) -> Result<()> {
    let mut ids = BTreeSet::new();
    for record in &journal.entries {
        if !crate::recipe::valid_package_name(&record.name)
            || !valid_removal_id(&record.id)
            || !ids.insert(&record.id)
        {
            bail!("invalid store removal journal entry");
        }
        validate_removal_logical_path(&record.path)?;
    }
    Ok(())
}

pub(super) fn removal_record_path(paths: &Paths, record: &RemovalRecord) -> Result<PathBuf> {
    let path = validate_removal_logical_path(&record.path)?;
    Ok(paths.under_path(&path))
}

pub(super) fn validate_removal_logical_path(value: &str) -> Result<PathBuf> {
    if value.is_empty()
        || value.contains('\0')
        || value.contains('\n')
        || value.chars().any(char::is_control)
        || value.contains("//")
        || value.ends_with('/')
    {
        bail!("invalid store path in removal journal");
    }
    if value.split('/').any(|part| part == "." || part == "..") {
        bail!("invalid store path in removal journal");
    }
    let path = Path::new(value);
    if !path.is_absolute() {
        bail!("invalid store path in removal journal");
    }
    let roots = [
        Path::new(crate::paths::STORES_DIR),
        Path::new(crate::paths::ARCHIVE_STORES_DIR),
    ];
    let Some(relative) = roots.iter().find_map(|root| path.strip_prefix(root).ok()) else {
        bail!("store path is outside the Portalis store directories");
    };
    let components: Vec<_> = relative.components().collect();
    if components.len() != 2 {
        bail!("store path must name a store version directory");
    }
    for component in components {
        match component {
            std::path::Component::Normal(name)
                if !name.is_empty() && name != "." && name != ".." => {}
            _ => bail!("invalid store path in removal journal"),
        }
    }
    Ok(path.to_path_buf())
}

pub(super) fn valid_removal_id(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && !id.starts_with('.')
        && id.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
        })
}

pub(super) fn restore_parent(destination: &Path) -> Result<()> {
    let parent = destination
        .parent()
        .ok_or_else(|| anyhow::anyhow!("store path has no parent: {}", destination.display()))?;
    crate::store::root::ensure_directory_tree(parent)?;
    let metadata =
        fs::symlink_metadata(parent).with_context(|| format!("inspecting {}", parent.display()))?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
        bail!("store parent is not a directory: {}", parent.display());
    }
    Ok(())
}

pub(super) fn rollback_transaction(
    paths: &Paths,
    transaction: &Path,
    journal: &RemovalJournal,
) -> Result<()> {
    let mut rollback_errors = Vec::new();
    for record in journal.entries.iter().rev() {
        let destination = match removal_record_path(paths, record) {
            Ok(path) => path,
            Err(error) => {
                rollback_errors.push(format!("restoring store {}: {error:#}", record.id));
                continue;
            }
        };
        let staged = transaction.join(&record.id);
        match fs::symlink_metadata(&staged) {
            Ok(metadata) if metadata.file_type().is_dir() => {
                let destination_absent = match restore_parent(&destination) {
                    Ok(()) => match fs::symlink_metadata(&destination) {
                        Ok(_) => {
                            rollback_errors.push(format!(
                                "cannot restore staged store {} because {} already exists",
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
                    },
                    Err(error) => {
                        rollback_errors.push(format!("restoring store {}: {error:#}", record.id));
                        false
                    }
                };
                if destination_absent {
                    if let Err(error) = fs::rename(&staged, &destination) {
                        rollback_errors.push(format!(
                            "restoring store {}: {error}",
                            destination.display()
                        ));
                    }
                }
            }
            Ok(_) => {
                rollback_errors.push(format!(
                    "staged store {} is not a directory; refusing to restore it",
                    record.id
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match fs::symlink_metadata(&destination) {
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        rollback_errors.push(format!(
                            "store {} is missing from both its published and transaction paths",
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
    if let Err(error) = crate::util::sync_dir(&layout::stores(paths)) {
        rollback_errors.push(format!(
            "syncing {}: {error}",
            layout::stores(paths).display()
        ));
    }
    if !rollback_errors.is_empty() {
        bail!(
            "store removal rollback was incomplete: {}",
            rollback_errors.join("; ")
        );
    }
    remove_journal_and_transaction(transaction)
}

pub(super) fn cleanup_committed_removal(
    paths: &Paths,
    transaction: &Path,
    journal: &RemovalJournal,
) -> Result<()> {
    let mut failures = Vec::new();
    for record in &journal.entries {
        let owner = layout::selector(&record.name, &record.id);
        if let Err(error) = removal_record_path(paths, record) {
            failures.push(format!("{owner}: locating store root: {error:#}"));
            continue;
        }
    }
    if !failures.is_empty() {
        bail!("store cleanup is incomplete: {}", failures.join("; "));
    }
    cleanup_committed_transaction(paths, transaction, journal)
}

pub(super) fn cleanup_committed_transaction(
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
                        "store removal committed, but cleaning {} failed; recovery will retry",
                        staged.display()
                    )
                })
            }
        }
    }
    crate::util::sync_dir(&layout::stores(paths))?;
    remove_journal_and_transaction(transaction)
}

pub(super) fn create_transaction_dir(paths: &Paths) -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;

    let stores = layout::stores(paths);
    fs::create_dir_all(&stores).with_context(|| format!("creating {}", stores.display()))?;
    for _ in 0..100 {
        let sequence = TRANSACTION_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let transaction = stores.join(format!(
            "{TRANSACTION_PREFIX}{}-{sequence}",
            std::process::id()
        ));
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&transaction) {
            Ok(()) => {
                crate::util::sync_dir(&stores)?;
                return Ok(transaction);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("creating {}", transaction.display()))
            }
        }
    }
    bail!("could not allocate a unique store removal transaction directory")
}

pub(super) fn write_journal(transaction: &Path, journal: &RemovalJournal) -> Result<()> {
    let journal_path = transaction.join(JOURNAL_NAME);
    let temporary = transaction.join(JOURNAL_TEMP);
    let body = serde_json::to_vec(journal).context("serializing store removal journal")?;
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

pub(super) fn read_journal(transaction: &Path) -> Result<RemovalJournal> {
    let path = transaction.join(JOURNAL_NAME);
    let body = crate::util::read_regular_nofollow(&path)?;
    serde_json::from_slice(&body).with_context(|| format!("parsing {}", path.display()))
}

pub(super) fn remove_journal_and_transaction(transaction: &Path) -> Result<()> {
    let journal = transaction.join(JOURNAL_NAME);
    remove_file_if_present(&journal)?;
    remove_file_if_present(&transaction.join(JOURNAL_TEMP))?;
    crate::util::sync_dir(transaction)?;
    remove_empty_transaction(transaction)
}

pub(super) fn remove_empty_transaction(transaction: &Path) -> Result<()> {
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

pub(super) fn remove_file_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
    }
}
