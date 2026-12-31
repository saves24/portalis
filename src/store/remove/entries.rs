//! Transactional store removal implementation.

use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::fs;

use super::model::*;
use super::transaction::*;
use crate::paths::Paths;
use crate::store::layout::{self, StoreEntry};
use crate::util::WriteLock;

pub(crate) fn remove_entries(
    paths: &Paths,
    entries: &[StoreEntry],
    _lock: &WriteLock,
) -> Result<()> {
    diagnose_file_capabilities(entries);
    if entries.is_empty() {
        return Ok(());
    }

    let store_paths: Vec<&std::path::Path> =
        entries.iter().map(|entry| entry.path.as_path()).collect();
    let usage = crate::proc::processes_using_many_scoped(&store_paths, paths.is_user())?;
    let mut ids = BTreeSet::new();
    let mut records = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let name = &entry.manifest.plan.metadata.name;
        if !crate::store::layout::is_valid_removal_id(&entry.id) {
            bail!("invalid store id for removal: {:?}", entry.id);
        }
        if !ids.insert(entry.id.clone()) {
            bail!("duplicate store in removal transaction: {}", entry.id);
        }
        if entry.path != layout::directory(paths, &entry.id) {
            bail!("store path does not match its id: {}", entry.path.display());
        }
        let metadata = fs::symlink_metadata(&entry.path)
            .with_context(|| format!("inspecting {}", entry.path.display()))?;
        if !metadata.file_type().is_dir() {
            bail!("store path is not a directory: {}", entry.path.display());
        }
        if crate::recipe::PackageName::parse(name).is_err() {
            bail!("invalid package name in store manifest: {name}");
        }
        let users = &usage[index];
        if !users.is_empty() {
            let who: Vec<String> = users
                .iter()
                .take(5)
                .map(|(pid, command)| format!("{command}({pid})"))
                .collect();
            bail!(
                "{} {} is in use by {}; close the running processes before removing",
                name,
                entry.manifest.plan.metadata.version,
                who.join(", ")
            );
        }
        records.push(RemovalRecord {
            id: entry.id.clone(),
            name: name.clone(),
            path: crate::store::install::logical_path(paths, &entry.path),
        });
    }

    for entry in entries {
        if let Some(lifecycle) = entry.manifest.plan.package_lifecycle.first() {
            if !lifecycle.scripts.is_empty() || !lifecycle.triggers.is_empty() {
                let work = tempfile::tempdir_in(paths.state_dir())
                    .context("creating a removal script directory")?;
                let root = work.path().join("root");
                crate::store::lifecycle::copy_store_root(&entry.path, &root)?;
                crate::store::lifecycle::run_remove_lifecycle(paths, lifecycle, &root)?;
            }
        }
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
                "preparing store removal failed: {error:#}; cleaning transaction directory failed: {cleanup:#}"
            )),
        };
    }

    let result = (|| -> Result<()> {
        for record in &journal.entries {
            let source = removal_record_path(paths, record)?;
            let staged = transaction.join(&record.id);
            fs::rename(&source, &staged)
                .with_context(|| format!("staging store removal {}", source.display()))?;
            crate::util::sync_dir(&layout::stores(paths))?;
            crate::util::sync_dir(&transaction)?;
        }
        crate::util::sync_dir(&layout::stores(paths))?;
        Ok(())
    })();

    if let Err(error) = result {
        if let Err(rollback) = rollback_transaction(paths, &transaction, &journal) {
            return Err(anyhow::anyhow!(
                "store removal failed: {error:#}; rollback is incomplete: {rollback:#}; recovery will retry on the next command"
            ));
        }
        return Err(error);
    }

    journal.committed = true;
    write_journal(&transaction, &journal)
        .context("committing store removal; recovery will reconcile the persisted journal")?;
    cleanup_committed_removal(paths, &transaction, &journal).with_context(|| {
        "store removal committed, but finalizing cleanup failed; recovery will retry"
    })?;
    if let Err(error) = crate::store::cas::gc(paths) {
        crate::util::warn(format_args!("CAS entries were not reclaimed: {error:#}"));
        bail!("store removal completed, but cleanup is incomplete: CAS reclamation: {error:#}");
    }
    if paths.db_file().exists() {
        match crate::db::Db::open(paths, crate::db::Access::Write) {
            Ok(db) => {
                if let Err(error) = db.prune_missing_build_dependencies() {
                    crate::util::warn(format_args!(
                        "build dependency references were not pruned: {error:#}"
                    ));
                }
            }
            Err(error) => crate::util::warn(format_args!(
                "build dependency references were not pruned: {error:#}"
            )),
        }
    }
    crate::profile::sync_after_store_change(paths, _lock)?;
    if let Err(error) = crate::profile::cleanup_unused(paths) {
        crate::util::warn(format_args!(
            "profile var directory cleanup failed: {error:#}"
        ));
    }
    Ok(())
}
