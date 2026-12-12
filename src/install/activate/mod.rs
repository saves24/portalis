//! Turning a staged package into live links, and undoing it when a step fails.
use anyhow::Result;
use std::fs;
use std::path::Path;

use crate::db::Db;
use crate::elf::record_elf_links;
use crate::links::{live_path, repair_links};
use crate::paths::Paths;

use self::files::{apply_directories, apply_entries, drop_unshipped_files, remove_directories};
use self::links::{check_protected_links, verify_staged_signature};
use super::hooks::run_hooks;
use super::operations::OperationJournal;
use super::{prune_after_write, ActivationMarker, Previous};

pub(crate) mod files;
mod links;

#[cfg(test)]
pub(crate) use self::files::apply_pending_file;
pub(crate) use self::links::restore_created;

pub fn activate_pending(db: &mut Db, paths: &Paths) -> Result<usize> {
    activate_pending_where(db, paths, None)
}

/// Applies the staged copy of one package to the live tree.
pub fn activate_pending_named(db: &mut Db, paths: &Paths, name: &str) -> Result<usize> {
    activate_pending_where(db, paths, Some(name))
}

fn activate_pending_where(db: &mut Db, paths: &Paths, only: Option<&str>) -> Result<usize> {
    let target_root = paths.target_root();
    let staged: Vec<_> = db
        .pending_packages()?
        .into_iter()
        .filter(|pkg| only.is_none_or(|name| pkg.name == name))
        .collect();
    if staged.is_empty() {
        say!("activate nothing staged");
        repair_links(db, paths)?;
        return Ok(0);
    }

    let mut applied = 0usize;
    let mut applied_names: Vec<String> = Vec::new();
    for pkg in &staged {
        match activate_one(db, paths, &target_root, pkg) {
            Ok(true) => {
                if let Err(error) =
                    crate::stage::expose_etc(Path::new(&pkg.store_path), &pkg.name, paths)
                {
                    crate::util::warn(format_args!(
                        "the etc link for {} was not exposed: {error:#}",
                        pkg.name
                    ));
                }
                applied += 1;
                applied_names.push(pkg.name.clone());
            }
            Ok(false) => {}
            Err(error) => {
                if let Err(repair) = repair_links(db, paths) {
                    crate::util::warn(format_args!(
                        "links were not rebuilt after a failed activation: {repair:#}"
                    ));
                }
                for name in &applied_names {
                    match db.package(name) {
                        Ok(Some(pkg)) => finish_activation(db, &pkg, &target_root),
                        Ok(None) => crate::util::warn(format_args!(
                            "{name} disappeared before its activation bookkeeping"
                        )),
                        Err(read_error) => crate::util::warn(format_args!(
                            "cannot read {name} for activation bookkeeping: {read_error:#}"
                        )),
                    }
                }
                if applied > 0 {
                    if let Err(error) = db.clear_index() {
                        crate::util::warn(format_args!(
                            "the derived index could not be invalidated: {error:#}"
                        ));
                    }
                }
                return Err(error);
            }
        }
    }
    if let Err(error) = repair_links(db, paths) {
        crate::util::warn(format_args!(
            "links were not rebuilt after activation: {error:#}"
        ));
    }
    for name in applied_names {
        if let Some(pkg) = db.package(&name)? {
            finish_activation(db, &pkg, &target_root);
        }
    }
    if applied > 0 {
        if let Err(error) = db.clear_index() {
            crate::util::warn(format_args!(
                "the derived index could not be invalidated: {error:#}"
            ));
        }
    }
    Ok(applied)
}

/// Maps pending entries to the journal records that describe them.
fn activation_plan(
    paths: &Paths,
    target_root: &Path,
    entries: &[crate::db::PendingFile],
) -> Vec<super::journal::Entry> {
    entries
        .iter()
        .filter(|entry| entry.kind != crate::install::KIND_CONFIG)
        .map(|entry| {
            let path = entry.path.clone();
            let live = live_path(target_root, &path);
            let previous = match fs::read_link(&live) {
                Ok(target) => super::journal::Previous::Symlink {
                    target: target.to_string_lossy().to_string(),
                },
                Err(_)
                    if fs::symlink_metadata(&live)
                        .map(|m| m.is_file())
                        .unwrap_or(false) =>
                {
                    super::journal::Previous::Displaced {
                        backup: paths
                            .backup_root()
                            .join(path.trim_start_matches('/'))
                            .display()
                            .to_string(),
                    }
                }
                Err(_) => super::journal::Previous::Missing,
            };
            super::journal::Entry { path, previous }
        })
        .collect()
}

fn settle_activation(
    db: &mut Db,
    paths: &Paths,
    pkg: &crate::db::PackageRow,
    target_root: &Path,
    journal: &mut super::journal::Journal,
    shipped: &std::collections::BTreeSet<String>,
) -> Result<usize> {
    check_protected_links(db, pkg, target_root)?;
    db.promote_pending(&pkg.name)?;
    db.clear_pending(&pkg.name)?;
    db.commit()?;
    if let Err(error) = journal.commit() {
        crate::util::warn(format_args!(
            "the activation record was not marked as committed: {error:#}"
        ));
    }
    Ok(settle_after_commit(db, paths, pkg, target_root, shipped))
}

/// Bookkeeping that runs after the activation is committed. A failure here is
/// reported and leaves an operation record for the next write command; it never
/// undoes the committed tree.
fn settle_after_commit(
    db: &mut Db,
    paths: &Paths,
    pkg: &crate::db::PackageRow,
    target_root: &Path,
    shipped: &std::collections::BTreeSet<String>,
) -> usize {
    const FAILED: usize = usize::MAX;
    let label = format!("activation of {} {}", pkg.name, pkg.version);
    let mut record =
        match OperationJournal::begin(paths, &label, std::slice::from_ref(&pkg.store_path)) {
            Ok(record) => record,
            Err(error) => {
                crate::util::warn(format_args!(
                    "the activation journal did not start: {error:#}"
                ));
                return FAILED;
            }
        };
    if let Err(error) = db.begin() {
        record.keep();
        crate::util::warn(format_args!("the removal phase did not start: {error:#}"));
        return FAILED;
    }
    let protected_scope = match db.protected_scope(&pkg.name) {
        Ok(value) => value,
        Err(error) => {
            db.abort();
            record.keep();
            crate::util::warn(format_args!(
                "the protected-path scope could not be read: {error:#}"
            ));
            return FAILED;
        }
    };
    if crate::policy::allow_protected_for_prebuilt_active() || protected_scope {
        if let Err(error) = record.allow_protected() {
            db.abort();
            record.keep();
            crate::util::warn(format_args!(
                "the removal record was not marked as protected: {error:#}"
            ));
            return FAILED;
        }
    }
    let dropped = match drop_unshipped_files(db, target_root, &pkg.name, shipped, &mut record) {
        Ok(dropped) => {
            let digest = match db.state_digest() {
                Ok(digest) => digest,
                Err(error) => {
                    db.abort();
                    record.keep();
                    crate::util::warn(format_args!(
                        "the removal record was not stamped: {error:#}"
                    ));
                    return FAILED;
                }
            };
            if let Err(error) = record.target(&digest) {
                db.abort();
                record.keep();
                crate::util::warn(format_args!(
                    "the removal record was not stamped: {error:#}"
                ));
                return FAILED;
            }
            if let Err(error) = db.commit() {
                record.keep();
                crate::util::warn(format_args!(
                    "files this version no longer ships were not removed: {error:#}"
                ));
                return FAILED;
            }
            if let Err(error) = record.commit() {
                crate::util::warn(format_args!(
                    "the removal record was not marked as committed: {error:#}"
                ));
                return FAILED;
            }
            dropped
        }
        Err(error) => {
            db.abort();
            record.keep();
            crate::util::warn(format_args!(
                "files this version no longer ships were not removed: {error:#}"
            ));
            return FAILED;
        }
    };
    if let Err(error) = db.snapshot(&format!("activate {} {}", pkg.name, pkg.version)) {
        crate::util::warn(format_args!(
            "the activation generation was not recorded: {error:#}"
        ));
    }
    prune_after_write(db, paths);
    dropped
}

fn finish_activation(db: &Db, pkg: &crate::db::PackageRow, target_root: &Path) {
    if let Err(error) = record_elf_links(db, &pkg.name) {
        crate::util::warn(format_args!(
            "library edges not recorded for {}: {error}",
            pkg.name
        ));
    }
    for warning in run_hooks(&pkg.hooks, target_root) {
        crate::util::warn(format_args!("{warning}"));
    }
}

/// Applies one staged package: its live links, its ledger rows, then its hooks.
///
/// A package whose files are still unmanaged stays staged and is reported; a
/// journal that remains keeps the activation marker for recovery.
fn activate_one(
    db: &mut Db,
    paths: &Paths,
    target_root: &Path,
    pkg: &crate::db::PackageRow,
) -> Result<bool> {
    verify_staged_signature(db, paths, pkg)?;
    check_protected_links(db, pkg, target_root)?;
    let marker = ActivationMarker::start(paths, &pkg.name, &pkg.version)?;
    let entries = db.pending_of(&pkg.name)?;
    let shipped: std::collections::BTreeSet<String> =
        entries.iter().map(|entry| entry.path.clone()).collect();
    // The plan is on disk before the first move; the header names the store this
    // activation installs.
    let mut journal = match super::journal::Journal::begin(
        paths,
        &pkg.name,
        &pkg.version,
        &pkg.store_path,
        Some(&*db),
    ) {
        Ok(journal) => journal,
        Err(error) => {
            // The marker is the crash record; keep it if a journal may exist.
            marker.keep();
            return Err(error);
        }
    };
    let plan = activation_plan(paths, target_root, &entries);
    if crate::policy::allow_protected_for_prebuilt_active() || db.protected_scope(&pkg.name)? {
        journal.allow_protected()?;
    }
    if let Err(error) = journal.write_plan(&plan) {
        marker.keep();
        return Err(error);
    }
    if let Err(error) = db.begin() {
        marker.keep();
        return Err(error);
    }
    let created_dirs = match apply_directories(db, pkg, target_root) {
        Ok(created) => created,
        Err(error) => {
            db.abort();
            marker.keep();
            return Err(error);
        }
    };
    let mut created: Vec<(String, Previous)> = Vec::new();
    let kept = match apply_entries(db, pkg, paths, target_root, &entries, &plan, &mut created) {
        Ok(kept) => kept,
        Err(error) => {
            restore_created(target_root, &created);
            remove_directories(target_root, &created_dirs);
            db.abort();
            if let Err(error) = repair_links(db, paths) {
                crate::util::warn(format_args!(
                    "links were not rebuilt from the ledger: {error:#}"
                ));
            }
            marker.keep();
            return Err(error);
        }
    };
    if kept > 0 && pkg.state != crate::db::PackageState::StagedForced {
        // put back what this attempt replaced, then roll the ledger back
        let failures = restore_created(target_root, &created);
        remove_directories(target_root, &created_dirs);
        db.abort();
        let _ = repair_links(db, paths);
        say!(
            "keep     {} staged: {kept} files are still unmanaged (re-run with PORTALIS_FORCE=1)",
            pkg.name
        );
        if failures == 0 {
            journal.finish();
            marker.finish();
        } else {
            marker.keep();
        }
        return Ok(false);
    }
    let dropped = match settle_activation(db, paths, pkg, target_root, &mut journal, &shipped) {
        Ok(dropped) if dropped == usize::MAX => {
            if let Err(error) = db.set_protected_scope(&pkg.name, false) {
                crate::util::warn(format_args!(
                    "the protected-path scope for {} was not cleared: {error:#}",
                    pkg.name
                ));
            }
            marker.finish();
            journal.finish();
            return Err(anyhow::anyhow!(
                "{} {} is active, but post-activation cleanup failed; the next write command will retry cleanup",
                pkg.name,
                pkg.version
            ));
        }
        Ok(dropped) => dropped,
        Err(error) => {
            // the tree already carries the new links: put back what this attempt
            // replaced, then rebuild from the ledger the rollback restored
            db.abort();
            restore_created(target_root, &created);
            remove_directories(target_root, &created_dirs);
            if let Err(error) = repair_links(db, paths) {
                crate::util::warn(format_args!(
                    "links were not rebuilt from the ledger: {error:#}"
                ));
            }
            marker.keep();
            return Err(error);
        }
    };
    if dropped > 0 {
        say!("removed  {} files this version no longer ships", dropped);
    }
    if let Err(error) = db.set_protected_scope(&pkg.name, false) {
        crate::util::warn(format_args!(
            "the protected-path scope for {} was not cleared: {error:#}",
            pkg.name
        ));
    }
    marker.finish();
    journal.finish();
    Ok(true)
}
