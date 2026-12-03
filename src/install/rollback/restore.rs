use anyhow::Result;
use std::path::{Path, PathBuf};

use crate::db::Db;
use crate::paths::Paths;

use super::adopted::{recovery_path, recovery_signature, restore_adopted, write_recovery};

pub(super) fn adopted_entries(db: &Db) -> Result<Vec<(String, String, String)>> {
    Ok(db
        .packages()?
        .into_iter()
        .map(|row| {
            let name = row.name.clone();
            db.adopted_of(&name).map(move |entries| {
                entries
                    .into_iter()
                    .map(move |(path, backup)| (name.clone(), path, backup))
            })
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .flatten()
        .collect())
}

/// The generation a rollback restores, and the rows it reconciles.
pub(super) struct RestoreFiles<'a> {
    pub(super) id: i64,
    pub(super) state: &'a crate::db::State,
    pub(super) current_adopted: &'a [(String, String, String)],
}

/// Records the adopted files this generation drops and rewrites the database.
pub(super) fn restore_files(
    db: &mut Db,
    paths: &Paths,
    target_root: &Path,
    input: RestoreFiles<'_>,
    record: &mut Option<crate::install::operations::OperationJournal>,
) -> Result<Option<PathBuf>, (anyhow::Error, bool)> {
    let RestoreFiles {
        id,
        state,
        current_adopted,
    } = input;
    let kept: std::collections::HashSet<(&str, &str)> = state
        .adopted
        .iter()
        .map(|(pkg, path, _)| (pkg.as_str(), path.as_str()))
        .collect();
    let to_restore: Vec<(String, String, String)> = current_adopted
        .iter()
        .filter(|(pkg, path, _)| !kept.contains(&(pkg.as_str(), path.as_str())))
        .cloned()
        .collect();
    let recovery = if to_restore.is_empty() {
        None
    } else {
        let path = recovery_path(paths, id);
        let signature = match recovery_signature(state) {
            Ok(signature) => signature,
            Err(error) => {
                if let Some(journal) = record.take() {
                    journal.keep();
                }
                return Err((error, true));
            }
        };
        match write_recovery(&path, &signature, &to_restore) {
            Ok(()) => Some(path),
            Err(error) => {
                if let Some(journal) = record.take() {
                    journal.keep();
                }
                return Err((error, true));
            }
        }
    };

    if let Err(error) = db.replace_state(state) {
        if let Some(journal) = record.take() {
            journal.keep();
        }
        return Err((error, true));
    }
    if let Err(error) = restore_adopted(db, target_root, state, current_adopted) {
        if let Some(journal) = record.take() {
            journal.keep();
        }
        return Err((error.context("adopted backups were not restored"), true));
    }
    Ok(recovery)
}
