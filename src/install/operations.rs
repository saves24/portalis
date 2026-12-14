//! The record a command that rewrites the live tree leaves behind, and the
//! repair a later write command runs from it.
use anyhow::{Context, Result};
use std::fs;

use crate::db::Db;
use crate::paths::Paths;

use super::journal::{
    operation_label, Entry, JournalFile, ALLOW_PROTECTED, OPERATION_PREFIX, ROLLBACK_PREFIX, STORE,
    TARGET,
};

/// The moves a command that rewrites the tree is about to make, written before
/// they happen. A crash leaves it behind for the next write command.
pub(crate) struct OperationJournal {
    file: JournalFile,
}

#[cfg(test)]
thread_local! {
    static FAIL_NEXT_OPERATION_BEGIN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn fail_next_operation_begin() {
    FAIL_NEXT_OPERATION_BEGIN.with(|flag| flag.set(true));
}

impl OperationJournal {
    pub(crate) fn begin(paths: &Paths, label: &str, stores: &[String]) -> Result<Self> {
        #[cfg(test)]
        {
            if FAIL_NEXT_OPERATION_BEGIN.with(|flag| flag.replace(false)) {
                anyhow::bail!("injected operation journal failure");
            }
        }
        let name: String = label
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let path = paths.operation_journal(&name);
        let lines: Vec<String> = stores
            .iter()
            .map(|store| format!("{STORE}{store}"))
            .collect();
        let file = JournalFile::create(path, &format!("operation {label}"), &lines)?;
        Ok(Self { file })
    }

    /// Marks the journal as allowed to restore manager-owned protected paths.
    pub(crate) fn allow_protected(&mut self) -> Result<()> {
        self.file.write_line(ALLOW_PROTECTED)?;
        self.file.sync()
    }

    /// Records the database state a rollback is moving to, before the tree is
    /// rewritten.
    pub(super) fn target(&mut self, digest: &str) -> Result<()> {
        self.file.write_line(&format!("{TARGET}{digest}"))?;
        self.file.sync()
    }

    /// Records one path and what it held, then makes the record durable.
    pub(crate) fn record(&mut self, entry: &Entry) -> Result<()> {
        self.file.write_entry(entry)?;
        self.file.sync()
    }

    /// Marks the operation as finished; the record goes.
    pub(crate) fn commit(mut self) -> Result<()> {
        self.file.commit()?;
        if let Err(error) = self.file.remove() {
            crate::util::warn(format_args!(
                "the committed operation record {} was kept: {error}",
                self.file.path().display()
            ));
        }
        Ok(())
    }

    /// Leaves the record for the next write command to replay.
    pub(crate) fn keep(self) {}
}

/// Rebuilds the live links after a command that rewrites the tree was killed.
pub(super) fn recover_operations(db: &Db, paths: &Paths) -> Result<bool> {
    let legacy_marker = paths.operation_marker();
    let journals = paths.journals_dir();
    let entries = match fs::read_dir(&journals) {
        Ok(entries) => entries.collect::<std::io::Result<Vec<_>>>()?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error).with_context(|| format!("reading {}", journals.display())),
    };
    recover_operations_from(paths, db, legacy_marker, entries)
}

fn recover_operations_from(
    paths: &Paths,
    db: &Db,
    legacy_marker: std::path::PathBuf,
    entries: Vec<fs::DirEntry>,
) -> Result<bool> {
    let mut journals = Vec::new();
    for entry in entries {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with(OPERATION_PREFIX) || !name.ends_with(".jsonl") {
            continue;
        }
        let text = fs::read_to_string(entry.path())
            .with_context(|| format!("reading {}", entry.path().display()))?;
        journals.push((entry.path(), operation_label(&text).to_string()));
    }
    let legacy_exists = legacy_marker.exists();
    let has_adopted = has_rollback_marker(paths)?;
    if journals.is_empty() && !legacy_exists && !has_adopted {
        return Ok(false);
    }

    let label = journals
        .first()
        .map(|(_, label)| label.clone())
        .or_else(|| {
            fs::read_to_string(&legacy_marker)
                .ok()
                .map(|text| text.trim().to_string())
        })
        .unwrap_or_else(|| "operation".to_string());
    for (journal, _) in &journals {
        crate::install::journal::replay_record(
            journal,
            &paths.target_root(),
            &paths.backup_root(),
            Some(db),
        )?;
    }
    super::rollback::recover_adopted(db, paths)?;
    crate::links::repair_links(db, paths)?;
    if let Err(error) = fs::remove_file(&legacy_marker) {
        if error.kind() != std::io::ErrorKind::NotFound {
            crate::util::warn(format_args!(
                "the operation marker {} was not removed: {error}",
                legacy_marker.display()
            ));
        }
    } else if let Some(dir) = legacy_marker.parent() {
        let _ = crate::util::sync_dir(dir);
    }
    say!("repaired  the tree after an interrupted {label}");
    Ok(true)
}

/// Replays operation records left by a crashed container launcher mutation.
/// Container commands do not open the host database, so these records are
/// replayed without the generation digest checks used by host recovery.
pub(crate) fn recover_container_operations(paths: &Paths) -> Result<()> {
    let entries = match fs::read_dir(paths.journals_dir()) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("reading {}", paths.journals_dir().display()))
        }
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with(OPERATION_PREFIX) || !name.ends_with(".jsonl") {
            continue;
        }
        let text = String::from_utf8(crate::util::read_regular_nofollow(&entry.path())?)
            .with_context(|| format!("reading {}", entry.path().display()))?;
        let label = operation_label(&text);
        if label == "permissions" || label.starts_with("switch ") {
            crate::install::journal::replay_record(
                &entry.path(),
                &paths.target_root(),
                &paths.backup_root(),
                None,
            )?;
        }
    }
    Ok(())
}

fn has_rollback_marker(paths: &Paths) -> Result<bool> {
    let entries = match fs::read_dir(paths.journals_dir()) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("reading {}", paths.journals_dir().display()))
        }
    };
    for entry in entries {
        let name = entry?.file_name().to_string_lossy().to_string();
        if name.starts_with(ROLLBACK_PREFIX) && name.ends_with(".json") {
            return Ok(true);
        }
    }
    Ok(false)
}
