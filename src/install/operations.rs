//! The record a command that rewrites the live tree leaves behind, and the
//! repair a later write command runs from it.
use anyhow::{Context, Result};
use std::fs;

use crate::db::Db;
use crate::paths::Paths;

use super::journal::{operation_label, Entry, JournalFile, OPERATION_PREFIX, STORE, TARGET};

/// The moves a command that rewrites the tree is about to make, written before
/// they happen. A crash leaves it behind for the next write command.
pub(super) struct OperationJournal {
    file: JournalFile,
}

impl OperationJournal {
    pub(super) fn begin(paths: &Paths, label: &str, stores: &[String]) -> Result<Self> {
        let name: String = label
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let path = paths
            .state_dir()
            .join(format!("{OPERATION_PREFIX}{name}.jsonl"));
        let lines: Vec<String> = stores
            .iter()
            .map(|store| format!("{STORE}{store}"))
            .collect();
        let file = JournalFile::create(path, &format!("operation {label}"), &lines)?;
        Ok(Self { file })
    }

    /// Records the database state a rollback is moving to, before the tree is
    /// rewritten.
    pub(super) fn target(&mut self, digest: &str) -> Result<()> {
        self.file.write_line(&format!("{TARGET}{digest}"))?;
        self.file.sync()
    }

    /// Records one path and what it held, then makes the record durable.
    pub(super) fn record(&mut self, entry: &Entry) -> Result<()> {
        self.file.write_entry(entry)?;
        self.file.sync()
    }

    /// Marks the operation as finished; the record goes.
    pub(super) fn commit(mut self) -> Result<()> {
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
    pub(super) fn keep(self) {}
}

/// Rebuilds the live links after a command that rewrites the tree was killed.
pub(super) fn recover_operations(db: &Db, paths: &Paths) -> Result<bool> {
    let state = paths.state_dir();
    let legacy_marker = state.join(crate::paths::OPERATION_MARKER);
    let legacy_exists = legacy_marker.exists();
    let entries = match fs::read_dir(&state) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(false);
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", state.display())),
    };
    let mut journals = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("reading {}", state.display()))?;
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with(OPERATION_PREFIX) || !name.ends_with(".jsonl") {
            continue;
        }
        let text = fs::read_to_string(entry.path())
            .with_context(|| format!("reading {}", entry.path().display()))?;
        journals.push((entry.path(), operation_label(&text).to_string()));
    }
    if journals.is_empty() && !legacy_exists {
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
        crate::install::journal::replay_record(journal, &paths.target_root(), Some(db))?;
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
