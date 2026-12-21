//! The record a command that rewrites the live tree leaves behind, and the
//! repair a later write command runs from it.
use anyhow::{Context, Result};
use std::fs;

use crate::paths::Paths;

use super::journal::{operation_label, Entry, JournalFile, OPERATION_PREFIX, STORE};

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

    /// Records one path and what it held, then makes the record durable.
    pub(crate) fn record(&mut self, entry: &Entry) -> Result<()> {
        self.file.write_entry(entry)?;
        self.file.sync()
    }

    pub(crate) fn journal_path(&self) -> &std::path::Path {
        self.file.path()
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

/// Replays operation records left by a crashed store launcher mutation.
/// Store commands do not open the host database, so these records are
/// replayed without the generation digest checks used by host recovery.
pub(crate) fn recover_store_operations(paths: &Paths) -> Result<()> {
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
            )?;
        }
    }
    Ok(())
}
