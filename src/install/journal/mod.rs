//! Journal files for activation and live-tree operations. Both kinds share one
//! header format, optional metadata lines, and JSON entries; the next write
//! command undoes what an interrupted command left behind.
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// What a live path held before the activation touched it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Previous {
    /// Nothing was there; the activation creates the path.
    Missing,
    /// Nothing was there; a regular launcher is created at the path.
    MissingFile,
    /// A link was there, and this is where it pointed.
    Symlink { target: String },
    /// A regular file was moved here.
    Displaced { backup: String },
    /// The file a backup held now sits at the live path.
    Restored { backup: String },
}

/// One live path the activation will touch.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Entry {
    pub path: String,
    pub previous: Previous,
}

/// The file both journal kinds share: one header line, optional metadata, and
/// JSON entries.
pub(super) struct JournalFile {
    file: fs::File,
    path: PathBuf,
}

impl JournalFile {
    /// Creates a journal with its common header and metadata lines.
    pub(super) fn create(path: PathBuf, header: &str, lines: &[String]) -> Result<Self> {
        let mut file = crate::util::open_private(&path)?;
        writeln!(file, "{JOURNAL}{header}")?;
        for line in lines {
            writeln!(file, "{line}")?;
        }
        file.sync_all()?;
        if let Some(dir) = path.parent() {
            crate::util::sync_dir(dir)?;
        }
        Ok(Self { file, path })
    }

    /// Appends one JSON entry without syncing.
    pub(super) fn write_entry(&mut self, entry: &Entry) -> Result<()> {
        serde_json::to_writer(&mut self.file, entry)
            .with_context(|| format!("recording {}", entry.path))?;
        writeln!(self.file)?;
        Ok(())
    }

    /// Appends one metadata line without syncing.
    pub(super) fn write_line(&mut self, line: &str) -> Result<()> {
        writeln!(self.file, "{line}")?;
        Ok(())
    }

    /// Flushes the file and its directory entry.
    pub(super) fn sync(&mut self) -> Result<()> {
        self.file.flush()?;
        self.file.sync_all()?;
        if let Some(dir) = self.path.parent() {
            crate::util::sync_dir(dir)?;
        }
        Ok(())
    }

    /// Writes the common commit line and syncs it.
    pub(super) fn commit(&mut self) -> Result<()> {
        self.write_line(COMMIT)?;
        self.sync()
    }

    /// Removes the journal, making the removal durable.
    pub(super) fn remove(&self) -> std::io::Result<()> {
        fs::remove_file(&self.path)?;
        if let Some(dir) = self.path.parent() {
            let _ = crate::util::sync_dir(dir);
        }
        Ok(())
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

/// Prefix of an operation journal.
pub(super) const OPERATION_PREFIX: &str = crate::paths::OPERATION_JOURNAL_PREFIX;
/// The common journal header prefix.
pub(super) const JOURNAL: &str = "# journal ";
/// A line saying the activation reached the database.
pub(super) const COMMIT: &str = "commit";
/// A line recording the database digest before the activation changed it.
pub(super) const START: &str = "# start ";
/// A line recording the operation target digest.
pub(super) const TARGET: &str = "# target ";
/// The operation-journal header prefix.
pub(super) const OPERATION: &str = "# operation ";
/// A store path an operation journal touches.
pub(super) const STORE: &str = "# store ";

/// The label of an operation journal header.
pub(super) fn operation_label(text: &str) -> &str {
    text.lines()
        .find_map(|line| {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix(JOURNAL) {
                rest.strip_prefix("operation ").map(str::trim)
            } else {
                line.strip_prefix(OPERATION).map(str::trim)
            }
        })
        .filter(|label| !label.is_empty())
        .unwrap_or("operation")
}

/// Removes a journal and makes the removal durable.
fn drop_journal(path: &Path) {
    if fs::remove_file(path).is_ok() {
        if let Some(dir) = path.parent() {
            let _ = crate::util::sync_dir(dir);
        }
    }
}

mod replay;
pub(crate) use replay::replay_record;
