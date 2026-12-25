//! Journal files for activation and live-tree operations, with shared header
//! format and JSON entries.
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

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

/// Prefix of an operation journal.
pub(super) const OPERATION_PREFIX: &str = crate::paths::OPERATION_JOURNAL_PREFIX;
/// The common journal header prefix.
pub(super) const JOURNAL: &str = "# journal ";
/// A line saying the activation reached the database.
pub(super) const COMMIT: &str = "commit";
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
