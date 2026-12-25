//! The record a command that rewrites the live tree leaves behind, and the
//! repair a later write command runs from it.
use anyhow::{Context, Result};
use std::fs;

use crate::paths::Paths;

use super::journal::{operation_label, OPERATION_PREFIX};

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
