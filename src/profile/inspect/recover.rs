//! Stale profile staging cleanup.

use std::fs;

use anyhow::{Context, Result};

use crate::paths::Paths;

use super::super::model::profiles_root;

/// Removes stale `.staging-*` directories under each profile directory.
/// Returns the number removed.
pub(crate) fn recover(paths: &Paths) -> Result<usize> {
    let root = profiles_root(paths);
    let mut removed = 0;
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err).with_context(|| format!("reading {}", root.display())),
    };
    for entry in entries {
        let entry = entry.with_context(|| format!("reading entry in {}", root.display()))?;
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let dir = entry.path();
        let children = match fs::read_dir(&dir) {
            Ok(children) => children,
            Err(_) => continue,
        };
        for child in children {
            let child = child.with_context(|| format!("reading entry in {}", dir.display()))?;
            let name = child.file_name();
            let name_text = name.to_string_lossy();
            if !name_text.starts_with(".staging-") {
                continue;
            }
            let path = child.path();
            if !path.is_dir() {
                continue;
            }
            fs::remove_dir_all(&path)
                .with_context(|| format!("removing stale staging {}", path.display()))?;
            removed += 1;
        }
    }
    Ok(removed)
}
