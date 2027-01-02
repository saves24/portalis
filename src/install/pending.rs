//! Read-only inspection of unfinished operation records.

use crate::paths::Paths;
use anyhow::Result;
use std::fs;

pub(crate) fn problems(paths: &Paths) -> Result<Vec<String>> {
    let mut problems = Vec::new();
    let recovery = paths.journals_dir();
    if recovery.is_dir() {
        if let Ok(entries) = fs::read_dir(&recovery) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with(crate::paths::OPERATION_JOURNAL_PREFIX) {
                    problems.push(format!(
                        "interrupted: recovery record {} is still present",
                        entry.path().display()
                    ));
                }
            }
        }
    } else if recovery.exists() {
        problems.push(format!(
            "interrupted: {} is not a directory",
            recovery.display()
        ));
    }
    Ok(problems)
}
