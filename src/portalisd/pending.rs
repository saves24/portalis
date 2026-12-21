//! Read-only inspection of unfinished operation records.

use crate::paths::Paths;
use anyhow::Result;
use std::fs;

#[derive(Debug, Clone, Default)]
pub struct PendingReport {
    pub journals: usize,
    /// Incomplete or interrupted pending work; this is not software tampering.
    pub interrupted: Vec<String>,
    pub problems: Vec<String>,
}

impl PendingReport {
    pub fn messages(&self) -> Vec<String> {
        let mut all = self.interrupted.clone();
        all.extend(self.problems.iter().cloned());
        all
    }
}

pub fn inspect(paths: &Paths) -> Result<PendingReport> {
    let mut report = PendingReport::default();
    let recovery = paths.journals_dir();
    if recovery.is_dir() {
        if let Ok(entries) = fs::read_dir(&recovery) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with(crate::paths::OPERATION_JOURNAL_PREFIX) {
                    report.journals += 1;
                    report.interrupted.push(format!(
                        "interrupted: recovery record {} is still present",
                        entry.path().display()
                    ));
                }
            }
        }
    } else if recovery.exists() {
        report.interrupted.push(format!(
            "interrupted: {} is not a directory",
            recovery.display()
        ));
    }
    Ok(report)
}

pub fn problems(paths: &Paths) -> Result<Vec<String>> {
    Ok(inspect(paths)?.messages())
}
