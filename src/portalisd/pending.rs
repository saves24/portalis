//! Read-only inspection of staged work and unfinished recovery records.
//!
//! Actual journal replay is performed by the shared recovery implementation
//! under the Portalis write lock. This module records what is pending or
//! interrupted so portalisd can report an accurate long-lived state.

use crate::paths::Paths;
use anyhow::{Context, Result};
use rusqlite::{params, OpenFlags};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct PendingReport {
    pub packages: usize,
    pub files: usize,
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
                if name.starts_with(crate::paths::ACTIVATION_JOURNAL_PREFIX)
                    || name.starts_with(crate::paths::OPERATION_JOURNAL_PREFIX)
                    || name.starts_with(crate::paths::ROLLBACK_JOURNAL_PREFIX)
                {
                    report.journals += 1;
                    report.interrupted.push(format!(
                        "interrupted: recovery record {} is still present",
                        entry.path().display()
                    ));
                }
            }
        }
    } else if recovery.exists() {
        report
            .interrupted
            .push(format!("interrupted: {} is not a directory", recovery.display()));
    }

    let db = paths.db_file();
    if !db.is_file() {
        return Ok(report);
    }
    let conn = rusqlite::Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("opening {}", db.display()))?;
    conn.execute_batch("BEGIN DEFERRED")
        .context("starting a read snapshot for pending-state inspection")?;
    let packages: Vec<(String, String)> = {
        let mut stmt = conn.prepare(
            "SELECT name, store_path FROM pending_packages ORDER BY name",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()?
    };
    for (pkg, store_path) in packages {
        report.packages += 1;
        let store = resolve(paths, &store_path);
        if !store.is_dir() {
            report.interrupted.push(format!(
                "interrupted: {pkg} has no staged store at {}",
                store.display()
            ));
        }
        let entries: Vec<(String, String, String, String)> = {
            let mut stmt = conn.prepare(
                "SELECT path, sha256, link_target, kind FROM pending_files
                 WHERE pkg = ?1 ORDER BY path",
            )?;
            let rows = stmt.query_map(params![pkg], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        for (path, sha, link_target, kind) in entries {
            report.files += 1;
            if kind == "symlink" || sha.is_empty() {
                continue;
            }
            let target = resolve(paths, &link_target);
            match hash(&target) {
                Ok(actual) if actual == sha => {}
                Ok(_) => report.interrupted.push(format!(
                    "interrupted: {pkg} records a changed staged file for {path}"
                )),
                Err(error) => report.interrupted.push(format!(
                    "interrupted: {pkg} cannot read staged file {path}: {error}"
                )),
            }
        }
    }
    Ok(report)
}

pub fn problems(paths: &Paths) -> Result<Vec<String>> {
    Ok(inspect(paths)?.messages())
}

fn resolve(paths: &Paths, raw: &str) -> PathBuf {
    let path = Path::new(raw);
    if paths.root == Path::new("/") || path.starts_with(&paths.root) {
        path.to_path_buf()
    } else if path.is_absolute() {
        paths.under_path(path)
    } else {
        path.to_path_buf()
    }
}

fn hash(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .with_context(|| format!("reading {}", path.display()))?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}
