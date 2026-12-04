use super::STALE_BUILD_AGE;
use crate::db;
use crate::paths::{self, Paths};
use crate::recipe;
use crate::util;
use crate::BACKUP_RETENTION_DAYS;
use anyhow::Result;
use std::path::PathBuf;

pub(crate) fn stale_build_logs(paths: &Paths, db: &db::Db) -> Result<Vec<PathBuf>> {
    let mut known: Vec<String> = db.packages()?.into_iter().map(|pkg| pkg.name).collect();
    for entry in std::fs::read_dir(paths.recipes())? {
        let entry = entry?;
        if paths::is_recipe(&entry.path()) {
            if let Ok(recipe) = recipe::Recipe::load(&entry.path()) {
                known.push(recipe.package.name);
            }
        }
    }
    known.sort();
    known.dedup();
    let mut entries: Vec<(PathBuf, std::time::SystemTime)> = std::fs::read_dir(paths.logs())?
        .flatten()
        .filter_map(|entry| {
            let modified = entry.metadata().ok()?.modified().ok()?;
            Some((entry.path(), modified))
        })
        .collect();
    entries.sort_by_key(|(_, modified)| *modified);
    let mut stale = Vec::new();
    let logs_per_package = build_logs_per_package(paths);
    for package in &known {
        let prefix = format!("{package}-");
        let mut matching: Vec<_> = entries
            .iter()
            .filter(|(path, _)| {
                path.file_name()
                    .map(|n| n.to_string_lossy().starts_with(&prefix))
                    .unwrap_or(false)
                    && util::log_is_for(path, package)
            })
            .map(|(path, _)| path.clone())
            .collect();
        if matching.len() > logs_per_package {
            let excess = matching.len() - logs_per_package;
            stale.extend(matching.drain(..excess));
        }
    }
    Ok(stale)
}

/// Logs whose package is neither installed nor described by a recipe.
pub(crate) fn stale_orphan_logs(paths: &Paths, db: &db::Db) -> Result<Vec<PathBuf>> {
    let mut known: std::collections::HashSet<String> =
        db.packages()?.into_iter().map(|pkg| pkg.name).collect();
    for entry in std::fs::read_dir(paths.recipes())? {
        let entry = entry?;
        if paths::is_recipe(&entry.path()) {
            if let Ok(recipe) = recipe::Recipe::load(&entry.path()) {
                known.insert(recipe.package.name);
            }
        }
    }
    let mut stale = Vec::new();
    for entry in std::fs::read_dir(paths.logs())?.flatten() {
        if let Some(package) = util::log_package(&entry.path()) {
            if !known.contains(&package) {
                stale.push(entry.path());
            }
        }
    }
    Ok(stale)
}

pub(crate) fn housekeeping(paths: &Paths, db: &db::Db) {
    if let Ok(dirs) = stale_build_dirs(paths) {
        let now = std::time::SystemTime::now();
        let age = stale_build_age(paths);
        for dir in dirs {
            let oldest = std::fs::metadata(&dir)
                .and_then(|meta| meta.modified())
                .map(|modified| now.duration_since(modified).unwrap_or_default() >= age)
                .unwrap_or(false);
            if oldest {
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
    }
    if let Ok(files) = stale_build_logs(paths, db) {
        for file in files {
            let _ = std::fs::remove_file(file);
        }
    }
    // The recipes decide the dependency index; a write command brings it in step.
    if let Err(error) = crate::install::sync_depends(db, paths) {
        eprintln!("note: dependency index not refreshed: {error}");
    }
}

pub(crate) fn stale_build_dirs(paths: &Paths) -> Result<Vec<PathBuf>> {
    let mut stale = Vec::new();
    let Ok(entries) = std::fs::read_dir(paths.state_dir()) else {
        return Ok(stale);
    };
    for entry in entries.flatten() {
        let is_build = entry.file_name().to_string_lossy().starts_with("build-");
        let is_dir = entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false);
        if is_build && is_dir {
            stale.push(entry.path());
        }
    }
    Ok(stale)
}

/// True when a build directory is older than the retention age.
pub(crate) fn build_dir_is_stale(dir: &std::path::Path, age: std::time::Duration) -> bool {
    std::fs::metadata(dir)
        .and_then(|meta| meta.modified())
        .map(|modified| {
            std::time::SystemTime::now()
                .duration_since(modified)
                .unwrap_or_default()
                >= age
        })
        .unwrap_or(false)
}

fn config_value(paths: &Paths, key: &str) -> Option<String> {
    util::load_conf(&paths.config_file()).ok()?.get(key)
}

pub(crate) fn stale_build_age(paths: &Paths) -> std::time::Duration {
    config_value(paths, "maintenance.stale_build_age_seconds")
        .and_then(|value| value.parse::<u64>().ok())
        .map(std::time::Duration::from_secs)
        .unwrap_or(STALE_BUILD_AGE)
}

fn build_logs_per_package(paths: &Paths) -> usize {
    config_value(paths, "maintenance.build_logs_per_package")
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(util::BUILD_LOGS_PER_PACKAGE)
}

pub(crate) fn backup_retention_days(paths: &Paths) -> u64 {
    match util::load_conf(&paths.config_file()) {
        Ok(conf) => conf
            .get("maintenance.backup_retention_days")
            .and_then(|value| value.parse::<u64>().ok())
            .map(|days| days.clamp(1, 3650))
            .unwrap_or(BACKUP_RETENTION_DAYS),
        Err(error) => {
            crate::util::warn(format_args!("{error}; keeping the default retention"));
            BACKUP_RETENTION_DAYS
        }
    }
}
