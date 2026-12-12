use crate::db;
use crate::install::referenced_stores;
use crate::paths::Paths;
use anyhow::Result;
use std::path::{Path, PathBuf};

use super::{
    backup_retention_days, build_dir_is_stale, dir_size, stale_build_age, stale_build_dirs,
    stale_build_logs, stale_orphan_logs, store_in_use,
};

fn unused_stores(paths: &Paths, db: &db::Db) -> Result<Vec<PathBuf>> {
    let mut dirs = Vec::new();
    let (used, unreadable) = referenced_stores(paths, db)?;
    if unreadable > 0 {
        anyhow::bail!(
            "cannot decide which stores are unreferenced: {unreadable} reference source(s) could not be read"
        );
    }
    for entry in std::fs::read_dir(paths.store())? {
        let entry = entry?;
        if !entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if used.contains(&name) {
            continue;
        }
        match store_in_use(&entry.path()) {
            Ok(true) => {
                say!("in use   {} (skipped)", entry.path().display());
                continue;
            }
            Ok(false) => {}
            Err(error) => {
                crate::util::warn(format_args!(
                    "skipping {}: {error:#}",
                    entry.path().display()
                ));
                continue;
            }
        }
        dirs.push(entry.path());
    }
    Ok(dirs)
}

fn stale_backups(paths: &Paths, db: &db::Db) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut by_recipe: std::collections::BTreeMap<String, Vec<PathBuf>> = Default::default();
    for entry in std::fs::read_dir(paths.recipes())? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some((base, _)) = name.split_once(".bak-") {
            by_recipe
                .entry(base.to_string())
                .or_default()
                .push(entry.path());
        }
    }
    for (_base, mut group) in by_recipe {
        group.sort_by_key(|path| path.metadata().and_then(|m| m.modified()).ok());
        if group.len() > 1 {
            let excess = group.len() - 1;
            files.extend(group.into_iter().take(excess));
        }
    }
    let retained_days = backup_retention_days(paths);
    let cutoff =
        std::time::SystemTime::now() - std::time::Duration::from_secs(retained_days * 86400);
    // backups named by the adopted table, relative to the backup root
    let backup_root = paths.backup_root();
    match std::fs::symlink_metadata(&backup_root) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            crate::util::warn(format_args!(
                "{} is not a directory; backups were not scanned",
                backup_root.display()
            ));
            return Ok(files);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(files),
        Err(error) => return Err(error.into()),
    }
    let mut adopted: std::collections::HashSet<PathBuf> = Default::default();
    for recorded in db
        .adopted_backups()?
        .into_iter()
        .chain(db.generation_adopted_backups()?)
    {
        match Path::new(&recorded).strip_prefix(&backup_root) {
            Ok(rel) => {
                adopted.insert(rel.to_path_buf());
            }
            Err(_) => crate::util::warn(format_args!(
                "adopted backup outside {}: {recorded}",
                backup_root.display()
            )),
        }
    }
    let mut stack = vec![backup_root.clone()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                stack.push(path);
            } else if meta.modified().map(|m| m < cutoff).unwrap_or(false)
                && !adopted.contains(path.strip_prefix(&backup_root).unwrap_or(path.as_path()))
            {
                files.push(path);
            }
        }
    }
    Ok(files)
}

fn remove_files(files: &[PathBuf], yes: bool) -> Result<u64> {
    let mut bytes = 0u64;
    for file in files {
        bytes += file.metadata().map(|m| m.len()).unwrap_or(0);
        if yes {
            match std::fs::remove_file(file) {
                Ok(()) => say!("removed  {}", file.display()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        } else {
            say!("stale    {}", file.display());
        }
    }
    Ok(bytes)
}

fn remove_dirs(paths: &Paths, dirs: &[PathBuf], yes: bool) -> Result<u64> {
    let mut bytes = 0u64;
    for dir in dirs {
        bytes += dir_size(dir);
        if yes {
            // ask again right before deleting
            if dir.starts_with(paths.store()) {
                match store_in_use(dir) {
                    Ok(true) => {
                        say!("in use   {} (skipped)", dir.display());
                        continue;
                    }
                    Ok(false) => {}
                    Err(error) => {
                        crate::util::warn(format_args!("skipping {}: {error:#}", dir.display()));
                        continue;
                    }
                }
            }
            match std::fs::remove_dir_all(dir) {
                Ok(()) => say!("removed  {}", dir.display()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        } else {
            say!("unused   {}", dir.display());
        }
    }
    Ok(bytes)
}

pub(crate) fn clean_cmd(
    paths: &Paths,
    db: &db::Db,
    logs: bool,
    store: bool,
    backups: bool,
    yes: bool,
) -> Result<()> {
    let all = !logs && !store && !backups;
    let mut files: Vec<PathBuf> = Vec::new();
    let mut dirs: Vec<PathBuf> = Vec::new();
    if logs || all {
        files.extend(stale_build_logs(paths, db)?);
        files.extend(stale_orphan_logs(paths, db)?);
    }
    if store || all {
        let age = stale_build_age(paths);
        dirs.extend(
            stale_build_dirs(paths)?
                .into_iter()
                .filter(|dir| build_dir_is_stale(dir, age)),
        );
        dirs.extend(unused_stores(paths, db)?);
    }
    if backups || all {
        files.extend(stale_backups(paths, db)?);
    }
    let mut bytes = remove_files(&files, yes)?;
    bytes += remove_dirs(paths, &dirs, yes)?;
    say!(
        "{} {} file(s), {} store dir(s), {}",
        if yes { "deleted" } else { "would delete" },
        files.len(),
        dirs.len(),
        crate::util::human_size(bytes)
    );
    if !yes {
        say!("re-run with --yes to delete");
    }
    crate::json::done(serde_json::json!({
        "files": files.len(),
        "stores": dirs.len(),
        "bytes": bytes,
        "deleted": yes,
    }));
    Ok(())
}
