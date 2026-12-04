use anyhow::{Context, Result};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::db::Db;
use crate::install::journal::ROLLBACK_PREFIX;
use crate::install::links::warn_missing_backup;
use crate::links::live_path;
use crate::paths::Paths;

pub(super) fn restore_adopted(
    db: &mut Db,
    target_root: &Path,
    state: &crate::db::State,
    current: &[(String, String, String)],
) -> Result<()> {
    let kept: std::collections::HashSet<(&str, &str)> = state
        .adopted
        .iter()
        .map(|(pkg, path, _)| (pkg.as_str(), path.as_str()))
        .collect();
    for (pkg, path, backup) in current {
        if kept.contains(&(pkg.as_str(), path.as_str())) {
            continue;
        }
        restore_entry(db, target_root, pkg, path, Path::new(backup))?;
    }
    Ok(())
}

#[derive(serde::Serialize, serde::Deserialize)]
struct AdoptedRecovery {
    signature: String,
    entries: Vec<(String, String, String)>,
}

pub(super) fn recovery_path(paths: &Paths, id: i64) -> PathBuf {
    paths
        .state_dir()
        .join(format!("{ROLLBACK_PREFIX}{id}.json"))
}

pub(super) fn recovery_signature(state: &crate::db::State) -> Result<String> {
    let mut copy = state.clone();
    copy.adopted.clear();
    Ok(crate::util::sha256_bytes(&serde_json::to_vec(&copy)?))
}

pub(super) fn write_recovery(
    path: &Path,
    signature: &str,
    entries: &[(String, String, String)],
) -> Result<()> {
    let body = AdoptedRecovery {
        signature: signature.to_string(),
        entries: entries.to_vec(),
    };
    let temporary = path.with_file_name(format!(
        ".{}-{}",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));
    let mut file = crate::util::open_private(&temporary)?;
    file.write_all(&serde_json::to_vec(&body)?)?;
    file.sync_all()?;
    fs::rename(&temporary, path)
        .with_context(|| format!("moving {} into place", temporary.display()))?;
    if let Some(dir) = path.parent() {
        crate::util::sync_dir(dir)?;
    }
    Ok(())
}

fn restore_entry(db: &Db, target_root: &Path, pkg: &str, path: &str, backup: &Path) -> Result<()> {
    if !backup.exists() {
        warn_missing_backup(path, backup);
        return Ok(());
    }
    let live = live_path(target_root, path);
    if fs::symlink_metadata(&live).is_err() {
        crate::links::restore_backup(target_root, path, backup)
            .with_context(|| format!("restoring {}", live.display()))?;
        say!("restored {path} (this package had taken it over)");
    } else {
        crate::util::warn(format_args!(
            "{path} is still present; its adopted copy {} was kept",
            backup.display()
        ));
        return Ok(());
    }
    if db.package(pkg)?.is_some() {
        db.clear_adopted_path(pkg, path)?;
    }
    Ok(())
}

/// Completes an adopted-file restore that a rollback could not finish.
pub(crate) fn recover_adopted(db: &Db, paths: &Paths) -> Result<()> {
    let entries = match fs::read_dir(paths.state_dir()) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with(ROLLBACK_PREFIX) || !name.ends_with(".json") {
            continue;
        }
        let marker = entry.path();
        let body: AdoptedRecovery = match fs::read(&marker)
            .with_context(|| format!("reading {}", marker.display()))
            .and_then(|raw| {
                serde_json::from_slice(&raw)
                    .with_context(|| format!("parsing {}", marker.display()))
            }) {
            Ok(body) => body,
            Err(error) => {
                let broken = marker.with_extension("corrupt");
                let _ = fs::rename(&marker, &broken);
                crate::util::warn(format_args!(
                    "{error:#}; the record was moved to {}",
                    broken.display()
                ));
                continue;
            }
        };
        let current = db.current_state()?;
        if recovery_signature(&current)? != body.signature {
            let _ = fs::remove_file(&marker);
            continue;
        }
        for (pkg, path, backup) in &body.entries {
            restore_entry(db, &paths.target_root(), pkg, path, Path::new(backup))?;
        }
        fs::remove_file(&marker)?;
        if let Some(dir) = marker.parent() {
            let _ = crate::util::sync_dir(dir);
        }
    }
    Ok(())
}
