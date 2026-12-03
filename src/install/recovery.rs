//! Recovery of interrupted activation and live-tree operations.
//!
//! A write command calls `recover_before_write` once, before it opens a
//! transaction. The activation record is replayed first; the operation record
//! and live-link repair follow.

use anyhow::{Context, Result};
use std::fs;
use std::path::PathBuf;

use crate::db::Db;
use crate::paths::Paths;

use super::journal::{OPERATION_PREFIX, PREFIX, ROLLBACK_PREFIX};

/// Recovers both activation and operation state, optionally discarding records.
pub(crate) fn recover_before_write(paths: &Paths, db: &Db, discard: bool) -> Result<usize> {
    if discard {
        discard_recovery(paths)?;
    }
    clear_stale_build_dirs(paths);
    let restored = super::journal::replay(paths, &paths.target_root(), Some(db))
        .map_err(|error| blocked("activation", error))?;
    if restored > 0 {
        say!("recovered {restored} path(s) from an activation that did not finish");
    }
    clear_activation_marker(paths)?;
    super::operations::recover_operations(db, paths)
        .map_err(|error| blocked("operation", error))?;
    Ok(restored)
}

fn blocked(stage: &str, error: anyhow::Error) -> anyhow::Error {
    crate::error::Coded::new(
        crate::error::Code::RecoveryBlocked,
        format!(
            "an interrupted {stage} could not be repaired; no write command runs until it is.\n{error:#}"
        ),
    )
    .into()
}

/// Removes the marker once the activation record has been replayed.
fn clear_activation_marker(paths: &Paths) -> Result<()> {
    let marker = paths.state_dir().join(crate::paths::ACTIVATING_MARKER);
    match fs::remove_file(&marker) {
        Ok(()) => {
            if let Some(parent) = marker.parent() {
                let _ = crate::util::sync_dir(parent);
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", marker.display())),
    }
}

/// Removes build workspaces left by a command that was killed.
fn clear_stale_build_dirs(paths: &Paths) {
    let Ok(entries) = fs::read_dir(paths.state_dir()) else {
        return;
    };
    let mut stale: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.starts_with("build-") && entry.path().is_dir() {
            stale.push(entry.path());
        }
    }
    kill_builders_in(&stale);
    for dir in stale {
        let _ = fs::remove_dir_all(dir);
    }
}

/// Kills processes whose working directory or executable sits in a workspace
/// that the next command is about to remove.
fn kill_builders_in(workspaces: &[PathBuf]) {
    if workspaces.is_empty() {
        return;
    }
    let Ok(entries) = fs::read_dir("/proc") else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|text| text.parse::<i32>().ok()) else {
            continue;
        };
        if pid == std::process::id() as i32 {
            continue;
        }
        let cwd = fs::read_link(format!("/proc/{pid}/cwd")).ok();
        let exe = fs::read_link(format!("/proc/{pid}/exe")).ok();
        let inside = cwd.iter().chain(exe.iter()).any(|path| {
            workspaces
                .iter()
                .any(|workspace| path.starts_with(workspace))
        });
        if inside {
            // Safety: the pid names a process working inside a workspace owned
            // by this manager, and the call only sends a signal.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }
}

/// Drops the activation and operation records a write command refuses to run past.
pub(crate) fn discard_recovery(paths: &Paths) -> Result<usize> {
    let mut dropped = 0usize;
    let dir = paths.state_dir();
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries {
            let entry = entry.with_context(|| format!("reading {}", dir.display()))?;
            let name = entry.file_name().to_string_lossy().to_string();
            let journal = (name.starts_with(PREFIX) || name.starts_with(OPERATION_PREFIX))
                && name.ends_with(".jsonl")
                || (name.starts_with(ROLLBACK_PREFIX) && name.ends_with(".json"));
            if !journal {
                continue;
            }
            if fs::remove_file(entry.path()).is_ok() {
                say!("dropped  {}", entry.path().display());
                dropped += 1;
            }
        }
    }
    for name in [
        crate::paths::OPERATION_MARKER,
        crate::paths::ACTIVATING_MARKER,
    ] {
        let marker = dir.join(name);
        if fs::remove_file(&marker).is_ok() {
            say!("dropped  {}", marker.display());
            dropped += 1;
        }
    }
    if dropped == 0 {
        say!("nothing  to discard");
    } else {
        say!("note     the paths the dropped records named are no longer rolled back;");
        say!("         reinstall the affected packages if the tree looks wrong");
    }
    Ok(dropped)
}
