//! Durable delayed store switch state.
//!
//! A switch is deferred when a process still holds the previous active
//! store. The queue is a small state machine stored below the existing
//! state directory; portalisd retries pending entries while holding the write
//! lock.

use crate::paths::Paths;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingSwitch {
    pub selector: String,
    pub state: String,
    #[serde(default)]
    pub requested_at: u64,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default)]
    pub last_error: Option<String>,
}

pub fn list(paths: &Paths) -> Result<Vec<PendingSwitch>> {
    let path = paths.pending_switches();
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

pub fn count(paths: &Paths) -> Result<usize> {
    Ok(list(paths)?.len())
}

/// Adds or updates a deferred switch. The caller holds the Portalis write lock.
pub fn record(paths: &Paths, selector: &str) -> Result<()> {
    let mut records = list(paths)?;
    if let Some(record) = records
        .iter_mut()
        .find(|record| record.selector == selector)
    {
        record.state = "pending".into();
        record.last_error = None;
    } else {
        records.push(PendingSwitch {
            selector: selector.to_string(),
            state: "pending".into(),
            requested_at: now(),
            attempts: 0,
            last_error: None,
        });
    }
    write(paths, &records)
}

pub fn mark_failed(paths: &Paths, selector: &str, error: &str) -> Result<()> {
    let mut records = list(paths)?;
    if let Some(record) = records
        .iter_mut()
        .find(|record| record.selector == selector)
    {
        record.state = "failed".into();
        record.attempts = record.attempts.saturating_add(1);
        record.last_error = Some(error.to_string());
        write(paths, &records)
    } else {
        Ok(())
    }
}

pub fn remove(paths: &Paths, selector: &str) -> Result<()> {
    let mut records = list(paths)?;
    let before = records.len();
    records.retain(|record| record.selector != selector);
    if records.len() != before {
        write(paths, &records)?;
    }
    Ok(())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn write(paths: &Paths, records: &[PendingSwitch]) -> Result<()> {
    let directory = paths.state_dir();
    fs::create_dir_all(&directory).with_context(|| format!("creating {}", directory.display()))?;
    let destination = paths.pending_switches();
    if records.is_empty() {
        match fs::remove_file(&destination) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("removing {}", destination.display()));
            }
        }
        if let Some(parent) = destination.parent() {
            let _ = fs::File::open(parent).and_then(|dir| dir.sync_all());
        }
        return Ok(());
    }
    let temporary = directory.join(format!(".pending-switches.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&temporary);
    let body = serde_json::to_vec_pretty(records).context("encoding pending store switches")?;
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temporary)
            .with_context(|| format!("creating {}", temporary.display()))?;
        file.write_all(&body)
            .with_context(|| format!("writing {}", temporary.display()))?;
        file.write_all(b"\n")
            .with_context(|| format!("writing {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("syncing {}", temporary.display()))?;
    }
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("setting permissions on {}", temporary.display()))?;
    fs::rename(&temporary, &destination)
        .with_context(|| format!("publishing {}", destination.display()))?;
    if let Some(parent) = destination.parent() {
        let _ = fs::File::open(parent).and_then(|dir| dir.sync_all());
    }
    Ok(())
}
