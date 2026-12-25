//! Persistent integrity state recorded by portalisd maintenance.
//!
//! The file lives below the existing state directory; it is a status record,
//! not a second transaction journal. `verify` remains read-only.

use crate::paths::Paths;
use crate::portalisd::lock::ReadLock;
use crate::portalisd::protocol::InspectionStatus;
use crate::portalisd::{integrity, pending};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::time::{SystemTime, UNIX_EPOCH};

pub const STATE_FILE: &str = "integrity.state";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityState {
    pub state: String,
    pub checked_at: u64,
    /// All human-readable messages, retained for compatibility and diagnosis.
    pub problems: Vec<String>,
    /// Definite tampering, missing files or broken manifests/live links.
    #[serde(default)]
    pub failures: Vec<String>,
    /// Manifest conditions that cannot be verified.
    #[serde(default)]
    pub unverified: Vec<String>,
    /// Packages with no stored manifest; distinct from a changed manifest.
    #[serde(default)]
    pub manifest_missing: Vec<String>,
    /// Interrupted transactions and recovery records; not integrity failures.
    #[serde(default)]
    pub interrupted: Vec<String>,
    pub pending_journals: usize,
    #[serde(default)]
    pub healthy: Option<bool>,
    #[serde(default)]
    pub busy: bool,
}

impl IntegrityState {
    pub fn is_healthy(&self) -> bool {
        self.healthy.unwrap_or(self.state == "trusted")
    }

    pub fn inspection(&self, busy_override: bool) -> InspectionStatus {
        let busy = self.busy || busy_override;
        InspectionStatus {
            state: if busy {
                "busy".into()
            } else {
                self.state.clone()
            },
            checked_at: self.checked_at,
            healthy: self.is_healthy(),
            busy,
            problems: self.problems.clone(),
        }
    }
}

pub fn refresh(paths: &Paths) -> Result<IntegrityState> {
    if !paths.data_root().is_dir() {
        anyhow::bail!("the Portalis data root is missing");
    }
    let _read = match ReadLock::try_acquire(paths)? {
        Some(lock) => lock,
        None => return mark_busy(paths),
    };
    let stamp = lock_stamp(paths);
    drop(_read);
    let findings = integrity::findings(paths)?;
    let pending = pending::inspect(paths)?;
    let mut problems = findings.messages();
    problems.extend(pending.messages());
    let state = if paths.data_root().join("needs-reinstall").is_file() || findings.has_failures() {
        "integrity-failure"
    } else if pending.journals > 0
        || !pending.interrupted.is_empty()
        || !pending.problems.is_empty()
    {
        "interrupted"
    } else if !findings.unverified.is_empty() || !findings.manifest_missing.is_empty() {
        "unverified"
    } else {
        "trusted"
    };
    let _guard = match ReadLock::try_acquire(paths)? {
        Some(lock) => lock,
        None => return mark_busy(paths),
    };
    if lock_stamp(paths) != stamp {
        return mark_busy(paths);
    }
    let record = IntegrityState {
        state: state.into(),
        checked_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0),
        problems,
        failures: findings.failures,
        unverified: findings.unverified,
        manifest_missing: findings.manifest_missing,
        interrupted: pending.interrupted,
        pending_journals: pending.journals,
        healthy: Some(state == "trusted"),
        busy: false,
    };
    write(paths, &record)?;
    Ok(record)
}

pub fn record_failure(paths: &Paths, error: &anyhow::Error) -> Result<IntegrityState> {
    let message = format!("integrity scan failed: {error:#}");
    let record = IntegrityState {
        state: "integrity-failure".into(),
        checked_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0),
        problems: vec![message.clone()],
        failures: vec![message],
        unverified: Vec::new(),
        manifest_missing: Vec::new(),
        interrupted: Vec::new(),
        pending_journals: 0,
        healthy: Some(false),
        busy: false,
    };
    write(paths, &record)?;
    Ok(record)
}

fn lock_stamp(paths: &Paths) -> Option<(i64, i64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(paths.cross_process_lock_file()).ok()?;
    Some((meta.mtime(), meta.mtime_nsec()))
}

fn mark_busy(paths: &Paths) -> Result<IntegrityState> {
    let record = match read_record(paths) {
        Some(mut record) => {
            record.busy = true;
            record
        }
        None => IntegrityState {
            state: "busy".into(),
            checked_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0),
            problems: Vec::new(),
            failures: Vec::new(),
            unverified: Vec::new(),
            manifest_missing: Vec::new(),
            interrupted: Vec::new(),
            pending_journals: 0,
            healthy: Some(false),
            busy: true,
        },
    };
    write(paths, &record)?;
    Ok(record)
}

pub fn read_record(paths: &Paths) -> Option<IntegrityState> {
    let text = fs::read_to_string(state_path(paths)).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn read_state(paths: &Paths) -> Option<String> {
    let record = read_record(paths)?;
    Some(if record.busy {
        "busy".into()
    } else {
        record.state
    })
}

fn state_path(paths: &Paths) -> std::path::PathBuf {
    paths.state_dir().join(STATE_FILE)
}

fn write(paths: &Paths, record: &IntegrityState) -> Result<()> {
    let directory = paths.state_dir();
    fs::create_dir_all(&directory).with_context(|| format!("creating {}", directory.display()))?;
    let destination = state_path(paths);
    let temporary = directory.join(format!(".{STATE_FILE}.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&temporary);
    let body = serde_json::to_vec(record).context("encoding the integrity state")?;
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
