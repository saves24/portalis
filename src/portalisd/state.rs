//! Persistent integrity state recorded by portalisd maintenance.
//!
//! The file lives below the existing state directory; it is a status record,
//! not a second transaction journal. `verify` remains read-only.

use crate::paths::Paths;
use crate::portalisd::lock::ReadLock;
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
    /// Signed or manifest conditions that cannot be verified with current keys.
    #[serde(default)]
    pub unverified: Vec<String>,
    /// Packages with no stored manifest; distinct from a changed manifest.
    #[serde(default)]
    pub manifest_missing: Vec<String>,
    /// Interrupted transactions and recovery records; not integrity failures.
    #[serde(default)]
    pub interrupted: Vec<String>,
    pub pending_packages: usize,
    pub pending_files: usize,
    pub pending_journals: usize,
    #[serde(default)]
    pub pending_switches: usize,
}

pub fn refresh(paths: &Paths) -> Result<IntegrityState> {
    if !paths.data_root().is_dir() {
        anyhow::bail!("the Portalis data root is missing");
    }
    let _read = match ReadLock::try_acquire(paths)? {
        Some(lock) => lock,
        None => {
            let record = busy_record();
            write(paths, &record)?;
            return Ok(record);
        }
    };
    let findings = integrity::findings(paths)?;
    let pending = pending::inspect(paths)?;
    let pending_switches = crate::container::pending_switch::count(paths)?;
    let mut problems = findings.messages();
    problems.extend(pending.messages());
    if pending_switches > 0 {
        problems.push(format!(
            "pending: {pending_switches} deferred container switch(es)"
        ));
    }
    let state = if paths.data_root().join("needs-reinstall").is_file()
        || findings.has_failures()
    {
        "integrity-failure"
    } else if pending.journals > 0
        || !pending.interrupted.is_empty()
        || !pending.problems.is_empty()
    {
        "interrupted"
    } else if pending.packages > 0 || pending.files > 0 || pending_switches > 0 {
        "pending"
    } else if !findings.unverified.is_empty() || !findings.manifest_missing.is_empty() {
        "unverified"
    } else {
        "trusted"
    };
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
        pending_packages: pending.packages,
        pending_files: pending.files,
        pending_journals: pending.journals,
        pending_switches,
    };
    write(paths, &record)?;
    Ok(record)
}

fn busy_record() -> IntegrityState {
    IntegrityState {
        state: "busy".into(),
        checked_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0),
        problems: vec!["busy: a write transaction is in progress".into()],
        failures: Vec::new(),
        unverified: Vec::new(),
        manifest_missing: Vec::new(),
        interrupted: Vec::new(),
        pending_packages: 0,
        pending_files: 0,
        pending_journals: 0,
        pending_switches: 0,
    }
}

pub fn read_state(paths: &Paths) -> Option<String> {
    let text = fs::read_to_string(state_path(paths)).ok()?;
    let record: IntegrityState = serde_json::from_str(&text).ok()?;
    Some(record.state)
}

fn state_path(paths: &Paths) -> std::path::PathBuf {
    paths.state_dir().join(STATE_FILE)
}

fn write(paths: &Paths, record: &IntegrityState) -> Result<()> {
    let directory = paths.state_dir();
    fs::create_dir_all(&directory)
        .with_context(|| format!("creating {}", directory.display()))?;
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
