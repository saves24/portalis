//! Group runtime protocol constants, snapshot reading and the control socket client.

use anyhow::{bail, Context, Result};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

pub(crate) const RUNTIME_ROOT: &str = "/run/portalis-groups";
pub(crate) const APPGROUPS_ROOT: &str = "/portalis/app_groups";
pub(crate) const STORES_ROOT: &str = "/portalis/stores";
pub(crate) const PENDING_TIMEOUT_MS: i64 = 5000;
pub(crate) const CLEANUP_DELAY_MS: i64 = 300;

pub(crate) fn validate_group(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() >= 64
        || name.starts_with('.')
        || !name.chars().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_' || c == '.'
        })
    {
        bail!("invalid group name");
    }
    Ok(())
}

pub(crate) fn validate_unit(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() >= 128
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' || c == '@')
    {
        bail!("invalid unit name");
    }
    Ok(())
}

pub(crate) fn runtime_dir(group: &str) -> PathBuf {
    PathBuf::from(RUNTIME_ROOT).join(group)
}

pub(crate) fn state_path(group: &str) -> PathBuf {
    runtime_dir(group).join("state")
}

pub(crate) fn broker_socket(group: &str) -> PathBuf {
    runtime_dir(group).join("broker.sock")
}

pub(crate) fn control_socket(group: &str) -> PathBuf {
    runtime_dir(group).join("control.sock")
}

#[derive(Debug, Clone, serde::Deserialize)]
pub(crate) struct SnapshotMemberFile {
    #[serde(default)]
    pub(crate) required: bool,
    pub(crate) software: String,
    #[serde(default)]
    pub(crate) directory: String,
    #[serde(default)]
    pub(crate) missing: bool,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub(crate) struct SnapshotFile {
    pub(crate) group: String,
    pub(crate) generation: u64,
    #[serde(default)]
    pub(crate) content_sha256: String,
    pub(crate) members: Vec<SnapshotMemberFile>,
}

/// Reads the current snapshot for a group; helper used by both broker and launcher.
pub(crate) fn read_current_snapshot(group: &str) -> Result<SnapshotFile> {
    let base = PathBuf::from(APPGROUPS_ROOT).join(group);
    let current = std::fs::read_to_string(base.join("current"))
        .with_context(|| format!("reading {}/current", base.display()))?;
    let mut parts = current.split_whitespace();
    let generation: u64 = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("empty current pointer"))?
        .parse()?;
    let snapshot = base
        .join("snapshots")
        .join(generation.to_string())
        .join("snapshot.json");
    let body =
        std::fs::read(&snapshot).with_context(|| format!("reading {}", snapshot.display()))?;
    let parsed: SnapshotFile =
        serde_json::from_slice(&body).with_context(|| format!("parsing {}", snapshot.display()))?;
    if parsed.generation != generation || parsed.group != group {
        bail!("snapshot metadata does not match the current pointer");
    }
    Ok(parsed)
}

pub(crate) fn control(group: &str, action: &str) -> Result<i32> {
    validate_group(group)?;
    if !matches!(action, "status" | "stop") {
        bail!("unknown control action: {action}");
    }
    if unsafe { libc::geteuid() } != 0 {
        bail!("control actions must run as root");
    }
    let mut stream = UnixStream::connect(control_socket(group))
        .with_context(|| format!("connecting {}", control_socket(group).display()))?;
    stream.write_all(format!("{}\n", action.to_uppercase()).as_bytes())?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    println!("{}", line.trim_end());
    Ok(if line.starts_with("OK") || line.starts_with("PHASE") {
        0
    } else {
        1
    })
}
