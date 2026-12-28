//! Run record construction and persistence for supervised processes.

use super::protocol::{boot_id, now_ms, RunRecord, RuntimePermissions};
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

// Shared with the pstratum binary (included via #[path]).
pub const PROTOCOL: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PstratumMode {
    #[default]
    HostView,
    UserContainer,
}

// Shared with the pstratum binary (included via #[path]).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PstratumConfig {
    pub protocol: u32,
    pub root: String,
    pub target: String,
    #[serde(default)]
    pub mode: PstratumMode,
    #[serde(default = "default_network")]
    pub network: bool,
    #[serde(flatten)]
    pub permissions: RuntimePermissions,
}

fn default_network() -> bool {
    true
}

/// Returns the stable directory key for one store root under `/run/portalis/views`.
pub fn store_view_key(store_root: &Path) -> String {
    let name = store_root
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("store");
    let sanitized: String = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | '@') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        "store".to_string()
    } else {
        sanitized
    }
}

/// Returns `.../portalis/db/state` for a store root that lives strictly below
/// a `.../portalis/stores` ancestor, and `.../.portalis/state` for the user
/// layout `.../.portalis/stores`. Does not create anything.
pub fn runtime_state_dir(store_root: &Path) -> Option<PathBuf> {
    let absolute = if store_root.is_absolute() {
        store_root.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(store_root)
    };
    let components: Vec<&str> = absolute
        .components()
        .filter_map(|c| match c {
            Component::Normal(name) => name.to_str(),
            _ => None,
        })
        .collect();
    // Find a "stores" component whose parent is "portalis" or ".portalis".
    let mut stores_parent = None;
    for (index, name) in components.iter().enumerate() {
        if *name == "stores" {
            let parent = if index > 0 { components[index - 1] } else { "" };
            if parent == "portalis" || parent == ".portalis" {
                stores_parent = Some((index, parent));
            }
        }
    }
    let (stores_index, parent) = stores_parent?;
    if stores_index + 1 >= components.len() {
        return None;
    }
    let mut base = PathBuf::from("/");
    for name in &components[..stores_index] {
        base.push(name);
    }
    if parent == ".portalis" {
        Some(base.join("state"))
    } else {
        Some(base.join("db").join("state"))
    }
}

/// Directory holding per-run identity records under `runtime_state_dir`.
pub fn run_record_dir(store_root: &Path) -> Option<PathBuf> {
    runtime_state_dir(store_root).map(|dir| dir.join("runs"))
}

/// Atomically writes `record` as JSON to the run record path; creates the runs directory (0o700) if missing.
pub fn write_run_record(store_root: &Path, record: &RunRecord) -> Result<()> {
    let dir = run_record_dir(store_root)
        .ok_or_else(|| anyhow!("cannot locate run record dir for {}", store_root.display()))?;
    let path = dir.join(format!(
        "{}.{}.json",
        store_view_key(store_root),
        record.supervisor_pid
    ));

    match fs::symlink_metadata(&dir) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => {
            return Err(anyhow!(
                "run record dir {} exists but is not a directory",
                dir.display()
            ))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(&dir)
                .with_context(|| format!("creating run record dir {}", dir.display()))?;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).with_context(|| {
                format!("setting permissions on run record dir {}", dir.display())
            })?;
        }
        Err(error) => {
            return Err(anyhow!(
                "inspecting run record dir {}: {error}",
                dir.display()
            ))
        }
    }

    let mut body = serde_json::to_vec_pretty(record).context("serializing run record")?;
    body.push(b'\n');

    let tmp = dir.join(format!(
        ".{}.tmp.{}",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));
    // Open the record file privately: create_new, 0600, O_NOFOLLOW.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)
        .with_context(|| format!("opening temporary run record {}", tmp.display()))?;
    file.write_all(&body)
        .with_context(|| format!("writing temporary run record {}", tmp.display()))?;
    file.sync_all()
        .with_context(|| format!("syncing temporary run record {}", tmp.display()))?;
    drop(file);
    fs::rename(&tmp, &path).with_context(|| {
        format!(
            "publishing run record {} -> {}",
            tmp.display(),
            path.display()
        )
    })?;
    let parent = fs::File::open(&dir)
        .with_context(|| format!("opening run record dir {}", dir.display()))?;
    parent
        .sync_all()
        .with_context(|| format!("syncing run record dir {}", dir.display()))?;
    Ok(())
}

pub(crate) const RUN_RECORD_VERSION: u32 = 1;

/// Builds a fresh run record for a supervised process.
pub(crate) fn new_run_record(
    store_root: &Path,
    target: &str,
    supervisor_pid: u32,
    pid: u32,
    starttime: String,
    uid: u32,
    gid: u32,
) -> RunRecord {
    let timestamp = now_ms();
    RunRecord {
        version: RUN_RECORD_VERSION,
        store_root: store_root.to_string_lossy().into_owned(),
        target: target.to_string(),
        supervisor_pid,
        pid,
        starttime,
        boot_id: boot_id(),
        uid,
        gid,
        started_at_ms: timestamp,
        updated_at_ms: timestamp,
        state: "running".into(),
        exit_code: None,
        signal: None,
        reason: None,
        protections: Vec::new(),
    }
}
