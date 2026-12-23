//! Structured launcher configuration shared by Portalis and pstratum.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const PROTOCOL: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PstratumConfig {
    pub protocol: u32,
    pub root: String,
    pub target: String,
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

/// Host-visible base used by the systemd BindPaths integration.
pub fn logical_view_base() -> &'static str {
    "/run/portalis/views"
}

/// View base for this process, respecting PORTALIS_ROOT for isolated tests.
fn root_override() -> Option<std::ffi::OsString> {
    let real_uid = unsafe { libc::getuid() };
    let effective_uid = unsafe { libc::geteuid() };
    if effective_uid != real_uid && real_uid != 0 {
        return None;
    }
    std::env::var_os("PORTALIS_ROOT").filter(|root| !root.is_empty())
}

pub fn view_base() -> PathBuf {
    match root_override() {
        Some(root) => {
            let root = std::path::PathBuf::from(root);
            let user_root = root.join(".portalis");
            if user_root.is_dir() {
                user_root.join("runtime").join("views")
            } else {
                root.join("run").join("portalis").join("views")
            }
        }
        None => PathBuf::from(logical_view_base()),
    }
}

pub fn store_view_dir(store_root: &Path) -> PathBuf {
    view_base().join(store_view_key(store_root))
}

pub const RUN_RECORD_VERSION: u32 = 1;

/// Persistent identity record for one pstratum-supervised run.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct RunRecord {
    pub version: u32,
    pub store_root: String,
    pub target: String,
    pub supervisor_pid: u32,
    pub pid: u32,
    pub starttime: String,
    pub boot_id: String,
    pub uid: u32,
    pub gid: u32,
    pub started_at_ms: u64,
    pub updated_at_ms: u64,
    pub state: String,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub signal: Option<i32>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub protections: Vec<String>,
}

/// Current Unix time in milliseconds; 0 when the clock is unavailable.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Host boot id from `/proc/sys/kernel/random/boot_id`; empty on failure.
pub fn boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// Process start time (Linux `/proc/<pid>/stat` field 22), or None if unreadable.
pub fn proc_starttime(pid: u32) -> Option<String> {
    let body = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = body.rfind(')')?;
    let rest = body.get(close + 2..)?;
    let mut fields = rest.split_whitespace();
    // Fields 1 (pid) and 2 (comm) precede the ')' we just consumed; the
    // remaining whitespace-split fields start at field 3 (state), so Linux
    // starttime (field 22) is index 19 of this slice.
    fields.nth(19).map(|s| s.to_string())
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
    // Find a "stores" component whose parent is "portalis" or ".portalis" and
    // which is a strict prefix of the store root path.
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
        // store_root is exactly the stores directory, not below it.
        return None;
    }
    // Rebuild the absolute path up to the "portalis" ancestor.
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

/// Path of the run record for one supervisor pid inside the run record dir.
#[allow(dead_code)]
pub fn run_record_path(store_root: &Path, supervisor_pid: u32) -> Option<PathBuf> {
    run_record_dir(store_root).map(|dir| {
        dir.join(format!("{}.{}.json", store_view_key(store_root), supervisor_pid))
    })
}

/// Builds a fresh run record for a supervised process.
pub fn new_run_record(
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

/// Atomically writes `record` as JSON to the run record path for its
/// supervisor pid. Creates the runs directory (0o700) if missing.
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

    let mut body =
        serde_json::to_vec_pretty(record).context("serializing run record")?;
    body.push(b'\n');

    let tmp = dir.join(format!(".{}.tmp.{}", path.file_name().unwrap_or_default().to_string_lossy(), std::process::id()));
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
    fs::rename(&tmp, &path)
        .with_context(|| format!("publishing run record {} -> {}", tmp.display(), path.display()))?;
    let parent = fs::File::open(&dir)
        .with_context(|| format!("opening run record dir {}", dir.display()))?;
    parent.sync_all().with_context(|| {
        format!("syncing run record dir {}", dir.display())
    })?;
    Ok(())
}

/// Reads every `.json` run record in `state_dir/runs`, sorted by path.
/// Missing directory yields an empty vector; corrupt JSON fails with path
/// context. Symlinks and non-`.json` entries are ignored.
#[allow(dead_code)]
pub fn read_run_records(state_dir: &Path) -> Result<Vec<(PathBuf, RunRecord)>> {
    let runs_dir = state_dir.join("runs");
    let entries = match fs::read_dir(&runs_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(anyhow!(
                "reading run records dir {}: {error}",
                runs_dir.display()
            ))
        }
    };
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("listing {}", runs_dir.display()))?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("inspecting run record {}", path.display()))?;
        if !metadata.is_file() {
            continue;
        }
        paths.push(path);
    }
    paths.sort();
    let mut records = Vec::with_capacity(paths.len());
    for path in paths {
        let body = fs::read(&path)
            .with_context(|| format!("reading run record {}", path.display()))?;
        let record: RunRecord = serde_json::from_slice(&body)
            .with_context(|| format!("parsing run record {}", path.display()))?;
        records.push((path, record));
    }
    Ok(records)
}

/// True when the record describes a live process: same boot and identical
/// `/proc` starttime for `record.pid`.
#[allow(dead_code)]
pub fn process_matches(record: &RunRecord) -> bool {
    if record.pid == 0 {
        return false;
    }
    let current_boot = boot_id();
    if current_boot.is_empty() || record.boot_id != current_boot {
        return false;
    }
    match proc_starttime(record.pid) {
        Some(starttime) => starttime == record.starttime,
        None => false,
    }
}

/// Reason a running/stopped record no longer describes a live process,
/// if any. Terminal states (`exited`, `failed`, ...) are never stale.
#[allow(dead_code)]
pub fn stale_reason(record: &RunRecord) -> Option<&'static str> {
    if record.state != "running" && record.state != "stopped" {
        return None;
    }
    if record.pid == 0 || record.starttime.is_empty() {
        return Some("missing process identity");
    }
    let current_boot = boot_id();
    if current_boot.is_empty() || record.boot_id != current_boot {
        return Some("boot id changed");
    }
    let Some(starttime) = proc_starttime(record.pid) else {
        return Some("process is gone");
    };
    if starttime != record.starttime {
        return Some("process identity changed");
    }
    None
}

/// True when `record` is running/stopped but no longer matches a live
/// process on this host.
#[allow(dead_code)]
pub fn record_is_stale(record: &RunRecord) -> bool {
    stale_reason(record).is_some()
}

#[cfg(test)]
mod tests {
    use super::{new_run_record, proc_starttime, record_is_stale, runtime_state_dir, stale_reason, boot_id};
    use std::path::{Path, PathBuf};

    #[test]
    fn runtime_state_dir_system_layout() {
        assert_eq!(
            runtime_state_dir(Path::new("/portalis/stores/myapp")),
            Some(PathBuf::from("/portalis/db/state"))
        );
        // The stores directory itself is not a store root.
        assert_eq!(runtime_state_dir(Path::new("/portalis/stores")), None);
        // A stores directory without the portalis parent is rejected.
        assert_eq!(runtime_state_dir(Path::new("/opt/stores/myapp")), None);
    }

    #[test]
    fn stale_reason_live_running_record() {
        let pid = std::process::id();
        let starttime = proc_starttime(pid).expect("current process starttime");
        let current_boot = boot_id();
        assert!(!current_boot.is_empty());
        let record = new_run_record(
            Path::new("/portalis/stores/myapp"),
            "/bin/true",
            pid,
            pid,
            starttime,
            1000,
            1000,
        );
        assert_eq!(record.state, "running");
        assert_eq!(record.boot_id, current_boot);
        assert_eq!(stale_reason(&record), None);
        assert!(!record_is_stale(&record));
    }

    #[test]
    fn stale_reason_boot_id_changed() {
        let pid = std::process::id();
        let starttime = proc_starttime(pid).unwrap();
        let mut record =
            new_run_record(Path::new("/portalis/stores/myapp"), "/bin/true", pid, pid, starttime, 0, 0);
        record.boot_id = "some-other-boot".into();
        assert_eq!(stale_reason(&record), Some("boot id changed"));
        assert!(record_is_stale(&record));
    }

    #[test]
    fn stale_reason_starttime_changed() {
        let pid = std::process::id();
        let starttime = proc_starttime(pid).unwrap();
        let mut record =
            new_run_record(Path::new("/portalis/stores/myapp"), "/bin/true", pid, pid, starttime, 0, 0);
        record.starttime = "12345".into();
        assert_eq!(stale_reason(&record), Some("process identity changed"));
        assert!(record_is_stale(&record));
    }

    #[test]
    fn stale_reason_missing_process() {
        let pid = std::process::id();
        let starttime = proc_starttime(pid).unwrap();
        let mut record =
            new_run_record(Path::new("/portalis/stores/myapp"), "/bin/true", pid, u32::MAX, starttime, 0, 0);
        record.boot_id = boot_id();
        assert_eq!(stale_reason(&record), Some("process is gone"));
        assert!(record_is_stale(&record));
    }

    #[test]
    fn stale_reason_terminal_states_never_stale() {
        let pid = std::process::id();
        let starttime = proc_starttime(pid).unwrap();
        for state in ["exited", "failed"] {
            let mut record = new_run_record(
                Path::new("/portalis/stores/myapp"),
                "/bin/true",
                pid,
                u32::MAX,
                starttime.clone(),
                0,
                0,
            );
            record.state = state.into();
            record.boot_id = "bogus-boot".into();
            assert_eq!(stale_reason(&record), None);
            assert!(!record_is_stale(&record));
        }
    }

    #[test]
    fn runtime_state_dir_user_layout() {
        assert_eq!(
            runtime_state_dir(Path::new("/home/u/.portalis/stores/myapp")),
            Some(PathBuf::from("/home/u/.portalis/state"))
        );
        assert_eq!(
            runtime_state_dir(Path::new("/home/u/.portalis/stores")),
            None
        );
    }
}
