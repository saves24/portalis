//! Runtime availability derived from persisted store metadata.

use std::path::{Path, PathBuf};

use crate::paths::Paths;
use crate::runtime::protocol::{self, RunRecord};
use anyhow::Context;

use super::plan::StorePlan;


/// Reads every `.json` run record in `<state_dir>/runs`, sorted by path; missing directory yields an empty vector.
pub(crate) fn read_run_records(state_dir: &Path) -> anyhow::Result<Vec<(PathBuf, RunRecord)>> {
    let runs_dir = state_dir.join("runs");
    let entries = match std::fs::read_dir(&runs_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(anyhow::anyhow!(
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
        let metadata = std::fs::symlink_metadata(&path)
            .with_context(|| format!("inspecting run record {}", path.display()))?;
        if !metadata.is_file() {
            continue;
        }
        paths.push(path);
    }
    paths.sort();
    let mut records = Vec::with_capacity(paths.len());
    for path in paths {
        let body = std::fs::read(&path)
            .with_context(|| format!("reading run record {}", path.display()))?;
        let record: RunRecord = serde_json::from_slice(&body)
            .with_context(|| format!("parsing run record {}", path.display()))?;
        records.push((path, record));
    }
    Ok(records)
}

/// Reason a running/stopped record no longer describes a live process; terminal states are never stale.
pub(crate) fn stale_reason(record: &RunRecord) -> Option<&'static str> {
    if record.state != "running" && record.state != "stopped" {
        return None;
    }
    if record.pid == 0 || record.starttime.is_empty() {
        return Some("missing process identity");
    }
    let current_boot = protocol::boot_id();
    if current_boot.is_empty() || record.boot_id != current_boot {
        return Some("boot id changed");
    }
    let Some(starttime) = protocol::proc_starttime(record.pid) else {
        return Some("process is gone");
    };
    if starttime != record.starttime {
        return Some("process identity changed");
    }
    None
}

pub(crate) fn unavailable_reasons(paths: &Paths, plan: &StorePlan) -> Vec<String> {
    let mut reasons = Vec::new();
    if !crate::runtime::backend::available_for(paths) {
        reasons.push("store runtime pstratum is not available".to_string());
    }
    let lifecycle_pending = plan
        .package_lifecycle
        .iter()
        .any(|lifecycle| !lifecycle.scripts.is_empty() || !lifecycle.triggers.is_empty());
    if lifecycle_pending && !super::lifecycle::runtime_available() {
        reasons.push("package lifecycle isolation runtime is not available".to_string());
    }
    reasons
}

/// Reads every persisted run record from `<state_dir>/runs`, sorted by path.
pub(crate) fn run_records(paths: &Paths) -> anyhow::Result<Vec<(PathBuf, RunRecord)>> {
    read_run_records(&paths.state_dir())
}

/// Human-facing display state for a run record; stale records collapse to
/// "stale" regardless of their persisted state string.
pub(crate) fn display_state(record: &RunRecord) -> &'static str {
    if stale_reason(record).is_some() {
        return "stale";
    }
    match record.state.as_str() {
        "running" => "running",
        "stopped" => "stopped",
        "exited" => "stopped",
        "failed" => "failed",
        _ => "unknown",
    }
}

/// One-line status summary for `ls`; never includes environment data.
pub(crate) fn summary(record: &RunRecord) -> String {
    let mut parts = vec![format!("{} pid={}", display_state(record), record.pid)];
    if (record.state == "running" || record.state == "stopped") && record.started_at_ms > 0 {
        let uptime = protocol::now_ms().saturating_sub(record.started_at_ms) / 1000;
        parts.push(format!("uptime={}s", uptime));
    }
    if let Some(reason) = stale_reason(record) {
        parts.push(format!("stale={reason}"));
    }
    if let Some(code) = record.exit_code {
        parts.push(format!("exit={code}"));
    }
    if let Some(signal) = record.signal {
        parts.push(format!("signal={signal}"));
    }
    if !record.protections.is_empty() {
        parts.push(format!("protections={}", record.protections.join(",")));
    }
    parts.join(" ")
}

/// The most recently updated run record for `store_root`, if any.
pub(crate) fn latest_for_store<'a>(
    records: &'a [(PathBuf, RunRecord)],
    store_root: &Path,
) -> Option<&'a RunRecord> {
    let target = store_root.to_string_lossy();
    records
        .iter()
        .filter(|(_, record)| record.store_root == *target)
        .max_by_key(|(_, record)| record.updated_at_ms)
        .map(|(_, record)| record)
}

/// Persisted records whose process no longer matches, with stale reasons, sorted by path.
pub(crate) fn stale_records(paths: &Paths) -> anyhow::Result<Vec<(PathBuf, String)>> {
    let mut stale: Vec<(PathBuf, String)> = run_records(paths)?
        .into_iter()
        .filter_map(|(path, record)| stale_reason(&record).map(|reason| (path, reason.to_string())))
        .collect();
    stale.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(stale)
}
