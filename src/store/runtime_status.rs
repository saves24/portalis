//! Runtime availability derived from persisted store metadata.

use std::path::{Path, PathBuf};

use crate::paths::Paths;
use crate::runtime::protocol::{self, RunRecord};

use super::plan::StorePlan;

pub(crate) fn unavailable_reasons(paths: &Paths, plan: &StorePlan) -> Vec<String> {
    let mut reasons = Vec::new();
    if !super::launcher::runtime_available(paths) {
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
pub(crate) fn run_records(
    paths: &Paths,
) -> anyhow::Result<Vec<(PathBuf, RunRecord)>> {
    protocol::read_run_records(&paths.state_dir())
}

/// Human-facing display state for a run record; stale records collapse to
/// "stale" regardless of their persisted state string.
pub(crate) fn display_state(record: &RunRecord) -> &'static str {
    if protocol::stale_reason(record).is_some() {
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
    if let Some(reason) = protocol::stale_reason(record) {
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

/// Every persisted record whose process no longer matches, with its stale
/// reason. Read-only; sorted by record path.
pub(crate) fn stale_records(paths: &Paths) -> anyhow::Result<Vec<(PathBuf, String)>> {
    let mut stale: Vec<(PathBuf, String)> = run_records(paths)?
        .into_iter()
        .filter_map(|(path, record)| {
            protocol::stale_reason(&record).map(|reason| (path, reason.to_string()))
        })
        .collect();
    stale.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(stale)
}

#[cfg(test)]
mod tests;
