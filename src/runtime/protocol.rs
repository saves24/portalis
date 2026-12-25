//! Structured launcher configuration shared by Portalis and pstratum.

use serde::{Deserialize, Serialize};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

// Shared with the pstratum binary (included via #[path]).
/// Persistent identity record for one pstratum-supervised run.
#[derive(Debug, Clone, Serialize, Deserialize)]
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
    // starttime (field 22) is index 19 of the fields after ')' (field 3 onward).
    fields.nth(19).map(|s| s.to_string())
}
