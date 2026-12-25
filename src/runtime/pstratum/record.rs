//! Run record construction for supervised processes.

use super::protocol::{boot_id, now_ms, RunRecord};
use std::path::Path;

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
