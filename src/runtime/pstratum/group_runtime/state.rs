//! Runtime state file and process identity helpers for the group runtime.

use anyhow::{Context, Result};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub(crate) struct RtMember {
    pub(crate) pid: i32,
    pub(crate) starttime: String,
    pub(crate) unit: String,
    pub(crate) cgroup: String,
}

#[derive(Debug, Clone)]
pub(crate) struct Pending {
    pub(crate) pid: i32,
    pub(crate) starttime: String,
    pub(crate) unit: String,
}

#[derive(Debug, Clone)]
pub(crate) struct State {
    pub(crate) bud: String,
    pub(crate) group: String,
    pub(crate) phase: String,
    pub(crate) pid: i32,
    pub(crate) starttime: String,
    pub(crate) mnt_inode: u64,
    pub(crate) generation: u64,
    pub(crate) snapshot: String,
    pub(crate) members: Vec<RtMember>,
    pub(crate) pending: Vec<Pending>,
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub(crate) fn boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub(crate) fn read_starttime(pid: i32) -> Option<String> {
    let body = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = body.rfind(')')?;
    let rest = body.get(close + 2..)?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    fields.get(19).map(|s| s.to_string())
}

pub(crate) fn proc_alive(pid: i32, starttime: &str) -> bool {
    pid > 0 && read_starttime(pid).as_deref() == Some(starttime)
}

pub(crate) fn mnt_inode_of(pid: i32) -> u64 {
    let path = format!("/proc/{pid}/ns/mnt");
    fs::metadata(path).map(|m| m.ino()).unwrap_or(0)
}

pub(crate) fn ns_inode_self() -> u64 {
    mnt_inode_of(std::process::id() as i32)
}

pub(crate) fn read_cgroup_of(pid: i32) -> Option<String> {
    let body = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            return Some(rest.to_string());
        }
    }
    None
}

pub(crate) fn cgroup_matches_unit(cgroup: &str, unit: &str) -> bool {
    let suffix = if unit.ends_with(".service") {
        format!("/{unit}")
    } else {
        format!("/{unit}.service")
    };
    cgroup.ends_with(&suffix)
}

/// Number of processes in the unit cgroup that still use the given mount namespace.
pub(crate) fn cgroup_namespace_users(cgroup: &str, inode: u64) -> usize {
    if cgroup.is_empty() || inode == 0 {
        return 0;
    }
    let path = format!("/sys/fs/cgroup{cgroup}/cgroup.procs");
    let Ok(body) = fs::read_to_string(&path) else {
        return 0;
    };
    let mut count = 0;
    for line in body.lines() {
        if let Ok(pid) = line.trim().parse::<i32>() {
            if mnt_inode_of(pid) == inode {
                count += 1;
            }
        }
    }
    count
}

pub(crate) fn write_state(path: &Path, state: &State) -> Result<()> {
    let mut body = format!(
        "version=1\nbud={}\ngroup={}\nphase={}\npid={}\nstarttime={}\nmnt_inode={}\ngeneration={}\nsnapshot={}\n",
        state.bud,
        state.group,
        state.phase,
        state.pid,
        state.starttime,
        state.mnt_inode,
        state.generation,
        state.snapshot
    );
    for member in &state.members {
        body.push_str(&format!(
            "member {} {} {} {}\n",
            member.pid,
            member.starttime,
            member.unit,
            if member.cgroup.is_empty() {
                "-"
            } else {
                &member.cgroup
            }
        ));
    }
    for pending in &state.pending {
        body.push_str(&format!(
            "pending {} {} {}\n",
            pending.pid, pending.starttime, pending.unit
        ));
    }
    let parent = path.parent().context("state path has no parent")?;
    let tmp = parent.join(format!(".state.tmp.{}", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(body.as_bytes())?;
    file.sync_all()?;
    drop(file);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    fs::rename(&tmp, path)?;
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

pub(crate) fn parse_state(path: &Path) -> Option<State> {
    let body = fs::read_to_string(path).ok()?;
    let mut state = State {
        bud: String::new(),
        group: String::new(),
        phase: String::new(),
        pid: 0,
        starttime: String::new(),
        mnt_inode: 0,
        generation: 0,
        snapshot: String::new(),
        members: Vec::new(),
        pending: Vec::new(),
    };
    for line in body.lines() {
        if let Some(v) = line.strip_prefix("bud=") {
            state.bud = v.into();
        } else if let Some(v) = line.strip_prefix("group=") {
            state.group = v.into();
        } else if let Some(v) = line.strip_prefix("phase=") {
            state.phase = v.into();
        } else if let Some(v) = line.strip_prefix("pid=") {
            state.pid = v.parse().ok()?;
        } else if let Some(v) = line.strip_prefix("starttime=") {
            state.starttime = v.into();
        } else if let Some(v) = line.strip_prefix("mnt_inode=") {
            state.mnt_inode = v.parse().ok()?;
        } else if let Some(v) = line.strip_prefix("generation=") {
            state.generation = v.parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("snapshot=") {
            state.snapshot = v.into();
        } else if let Some(v) = line.strip_prefix("member ") {
            let parts: Vec<&str> = v.split_whitespace().collect();
            if parts.len() >= 3 {
                state.members.push(RtMember {
                    pid: parts[0].parse().ok()?,
                    starttime: parts[1].into(),
                    unit: parts[2].into(),
                    cgroup: if parts.len() > 3 && parts[3] != "-" {
                        parts[3].into()
                    } else {
                        String::new()
                    },
                });
            }
        } else if let Some(v) = line.strip_prefix("pending ") {
            let parts: Vec<&str> = v.split_whitespace().collect();
            if parts.len() >= 3 {
                state.pending.push(Pending {
                    pid: parts[0].parse().ok()?,
                    starttime: parts[1].into(),
                    unit: parts[2].into(),
                });
            }
        }
    }
    Some(state)
}

#[cfg(test)]
mod tests;
