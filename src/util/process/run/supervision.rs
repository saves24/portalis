//! Waiting for child processes and clearing their process groups after a step.

use anyhow::{bail, Context, Result};
use std::io::Write;
use std::path::Path;

use super::redact::redact_args;
use crate::util::limits::build_timeout_seconds;

/// Waits for a step, stopping its process group on failure or timeout.
pub(super) fn wait_for_child(
    mut child: std::process::Child,
    program: &str,
    args: &[String],
    cwd: &Path,
    log: &mut std::fs::File,
) -> Result<()> {
    let timeout = build_timeout_seconds();
    let started = std::time::Instant::now();
    loop {
        if let Err(error) = crate::util::limits::ensure_free_space(cwd) {
            let _ = stop_tree(&mut child);
            writeln!(log, "{error}")?;
            return Err(error);
        }
        if matches!(child_state(&child), ChildState::Exited | ChildState::Gone) {
            // Stop the group before reaping the leader.
            let status = stop_tree(&mut child)?;
            if !status.success() {
                bail!(
                    "command failed ({}): {} {}",
                    status,
                    program,
                    redact_args(args).join(" ")
                );
            }
            return Ok(());
        }
        if started.elapsed().as_secs() > timeout {
            let _ = stop_tree(&mut child);
            writeln!(
                log,
                "timed out after {timeout}s: {program} {}",
                redact_args(args).join(" ")
            )?;
            bail!(
                "command timed out after {timeout}s: {} {}",
                program,
                redact_args(args).join(" ")
            );
        }
        crate::progress::tick();
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}



/// State of a direct child, read without reaping it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ChildState {
    Running,
    Exited,
    Gone,
}

pub(super) fn child_state(child: &std::process::Child) -> ChildState {
    let stat = match std::fs::read_to_string(format!("/proc/{}/stat", child.id())) {
        Ok(stat) => stat,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return ChildState::Gone,
        Err(_) => return ChildState::Running,
    };
    let Some(after) = stat.rfind(") ").map(|end| &stat[end + 2..]) else {
        return ChildState::Running;
    };
    match after.chars().next() {
        Some('Z') | Some('X') => ChildState::Exited,
        _ => ChildState::Running,
    }
}

/// Stops the child's process group and then reaps the leader.
///
/// The leader remains un-reaped until the final group signal.
pub(super) fn stop_tree(child: &mut std::process::Child) -> Result<std::process::ExitStatus> {
    let pid = child.id() as i32;
    match child_state(child) {
        ChildState::Gone => {
            return child
                .wait()
                .context("the child was already reaped before cleanup");
        }
        ChildState::Exited => {}
        ChildState::Running => {
            // Safety: the group id is the child's pid, set up before exec.
            unsafe {
                libc::kill(-pid, libc::SIGTERM);
            }
            let grace = std::time::Instant::now();
            while grace.elapsed().as_secs() < 10 {
                match child_state(child) {
                    ChildState::Exited => break,
                    ChildState::Running => {}
                    ChildState::Gone => {
                        return child
                            .wait()
                            .context("the child was already reaped before cleanup");
                    }
                }
                crate::progress::tick();
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }
    // The leader is a zombie here. Killing the group before reaping it makes
    // pid reuse impossible; if the group is already empty this is ESRCH.
    // Safety: the group id is the child's pid, set up before exec.
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
    // The leader may not have joined its process group yet.
    let _ = child.kill();
    child.wait().context("reaping a stopped child")
}
