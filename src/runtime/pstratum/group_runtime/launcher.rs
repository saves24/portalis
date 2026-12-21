//! Group member launcher: validates the broker identity, joins the group mount
//! namespace through the broker socket, then executes the target.

use anyhow::{bail, Context, Result};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::time::Duration;

use crate::{
    continue_view_image, inspect_executable_format, open_checked_view_executable,
    validate_view_script_chain, ExecutableFormat,
};

use super::protocol::{
    broker_socket, read_current_snapshot, state_path, validate_group, validate_unit,
};
use super::state::{mnt_inode_of, ns_inode_self, parse_state, proc_alive};

fn peer_cred(stream: &UnixStream) -> Option<(u32, i32)> {
    let mut cred: libc::ucred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    Some((cred.uid, cred.pid))
}

fn connect_with_retry(path: &std::path::Path) -> Result<UnixStream> {
    for _ in 0..40 {
        if let Ok(stream) = UnixStream::connect(path) {
            return Ok(stream);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    bail!("cannot connect broker socket {}", path.display())
}

fn read_line(stream: &UnixStream) -> Result<String> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .context("reading a reply from the group broker")?;
    Ok(line.trim_end().to_string())
}

pub(crate) fn run(group: &str, unit: &str, target: &str, args: &[String]) -> Result<i32> {
    validate_group(group)?;
    validate_unit(unit)?;
    if unsafe { libc::geteuid() } != 0 {
        bail!("group launcher must run as root for setns");
    }
    if !target.starts_with('/') {
        bail!("target must be absolute: {target}");
    }
    let Some(state) = parse_state(&state_path(group)) else {
        bail!(
            "group runtime state is unavailable: {}",
            state_path(group).display()
        );
    };
    if state.phase == "stopping" {
        bail!("group runtime is stopping; refusing to join");
    }
    if !proc_alive(state.pid, &state.starttime) {
        bail!("broker PID identity mismatch pid={}", state.pid);
    }
    if mnt_inode_of(state.pid) != state.mnt_inode {
        bail!("broker namespace inode mismatch");
    }
    let snapshot = read_current_snapshot(group).context("reading current group snapshot")?;
    let stream = connect_with_retry(&broker_socket(group))?;
    match peer_cred(&stream) {
        Some((0, pid)) if pid == state.pid => {}
        _ => bail!("broker peer identity mismatch"),
    }
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut writer = stream.try_clone()?;
    let register = format!(
        "REGISTER {group} {unit} {} {}\n",
        snapshot.content_sha256, snapshot.generation
    );
    writer.write_all(register.as_bytes())?;
    let reply = read_line(&stream)?;
    let Some(inode_text) = reply.strip_prefix("OK ") else {
        bail!("register rejected: {reply}");
    };
    let ack_inode: u64 = inode_text.trim().parse().unwrap_or(0);
    if ack_inode != state.mnt_inode {
        bail!("broker ACK namespace mismatch");
    }
    let ns_path = format!("/proc/{}/ns/mnt", state.pid);
    let nsfd = fs::File::open(&ns_path).with_context(|| format!("opening {ns_path}"))?;
    let _ = nsfd.metadata().map(|m| m.ino());
    if unsafe { libc::setns(nsfd.as_raw_fd(), libc::CLONE_NEWNS) } != 0 {
        bail!("setns: {}", std::io::Error::last_os_error());
    }
    drop(nsfd);
    if ns_inode_self() != state.mnt_inode {
        bail!("post-setns namespace mismatch");
    }
    validate_group_target(target)?;
    writer.write_all(b"JOINED\n")?;
    let reply = read_line(&stream)?;
    if !reply.starts_with("OK") {
        bail!("join rejected: {reply}");
    }
    drop(writer);
    drop(stream);
    eprintln!(
        "group launcher: joined group={group} unit={unit} pid={} mnt_inode={} target={target}",
        std::process::id(),
        state.mnt_inode
    );
    let mut command = std::process::Command::new(target);
    command.arg0(target);
    command.args(args);
    let error = command.exec();
    bail!("exec {target}: {error}");
}

/// Static executable checks over the merged group view, reusing the pstratum
/// validation helpers (ELF/architecture, interpreter chain, script shebangs,
/// privileged mode and file capabilities). Fails closed on anything else.
fn validate_group_target(target: &str) -> Result<()> {
    if !target.starts_with('/')
        || target.bytes().any(|byte| byte == 0)
        || target.split('/').any(|part| part == "." || part == "..")
    {
        bail!("group target is not a normal absolute path: {target}");
    }
    let path = Path::new(target);
    let mut file = open_checked_view_executable(path, "group executable")?;
    let format = inspect_executable_format(path, &mut file, None)?;
    let mut files = vec![file];
    let path_env = std::env::var_os("PATH");
    match &format {
        ExecutableFormat::StaticElf => Ok(()),
        ExecutableFormat::DynamicElf { .. } => {
            continue_view_image(path, &format, 1, &mut files, &path_env)?;
            Ok(())
        }
        ExecutableFormat::Script {
            interpreter,
            argument,
        } => {
            validate_view_script_chain(interpreter, argument.as_deref(), 1, &mut files, &path_env)?;
            Ok(())
        }
        ExecutableFormat::NotElf => {
            bail!("group target is not an executable ELF file or script: {target}")
        }
    }
}

#[cfg(test)]
mod tests;
