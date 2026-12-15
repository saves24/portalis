use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};

use super::config::expand;
use super::mounts::cstring;
use super::protocol::{Namespace, PwrapConfig};

static CHILD_PID: AtomicI32 = AtomicI32::new(0);

pub(super) fn setup_user_namespace() -> Result<()> {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    unshare(libc::CLONE_NEWUSER, "user namespace")?;
    let _ = write_proc("/proc/self/setgroups", "deny\n");
    write_proc("/proc/self/uid_map", &format!("0 {uid} 1\n"))?;
    write_proc("/proc/self/gid_map", &format!("0 {gid} 1\n"))?;
    if unsafe { libc::setresgid(0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error()).context("mapping the container gid");
    }
    if unsafe { libc::setresuid(0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error()).context("mapping the container uid");
    }
    Ok(())
}

pub(super) fn setup_namespaces(namespace: &Namespace) -> Result<()> {
    if namespace.pid {
        unshare(libc::CLONE_NEWPID, "PID namespace")?;
    }
    if namespace.ipc {
        unshare(libc::CLONE_NEWIPC, "IPC namespace")?;
    }
    if namespace.uts {
        unshare(libc::CLONE_NEWUTS, "UTS namespace")?;
    }
    if namespace.cgroup {
        // Cgroup namespace support varies with kernels and user namespaces.
        let _ = unshare(libc::CLONE_NEWCGROUP, "cgroup namespace");
    }
    if !namespace.network {
        unshare(libc::CLONE_NEWNET, "network namespace")?;
    }
    unshare(libc::CLONE_NEWNS, "mount namespace")?;
    let root = cstring("/")?;
    let rc = unsafe {
        libc::mount(
            std::ptr::null(),
            root.as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("making the mount namespace private");
    }
    Ok(())
}

fn unshare(flag: libc::c_int, what: &str) -> Result<()> {
    let rc = unsafe { libc::unshare(flag) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("creating {what}"));
    }
    Ok(())
}

fn write_proc(path: &str, value: &str) -> Result<()> {
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .with_context(|| format!("opening {path}"))?;
    file.write_all(value.as_bytes())
        .with_context(|| format!("writing {path}"))
}

pub(super) fn set_pdeathsig() {
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
    }
}

pub(super) fn set_dumpable(enabled: bool) -> Result<()> {
    let value = if enabled { 1 } else { 0 };
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, value, 0, 0, 0) } != 0 {
        bail!("cannot set pwrap dumpability");
    }
    Ok(())
}

pub(super) fn drop_capabilities() -> Result<()> {
    // Safety: no_new_privs and an empty capability set are inherited by exec.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        bail!("cannot set no_new_privs");
    }
    for capability in 0..=63 {
        unsafe {
            libc::prctl(libc::PR_CAPBSET_DROP, capability as libc::c_ulong, 0, 0, 0);
        }
    }
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let header = CapHeader {
        version: 0x20080522,
        pid: 0,
    };
    let data = [
        CapData { effective: 0, permitted: 0, inheritable: 0 },
        CapData { effective: 0, permitted: 0, inheritable: 0 },
    ];
    let rc = unsafe {
        libc::syscall(
            libc::SYS_capset,
            &header as *const CapHeader as *const libc::c_void,
            data.as_ptr() as *const libc::c_void,
        )
    };
    if rc != 0 {
        bail!("cannot drop pwrap capabilities: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn environment(config: &PwrapConfig) -> Result<BTreeMap<String, String>> {
    let mut environment = BTreeMap::new();
    for (name, value) in &config.env {
        environment.insert(name.clone(), expand(value)?);
    }
    Ok(environment)
}

pub(super) fn run_target(
    target: &str,
    args: &[String],
    environment: &BTreeMap<String, String>,
    cwd: Option<&Path>,
) -> Result<()> {
    close_extra_fds();
    let mut command = Command::new(target);
    command.args(args).env_clear();
    for (name, value) in environment {
        command.env(name, value);
    }
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    let error = command.exec();
    Err(error).with_context(|| format!("executing {target}"))
}

fn close_extra_fds() {
    // Keep stdio (0-2). The configuration descriptor was already closed after
    // parsing, and no other descriptor is part of the pwrap contract.
    for fd in 3..=1024 {
        unsafe {
            libc::close(fd);
        }
    }
}

pub(super) fn forward_and_wait(child: libc::pid_t) -> Result<i32> {
    CHILD_PID.store(child, Ordering::SeqCst);
    unsafe {
        libc::signal(libc::SIGINT, forward_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, forward_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGHUP, forward_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGQUIT, forward_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGWINCH, forward_signal as *const () as libc::sighandler_t);
    }
    loop {
        let mut status = 0;
        let result = unsafe { libc::waitpid(child, &mut status, 0) };
        if result == child {
            if libc::WIFEXITED(status) {
                return Ok(libc::WEXITSTATUS(status));
            }
            if libc::WIFSIGNALED(status) {
                return Ok(128 + libc::WTERMSIG(status));
            }
            return Ok(1);
        }
        if result < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(error).context("waiting for the container process");
        }
    }
}

extern "C" fn forward_signal(signal: libc::c_int) {
    let child = CHILD_PID.load(Ordering::SeqCst);
    if child > 0 {
        unsafe {
            libc::kill(child, signal);
        }
    }
}
