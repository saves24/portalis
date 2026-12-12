//! Build sandbox arguments and the child setup that applies them.
use anyhow::{Context, Result};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::util::env_flag;
use crate::util::limits::apply_limits;
use crate::util::sandbox::SandboxPolicy;

use super::trusted_program;

mod mounts;
mod network;
mod paths;

use mounts::{mount_arguments, namespace_arguments, workspace_arguments};
use network::install_socket_filter;
pub(crate) use network::socket_filter;
pub(super) use paths::landlock_ruleset;

/// True when bwrap can be started as the build account on this host and write
/// to a directory owned by it, with the mounts a build needs.
pub(super) fn sandbox_can_drop_uid(uid: u32, gid: u32) -> bool {
    use std::os::unix::process::CommandExt;
    use std::sync::Mutex;
    static CAN: Mutex<Vec<((u32, u32), bool)>> = Mutex::new(Vec::new());
    {
        let cache = CAN.lock().unwrap_or_else(|error| error.into_inner());
        if let Some((_, ok)) = cache
            .iter()
            .find(|((cached_uid, cached_gid), _)| *cached_uid == uid && *cached_gid == gid)
        {
            return *ok;
        }
    }
    let ok = {
        let Some(bwrap) = trusted_program("bwrap") else {
            return false;
        };
        let probe = match crate::util::private_dir() {
            Ok(probe) => probe,
            Err(_) => return false,
        };
        if std::os::unix::fs::chown(&probe, Some(uid), Some(gid)).is_err() {
            let _ = std::fs::remove_dir_all(&probe);
            return false;
        }
        let mut args: Vec<String> = vec![
            "--unshare-user".into(),
            "--unshare-pid".into(),
            "--unshare-ipc".into(),
            "--unshare-net".into(),
            "--unshare-uts".into(),
            "--unshare-cgroup-try".into(),
            "--ro-bind".into(),
            "/usr".into(),
            "/usr".into(),
            "--ro-bind".into(),
            "/bin".into(),
            "/bin".into(),
            "--ro-bind".into(),
            "/lib".into(),
            "/lib".into(),
        ];
        if Path::new("/lib64").exists() {
            args.extend(
                ["--ro-bind", "/lib64", "/lib64"]
                    .iter()
                    .map(|v| v.to_string()),
            );
        }
        args.extend(
            ["--proc", "/proc", "--dev", "/dev"]
                .iter()
                .map(|v| v.to_string()),
        );
        for dir in ["root", "home"] {
            let dir = format!("/{dir}");
            if Path::new(&dir).exists() {
                args.push("--tmpfs".into());
                args.push(dir);
            }
        }
        if Path::new("/etc/shadow").exists() {
            args.extend(
                ["--ro-bind", "/dev/null", "/etc/shadow"]
                    .iter()
                    .map(|v| v.to_string()),
            );
        }
        args.push("--bind".into());
        args.push(probe.to_string_lossy().to_string());
        args.push("/probe".into());
        args.push("--chdir".into());
        args.push("/probe".into());
        args.push("--".into());
        args.push("/bin/sh".into());
        args.push("-c".into());
        args.push("touch ok".into());
        let ok = Command::new(bwrap)
            .env_clear()
            .args(&args)
            .uid(uid)
            .gid(gid)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success() && probe.join("ok").exists())
            .unwrap_or(false);
        let _ = std::fs::remove_dir_all(&probe);
        ok
    };
    let mut cache = CAN.lock().unwrap_or_else(|error| error.into_inner());
    cache.push(((uid, gid), ok));
    ok
}

/// Creates a workspace directory owned by the build account.
pub(super) fn prepare_workspace_dir(path: &Path, credentials: Option<(u32, u32)>) -> Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    match std::fs::create_dir(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => {
            return Err(error).with_context(|| format!("creating {}", path.display()));
        }
    }
    let directory = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    directory
        .set_permissions(std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("closing {}", path.display()))?;
    if let Some((uid, gid)) = credentials {
        // Safety: fchown only changes the owner of the opened directory.
        if unsafe { libc::fchown(directory.as_raw_fd(), uid, gid) } != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("handing {} to the build account", path.display()));
        }
    }
    Ok(())
}

/// bwrap arguments for one build step.
pub(super) fn sandbox_arguments(
    policy: Option<&SandboxPolicy>,
    cwd: &Path,
    effective_uid: Option<(u32, u32)>,
    log: &mut std::fs::File,
) -> Result<Vec<String>> {
    if env_flag("PORTALIS_WIDE_READ") {
        writeln!(
            log,
            "reads    limited: PORTALIS_WIDE_READ is ignored for build steps"
        )?;
    }
    let mut sandbox = namespace_arguments(policy);
    sandbox.extend(mount_arguments(policy));
    sandbox.extend(workspace_arguments(cwd, policy, effective_uid)?);
    Ok(sandbox)
}

/// The work a child does between fork and exec: limits, credentials, Landlock,
/// and the socket filter for offline steps.
/// The work an old alcove launcher's Landlock fallback does in its child.
/// It deliberately omits build limits and session setup so the fallback keeps
/// the behaviour of the launcher it replaces.
pub(crate) fn landlock_child_setup(
    landlock_fd: Option<i32>,
    mut socket_filter: Option<Vec<libc::sock_filter>>,
) -> impl FnMut() -> std::io::Result<()> + Send + Sync + 'static {
    move || {
        // Safety: called between fork and exec; only the child is touched.
        unsafe {
            if let Some(fd) = landlock_fd {
                crate::landlock::restrict(fd)?;
            }
            if let Some(filter) = socket_filter.as_mut() {
                install_socket_filter(filter)?;
            }
            Ok(())
        }
    }
}

pub(crate) fn sandbox_child_setup(
    credentials: Option<(u32, u32)>,
    landlock_fd: Option<i32>,
    socket_filter: Option<Vec<libc::sock_filter>>,
) -> impl FnMut() -> std::io::Result<()> + Send + Sync + 'static {
    let mut socket_filter = socket_filter;
    move || {
        // Safety: called between fork and exec; the calls only touch this child.
        // The socket filter was built before the fork and is only read here.
        unsafe {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            apply_limits()?;
            if let Some((uid, gid)) = credentials {
                if libc::setgroups(0, std::ptr::null()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setgid(gid) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setuid(uid) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if let Some(fd) = landlock_fd {
                crate::landlock::restrict(fd)?;
            }
            if let Some(filter) = socket_filter.as_mut() {
                install_socket_filter(filter)?;
            }
            Ok(())
        }
    }
}
