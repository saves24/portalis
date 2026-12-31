use super::{
    apply_mount_rootfs, cstring_path, prepare_mount_data, prepare_rootfs, Filesystem, Isolation,
    IsolationConfig,
};
use crate::landlock;
use crate::util::process::sandbox::{install_socket_filter, socket_filter};
use anyhow::{bail, Context, Result};
use std::ffi::OsString;
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus};

/// State of a direct child, read without reaping it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ChildState {
    Running,
    Exited,
    Gone,
}

/// Read /proc/<pid>/stat to tell whether the child is still around.
fn child_state(child: &Child) -> ChildState {
    let stat = match fs::read_to_string(format!("/proc/{}/stat", child.id())) {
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

impl Isolation {
    pub(crate) fn create(config: IsolationConfig) -> Result<Self> {
        let ruleset = match &config.filesystem {
            Filesystem::Unrestricted => None,
        };
        let filter = if config.network {
            None
        } else {
            Some(socket_filter()?)
        };
        let scratch = if config.private_tmp {
            Some(
                tempfile::Builder::new()
                    .prefix("pstratum-isolation-")
                    .tempdir()?,
            )
        } else {
            None
        };
        let rootfs_dir = if let Some(spec) = &config.rootfs {
            Some(prepare_rootfs(spec)?)
        } else {
            None
        };
        Ok(Self {
            mount_namespace: config.mount_namespace,
            namespaces: config.namespaces,
            pid_namespace: config.pid_namespace,
            user_namespace: config.user_namespace,
            process_group: config.process_group,
            rootfs: config.rootfs,
            rootfs_dir,
            ruleset,
            filter,
            scratch,
        })
    }

    pub(crate) fn command(&self, program: &Path, args: &[OsString]) -> Result<Command> {
        if !program.is_absolute() {
            bail!(
                "isolated program must be an absolute path: {}",
                program.display()
            );
        }
        let mut command = Command::new(program);
        command.args(args);
        if let Some(scratch) = &self.scratch {
            command.env("TMPDIR", scratch.path());
        }
        let fd = self.ruleset.as_ref().map(landlock::Ruleset::raw_fd);
        let mut filter = self.filter.clone();
        let mount_namespace = self.mount_namespace;
        let namespaces = self.namespaces;
        let pid_namespace = self.pid_namespace;
        let user_namespace = self.user_namespace;
        let process_group = self.process_group;
        let root = self.rootfs_dir.as_ref().map(|dir| dir.path().to_path_buf());
        let specs = self.rootfs.as_ref().map(|spec| {
            let root_path = root.as_ref().expect("rootfs directory exists");
            (
                root_path.to_path_buf(),
                spec.binds.clone(),
                spec.tmpfs.clone(),
                spec.proc.clone(),
                spec.dev,
            )
        });
        let mount_data = specs.as_ref().map(prepare_mount_data).transpose()?;
        let root_c = root.as_ref().map(|path| cstring_path(path)).transpose()?;
        let user_maps = if user_namespace {
            let uid = unsafe { libc::getuid() };
            let gid = unsafe { libc::getgid() };
            Some(UserMapData {
                setgroups_path: c"/proc/self/setgroups".to_owned(),
                uid_map_path: c"/proc/self/uid_map".to_owned(),
                gid_map_path: c"/proc/self/gid_map".to_owned(),
                setgroups: c"deny".to_owned(),
                uid_map: std::ffi::CString::new(format!("0 {} 1\n", uid))?,
                gid_map: std::ffi::CString::new(format!("0 {} 1\n", gid))?,
            })
        } else {
            None
        };
        // Safety: the pre_exec closure runs only in the forked child before
        // exec, and only calls async-signal-safe libc functions plus helpers
        // built on them; no heap allocations occur inside the closure.
        unsafe {
            command.pre_exec(move || {
                if process_group && libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if user_namespace && libc::unshare(libc::CLONE_NEWUSER) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if let Some(maps) = &user_maps {
                    write_user_maps(maps)?;
                }
                if mount_namespace {
                    apply_private_mount_namespace(namespaces, pid_namespace)?;
                    if pid_namespace {
                        enter_pid_namespace()?;
                    }
                }
                if let Some(data) = &mount_data {
                    apply_mount_rootfs(data)?;
                }
                if let Some(fd) = fd {
                    landlock::restrict(fd)?;
                }
                if let Some(filter) = filter.as_mut() {
                    install_socket_filter(filter)?;
                }
                if let Some(root_c) = &root_c {
                    if libc::chroot(root_c.as_ptr()) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::chdir(c"/".as_ptr()) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    // Safety: prctl with PR_SET_PDEATHSIG takes primitive args; no pointers dereferenced.
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    drop_rootfs_capabilities()?;
                }
                super::super::seccomp::close_inherited_fds()?;
                Ok(())
            });
        }
        Ok(command)
    }


    pub(crate) fn wait(&self, child: &mut Child) -> Result<ExitStatus> {
        let pid = child.id() as i32;
        if !self.process_group {
            return child.wait().context("waiting for an isolated process");
        }
        // Wait for the leader to exit without reaping, then kill the group
        // while the leader is still a zombie (no pid reuse).
        loop {
            match child_state(child) {
                ChildState::Running => std::thread::sleep(std::time::Duration::from_millis(10)),
                ChildState::Exited => break,
                ChildState::Gone => return child.wait().context("waiting for an isolated process"),
            }
        }
        // Safety: the group id is the child's pid, set up before exec.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
        child.wait().context("waiting for an isolated process")
    }



    pub(crate) fn destroy(mut self) -> Result<()> {
        if let Some(scratch) = self.scratch.take() {
            scratch
                .close()
                .context("removing isolation scratch directory")?;
        }
        self.ruleset.take();
        self.filter.take();
        Ok(())
    }
}

struct UserMapData {
    setgroups_path: std::ffi::CString,
    uid_map_path: std::ffi::CString,
    gid_map_path: std::ffi::CString,
    setgroups: std::ffi::CString,
    uid_map: std::ffi::CString,
    gid_map: std::ffi::CString,
}

/// Write `content` (without the CString NUL terminator) to an open fd, handling
/// partial writes and EINTR. Closes `fd` on every exit path.
fn write_fd_all(fd: libc::c_int, content: &std::ffi::CString) -> std::io::Result<()> {
    let bytes = content.to_bytes();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let written =
            unsafe { libc::write(fd, bytes.as_ptr().add(offset).cast(), bytes.len() - offset) };
        if written < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            unsafe { libc::close(fd) };
            return Err(error);
        }
        if written == 0 {
            unsafe { libc::close(fd) };
            return Err(std::io::Error::from(std::io::ErrorKind::WriteZero));
        }
        offset += written as usize;
    }
    unsafe { libc::close(fd) };
    Ok(())
}

fn write_all_fd(path: &std::ffi::CString, content: &std::ffi::CString) -> std::io::Result<()> {
    let flags = libc::O_WRONLY | libc::O_CLOEXEC;
    let fd = unsafe { libc::open(path.as_ptr(), flags) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    write_fd_all(fd, content)
}

fn write_user_maps(maps: &UserMapData) -> std::io::Result<()> {
    let flags = libc::O_WRONLY | libc::O_CLOEXEC;
    let fd = unsafe { libc::open(maps.setgroups_path.as_ptr(), flags) };
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENOENT) {
            return Err(error);
        }
    } else {
        write_fd_all(fd, &maps.setgroups)?;
    }
    write_all_fd(&maps.uid_map_path, &maps.uid_map)?;
    write_all_fd(&maps.gid_map_path, &maps.gid_map)?;
    Ok(())
}

fn drop_rootfs_capabilities() -> std::io::Result<()> {
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    for cap in 0..64 {
        let rc = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) };
        if rc != 0 {
            let error = std::io::Error::last_os_error();
            // EINVAL: cap number exceeds the kernel's supported maximum.
            if error.raw_os_error() != Some(libc::EINVAL) {
                return Err(error);
            }
        }
    }
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let header = CapHeader {
        version: 0x2008_0522,
        pid: 0,
    };
    let data = [
        CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
        CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
    ];
    if unsafe { libc::syscall(libc::SYS_capset, &header as *const CapHeader, data.as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn apply_private_mount_namespace(namespaces: i32, pid: bool) -> std::io::Result<()> {
    let extra = namespaces | if pid { libc::CLONE_NEWPID } else { 0 };
    if unsafe { libc::unshare(libc::CLONE_NEWNS | extra) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if unsafe {
        libc::mount(
            c"/".as_ptr(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn enter_pid_namespace() -> std::io::Result<()> {
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if pid > 0 {
        let mut status = 0;
        unsafe {
            while libc::waitpid(pid, &mut status, 0) < 0 {
                if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                    libc::_exit(1);
                }
            }
            let code = if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else if libc::WIFSIGNALED(status) {
                128 + libc::WTERMSIG(status)
            } else {
                1
            };
            libc::_exit(code);
        }
    }
    Ok(())
}
