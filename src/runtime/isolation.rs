//! Reusable native isolation entry for pstratum runtimes.
#![allow(dead_code)]
use anyhow::{bail, Context, Result};
use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};

#[allow(clippy::duplicate_mod)]
#[path = "../landlock.rs"]
mod landlock;
#[allow(clippy::duplicate_mod)]
#[path = "../util/process/sandbox/network.rs"]
mod network;

#[derive(Clone)]
pub(crate) struct BindMount {
    pub(crate) source: PathBuf,
    pub(crate) target: String,
    pub(crate) readonly: bool,
}

#[derive(Clone)]
pub(crate) struct RootfsSpec {
    pub(crate) parent: PathBuf,
    pub(crate) binds: Vec<BindMount>,
    pub(crate) tmpfs: Vec<(String, String)>,
    pub(crate) dirs: Vec<String>,
    pub(crate) proc: Vec<String>,
    pub(crate) dev: bool,
    pub(crate) symlinks: Vec<(String, String)>,
}

pub(crate) struct FilesystemPolicy {
    pub(crate) readable: Vec<PathBuf>,
    pub(crate) writable: Vec<PathBuf>,
}

pub(crate) enum Filesystem {
    Unrestricted,
    Restricted(FilesystemPolicy),
}

pub(crate) struct IsolationConfig {
    pub(crate) filesystem: Filesystem,
    pub(crate) network: bool,
    pub(crate) private_tmp: bool,
    pub(crate) mount_namespace: bool,
    pub(crate) rootfs: Option<RootfsSpec>,
    pub(crate) namespaces: i32,
    pub(crate) pid_namespace: bool,
    pub(crate) user_namespace: bool,
    pub(crate) process_group: bool,
}

impl IsolationConfig {
    pub(crate) fn runtime_default() -> Self {
        Self {
            filesystem: Filesystem::Unrestricted,
            network: true,
            private_tmp: false,
            mount_namespace: false,
            rootfs: None,
            namespaces: 0,
            pid_namespace: false,
            user_namespace: false,
            process_group: false,
        }
    }

    pub(crate) fn container(readable: Vec<PathBuf>, writable: Vec<PathBuf>, network: bool) -> Self {
        Self {
            filesystem: Filesystem::Restricted(FilesystemPolicy { readable, writable }),
            network,
            private_tmp: true,
            mount_namespace: false,
            rootfs: None,
            namespaces: 0,
            pid_namespace: false,
            user_namespace: false,
            process_group: true,
        }
    }

    pub(crate) fn rootfs(spec: RootfsSpec, network: bool) -> Self {
        Self {
            filesystem: Filesystem::Unrestricted,
            network,
            private_tmp: false,
            mount_namespace: true,
            rootfs: Some(spec),
            namespaces: libc::CLONE_NEWIPC
                | libc::CLONE_NEWUTS
                | if network { 0 } else { libc::CLONE_NEWNET },
            pid_namespace: true,
            user_namespace: false,
            process_group: true,
        }
    }

    pub(crate) fn with_private_mount_namespace(mut self) -> Self {
        self.mount_namespace = true;
        self
    }
}

pub(crate) struct Isolation {
    mount_namespace: bool,
    namespaces: i32,
    pid_namespace: bool,
    user_namespace: bool,
    process_group: bool,
    rootfs: Option<RootfsSpec>,
    rootfs_dir: Option<tempfile::TempDir>,
    ruleset: Option<landlock::Ruleset>,
    filter: Option<Vec<libc::sock_filter>>,
    scratch: Option<tempfile::TempDir>,
}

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
        if matches!(config.filesystem, Filesystem::Restricted(_)) && !landlock::available() {
            bail!("landlock is not available; cannot create the requested isolation");
        }
        let ruleset = match &config.filesystem {
            Filesystem::Unrestricted => None,
            Filesystem::Restricted(policy) => {
                for path in policy.readable.iter().chain(policy.writable.iter()) {
                    if !path.is_absolute()
                        || path
                            .components()
                            .any(|part| matches!(part, std::path::Component::ParentDir))
                    {
                        bail!(
                            "isolation path must be clean and absolute: {}",
                            path.display()
                        );
                    }
                }
                Some(landlock::Ruleset::for_build(
                    &policy.writable,
                    &policy.readable,
                    config.network,
                )?)
            }
        };
        let filter = if config.network {
            None
        } else {
            Some(network::socket_filter()?)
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
        unsafe {
            command.pre_exec(move || {
                if process_group && libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if user_namespace && libc::unshare(libc::CLONE_NEWUSER) != 0 {
                    return Err(std::io::Error::last_os_error());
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
                    network::install_socket_filter(filter)?;
                }
                if let Some(root) = &root {
                    let root_c = std::ffi::CString::new(root.as_os_str().as_bytes())?;
                    if libc::chroot(root_c.as_ptr()) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    let slash = std::ffi::CString::new("/")?;
                    if libc::chdir(slash.as_ptr()) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                    drop_rootfs_capabilities()?;
                }
                Ok(())
            });
        }
        Ok(command)
    }

    pub(crate) fn start(&self, program: &Path, args: &[OsString]) -> Result<Child> {
        let mut command = self.command(program, args)?;
        command
            .spawn()
            .with_context(|| format!("starting {}", program.display()))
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

    pub(crate) fn stop(&self, child: &mut Child) -> Result<()> {
        let pid = child.id() as i32;
        if self.process_group {
            // Do not try_wait() first: it would reap the leader, allowing
            // pid reuse before the group kill.
            if child_state(child) == ChildState::Running {
                // Safety: the group id is the child's pid, set up before exec.
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
            }
            let _ = child.wait();
            return Ok(());
        }
        if child.try_wait()?.is_none() {
            child.kill().context("stopping an isolated process")?;
        }
        let _ = child.wait();
        Ok(())
    }

    pub(crate) fn execute(&self, program: &Path, args: &[OsString]) -> Result<ExitStatus> {
        let mut child = self.start(program, args)?;
        self.wait(&mut child)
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

fn drop_rootfs_capabilities() -> std::io::Result<()> {
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    for cap in 0..64 {
        unsafe {
            libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0);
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
    let source = std::ffi::CString::new("/")?;
    let target = std::ffi::CString::new("/")?;
    if unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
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

struct MountData {
    root: std::ffi::CString,
    binds: Vec<(std::ffi::CString, std::ffi::CString, bool)>,
    tmpfs: Vec<(std::ffi::CString, std::ffi::CString)>,
    proc: Vec<std::ffi::CString>,
    dev: bool,
    dev_root: Option<std::ffi::CString>,
    dev_nodes: Vec<(std::ffi::CString, libc::dev_t)>,
    dev_symlinks: Vec<(std::ffi::CString, std::ffi::CString)>,
}

fn cstring_path(path: &Path) -> Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("path contains NUL: {}", path.display()))
}

type RootSpecData = (
    PathBuf,
    Vec<BindMount>,
    Vec<(String, String)>,
    Vec<String>,
    bool,
);

fn prepare_mount_data(data: &RootSpecData) -> Result<MountData> {
    let (root, binds, tmpfs, proc, dev) = data;
    let mut mount_binds = Vec::new();
    for b in binds {
        let target = root.join(b.target.trim_start_matches('/'));
        mount_binds.push((cstring_path(&b.source)?, cstring_path(&target)?, b.readonly));
    }
    let mut mount_tmpfs = Vec::new();
    for (target, options) in tmpfs {
        mount_tmpfs.push((
            cstring_path(&root.join(target.trim_start_matches('/')))?,
            std::ffi::CString::new(options.as_str())?,
        ));
    }
    let mut mount_proc = Vec::new();
    for target in proc {
        mount_proc.push(cstring_path(&root.join(target.trim_start_matches('/')))?);
    }
    let dev_root = if *dev {
        Some(cstring_path(&root.join("dev"))?)
    } else {
        None
    };
    let mut dev_nodes = Vec::new();
    for (name, major, minor) in [
        ("null", 1u32, 3u32),
        ("zero", 1, 5),
        ("full", 1, 7),
        ("random", 1, 8),
        ("urandom", 1, 9),
        ("tty", 5, 0),
    ] {
        dev_nodes.push((
            cstring_path(&root.join("dev").join(name))?,
            libc::makedev(major, minor),
        ));
    }
    let mut dev_symlinks = Vec::new();
    for (name, target) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        dev_symlinks.push((
            cstring_path(&root.join("dev").join(name))?,
            std::ffi::CString::new(target)?,
        ));
    }
    Ok(MountData {
        root: cstring_path(root)?,
        binds: mount_binds,
        tmpfs: mount_tmpfs,
        proc: mount_proc,
        dev: *dev,
        dev_root,
        dev_nodes,
        dev_symlinks,
    })
}

fn apply_mount_rootfs(data: &MountData) -> std::io::Result<()> {
    let tmpfs = b"tmpfs\0";
    let proc = b"proc\0";
    for (target, options) in &data.tmpfs {
        if unsafe {
            libc::mount(
                tmpfs.as_ptr().cast(),
                target.as_ptr(),
                tmpfs.as_ptr().cast(),
                0,
                options.as_ptr().cast(),
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    if data.dev {
        if let Some(dev_root) = &data.dev_root {
            if unsafe {
                libc::mount(
                    tmpfs.as_ptr().cast(),
                    dev_root.as_ptr(),
                    tmpfs.as_ptr().cast(),
                    0,
                    c"mode=755".as_ptr().cast(),
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            for (path, dev) in &data.dev_nodes {
                if unsafe { libc::mknod(path.as_ptr(), libc::S_IFCHR | 0o666, *dev) } != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            for (path, target) in &data.dev_symlinks {
                if unsafe { libc::symlink(target.as_ptr(), path.as_ptr()) } != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
        }
    }
    for target in &data.proc {
        if unsafe {
            libc::mount(
                proc.as_ptr().cast(),
                target.as_ptr(),
                proc.as_ptr().cast(),
                0,
                std::ptr::null(),
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    for (source, target, readonly) in &data.binds {
        if unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        if *readonly
            && unsafe {
                libc::mount(
                    std::ptr::null(),
                    target.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
                    std::ptr::null(),
                )
            } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    let _ = &data.root;
    Ok(())
}

fn prepare_rootfs(spec: &RootfsSpec) -> Result<tempfile::TempDir> {
    let dir = tempfile::Builder::new()
        .prefix("rootfs-")
        .tempdir_in(&spec.parent)?;
    let root = dir.path();
    for (target, _) in &spec.tmpfs {
        fs::create_dir_all(root.join(target.trim_start_matches('/')))?;
    }
    for target in &spec.dirs {
        fs::create_dir_all(root.join(target.trim_start_matches('/')))?;
    }
    for target in &spec.proc {
        fs::create_dir_all(root.join(target.trim_start_matches('/')))?;
    }
    if spec.dev {
        fs::create_dir_all(root.join("dev"))?;
    }
    for b in &spec.binds {
        let target = root.join(b.target.trim_start_matches('/'));
        let meta = fs::metadata(&b.source)
            .with_context(|| format!("inspecting rootfs bind source {}", b.source.display()))?;
        if meta.is_dir() {
            fs::create_dir_all(&target)?;
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            if fs::symlink_metadata(&target).is_err() {
                fs::File::create(&target)?;
            }
        }
    }
    for (target, link) in &spec.symlinks {
        let path = root.join(target.trim_start_matches('/'));
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        if fs::symlink_metadata(&path).is_err() {
            std::os::unix::fs::symlink(link, &path)?;
        }
    }
    Ok(dir)
}

pub(crate) fn rootfs_available() -> bool {
    (unsafe { libc::geteuid() == 0 }) && Path::new("/proc/self/ns/mnt").exists()
}
