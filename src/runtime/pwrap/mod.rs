//! pwrap: a small, non-setuid, Portalis-only Linux process runtime.
//!
//! pwrap deliberately has no bubblewrap-compatible command line. It reads one
//! versioned JSON configuration from a file (normally `/dev/fd/3`), prepares a
//! private mount tree, and executes the configured target.

#[path = "../protocol.rs"]
mod protocol;

use anyhow::{bail, Context, Result};
use protocol::{Mount, PwrapConfig, PROTOCOL};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};

const MAX_CONFIG: u64 = 1024 * 1024;
const CONFIG_FD: &str = "/dev/fd/3";
const OLDROOT: &str = ".pwrap-oldroot";

static CHILD_PID: AtomicI32 = AtomicI32::new(0);

fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("pwrap: {error:#}");
            std::process::exit(126);
        }
    }
}

fn run() -> Result<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() == 1 && args[0] == "--version-probe" {
        println!("pwrap {}", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }
    let (config_path, target, target_args) = parse_arguments(&args)?;
    let config = read_config(&config_path)?;
    validate_config(&config, &target)?;

    if config.process.die_with_parent {
        set_pdeathsig();
    }

    if config.namespace.user {
        setup_user_namespace()?;
    }
    setup_namespaces(&config.namespace)?;
    set_dumpable(false)?;

    if config.namespace.pid {
        // Safety: fork duplicates the already-unshared process. The child
        // becomes PID 1 in the new PID namespace; the parent forwards signals.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            bail!("fork for the PID namespace failed: {}", std::io::Error::last_os_error());
        }
        if pid == 0 {
            if let Err(error) = child_main(&config, &target, &target_args) {
                eprintln!("pwrap: {error:#}");
                unsafe { libc::_exit(127) };
            }
            unreachable!("child_main always returns an error or execs");
        }
        forward_and_wait(pid)
    } else {
        child_main(&config, &target, &target_args)?;
        Ok(0)
    }
}

fn parse_arguments(args: &[String]) -> Result<(String, String, Vec<String>)> {
    let separator = args
        .iter()
        .position(|value| value == "--")
        .ok_or_else(|| anyhow::anyhow!("usage: pwrap CONFIG -- TARGET [ARG...]"))?;
    if separator != 1 {
        bail!("pwrap accepts exactly one configuration path before --");
    }
    let target = args
        .get(separator + 1)
        .ok_or_else(|| anyhow::anyhow!("pwrap requires a target after --"))?;
    Ok((
        args[0].clone(),
        target.clone(),
        args[separator + 2..].to_vec(),
    ))
}

fn read_config(path: &str) -> Result<PwrapConfig> {
    let metadata = fs::metadata(path).with_context(|| format!("reading {path}"))?;
    if metadata.len() > MAX_CONFIG {
        bail!("pwrap configuration is larger than {MAX_CONFIG} bytes");
    }
    let text = fs::read_to_string(path).with_context(|| format!("reading {path}"))?;
    if text.len() as u64 > MAX_CONFIG {
        bail!("pwrap configuration is larger than {MAX_CONFIG} bytes");
    }
    if path == CONFIG_FD {
        // The launcher passes a heredoc on fd 3. It must not survive into the
        // target process.
        unsafe {
            libc::close(3);
        }
    }
    let config: PwrapConfig =
        serde_json::from_str(&text).context("parsing the pwrap configuration")?;
    Ok(config)
}

fn validate_config(config: &PwrapConfig, target: &str) -> Result<()> {
    if config.protocol != PROTOCOL {
        bail!(
            "unsupported pwrap protocol {} (this pwrap supports {})",
            config.protocol,
            PROTOCOL
        );
    }
    if config.target != target {
        bail!("pwrap target does not match the launcher configuration");
    }
    let root = absolute(&config.root, "container root")?;
    let base = container_base()?;
    let root_canonical = fs::canonicalize(&root)
        .with_context(|| format!("resolving container root {}", root.display()))?;
    let base_canonical = fs::canonicalize(&base)
        .with_context(|| format!("resolving container base {}", base.display()))?;
    let archive_base = archive_container_base();
    if fs::canonicalize(&archive_base)
        .ok()
        .is_some_and(|base| root_canonical.starts_with(base))
    {
        bail!(
            "container root {} is archived; switch to it before running",
            root_canonical.display()
        );
    }
    if !root_canonical.starts_with(&base_canonical) {
        bail!(
            "container root {} is outside {}",
            root_canonical.display(),
            base_canonical.display()
        );
    }
    absolute(target, "target")?;
    for mount in &config.mounts {
        validate_mount(mount, &root_canonical)?;
    }
    if let Some(chdir) = &config.process.chdir {
        let path = expand(chdir)?;
        absolute(&path, "chdir")?;
    }
    for (name, value) in &config.env {
        if name.is_empty()
            || name.contains('=')
            || name.contains('\0')
            || name.contains('\n')
            || name.contains('\r')
        {
            bail!("invalid pwrap environment name");
        }
        if value.contains('\0') || value.contains('\n') || value.contains('\r') {
            bail!("invalid pwrap environment value for {name}");
        }
    }
    Ok(())
}

fn archive_container_base() -> PathBuf {
    match std::env::var_os("PORTALIS_ROOT") {
        Some(root) if !root.is_empty() => PathBuf::from(root).join("portalis/archive/containers"),
        _ => PathBuf::from("/portalis/archive/containers"),
    }
}

fn container_base() -> Result<PathBuf> {
    let base = match std::env::var_os("PORTALIS_ROOT") {
        Some(root) if !root.is_empty() => PathBuf::from(root).join("portalis/containers"),
        _ => PathBuf::from("/portalis/containers"),
    };
    Ok(base)
}

fn validate_mount(mount: &Mount, root: &Path) -> Result<()> {
    match mount {
        Mount::ReadOnlyBind { source, target } => {
            let source = expand(source)?;
            let source = absolute(&source, "bind source")?;
            let target = expand(target)?;
            let target = absolute(&target, "bind target")?;
            validate_mount_target(&target)?;
            validate_bind_source(&source, root, false)?;
        }
        Mount::ReadWriteBind { source, target } => {
            let source = expand(source)?;
            let source = absolute(&source, "bind source")?;
            let target = expand(target)?;
            let target = absolute(&target, "bind target")?;
            validate_mount_target(&target)?;
            validate_bind_source(&source, root, true)?;
        }
        Mount::DevBind { source, target } => {
            let source = absolute(&expand(source)?, "device source")?;
            let target = absolute(&expand(target)?, "device target")?;
            validate_mount_target(&target)?;
            if !safe_device(&source) {
                bail!("pwrap device binds may only use safe /dev devices");
            }
            if target == Path::new("/dev") || !target.starts_with("/dev/") {
                bail!("refusing to bind a device outside /dev");
            }
        }
        Mount::Tmpfs { target, .. } => {
            let target = expand_path(target)?;
            validate_mount_target(&target)?;
            if target == Path::new("/") {
                bail!("the root tmpfs is configured separately");
            }
        }
        Mount::Dev { target } => {
            let target = expand_path(target)?;
            validate_mount_target(&target)?;
            if target != Path::new("/dev") {
                bail!("pwrap may only mount its managed device tree at /dev");
            }
        }
        Mount::Proc { target } => {
            let target = expand_path(target)?;
            validate_mount_target(&target)?;
            if target != Path::new("/proc") {
                bail!("pwrap may only mount procfs at /proc");
            }
        }
        Mount::Symlink { target, link } => {
            if target.is_empty()
                || target.contains('\0')
                || target.contains('\n')
                || target.contains('\r')
            {
                bail!("invalid pwrap symlink target");
            }
            let link = expand_path(link)?;
            validate_mount_target(&link)?;
        }
    }
    Ok(())
}

fn validate_bind_source(source: &Path, root: &Path, writable: bool) -> Result<()> {
    if source == Path::new("/") {
        bail!("refusing to bind the host root");
    }
    let resolved = fs::canonicalize(source).unwrap_or_else(|_| source.to_path_buf());
    if resolved == Path::new("/") {
        bail!("refusing to bind the host root");
    }
    if resolved.starts_with("/proc") || resolved.starts_with("/sys") {
        bail!("refusing to bind kernel pseudo-filesystems");
    }
    if resolved.starts_with("/boot") || resolved.starts_with("/portalis/runtime") {
        bail!(
            "refusing to bind a host boot or runtime path: {}",
            resolved.display()
        );
    }
    if resolved.starts_with("/etc/portalis") {
        bail!(
            "refusing to bind Portalis configuration: {}",
            resolved.display()
        );
    }
    if writable && !resolved.starts_with(root) {
        for protected in [
            "/boot",
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/etc",
            "/var",
            "/run",
            "/dev",
            "/proc",
            "/sys",
            "/root",
            "/portalis",
        ] {
            if resolved.starts_with(protected) {
                bail!(
                    "refusing to bind host path writable into the container: {}",
                    resolved.display()
                );
            }
        }
    }
    Ok(())
}

fn safe_device(path: &Path) -> bool {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    resolved.starts_with("/dev/") && resolved != Path::new("/dev")
}

fn validate_mount_target(target: &Path) -> Result<()> {
    if !target.is_absolute() {
        bail!("pwrap mount targets must be absolute");
    }
    for component in target.components() {
        if !matches!(component, Component::RootDir | Component::Normal(_)) {
            bail!("pwrap mount target contains a non-normal component");
        }
    }
    Ok(())
}

fn expand(value: &str) -> Result<String> {
    if value == "$HOME" {
        return std::env::var("HOME").context("HOME is not set for a pwrap mount");
    }
    if let Some(rest) = value.strip_prefix("$HOME/") {
        let home = std::env::var("HOME").context("HOME is not set for a pwrap mount")?;
        return Ok(format!("{home}/{rest}"));
    }
    if value == "$PWD" {
        return std::env::var("PWD").context("PWD is not set for a pwrap mount");
    }
    if let Some(rest) = value.strip_prefix("$PWD/") {
        let pwd = std::env::var("PWD").context("PWD is not set for a pwrap mount")?;
        return Ok(format!("{pwd}/{rest}"));
    }
    Ok(value.to_string())
}

fn expand_path(value: &str) -> Result<PathBuf> {
    absolute(&expand(value)?, "mount target")
}

fn absolute(value: &str, what: &str) -> Result<PathBuf> {
    if value.is_empty() || value.contains('\0') {
        bail!("{what} is empty or contains a NUL byte");
    }
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        bail!("{what} must be absolute: {value}");
    }
    for component in path.components() {
        if !matches!(component, Component::RootDir | Component::Normal(_)) {
            bail!("{what} contains a non-normal path component: {value}");
        }
    }
    Ok(path)
}

fn child_main(config: &PwrapConfig, target: &str, target_args: &[String]) -> Result<()> {
    if config.process.die_with_parent {
        set_pdeathsig();
    }
    if config.process.new_session {
        // Safety: setsid only affects the calling process after the fork.
        if unsafe { libc::setsid() } < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EPERM) {
                return Err(error).context("creating a new session");
            }
        }
        if unsafe { libc::isatty(libc::STDIN_FILENO) } == 1 {
            // Best effort: a terminal that is still owned by the caller's
            // session cannot be acquired, but an idle one can.
            unsafe {
                libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY, 0);
            }
        }
    }
    let root = absolute(&config.root, "container root")?;
    let root_canonical = fs::canonicalize(&root)
        .with_context(|| format!("resolving container root {}", root.display()))?;
    setup_rootfs(config, &root_canonical)?;

    let environment = environment(config)?;
    drop_capabilities()?;
    set_dumpable(false)?;

    let cwd = match &config.process.chdir {
        Some(value) => Some(absolute(&expand(value)?, "chdir")?),
        None => None,
    };
    run_target(target, target_args, &environment, cwd.as_deref())
}

fn setup_rootfs(config: &PwrapConfig, root: &Path) -> Result<()> {
    let base = tempfile::Builder::new()
        .prefix("pwrap-root-")
        .tempdir()
        .context("creating the pwrap root staging directory")?;
    let newroot = base.path().to_path_buf();
    // Safety: mount only operates on paths created by pwrap in this process.
    let flags = libc::MS_NOSUID | libc::MS_NODEV;
    let data = if config.root_tmpfs_mb > 0 {
        format!("size={}m", config.root_tmpfs_mb)
    } else {
        String::new()
    };
    mount_tmpfs(&newroot, flags, &data)?;
    make_dirs(&newroot, Path::new("/"))?;

    for mount in &config.mounts {
        apply_mount(&newroot, root, mount)?;
    }
    make_dirs(&newroot, Path::new(&format!("/{OLDROOT}")))?;
    pivot_root(&newroot, &newroot.join(OLDROOT))?;
    // The old root is detached; TempDir's path is no longer visible.
    std::mem::forget(base);
    Ok(())
}

fn apply_mount(newroot: &Path, root: &Path, mount: &Mount) -> Result<()> {
    match mount {
        Mount::ReadOnlyBind { source, target } => {
            let source = absolute(&expand(source)?, "bind source")?;
            let target = absolute(&expand(target)?, "bind target")?;
            let target = newroot.join(target.strip_prefix("/")?);
            ensure_target(newroot, &target, target_kind(&source))?;
            bind_mount(&source, &target, true)?;
        }
        Mount::ReadWriteBind { source, target } => {
            let source = absolute(&expand(source)?, "bind source")?;
            let target = absolute(&expand(target)?, "bind target")?;
            validate_bind_source(&source, root, true)?;
            let target = newroot.join(target.strip_prefix("/")?);
            ensure_target(newroot, &target, target_kind(&source))?;
            bind_mount(&source, &target, false)?;
        }
        Mount::DevBind { source, target } => {
            let source = absolute(&expand(source)?, "device source")?;
            let target = absolute(&expand(target)?, "device target")?;
            let target = newroot.join(target.strip_prefix("/")?);
            ensure_target(newroot, &target, target_kind(&source))?;
            bind_mount(&source, &target, false)?;
        }
        Mount::Tmpfs { target, size_mb } => {
            let target = expand_path(target)?;
            let target = newroot.join(target.strip_prefix("/")?);
            ensure_target(newroot, &target, TargetKind::Directory)?;
            let data = if *size_mb > 0 {
                format!("size={size_mb}m")
            } else {
                String::new()
            };
            mount_tmpfs(&target, libc::MS_NOSUID | libc::MS_NODEV, &data)?;
        }
        Mount::Symlink { target, link } => {
            let link = expand_path(link)?;
            let link = newroot.join(link.strip_prefix("/")?);
            if let Some(parent) = link.parent() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("creating symlink parent {}", parent.display()))?;
            }
            std::os::unix::fs::symlink(target, &link)
                .with_context(|| format!("creating symlink {}", link.display()))?;
        }
        Mount::Dev { target } => {
            let target = expand_path(target)?;
            if target != Path::new("/dev") {
                bail!("pwrap may only mount its managed device tree at /dev");
            }
            let target = newroot.join(target.strip_prefix("/")?);
            ensure_target(newroot, &target, TargetKind::Directory)?;
            setup_dev(&target)?;
        }
        Mount::Proc { target } => {
            let target = expand_path(target)?;
            let target = newroot.join(target.strip_prefix("/")?);
            ensure_target(newroot, &target, TargetKind::Directory)?;
            let source = cstring("proc")?;
            let fstype = cstring("proc")?;
            let target_c = cstring_path(&target)?;
            let rc = unsafe {
                libc::mount(
                    source.as_ptr(),
                    target_c.as_ptr(),
                    fstype.as_ptr(),
                    libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
                    std::ptr::null(),
                )
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("mounting proc at {}", target.display()));
            }
        }
    }
    Ok(())
}

fn setup_dev(dev: &Path) -> Result<()> {
    mount_tmpfs(dev, libc::MS_NOSUID, "mode=0755")?;
    make_dirs(dev, Path::new("/"))?;
    for name in ["null", "zero", "full", "random", "urandom", "tty"] {
        let source = Path::new("/dev").join(name);
        if source.exists() {
            let target = dev.join(name);
            if !target.exists() {
                fs::File::create(&target)
                    .with_context(|| format!("creating {}", target.display()))?;
            }
            bind_mount(&source, &target, false)?;
        }
    }
    let pts = dev.join("pts");
    fs::create_dir_all(&pts).with_context(|| format!("creating {}", pts.display()))?;
    let source = cstring("devpts")?;
    let fstype = cstring("devpts")?;
    let target = cstring_path(&pts)?;
    let data = cstring("newinstance,ptmxmode=0666,mode=0620")?;
    let rc = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            fstype.as_ptr(),
            libc::MS_NOSUID | libc::MS_NOEXEC,
            data.as_ptr() as *const libc::c_void,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("mounting devpts at {}", pts.display()));
    }
    let ptmx = dev.join("ptmx");
    if !ptmx.exists() {
        std::os::unix::fs::symlink("pts/ptmx", &ptmx)
            .with_context(|| format!("creating {}", ptmx.display()))?;
    }
    let fd = dev.join("fd");
    if !fd.exists() {
        std::os::unix::fs::symlink("/proc/self/fd", &fd)
            .with_context(|| format!("creating {}", fd.display()))?;
    }
    for (name, target) in [
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        let link = dev.join(name);
        if !link.exists() {
            std::os::unix::fs::symlink(target, &link)
                .with_context(|| format!("creating {}", link.display()))?;
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TargetKind {
    Directory,
    File,
}

fn target_kind(source: &Path) -> TargetKind {
    if fs::metadata(source)
        .map(|metadata| metadata.is_dir())
        .unwrap_or(false)
    {
        TargetKind::Directory
    } else {
        TargetKind::File
    }
}

fn ensure_target(root: &Path, target: &Path, kind: TargetKind) -> Result<()> {
    let relative = target
        .strip_prefix(root)
        .with_context(|| format!("{} is outside the pwrap root", target.display()))?;
    let components: Vec<_> = relative.components().collect();
    let mut current = root.to_path_buf();
    for (index, component) in components.iter().enumerate() {
        let Component::Normal(name) = component else {
            bail!("refusing a non-normal pwrap path");
        };
        current.push(name);
        let last = index + 1 == components.len();
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                current = resolve_link(root, &current)?;
            }
            Ok(meta) if meta.is_dir() => {}
            Ok(_) if last && kind == TargetKind::File => {}
            Ok(_) => bail!("{} is not a directory", current.display()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if last && kind == TargetKind::File {
                    fs::File::create(&current)
                        .with_context(|| format!("creating {}", current.display()))?;
                } else {
                    fs::create_dir(&current)
                        .with_context(|| format!("creating {}", current.display()))?;
                }
            }
            Err(error) => return Err(error).with_context(|| format!("reading {}", current.display())),
        }
    }
    Ok(())
}

fn resolve_link(root: &Path, path: &Path) -> Result<PathBuf> {
    let mut current = path.to_path_buf();
    for _ in 0..40 {
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let link = fs::read_link(&current)
                    .with_context(|| format!("reading symlink {}", current.display()))?;
                let mut resolved = if link.is_absolute() {
                    root.to_path_buf()
                } else {
                    current
                        .parent()
                        .unwrap_or(root)
                        .to_path_buf()
                };
                let relative = link.strip_prefix("/").unwrap_or(&link);
                for component in relative.components() {
                    match component {
                        Component::Normal(name) => resolved.push(name),
                        Component::CurDir => {}
                        Component::ParentDir => {
                            resolved.pop();
                        }
                        Component::RootDir => {}
                        _ => bail!("invalid symlink component in {}", current.display()),
                    }
                }
                if !resolved.starts_with(root) {
                    bail!(
                        "refusing a pwrap path that escapes through a symlink: {}",
                        current.display()
                    );
                }
                current = resolved;
            }
            Ok(_) => return Ok(current),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("reading pwrap path {}", current.display()))
            }
        }
    }
    bail!("too many symbolic links while resolving {}", path.display())
}

fn make_dirs(root: &Path, target: &Path) -> Result<()> {
    let path = root.join(target.strip_prefix("/").unwrap_or(target));
    fs::create_dir_all(&path).with_context(|| format!("creating {}", path.display()))?;
    Ok(())
}

fn bind_mount(source: &Path, target: &Path, read_only: bool) -> Result<()> {
    let is_dir = fs::metadata(source)
        .map(|meta| meta.is_dir())
        .unwrap_or(false);
    let source_c = cstring_path(source)?;
    let target_c = cstring_path(target)?;
    let mut flags = libc::MS_BIND;
    if is_dir {
        flags |= libc::MS_REC;
    }
    let rc = unsafe {
        libc::mount(
            source_c.as_ptr(),
            target_c.as_ptr(),
            std::ptr::null(),
            flags,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("bind mounting {}", source.display()));
    }
    if read_only {
        remount_read_only(target, &target_c)?;
    }
    Ok(())
}

/// Applies the read-only mount attribute with `mount_setattr` first. On newer
/// kernels a legacy `MS_REMOUNT|MS_BIND` is denied inside a user namespace,
/// even when the bind mount itself succeeded. Kernels without
/// `mount_setattr` fall back to the legacy call.
fn remount_read_only(target: &Path, target_c: &std::ffi::CString) -> Result<()> {
    #[repr(C)]
    struct MountAttr {
        attr_set: u64,
        attr_clr: u64,
        propagation: u64,
        userns_fd: u64,
    }
    const MOUNT_ATTR_RDONLY: u64 = 0x1;
    let attr = MountAttr {
        attr_set: MOUNT_ATTR_RDONLY,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    // Safety: the path pointer is NUL-terminated and the attribute struct is
    // valid for the duration of the syscall.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            libc::AT_FDCWD,
            target_c.as_ptr(),
            0u32,
            &attr as *const MountAttr,
            std::mem::size_of::<MountAttr>(),
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() != Some(libc::ENOSYS) {
        return Err(error).with_context(|| format!("setting {} read-only", target.display()));
    }
    // Safety: fallback for kernels before mount_setattr.
    let rc = unsafe {
        libc::mount(
            std::ptr::null(),
            target_c.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("remounting {} read-only", target.display()));
    }
    Ok(())
}

fn mount_tmpfs(target: &Path, flags: libc::c_ulong, data: &str) -> Result<()> {
    let source = cstring("tmpfs")?;
    let fstype = cstring("tmpfs")?;
    let target_c = cstring_path(target)?;
    let data_c = if data.is_empty() {
        None
    } else {
        Some(cstring(data)?)
    };
    let rc = unsafe {
        libc::mount(
            source.as_ptr(),
            target_c.as_ptr(),
            fstype.as_ptr(),
            flags,
            data_c
                .as_ref()
                .map(|value| value.as_ptr() as *const libc::c_void)
                .unwrap_or(std::ptr::null()),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("mounting tmpfs at {}", target.display()));
    }
    Ok(())
}

fn pivot_root(newroot: &Path, oldroot: &Path) -> Result<()> {
    let newroot_c = cstring_path(newroot)?;
    let oldroot_c = cstring_path(oldroot)?;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pivot_root,
            newroot_c.as_ptr(),
            oldroot_c.as_ptr(),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("pivot_root failed");
    }
    let slash = cstring("/")?;
    let rc = unsafe { libc::chdir(slash.as_ptr()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("entering the new root");
    }
    let oldroot = cstring(&format!("/{OLDROOT}"))?;
    let rc = unsafe { libc::umount2(oldroot.as_ptr(), libc::MNT_DETACH) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("detaching the old root");
    }
    let rc = unsafe { libc::rmdir(oldroot.as_ptr()) };
    if rc != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EBUSY) {
        return Err(std::io::Error::last_os_error()).context("removing the old root mountpoint");
    }
    Ok(())
}

fn setup_user_namespace() -> Result<()> {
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

fn setup_namespaces(namespace: &protocol::Namespace) -> Result<()> {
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

fn set_pdeathsig() {
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
    }
}

fn set_dumpable(enabled: bool) -> Result<()> {
    let value = if enabled { 1 } else { 0 };
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, value, 0, 0, 0) } != 0 {
        bail!("cannot set pwrap dumpability");
    }
    Ok(())
}

fn drop_capabilities() -> Result<()> {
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

fn environment(config: &PwrapConfig) -> Result<BTreeMap<String, String>> {
    let mut environment = BTreeMap::new();
    for (name, value) in &config.env {
        environment.insert(name.clone(), expand(value)?);
    }
    Ok(environment)
}

fn run_target(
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

fn forward_and_wait(child: libc::pid_t) -> Result<i32> {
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

fn cstring(value: &str) -> Result<CString> {
    CString::new(value).context("value contains a NUL byte")
}

fn cstring_path(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes()).context("path contains a NUL byte")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_paths_reject_parent_components() {
        assert!(absolute("/portalis/containers/x", "root").is_ok());
        assert!(absolute("/portalis/../etc", "root").is_err());
        assert!(absolute("relative", "root").is_err());
    }

    #[test]
    fn expansion_only_uses_known_prefixes() {
        assert_eq!(expand("$HOME/Downloads").expect("home"), {
            format!("{}/Downloads", std::env::var("HOME").expect("HOME"))
        });
        assert_eq!(expand("/literal/$HOME").expect("literal"), "/literal/$HOME");
    }

    #[test]
    fn mount_targets_use_the_right_placeholder_type() {
        let work = tempfile::tempdir().expect("tempdir");
        let root = work.path();
        let file = root.join("dev/null");
        ensure_target(root, &file, TargetKind::File).expect("file target");
        assert!(file.is_file());
        let directory = root.join("var/lib/app");
        ensure_target(root, &directory, TargetKind::Directory).expect("directory target");
        assert!(directory.is_dir());
    }

    #[test]
    fn config_protocol_is_versioned() {
        let config = PwrapConfig {
            protocol: PROTOCOL,
            root: "/portalis/containers/x".into(),
            target: "/usr/bin/x".into(),
            env: Default::default(),
            mounts: Vec::new(),
            namespace: protocol::Namespace::default(),
            process: protocol::Process::default(),
            root_tmpfs_mb: 0,
        };
        let text = serde_json::to_string(&config).expect("serialize");
        let decoded: PwrapConfig = serde_json::from_str(&text).expect("deserialize");
        assert_eq!(decoded.protocol, PROTOCOL);
    }
}
