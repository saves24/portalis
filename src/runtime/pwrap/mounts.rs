use anyhow::{bail, Context, Result};
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use super::config::{absolute, expand, expand_path, validate_bind_source};
use super::protocol::{Mount, PwrapConfig};
use super::OLDROOT;

pub(super) fn setup_rootfs(config: &PwrapConfig, root: &Path) -> Result<()> {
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
pub(super) enum TargetKind {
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

pub(super) fn ensure_target(root: &Path, target: &Path, kind: TargetKind) -> Result<()> {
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

pub(super) fn cstring(value: &str) -> Result<CString> {
    CString::new(value).context("value contains a NUL byte")
}

pub(super) fn cstring_path(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes()).context("path contains a NUL byte")
}
