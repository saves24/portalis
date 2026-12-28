use super::{BindMount, RootfsSpec};
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

pub(super) struct MountData {
    pub(super) root: std::ffi::CString,
    pub(super) binds: Vec<(std::ffi::CString, std::ffi::CString, bool)>,
    pub(super) tmpfs: Vec<(std::ffi::CString, std::ffi::CString)>,
    pub(super) proc: Vec<std::ffi::CString>,
    pub(super) dev: bool,
    pub(super) dev_root: Option<std::ffi::CString>,
    pub(super) dev_nodes: Vec<(std::ffi::CString, libc::dev_t)>,
    pub(super) dev_symlinks: Vec<(std::ffi::CString, std::ffi::CString)>,
}

pub(super) fn cstring_path(path: &Path) -> Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("path contains NUL: {}", path.display()))
}

pub(super) type RootSpecData = (
    PathBuf,
    Vec<BindMount>,
    Vec<(String, String)>,
    Vec<String>,
    bool,
);

pub(super) fn prepare_mount_data(data: &RootSpecData) -> Result<MountData> {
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

#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

fn remount_readonly(target: &std::ffi::CString) -> std::io::Result<()> {
    if unsafe {
        libc::mount(
            std::ptr::null(),
            target.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
            std::ptr::null(),
        )
    } == 0
    {
        return Ok(());
    }
    let attr = MountAttr {
        attr_set: 0x1,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    let result = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            libc::AT_FDCWD,
            target.as_ptr(),
            0u32,
            &attr as *const MountAttr,
            std::mem::size_of::<MountAttr>(),
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

pub(super) fn apply_mount_rootfs(data: &MountData) -> std::io::Result<()> {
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
        if *readonly {
            remount_readonly(target)?;
        }
    }
    let _ = &data.root;
    Ok(())
}

pub(super) fn prepare_rootfs(spec: &RootfsSpec) -> Result<tempfile::TempDir> {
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
