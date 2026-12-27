//! Generic host-filesystem primitives: atomic file and symlink placement
//! under `renameat2`, with temporary-file cleanup guards.

use std::ffi::CString;
use std::fs::{self, Metadata, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::Result;

/// Desired content of a host config path.
#[derive(Clone, PartialEq, Eq)]
pub enum HostConfigValue {
    File(Vec<u8>),
    Symlink(String),
}

/// Mode and ownership applied to a host config file or symlink.
#[derive(Clone, Copy)]
pub struct HostFileSpec {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

/// Temporary path guard; removes the file when dropped while armed.
struct HostTemp {
    path: PathBuf,
    armed: bool,
}

impl HostTemp {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for HostTemp {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn host_temp_path(parent: &Path, tag: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let count = COUNTER.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(
        ".portalis-host-{tag}-{}-{count}",
        std::process::id()
    ))
}

fn renameat2_flags(from: &Path, to: &Path, flags: u32) -> Result<()> {
    let from_c = CString::new(from.as_os_str().as_bytes())?;
    let to_c = CString::new(to.as_os_str().as_bytes())?;
    // Safety: both C strings remain valid for the duration of the syscall.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from_c.as_ptr(),
            libc::AT_FDCWD,
            to_c.as_ptr(),
            flags,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().into())
    }
}

fn write_temp_file(
    parent: &Path,
    bytes: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
) -> Result<(PathBuf, HostTemp)> {
    let path = host_temp_path(parent, "tmp");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(&path)?;
    let mut guard = HostTemp::new(path.clone());
    file.write_all(bytes)?;
    file.sync_all()?;
    let fd = file.as_raw_fd();
    // Safety: fd is an open descriptor owned by this function.
    if unsafe { libc::geteuid() } == 0 {
        // Safety: fd is valid and uid/gid are plain values.
        if unsafe { libc::fchown(fd, uid, gid) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    // Safety: fd is valid and mode is masked by the caller.
    if unsafe { libc::fchmod(fd, (mode as libc::mode_t) & 0o7777) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    file.sync_all()?;
    guard.armed = true;
    Ok((path, guard))
}

fn set_host_owner(path: &Path, uid: u32, gid: u32) -> Result<()> {
    // Safety: path is a valid C string; ownership change is best-effort at euid 0.
    if unsafe { libc::geteuid() } == 0 {
        let c_path = CString::new(path.as_os_str().as_bytes())?;
        // Safety: c_path is a valid NUL-terminated path.
        if unsafe { libc::lchown(c_path.as_ptr(), uid, gid) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    Ok(())
}

/// Creates `host` as a new file holding `bytes`, failing softly when the
/// target appeared concurrently.
pub fn create_file(spec: &HostFileSpec, host: &Path, bytes: &[u8]) -> Result<()> {
    let parent = host
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing parent"))?;
    let (temp, mut guard) = write_temp_file(parent, bytes, spec.mode, spec.uid, spec.gid)?;
    match renameat2_flags(&temp, host, 1) {
        Ok(()) => {
            guard.disarm();
            crate::util::sync_dir(parent)?;
            Ok(())
        }
        Err(error) => {
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists)
            {
                crate::util::warn(format_args!(
                    "{}: target appeared concurrently; keeping host file",
                    host.display()
                ));
                Ok(())
            } else {
                Err(error)
            }
        }
    }
}

/// Replaces `host` atomically when its metadata and contents still match
/// `expected_meta`/`expected_bytes`.
pub fn replace_file(
    spec: &HostFileSpec,
    host: &Path,
    expected_bytes: &[u8],
    expected_meta: &Metadata,
    new_bytes: &[u8],
) -> Result<()> {
    let parent = host
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing parent"))?;
    let (temp, mut guard) = write_temp_file(parent, new_bytes, spec.mode, spec.uid, spec.gid)?;
    renameat2_flags(&temp, host, 2)?;
    let old_meta = fs::symlink_metadata(&temp)?;
    let unchanged = old_meta.file_type().is_file()
        && old_meta.uid() == expected_meta.uid()
        && old_meta.gid() == expected_meta.gid()
        && old_meta.permissions().mode() & 0o7777 == expected_meta.permissions().mode() & 0o7777
        && fs::read(&temp).is_ok_and(|bytes| bytes == expected_bytes);
    if unchanged {
        fs::remove_file(&temp)?;
        guard.disarm();
        crate::util::sync_dir(parent)?;
        Ok(())
    } else {
        let _ = renameat2_flags(&temp, host, 2);
        Err(anyhow::anyhow!(
            "target changed concurrently; keeping host file"
        ))
    }
}

/// Creates `host` as a new symlink, failing softly when the target appeared
/// concurrently.
pub fn create_symlink(spec: &HostFileSpec, host: &Path, target: &str) -> Result<()> {
    let parent = host
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing parent"))?;
    let temp = host_temp_path(parent, "link");
    let mut guard = HostTemp::new(temp.clone());
    std::os::unix::fs::symlink(target, &temp)?;
    set_host_owner(&temp, spec.uid, spec.gid)?;
    match renameat2_flags(&temp, host, 1) {
        Ok(()) => {
            guard.disarm();
            crate::util::sync_dir(parent)?;
            Ok(())
        }
        Err(error) => {
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists)
            {
                crate::util::warn(format_args!(
                    "{}: target appeared concurrently; keeping host path",
                    host.display()
                ));
                Ok(())
            } else {
                Err(error)
            }
        }
    }
}

/// Replaces `host` atomically when it still points at `old_target`.
pub fn replace_symlink(
    spec: &HostFileSpec,
    host: &Path,
    old_target: &str,
    new_target: &str,
) -> Result<()> {
    let parent = host
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing parent"))?;
    let temp = host_temp_path(parent, "link");
    let mut guard = HostTemp::new(temp.clone());
    std::os::unix::fs::symlink(new_target, &temp)?;
    set_host_owner(&temp, spec.uid, spec.gid)?;
    renameat2_flags(&temp, host, 2)?;
    let unchanged = fs::read_link(&temp).is_ok_and(|link| link == Path::new(old_target));
    if unchanged {
        fs::remove_file(&temp)?;
        guard.disarm();
        crate::util::sync_dir(parent)?;
        Ok(())
    } else {
        let _ = renameat2_flags(&temp, host, 2);
        Err(anyhow::anyhow!(
            "target changed concurrently; keeping host link"
        ))
    }
}
