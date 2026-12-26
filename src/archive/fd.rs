//! Shared fd-anchored helpers for archive extraction.

use anyhow::{Context, Result};
use std::ffi::CString;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub(crate) fn open_root(root: &Path) -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root)
        .with_context(|| format!("opening {}", root.display()))
}

pub(crate) fn apply_metadata_fd(
    fd: RawFd,
    mode: u32,
    uid: Option<u32>,
    gid: Option<u32>,
    mtime: Option<u32>,
) -> Result<()> {
    // Safety: fd is an open descriptor owned by the caller.
    if unsafe { libc::fchmod(fd, mode & 0o1777) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // Safety: geteuid only reads the process credentials.
    if unsafe { libc::geteuid() } == 0 {
        if let (Some(uid), Some(gid)) = (uid, gid) {
            // Safety: fchown only reads the descriptor and the ids.
            if unsafe { libc::fchown(fd, uid, gid) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
    }
    if let Some(seconds) = mtime {
        let stamp = libc::timespec {
            tv_sec: seconds as _,
            tv_nsec: 0,
        };
        // Safety: futimens only reads the descriptor and the two timestamps.
        if unsafe { libc::futimens(fd, [stamp, stamp].as_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    Ok(())
}

pub(crate) fn create_symlink_at(
    dir_fd: RawFd,
    name: &CString,
    path: &str,
    target: &str,
    uid: Option<u32>,
    gid: Option<u32>,
    mtime: Option<u32>,
) -> Result<()> {
    crate::tar::extract::ensure_link_stays_inside(path, target)?;
    let target_c = CString::new(target)?;
    // Safety: symlinkat only reads both strings.
    let rc = unsafe { libc::symlinkat(target_c.as_ptr(), dir_fd, name.as_ptr()) };
    if rc != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(error.into());
        }
        // Safety: name and dir_fd are valid for the entry just created.
        if unsafe { libc::unlinkat(dir_fd, name.as_ptr(), 0) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // Safety: the same strings and directory descriptor as the first call.
        let retry = unsafe { libc::symlinkat(target_c.as_ptr(), dir_fd, name.as_ptr()) };
        if retry != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    if unsafe { libc::geteuid() } == 0 {
        if let (Some(uid), Some(gid)) = (uid, gid) {
            // Safety: symlinkat created this exact entry under dir_fd.
            if unsafe { libc::fchownat(dir_fd, name.as_ptr(), uid, gid, libc::AT_SYMLINK_NOFOLLOW) }
                != 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
        }
    }
    if let Some(seconds) = mtime {
        let stamp = libc::timespec {
            tv_sec: seconds as _,
            tv_nsec: 0,
        };
        // Safety: symlinkat created this entry and the nofollow flag keeps it a link.
        if unsafe {
            libc::utimensat(
                dir_fd,
                name.as_ptr(),
                [stamp, stamp].as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    Ok(())
}

pub(crate) fn set_directory_modes(
    root_fd: RawFd,
    directories: &[(Vec<String>, u32)],
) -> Result<()> {
    let mut ordered: Vec<&(Vec<String>, u32)> = directories.iter().collect();
    ordered.sort_by_key(|(parts, _)| std::cmp::Reverse(parts.len()));
    for (parts, mode) in ordered {
        let fd = crate::tar::extract::ensure_dirs(root_fd, parts)?;
        let mode = if mode & 0o777 == 0 { 0o755 } else { *mode };
        // Safety: the descriptor belongs to this directory; fchmod only reads it.
        if unsafe { libc::fchmod(fd.as_raw_fd(), mode) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    Ok(())
}
