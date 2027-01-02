//! Shared fd-anchored helpers for archive extraction.

use anyhow::{bail, Context, Result};
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub(crate) fn open_root(root: &Path) -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root)
        .with_context(|| format!("opening {}", root.display()))
}

/// Opens, creating as needed, every directory in `dirs` without following links.
pub(crate) fn ensure_dirs(root_fd: RawFd, dirs: &[String]) -> Result<OwnedFd> {
    // Safety: dup gives an independent descriptor for the same directory.
    let dup = unsafe { libc::dup(root_fd) };
    if dup < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // Safety: dup returned a fresh descriptor that is owned from here on.
    let mut current = unsafe { OwnedFd::from_raw_fd(dup) };
    for name in dirs {
        let name_c = CString::new(name.as_str())?;
        // Safety: mkdirat only reads its arguments.
        let rc = unsafe { libc::mkdirat(current.as_raw_fd(), name_c.as_ptr(), 0o755) };
        if rc != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(error.into());
            }
        }
        // Safety: openat only reads its arguments; O_NOFOLLOW refuses a symlink standing in for the directory.
        let fd = unsafe {
            libc::openat(
                current.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // Safety: fd came from openat just above and is owned from here on.
        current = unsafe { OwnedFd::from_raw_fd(fd) };
    }
    Ok(current)
}

/// Creates a member file under `dir_fd`, replacing an entry of the same name.
pub(crate) fn open_member_at(dir_fd: RawFd, name: &CString) -> Result<RawFd> {
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
    // Safety: openat only reads its arguments; O_NOFOLLOW stops a planted
    // symlink from redirecting the write.
    let fd = unsafe { libc::openat(dir_fd, name.as_ptr(), flags, 0o600) };
    if fd >= 0 {
        return Ok(fd);
    }
    let error = std::io::Error::last_os_error();
    if error.kind() != std::io::ErrorKind::AlreadyExists {
        return Err(error.into());
    }
    // Safety: unlinkat removes the named entry below the directory handle and
    // never follows it.
    if unsafe { libc::unlinkat(dir_fd, name.as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // Safety: the same openat call, now that nothing holds the name.
    let retry = unsafe { libc::openat(dir_fd, name.as_ptr(), flags, 0o600) };
    if retry < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(retry)
}

pub(crate) fn apply_metadata_fd(
    fd: RawFd,
    mode: u32,
    uid: Option<u32>,
    gid: Option<u32>,
    mtime: Option<u32>,
) -> Result<()> {
    // Set the owner first so changing it cannot clear the mode set below.
    // Safety: geteuid only reads the process credentials.
    if unsafe { libc::geteuid() } == 0 {
        if let (Some(uid), Some(gid)) = (uid, gid) {
            // Safety: fchown only reads the descriptor and the ids.
            if unsafe { libc::fchown(fd, uid, gid) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
    }
    // Safety: fd is an open descriptor owned by the caller.
    if unsafe { libc::fchmod(fd, mode & 0o1777) } != 0 {
        return Err(std::io::Error::last_os_error().into());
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
    super::paths::ensure_link_stays_inside(path, target)?;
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

/// Creates a hard link to `target` (relative parts) inside `dir_fd` under
/// `name`, replacing an entry that already holds the name.
pub(crate) fn link_at_anchored(
    root_fd: RawFd,
    target: &[String],
    dir_fd: RawFd,
    name: &CString,
    context: &str,
) -> Result<()> {
    let (target_name, target_dirs) = target
        .split_last()
        .ok_or_else(|| anyhow::anyhow!("hard link {context} has no target"))?;
    let target_dir_fd = ensure_dirs(root_fd, target_dirs)?;
    let target_c = CString::new(target_name.as_str())?;
    // Only regular files may be hard-linked.
    // Safety: a zeroed stat is a valid buffer for fstatat to fill in.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // Safety: fstatat only writes into the provided buffer.
    let rc = unsafe {
        libc::fstatat(
            target_dir_fd.as_raw_fd(),
            target_c.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        bail!("hard link {context} points at something that is not a regular file");
    }
    // Safety: linkat only reads its arguments; without AT_SYMLINK_FOLLOW the
    // final name is not dereferenced either.
    let rc = unsafe {
        libc::linkat(
            target_dir_fd.as_raw_fd(),
            target_c.as_ptr(),
            dir_fd,
            name.as_ptr(),
            0,
        )
    };
    if rc != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(error.into());
        }
        // Safety: name and dir_fd are valid for the entry just created.
        if unsafe { libc::unlinkat(dir_fd, name.as_ptr(), 0) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // Safety: the same descriptors and strings as the first call.
        let retry = unsafe {
            libc::linkat(
                target_dir_fd.as_raw_fd(),
                target_c.as_ptr(),
                dir_fd,
                name.as_ptr(),
                0,
            )
        };
        if retry != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    Ok(())
}
