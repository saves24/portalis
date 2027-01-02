use anyhow::{bail, Context, Result};
use std::ffi::{CString, OsString};
use std::io;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

pub(super) fn open_directory(path: &Path) -> Result<OwnedFd> {
    let name = CString::new(path.as_os_str().as_bytes())?;
    // Safety: open only reads the NUL-terminated path.
    let fd = unsafe {
        libc::open(
            name.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("opening {}", path.display()));
    }
    // Safety: fd was just returned and is owned by this value.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub(super) fn open_directory_at(dir: RawFd, name: &CString) -> Result<OwnedFd> {
    // Safety: openat only reads the descriptor and the name.
    let fd = unsafe {
        libc::openat(
            dir,
            name.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| "opening a link component");
    }
    // Safety: fd was just returned and is owned by this value.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub(super) fn stat_fd(fd: RawFd) -> io::Result<libc::stat> {
    // Safety: fstat writes only into this initialized structure.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(stat)
}

pub(super) fn stat_at(dir: RawFd, name: &CString) -> io::Result<libc::stat> {
    // Safety: fstatat writes only into this initialized structure.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(dir, name.as_ptr(), &mut stat, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(stat)
}

pub(super) fn read_link_at(dir: RawFd, name: &CString) -> Result<PathBuf> {
    let mut buffer = vec![0u8; 4096];
    // Safety: readlinkat writes at most buffer.len() bytes into the buffer.
    let length = unsafe {
        libc::readlinkat(
            dir,
            name.as_ptr(),
            buffer.as_mut_ptr() as *mut libc::c_char,
            buffer.len(),
        )
    };
    if length < 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| "reading a link component");
    }
    let length = length as usize;
    if length == buffer.len() {
        bail!("link target is too long to inspect");
    }
    Ok(PathBuf::from(OsString::from_vec(buffer[..length].to_vec())))
}

pub(super) fn is_symlink(stat: &libc::stat) -> bool {
    stat.st_mode & libc::S_IFMT == libc::S_IFLNK
}

pub(super) fn is_directory(stat: &libc::stat) -> bool {
    stat.st_mode & libc::S_IFMT == libc::S_IFDIR
}
