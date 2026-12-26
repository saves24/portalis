//! Directory helpers shared by archive extractors.

use anyhow::Result;
use std::os::fd::RawFd;

/// Creates a directory inside `dir_fd` with mode 0700.
///
/// If the entry already exists, verifies it is a real directory (not a
/// symlink) via `openat` with `O_NOFOLLOW`, matching the zip extractor's
/// original behavior.
pub(crate) fn create_directory_at(dir_fd: RawFd, name: &std::ffi::CString) -> Result<()> {
    // Safety: mkdirat only reads the arguments it is given.
    let rc = unsafe { libc::mkdirat(dir_fd, name.as_ptr(), 0o700) };
    if rc != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(error.into());
        }
        // Safety: openat only reads its arguments; O_NOFOLLOW refuses a symlink.
        let fd = unsafe {
            libc::openat(
                dir_fd,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // Safety: fd came from openat above and is not used again.
        unsafe { libc::close(fd) };
    }
    Ok(())
}
