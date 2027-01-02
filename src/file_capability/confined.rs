
use super::{state_from_io_error, FileCapabilityState};
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_IN_ROOT: u64 = 0x10;

fn openat2_error_state(error: &io::Error) -> FileCapabilityState {
    let errno = error.raw_os_error().unwrap_or(0);
    if errno == libc::ENOSYS || errno == libc::EINVAL {
        FileCapabilityState::unreadable(
            "openat2 with RESOLVE_IN_ROOT is unavailable; refusing unconfined path inspection",
        )
    } else {
        state_from_io_error(error)
    }
}

/// Opens a regular file relative to the store root with `openat2` and
/// `RESOLVE_IN_ROOT`; symlinks resolve inside the root and paths cannot escape.
fn open_relative_in_root(
    root: &Path,
    relative: &Path,
    flags: i32,
) -> std::result::Result<File, FileCapabilityState> {
    use std::mem::size_of;

    if relative.is_absolute() {
        return Err(FileCapabilityState::unreadable(
            "path escapes the store root or violates confinement",
        ));
    }
    let mut normalized = PathBuf::new();
    for component in relative.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(name) => normalized.push(name),
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Err(FileCapabilityState::unreadable(
                    "path escapes the store root or violates confinement",
                ))
            }
        }
    }
    if normalized.as_os_str().is_empty() {
        return Err(FileCapabilityState::unreadable(
            "path is not a regular file",
        ));
    }
    let root_file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(root)
    {
        Ok(file) => file,
        Err(error) => return Err(state_from_io_error(&error)),
    };
    let Some(path_c) = std::ffi::CString::new(normalized.as_os_str().as_bytes()).ok() else {
        return Err(FileCapabilityState::unreadable(
            "path contains an embedded NUL byte",
        ));
    };
    let how = OpenHow {
        flags: flags as u64,
        mode: 0,
        resolve: RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS,
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root_file.as_raw_fd(),
            path_c.as_ptr(),
            &how as *const OpenHow,
            size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(openat2_error_state(&io::Error::last_os_error()));
    }
    Ok(unsafe { File::from_raw_fd(fd as RawFd) })
}

pub(crate) fn open_regular_in_root(
    root: &Path,
    relative: &Path,
) -> std::result::Result<File, FileCapabilityState> {
    let file = open_relative_in_root(
        root,
        relative,
        libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
    )?;
    match file.metadata() {
        Ok(metadata) if metadata.file_type().is_file() => Ok(file),
        Ok(_) => Err(FileCapabilityState::unreadable(
            "path is not a regular file",
        )),
        Err(error) => Err(state_from_io_error(&error)),
    }
}

pub(crate) fn open_any_in_root(
    root: &Path,
    relative: &Path,
) -> std::result::Result<File, FileCapabilityState> {
    open_relative_in_root(
        root,
        relative,
        libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW,
    )
}

pub(crate) fn readlink_fd(file: &File) -> std::result::Result<PathBuf, FileCapabilityState> {
    let mut buffer = vec![0u8; 4096];
    loop {
        let length = unsafe {
            libc::readlinkat(
                file.as_raw_fd(),
                c"".as_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            )
        };
        if length < 0 {
            let error = io::Error::last_os_error();
            return Err(if error.raw_os_error() == Some(libc::ENOENT) {
                FileCapabilityState::NotFound
            } else {
                state_from_io_error(&error)
            });
        }
        let length = length as usize;
        if length == buffer.len() {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        buffer.truncate(length);
        return Ok(PathBuf::from(std::ffi::OsString::from_vec(buffer)));
    }
}

