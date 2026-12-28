use anyhow::{Context, Result};
use std::path::Path;

pub(super) fn hex(field: &[u8]) -> Result<u32> {
    let text = std::str::from_utf8(field)
        .map_err(|_| anyhow::anyhow!("cpio numeric field is not UTF-8"))?;
    u32::from_str_radix(text, 16).map_err(|_| anyhow::anyhow!("invalid cpio numeric field"))
}

fn lookup_uid(name: &str) -> Option<u32> {
    if name.is_empty() || name == "root" {
        return Some(0);
    }
    let Ok(value) = std::ffi::CString::new(name) else {
        return None;
    };
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buffer = [0 as libc::c_char; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // Safety: all buffers live for the duration of the call.
    let code = unsafe {
        libc::getpwnam_r(
            value.as_ptr(),
            &mut entry,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut result,
        )
    };
    if code == 0 && !result.is_null() {
        Some(entry.pw_uid)
    } else {
        None
    }
}

fn lookup_gid(name: &str) -> Option<u32> {
    if name.is_empty() || name == "root" {
        return Some(0);
    }
    let Ok(value) = std::ffi::CString::new(name) else {
        return None;
    };
    let mut entry: libc::group = unsafe { std::mem::zeroed() };
    let mut buffer = [0 as libc::c_char; 4096];
    let mut result: *mut libc::group = std::ptr::null_mut();
    // Safety: all buffers live for the duration of the call.
    let code = unsafe {
        libc::getgrnam_r(
            value.as_ptr(),
            &mut entry,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut result,
        )
    };
    if code == 0 && !result.is_null() {
        Some(entry.gr_gid)
    } else {
        None
    }
}

pub(crate) fn host_user_exists(name: &str) -> bool {
    !name.is_empty() && lookup_uid(name).is_some()
}

pub(crate) fn host_group_exists(name: &str) -> bool {
    !name.is_empty() && lookup_gid(name).is_some()
}

pub(crate) fn resolve_owner(user: &str, group: &str) -> (u32, u32) {
    let uid = lookup_uid(user).unwrap_or_else(|| {
        crate::util::warn(format_args!(
            "RPM owner user {user:?} does not exist; using root"
        ));
        0
    });
    let gid = lookup_gid(group).unwrap_or_else(|| {
        crate::util::warn(format_args!(
            "RPM owner group {group:?} does not exist; using root"
        ));
        0
    });
    (uid, gid)
}

pub(crate) fn apply_metadata(
    path: &Path,
    uid: u32,
    gid: u32,
    mtime: u32,
    symlink: bool,
) -> Result<()> {
    if unsafe { libc::geteuid() } == 0
        || (uid == unsafe { libc::geteuid() } && gid == unsafe { libc::getegid() })
    {
        if symlink {
            std::os::unix::fs::lchown(path, Some(uid), Some(gid))
                .with_context(|| format!("setting ownership on {}", path.display()))?;
        } else {
            std::os::unix::fs::chown(path, Some(uid), Some(gid))
                .with_context(|| format!("setting ownership on {}", path.display()))?;
        }
    }
    apply_mtime(path, mtime)
}

fn apply_mtime(path: &Path, mtime: u32) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let path_value = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| anyhow::anyhow!("RPM payload path contains NUL"))?;
    let times = [
        libc::timespec {
            tv_sec: mtime as libc::c_long,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: mtime as libc::c_long,
            tv_nsec: 0,
        },
    ];
    // Safety: path_value and times are valid for the duration of the call.
    let result = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            path_value.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("setting mtime on {}", path.display()));
    }
    Ok(())
}
