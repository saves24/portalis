use anyhow::{bail, Result};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;

use super::HEADER;

/// Creates a hardlink to `target` (relative parts) inside `dir_fd` under
/// `name`, replacing an entry that already holds the name.
pub(super) fn link_at_anchored(
    root_fd: std::os::fd::RawFd,
    target: &[String],
    dir_fd: std::os::fd::RawFd,
    name: &std::ffi::CString,
) -> Result<()> {
    use crate::tar::extract::ensure_dirs;

    let (target_name, target_dirs) = target
        .split_last()
        .ok_or_else(|| anyhow::anyhow!("cpio hardlink has no target"))?;
    let target_dir_fd = ensure_dirs(root_fd, target_dirs)?;
    let target_c = std::ffi::CString::new(target_name.as_str())?;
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
        bail!("cpio hardlink target is not a regular file");
    }
    // Safety: linkat only reads its arguments.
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

pub(super) fn safe_parts(name: &str) -> Result<Vec<String>> {
    if name.starts_with('/') || name.contains('\0') {
        bail!("cpio member has an absolute or NUL path: {name:?}");
    }
    let mut parts = Vec::new();
    for part in name.trim_start_matches("./").split('/') {
        match part {
            "" | "." => {}
            ".." => bail!("cpio member climbs out of the root: {name:?}"),
            part => parts.push(part.to_string()),
        }
    }
    Ok(parts)
}

pub(super) fn skip_padding<R: Read>(reader: &mut R, size: usize) -> Result<()> {
    let padding = (4 - size % 4) % 4;
    let mut bytes = [0u8; 3];
    reader.read_exact(&mut bytes[..padding])?;
    Ok(())
}

pub(super) fn skip_name_padding<R: Read>(reader: &mut R, namesize: usize) -> Result<()> {
    let padding = (4 - (HEADER + namesize) % 4) % 4;
    let mut bytes = [0u8; 3];
    reader.read_exact(&mut bytes[..padding])?;
    Ok(())
}

pub(super) fn copy_exact<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    size: u64,
) -> Result<()> {
    let mut remaining = size;
    let mut buffer = [0u8; 64 * 1024];
    while remaining > 0 {
        let wanted = remaining.min(buffer.len() as u64) as usize;
        reader.read_exact(&mut buffer[..wanted])?;
        writer.write_all(&buffer[..wanted])?;
        remaining -= wanted as u64;
    }
    Ok(())
}

pub(super) fn stripped_parts(path: &str) -> Result<Vec<String>> {
    if path.contains('\0') || !path.starts_with('/') {
        bail!("RPM payload member has an absolute or NUL path: {path:?}");
    }
    let mut parts = Vec::new();
    for part in path[1..].split('/') {
        match part {
            "" | "." => {}
            ".." => bail!("RPM payload member climbs out of the root: {path:?}"),
            part => parts.push(part.to_string()),
        }
    }
    if parts.is_empty() {
        bail!("RPM payload member has no usable path: {path:?}");
    }
    Ok(parts)
}
