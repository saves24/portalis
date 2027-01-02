//! Linux `security.capability` xattr reading, writing and tree checks.

mod confined;
mod pax;
mod tree;


use anyhow::{bail, Context, Result};
use std::ffi::CString;
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub(crate) use confined::{open_any_in_root, open_regular_in_root, readlink_fd};

pub(crate) use pax::{is_security_capability_key, pax_body_security_capability};
pub(crate) use tree::{ensure_tree_absent, ensure_tree_capabilities, scan_tree};

pub(crate) const FILE_CAPABILITY_XATTR: &str = "security.capability";

/// Result of inspecting a path or open file for `security.capability`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FileCapabilityState {
    Absent,
    Present { raw: Vec<u8> },
    NotFound,
    Unreadable { reason: String },
}

impl FileCapabilityState {
    fn unreadable(reason: impl Into<String>) -> Self {
        Self::Unreadable {
            reason: reason.into(),
        }
    }

    pub(crate) fn is_absent(&self) -> bool {
        matches!(self, Self::Absent)
    }

    pub(crate) fn description(&self) -> String {
        match self {
            Self::Absent => format!("{FILE_CAPABILITY_XATTR} is absent"),
            Self::Present { raw } => {
                format!("{FILE_CAPABILITY_XATTR} is present ({} bytes)", raw.len())
            }
            Self::NotFound => "file does not exist".to_string(),
            Self::Unreadable { reason } => reason.clone(),
        }
    }
}

fn state_from_io_error(error: &io::Error) -> FileCapabilityState {
    let errno = error.raw_os_error().unwrap_or(0);
    if errno == libc::ENOENT || errno == libc::ENOTDIR {
        FileCapabilityState::NotFound
    } else if errno == libc::EACCES || errno == libc::EPERM {
        FileCapabilityState::unreadable(format!(
            "permission denied while reading {FILE_CAPABILITY_XATTR}"
        ))
    } else if errno == libc::ELOOP {
        FileCapabilityState::unreadable("path is a symbolic link")
    } else if errno == libc::EISDIR {
        FileCapabilityState::unreadable("path is not a regular file")
    } else if errno == libc::EXDEV {
        FileCapabilityState::unreadable("path escapes the store root or violates confinement")
    } else if errno == libc::ENOTSUP || errno == libc::EOPNOTSUPP {
        FileCapabilityState::unreadable(format!(
            "filesystem does not support {FILE_CAPABILITY_XATTR} xattrs"
        ))
    } else {
        FileCapabilityState::unreadable(format!(
            "I/O error reading {FILE_CAPABILITY_XATTR} (errno {errno}): {error}"
        ))
    }
}

fn xattr_error_state(error: &io::Error) -> FileCapabilityState {
    if error.raw_os_error() == Some(libc::ENODATA) {
        FileCapabilityState::Absent
    } else {
        state_from_io_error(error)
    }
}

/// Validates the binary layout of a Linux `security.capability` value.
pub(crate) fn validate_capability_xattr(data: &[u8]) -> std::result::Result<(), &'static str> {
    const REVISION_MASK: u32 = 0xff00_0000;
    const EFFECTIVE: u32 = 0x0000_0001;
    const REV1: u32 = 0x0100_0000;
    const REV2: u32 = 0x0200_0000;
    const REV3: u32 = 0x0300_0000;

    if data.len() < 4 {
        return Err("value is shorter than the capability header");
    }
    let magic_etc = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let revision = magic_etc & REVISION_MASK;
    let flags = magic_etc & !REVISION_MASK;
    if flags & !EFFECTIVE != 0 {
        return Err("unknown capability flags");
    }
    let expected_len = match revision {
        REV1 => 12,
        REV2 => 20,
        REV3 => 24,
        _ => return Err("unknown capability revision"),
    };
    if data.len() != expected_len {
        return Err("capability value has an unexpected length");
    }
    Ok(())
}

pub(crate) fn decode_capability_hex(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        bail!("security.capability metadata has an odd hex length");
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut index = 0usize;
    let nibble = |byte: u8| -> Result<u8> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            b'A'..=b'F' => Ok(byte - b'A' + 10),
            _ => bail!("security.capability metadata contains a non-hex byte"),
        }
    };
    while index < bytes.len() {
        out.push((nibble(bytes[index])? << 4) | nibble(bytes[index + 1])?);
        index += 2;
    }
    validate_capability_xattr(&out)
        .map_err(|reason| anyhow::anyhow!("security.capability metadata is invalid: {reason}"))?;
    Ok(out)
}

pub(crate) fn encode_capability_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}


fn inspect_fd(fd: RawFd) -> FileCapabilityState {
    let name = CString::new(FILE_CAPABILITY_XATTR).expect("xattr name has no NUL");
    let size = unsafe { libc::fgetxattr(fd, name.as_ptr(), std::ptr::null_mut(), 0) };
    if size < 0 {
        return xattr_error_state(&io::Error::last_os_error());
    }
    if size == 0 {
        return FileCapabilityState::unreadable(format!(
            "{FILE_CAPABILITY_XATTR} has invalid format: empty capability value"
        ));
    }
    if size > 64 {
        return FileCapabilityState::unreadable(format!(
            "{FILE_CAPABILITY_XATTR} has invalid format: capability value is implausibly large"
        ));
    }
    let mut buffer = vec![0u8; size as usize];
    let got =
        unsafe { libc::fgetxattr(fd, name.as_ptr(), buffer.as_mut_ptr().cast(), buffer.len()) };
    if got < 0 {
        return xattr_error_state(&io::Error::last_os_error());
    }
    buffer.truncate(got as usize);
    match validate_capability_xattr(&buffer) {
        Ok(()) => FileCapabilityState::Present { raw: buffer },
        Err(reason) => FileCapabilityState::unreadable(format!(
            "{FILE_CAPABILITY_XATTR} has invalid format: {reason}"
        )),
    }
}

pub(crate) fn inspect_open_file(file: &File) -> FileCapabilityState {
    inspect_fd(file.as_raw_fd())
}

pub(crate) fn inspect_regular_path(path: &Path) -> FileCapabilityState {
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) => return state_from_io_error(&error),
    };
    match file.metadata() {
        Ok(metadata) if metadata.file_type().is_file() => inspect_open_file(&file),
        Ok(_) => FileCapabilityState::unreadable("path is not a regular file"),
        Err(error) => state_from_io_error(&error),
    }
}

fn ensure_state_absent(state: FileCapabilityState, path: &Path, context: &str) -> Result<()> {
    match state {
        FileCapabilityState::Absent => Ok(()),
        other => bail!(
            "{context}: refusing {}: {}",
            path.display(),
            other.description()
        ),
    }
}

pub(crate) fn ensure_open_file_absent(file: &File, path: &Path, context: &str) -> Result<()> {
    ensure_state_absent(inspect_open_file(file), path, context)
}

pub(crate) fn ensure_absent(path: &Path, context: &str) -> Result<()> {
    ensure_state_absent(inspect_regular_path(path), path, context)
}

pub(crate) fn set_file_capability(path: &Path, raw: &[u8]) -> Result<()> {
    validate_capability_xattr(raw).map_err(|reason| {
        anyhow::anyhow!(
            "{}: refusing invalid {}: {reason}",
            path.display(),
            FILE_CAPABILITY_XATTR
        )
    })?;
    let metadata = fs::symlink_metadata(path).with_context(|| {
        format!(
            "{}: inspecting before writing {FILE_CAPABILITY_XATTR}",
            path.display()
        )
    })?;
    if metadata.file_type().is_symlink() {
        bail!(
            "{}: refusing to write {FILE_CAPABILITY_XATTR} to a symbolic link",
            path.display()
        );
    }
    if !metadata.file_type().is_file() {
        bail!(
            "{}: refusing to write {FILE_CAPABILITY_XATTR} to a non-regular file",
            path.display()
        );
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| {
            format!(
                "{}: opening before writing {FILE_CAPABILITY_XATTR}",
                path.display()
            )
        })?;
    let name = CString::new(FILE_CAPABILITY_XATTR).expect("xattr name has no NUL");
    let result = unsafe {
        libc::fsetxattr(
            file.as_raw_fd(),
            name.as_ptr(),
            raw.as_ptr().cast(),
            raw.len(),
            0,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("{}: writing {FILE_CAPABILITY_XATTR}", path.display()));
    }
    Ok(())
}
