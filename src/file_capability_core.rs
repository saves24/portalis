//! Shared core of Linux `security.capability` xattr detection.
//!
//! Compiled into both the library (`file_capability.rs`) and pstratum
//! (via `#[path]`), so everything here must be self-contained.

use anyhow::{bail, Result};
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::path::Path;

pub(crate) const FILE_CAPABILITY_XATTR: &str = "security.capability";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CapabilityState {
    Absent,
    Present { raw: Vec<u8> },
    FileSystemUnsupported,
    PermissionDenied,
    NotFound,
    InvalidFormat { reason: &'static str },
    Io { errno: i32, message: String },
}

impl CapabilityState {
    pub(crate) fn description(&self) -> String {
        match self {
            Self::Absent => format!("{FILE_CAPABILITY_XATTR} is absent"),
            Self::Present { raw } => {
                format!("{FILE_CAPABILITY_XATTR} is present ({} bytes)", raw.len())
            }
            Self::FileSystemUnsupported => {
                format!("filesystem does not support {FILE_CAPABILITY_XATTR} xattrs")
            }
            Self::PermissionDenied => {
                format!("permission denied while reading {FILE_CAPABILITY_XATTR}")
            }
            Self::NotFound => "file does not exist".to_string(),
            Self::InvalidFormat { reason } => {
                format!("{FILE_CAPABILITY_XATTR} has invalid format: {reason}")
            }
            Self::Io { errno, message } => {
                format!("I/O error reading {FILE_CAPABILITY_XATTR} (errno {errno}): {message}")
            }
        }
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

pub(crate) fn classify_xattr_errno(error: &io::Error) -> CapabilityState {
    let errno = error.raw_os_error().unwrap_or(0);
    if errno == libc::ENODATA {
        CapabilityState::Absent
    } else if errno == libc::ENOTSUP || errno == libc::EOPNOTSUPP {
        CapabilityState::FileSystemUnsupported
    } else if errno == libc::EACCES || errno == libc::EPERM {
        CapabilityState::PermissionDenied
    } else if errno == libc::ENOENT {
        CapabilityState::NotFound
    } else {
        CapabilityState::Io {
            errno,
            message: error.to_string(),
        }
    }
}

/// Inspects `security.capability` on an already-open file descriptor.
pub(crate) fn inspect_fd(fd: RawFd) -> CapabilityState {
    let name = CString::new(FILE_CAPABILITY_XATTR).expect("xattr name has no NUL");
    let size = unsafe { libc::fgetxattr(fd, name.as_ptr(), std::ptr::null_mut(), 0) };
    if size < 0 {
        return classify_xattr_errno(&io::Error::last_os_error());
    }
    if size == 0 {
        return CapabilityState::InvalidFormat {
            reason: "empty capability value",
        };
    }
    if size > 64 {
        return CapabilityState::InvalidFormat {
            reason: "capability value is implausibly large",
        };
    }
    let mut buffer = vec![0u8; size as usize];
    let got =
        unsafe { libc::fgetxattr(fd, name.as_ptr(), buffer.as_mut_ptr().cast(), buffer.len()) };
    if got < 0 {
        return classify_xattr_errno(&io::Error::last_os_error());
    }
    buffer.truncate(got as usize);
    match validate_capability_xattr(&buffer) {
        Ok(()) => CapabilityState::Present { raw: buffer },
        Err(reason) => CapabilityState::InvalidFormat { reason },
    }
}

pub(crate) fn inspect_open_file(file: &File) -> CapabilityState {
    inspect_fd(file.as_raw_fd())
}

pub(crate) fn ensure_state_absent(
    state: CapabilityState,
    path: &Path,
    context: &str,
) -> Result<()> {
    match state {
        CapabilityState::Absent => Ok(()),
        other => bail!(
            "{context}: refusing {}: {}",
            path.display(),
            other.description()
        ),
    }
}

pub(crate) fn ensure_open_file_absent(file: &File, path: &Path, context: &str) -> Result<()> {
    let state = inspect_open_file(file);
    ensure_state_absent(state, path, context)
}
