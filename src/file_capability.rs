#![allow(dead_code)]

//! Detection of Linux `security.capability` xattrs on package and store files.

use crate::pax::next_pax_record;
use anyhow::{bail, Context, Result};
use std::ffi::CString;
use std::fs::{self, File, Metadata};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub(crate) const FILE_CAPABILITY_XATTR: &str = "security.capability";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FileCapabilityState {
    Absent,
    Present { raw: Vec<u8> },
    FileSystemUnsupported,
    PermissionDenied,
    NotFound,
    Symlink,
    NotRegular,
    InvalidFormat { reason: &'static str },
    PathEscape,
    Io { errno: i32, message: String },
}

impl FileCapabilityState {
    pub(crate) fn is_absent(&self) -> bool {
        matches!(self, Self::Absent)
    }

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
            Self::Symlink => "path is a symbolic link".to_string(),
            Self::NotRegular => "path is not a regular file".to_string(),
            Self::InvalidFormat { reason } => {
                format!("{FILE_CAPABILITY_XATTR} has invalid format: {reason}")
            }
            Self::PathEscape => "path escapes the store root or violates confinement".to_string(),
            Self::Io { errno, message } => {
                format!("I/O error reading {FILE_CAPABILITY_XATTR} (errno {errno}): {message}")
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileIdentity {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
}

pub(crate) fn identity(metadata: &Metadata) -> FileIdentity {
    use std::os::unix::fs::MetadataExt;
    FileIdentity {
        dev: metadata.dev(),
        ino: metadata.ino(),
    }
}

pub(crate) fn identity_from_fd(file: &File) -> io::Result<FileIdentity> {
    let metadata = file.metadata()?;
    Ok(identity(&metadata))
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

pub(crate) fn encode_capability_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExecCapabilities {
    pub(crate) effective: bool,
    pub(crate) permitted: [u32; 2],
    pub(crate) inheritable: [u32; 2],
    pub(crate) rootid: u32,
}

pub(crate) fn exec_capabilities(data: &[u8]) -> Result<ExecCapabilities> {
    validate_capability_xattr(data)
        .map_err(|reason| anyhow::anyhow!("security.capability metadata is invalid: {reason}"))?;
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let revision = magic & 0xff00_0000;
    let effective = magic & 0x0000_0001 != 0;
    let word = |offset: usize| -> u32 {
        if data.len() >= offset + 4 {
            u32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ])
        } else {
            0
        }
    };
    let permitted = [word(4), if revision >= 0x0200_0000 { word(12) } else { 0 }];
    let inheritable = [word(8), if revision >= 0x0200_0000 { word(16) } else { 0 }];
    let rootid = if revision >= 0x0300_0000 { word(20) } else { 0 };
    Ok(ExecCapabilities {
        effective,
        permitted,
        inheritable,
        rootid,
    })
}

fn decode_base64(value: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0u8;
    for byte in value.iter().copied() {
        if byte == b'=' || byte.is_ascii_whitespace() {
            continue;
        }
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(digit);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// Extracts and validates `security.capability` from raw PAX records.
pub(crate) fn pax_body_security_capability(body: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut cursor = 0;
    let mut found: Option<Vec<u8>> = None;
    while let Some(record) = next_pax_record(body, &mut cursor) {
        if !record.has_separator || record.key.is_empty() {
            continue;
        }
        if is_security_capability_key(record.key) {
            let value = record.value;
            let decoded = if validate_capability_xattr(value).is_ok() {
                value.to_vec()
            } else if let Some(decoded) = decode_base64(value) {
                validate_capability_xattr(&decoded)
                    .map_err(|reason| {
                        anyhow::anyhow!("security.capability PAX xattr is invalid: {reason}")
                    })
                    .map(|()| decoded)?
            } else {
                let reason = validate_capability_xattr(value)
                    .err()
                    .unwrap_or("invalid value");
                bail!("security.capability PAX xattr is invalid: {reason}");
            };
            match &found {
                Some(existing) if existing != &decoded => {
                    bail!("archive carries conflicting security.capability PAX xattrs");
                }
                _ => found = Some(decoded),
            }
        }
    }
    Ok(found)
}

fn classify_xattr_errno(error: &io::Error) -> FileCapabilityState {
    let errno = error.raw_os_error().unwrap_or(0);
    if errno == libc::ENODATA {
        FileCapabilityState::Absent
    } else if errno == libc::ENOTSUP || errno == libc::EOPNOTSUPP {
        FileCapabilityState::FileSystemUnsupported
    } else if errno == libc::EACCES || errno == libc::EPERM {
        FileCapabilityState::PermissionDenied
    } else if errno == libc::ENOENT {
        FileCapabilityState::NotFound
    } else {
        FileCapabilityState::Io {
            errno,
            message: error.to_string(),
        }
    }
}

fn classify_open_error(error: &io::Error) -> FileCapabilityState {
    let errno = error.raw_os_error().unwrap_or(0);
    if errno == libc::ENOENT {
        FileCapabilityState::NotFound
    } else if errno == libc::EACCES || errno == libc::EPERM {
        FileCapabilityState::PermissionDenied
    } else if errno == libc::ELOOP {
        FileCapabilityState::Symlink
    } else if errno == libc::EISDIR {
        FileCapabilityState::NotRegular
    } else {
        FileCapabilityState::Io {
            errno,
            message: error.to_string(),
        }
    }
}

/// Inspects `security.capability` on an already-open file descriptor.
pub(crate) fn inspect_fd(fd: RawFd) -> FileCapabilityState {
    let name = CString::new(FILE_CAPABILITY_XATTR).expect("xattr name has no NUL");
    let size = unsafe { libc::fgetxattr(fd, name.as_ptr(), std::ptr::null_mut(), 0) };
    if size < 0 {
        return classify_xattr_errno(&io::Error::last_os_error());
    }
    if size == 0 {
        return FileCapabilityState::InvalidFormat {
            reason: "empty capability value",
        };
    }
    if size > 64 {
        return FileCapabilityState::InvalidFormat {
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
        Ok(()) => FileCapabilityState::Present { raw: buffer },
        Err(reason) => FileCapabilityState::InvalidFormat { reason },
    }
}

pub(crate) fn inspect_open_file(file: &File) -> FileCapabilityState {
    inspect_fd(file.as_raw_fd())
}

/// Opens a path without following a final symlink and inspects the actual file object.
pub(crate) fn inspect_regular_path(path: &Path) -> FileCapabilityState {
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) => return classify_open_error(&error),
    };
    let metadata = match file.metadata() {
        Ok(metadata) => metadata,
        Err(error) => return classify_open_error(&error),
    };
    if !metadata.file_type().is_file() {
        return FileCapabilityState::NotRegular;
    }
    inspect_open_file(&file)
}

pub(crate) fn ensure_state_absent(
    state: FileCapabilityState,
    path: &Path,
    context: &str,
) -> Result<()> {
    match state {
        FileCapabilityState::Absent => Ok(()),
        other => bail!(
            "{context}: refusing {}: {}",
            path.display(),
            other.description()
        ),
    }
}

/// Verifies that a regular file has no `security.capability` xattr.
/// Any state other than a confirmed absence is treated as unsafe.
pub(crate) fn ensure_absent(path: &Path, context: &str) -> Result<()> {
    let state = inspect_regular_path(path);
    ensure_state_absent(state, path, context)
}

pub(crate) fn ensure_open_file_absent(file: &File, path: &Path, context: &str) -> Result<()> {
    let state = inspect_open_file(file);
    ensure_state_absent(state, path, context)
}

/// Walk every regular file under `root` and reject anything that does not confirm
/// `security.capability` is absent.
pub(crate) fn ensure_tree_absent(root: &Path, context: &str) -> Result<()> {
    let metadata = fs::symlink_metadata(root)
        .with_context(|| format!("{context}: inspecting {}", root.display()))?;
    if metadata.file_type().is_symlink() {
        bail!(
            "{context}: refusing symbolic-link root {}: file capability state is unknown",
            root.display()
        );
    }
    if metadata.file_type().is_file() {
        return ensure_absent(root, context);
    }
    if !metadata.file_type().is_dir() {
        bail!(
            "{context}: root {} is not a directory; file capability state is unknown",
            root.display()
        );
    }
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let entries = fs::read_dir(&directory).with_context(|| {
            format!(
                "{context}: cannot inspect directory {}; file capability state is unknown",
                directory.display()
            )
        })?;
        for entry in entries {
            let entry = entry.with_context(|| {
                format!(
                    "{context}: cannot inspect an entry in {}; file capability state is unknown",
                    directory.display()
                )
            })?;
            let path: PathBuf = entry.path();
            let metadata = fs::symlink_metadata(&path).with_context(|| {
                format!(
                    "{context}: cannot inspect {}; file capability state is unknown",
                    path.display()
                )
            })?;
            let file_type = metadata.file_type();
            if file_type.is_dir() {
                pending.push(path);
            } else if file_type.is_file() {
                ensure_absent(&path, context)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn is_security_capability_key(key: &[u8]) -> bool {
    key == b"SCHILY.xattr.security.capability"
        || key == b"LIBARCHIVE.xattr.security.capability"
        || key == b"security.capability"
        || key.ends_with(b"xattr.security.capability")
}

/// Parses raw PAX records sufficiently to identify file capability metadata
/// before the normal UTF-8 record parser rejects binary xattr values.
pub(crate) fn pax_body_carries_security_capability(body: &[u8]) -> Result<bool> {
    let mut cursor = 0;
    while let Some(record) = next_pax_record(body, &mut cursor) {
        if !record.newline_terminated {
            return Ok(false);
        }
        if !record.has_separator || record.key.is_empty() {
            continue;
        }
        if is_security_capability_key(record.key) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_IN_ROOT: u64 = 0x10;

fn classify_openat2_error(error: &io::Error) -> FileCapabilityState {
    let errno = error.raw_os_error().unwrap_or(0);
    if errno == libc::ENOENT || errno == libc::ENOTDIR {
        FileCapabilityState::NotFound
    } else if errno == libc::EACCES || errno == libc::EPERM {
        FileCapabilityState::PermissionDenied
    } else if errno == libc::ELOOP {
        FileCapabilityState::Symlink
    } else if errno == libc::EXDEV {
        FileCapabilityState::PathEscape
    } else if errno == libc::ENOTSUP || errno == libc::EOPNOTSUPP {
        FileCapabilityState::FileSystemUnsupported
    } else if errno == libc::ENOSYS || errno == libc::EINVAL {
        FileCapabilityState::Io {
            errno,
            message:
                "openat2 with RESOLVE_IN_ROOT is unavailable; refusing unconfined path inspection"
                    .to_string(),
        }
    } else {
        FileCapabilityState::Io {
            errno,
            message: error.to_string(),
        }
    }
}

/// Opens a regular file relative to the store root with `openat2` and
/// `RESOLVE_IN_ROOT`, so absolute and relative symlinks are resolved inside the
/// root and paths cannot escape to the host.
fn open_relative_in_root(
    root: &Path,
    relative: &Path,
    flags: i32,
) -> std::result::Result<File, FileCapabilityState> {
    use std::mem::size_of;

    if relative.is_absolute() {
        return Err(FileCapabilityState::PathEscape);
    }
    let mut normalized = std::path::PathBuf::new();
    for component in relative.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(name) => normalized.push(name),
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => return Err(FileCapabilityState::PathEscape),
        }
    }
    if normalized.as_os_str().is_empty() {
        return Err(FileCapabilityState::NotRegular);
    }
    let root_file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(root)
    {
        Ok(file) => file,
        Err(error) => return Err(classify_open_error(&error)),
    };
    let Some(path_c) = std::ffi::CString::new(normalized.as_os_str().as_bytes()).ok() else {
        return Err(FileCapabilityState::Io {
            errno: libc::EINVAL,
            message: "path contains an embedded NUL byte".to_string(),
        });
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
        return Err(classify_openat2_error(&io::Error::last_os_error()));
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
        Ok(_) => Err(FileCapabilityState::NotRegular),
        Err(error) => Err(classify_open_error(&error)),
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

pub(crate) fn metadata_in_root(
    root: &Path,
    relative: &Path,
) -> std::result::Result<std::fs::Metadata, FileCapabilityState> {
    let file = open_any_in_root(root, relative)?;
    file.metadata().map_err(|error| classify_open_error(&error))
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
            let errno = error.raw_os_error().unwrap_or(0);
            return Err(if errno == libc::ENOENT {
                FileCapabilityState::NotFound
            } else {
                FileCapabilityState::Io {
                    errno,
                    message: error.to_string(),
                }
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

pub(crate) fn inspect_regular_in_root(root: &Path, relative: &Path) -> FileCapabilityState {
    match open_regular_in_root(root, relative) {
        Ok(file) => inspect_open_file(&file),
        Err(state) => state,
    }
}

/// Read-only scan used by remove diagnostics: reports every regular file whose
/// capability state is not confirmed absent. Read errors are returned, never
/// treated as absence.
pub(crate) fn scan_tree(root: &Path) -> Result<Vec<(PathBuf, FileCapabilityState)>> {
    let metadata =
        fs::symlink_metadata(root).with_context(|| format!("inspecting {}", root.display()))?;
    if metadata.file_type().is_symlink() {
        bail!(
            "refusing symbolic-link root {}: file capability state is unknown",
            root.display()
        );
    }
    if metadata.file_type().is_file() {
        let state = inspect_regular_path(root);
        return Ok(if state.is_absent() {
            Vec::new()
        } else {
            vec![(root.to_path_buf(), state)]
        });
    }
    if !metadata.file_type().is_dir() {
        bail!(
            "root {} is not a directory; file capability state is unknown",
            root.display()
        );
    }
    let mut findings = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let entries = fs::read_dir(&directory)
            .with_context(|| format!("cannot inspect directory {}", directory.display()))?;
        for entry in entries {
            let entry = entry
                .with_context(|| format!("cannot inspect an entry in {}", directory.display()))?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)
                .with_context(|| format!("cannot inspect {}", path.display()))?;
            let file_type = metadata.file_type();
            if file_type.is_dir() {
                let relative = path.strip_prefix(root).unwrap_or(&path);
                let first = relative
                    .components()
                    .next()
                    .and_then(|c| c.as_os_str().to_str());
                if matches!(first, Some("proc" | "sys" | "dev")) {
                    continue;
                }
                pending.push(path);
            } else if file_type.is_file() {
                let state = inspect_regular_path(&path);
                if !state.is_absent() {
                    findings.push((path, state));
                }
            }
        }
    }
    Ok(findings)
}
