//! Detection of Linux `security.capability` xattrs on package and store files.
//!
//! The shared detection primitives live in `file_capability_core.rs`, which is
//! also compiled standalone by pstratum via `#[path]`.

#[path = "file_capability_core.rs"]
mod core;

use crate::pax::next_pax_record;
use anyhow::{bail, Context, Result};
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub(crate) use core::{
    decode_capability_hex, ensure_open_file_absent, validate_capability_xattr,
    FILE_CAPABILITY_XATTR,
};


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

impl From<core::CapabilityState> for FileCapabilityState {
    fn from(state: core::CapabilityState) -> Self {
        match state {
            core::CapabilityState::Absent => Self::Absent,
            core::CapabilityState::Present { raw } => Self::Present { raw },
            core::CapabilityState::FileSystemUnsupported => Self::FileSystemUnsupported,
            core::CapabilityState::PermissionDenied => Self::PermissionDenied,
            core::CapabilityState::NotFound => Self::NotFound,
            core::CapabilityState::InvalidFormat { reason } => Self::InvalidFormat { reason },
            core::CapabilityState::Io { errno, message } => Self::Io { errno, message },
        }
    }
}

/// Inspects `security.capability` on an already-open file descriptor.
pub(crate) fn inspect_open_file(file: &File) -> FileCapabilityState {
    core::inspect_open_file(file).into()
}

pub(crate) fn decode_base64(value: &[u8]) -> Option<Vec<u8>> {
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

pub(crate) fn encode_capability_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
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

fn ensure_local_state_absent(state: FileCapabilityState, path: &Path, context: &str) -> Result<()> {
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
    ensure_local_state_absent(state, path, context)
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

/// Writes a validated `security.capability` value to a regular file, refusing
/// symbolic links and non-regular files.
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
    let name = std::ffi::CString::new(FILE_CAPABILITY_XATTR)
        .map_err(|error| anyhow::anyhow!("{}: xattr name error: {error}", path.display()))?;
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

/// Verifies that every file in `expected` carries exactly its declared
/// `security.capability` value under `root`, and that no other regular file
/// carries one.
pub(crate) fn ensure_tree_capabilities(
    root: &Path,
    expected: &std::collections::BTreeMap<PathBuf, Vec<u8>>,
    context: &str,
) -> Result<()> {
    for (relative, raw) in expected {
        let path = root.join(relative);
        let file = open_regular_in_root(root, relative).map_err(|state| {
            anyhow::anyhow!("{context}: {}: {}", path.display(), state.description())
        })?;
        match inspect_open_file(&file) {
            FileCapabilityState::Present { raw: actual } if actual.as_slice() == raw.as_slice() => {
            }
            other => bail!(
                "{context}: {}: expected a {FILE_CAPABILITY_XATTR} of {} bytes, found {}",
                path.display(),
                raw.len(),
                other.description()
            ),
        }
    }
    for (path, state) in scan_tree(root)? {
        let relative = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
        match expected.get(&relative) {
            Some(raw) => match &state {
                FileCapabilityState::Present { raw: actual } if actual == raw => {}
                other => bail!(
                    "{context}: {}: expected a {FILE_CAPABILITY_XATTR} of {} bytes, found {}",
                    path.display(),
                    raw.len(),
                    other.description()
                ),
            },
            None => bail!(
                "{context}: {}: undeclared {}",
                path.display(),
                state.description()
            ),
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
/// `RESOLVE_IN_ROOT`; absolute and relative symlinks resolve inside the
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


