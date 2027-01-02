//! Filesystem, atomic write and path helpers.

use anyhow::{bail, Context, Result};
use std::path::Path;

/// Makes a directory entry change durable.
pub fn sync_dir(dir: &Path) -> std::io::Result<()> {
    let handle = std::fs::File::open(dir)?;
    handle.sync_all()
}

/// Atomically replaces the symlink at `link` with one pointing at `target`
/// via a temporary symlink and rename, then syncs the parent directory.
pub fn replace_symlink_atomic(target: &std::ffi::OsStr, link: &Path) -> Result<()> {
    use std::os::unix::fs::symlink;
    let tmp = link.with_file_name(format!(
        ".{}.tmp-{}",
        link.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "link".to_string()),
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp);
    symlink(target, &tmp).with_context(|| format!("creating symlink {}", tmp.display()))?;
    std::fs::rename(&tmp, link)
        .with_context(|| format!("renaming {} to {}", tmp.display(), link.display()))?;
    if let Some(parent) = link.parent() {
        sync_dir(parent).with_context(|| format!("syncing directory {}", parent.display()))?;
    }
    Ok(())
}

/// True when `candidate` is inside (or equal to) `root`.
pub(crate) fn path_is_within(candidate: &Path, root: &Path) -> bool {
    candidate.starts_with(root)
}

/// Removes `path` (missing is fine), then syncs the parent directory.
pub(crate) fn remove_file_synced(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("removing {}", path.display()));
        }
    }
    if let Some(parent) = path.parent() {
        sync_dir(parent).with_context(|| format!("syncing directory {}", parent.display()))?;
    }
    Ok(())
}

/// Free bytes on the filesystem holding `path`, or None when it cannot be read.
pub(crate) fn free_bytes(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;
    let name = CString::new(path.as_os_str().as_bytes()).ok()?;
    // Safety: a zeroed statvfs is a valid buffer for statvfs to initialize.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // Safety: name is a valid NUL-terminated path and stat is writable.
    if unsafe { libc::statvfs(name.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    Some((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
}

/// Flushes the filesystem holding `path`.
pub(crate) fn single_directory(root: &Path) -> Result<std::path::PathBuf> {
    let mut directories = Vec::new();
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            directories.push(entry.path());
        }
    }
    match directories.len() {
        1 => Ok(directories.remove(0)),
        0 => bail!("archive has no top-level directory"),
        _ => bail!("archive has multiple top-level directories; set source.dir"),
    }
}

pub(crate) fn normalize_relative(path: &str) -> String {
    let mut rest = path.trim_start_matches('/');
    while let Some(stripped) = rest.strip_prefix("./") {
        rest = stripped.trim_start_matches('/');
    }
    rest.to_string()
}

/// Creates a new file readable and writable by its owner only.
pub(crate) fn create_private(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))
}

/// Adds the owner write bit to a single directory inode.
pub(crate) fn make_dir_writable(path: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspecting {}", path.display()))?;
    if !meta.is_dir() {
        return Ok(());
    }
    let mode = (meta.mode() & 0o7777) | 0o200;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("setting permissions on {}", path.display()))
}

/// Recursively clears write bits on files and directories under `root` (symlinks skipped).
pub(crate) fn make_tree_read_only(root: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    fn walk(path: &Path) -> Result<()> {
        let meta = std::fs::symlink_metadata(path)
            .with_context(|| format!("inspecting {}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Ok(());
        }
        if meta.is_dir() {
            for entry in
                std::fs::read_dir(path).with_context(|| format!("reading {}", path.display()))?
            {
                walk(&entry?.path())?;
            }
        }
        let mode = (meta.mode() & 0o7777) & !0o222;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("setting permissions on {}", path.display()))
    }
    walk(root)
}

/// Restores owner write bits on directories and private files under `root`
/// for removal. Hard-linked files (nlink > 1) are shared with another store
/// and keep their mode so the sibling store stays intact.
pub(crate) fn make_tree_writable(root: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    fn walk(path: &Path) -> Result<()> {
        let meta = std::fs::symlink_metadata(path)
            .with_context(|| format!("inspecting {}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Ok(());
        }
        if meta.is_dir() {
            for entry in
                std::fs::read_dir(path).with_context(|| format!("reading {}", path.display()))?
            {
                walk(&entry?.path())?;
            }
        } else if meta.nlink() > 1 {
            return Ok(());
        }
        let mode = (meta.mode() & 0o7777) | 0o200;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("setting permissions on {}", path.display()))
    }
    walk(root)
}

/// Builds a unique temporary path next to `path`: `.<filename>.<label>-<pid>-<counter>.tmp`.
pub(crate) fn atomic_temp_path(path: &Path, label: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    path.with_file_name(format!(
        ".{name}.{label}-{}-{unique}.tmp",
        std::process::id()
    ))
}

/// Writes `data` to `temporary`, renames it onto `path`, sets `mode` on the
/// result and syncs the parent directory. The temporary file is removed when
/// the rename fails.
pub(crate) fn write_atomic(
    path: &Path,
    temporary: &Path,
    data: &[u8],
    mode: u32,
    what: &str,
) -> Result<()> {
    write_temp(temporary, data, mode)?;
    if let Err(error) = std::fs::rename(temporary, path)
        .with_context(|| format!("publishing {what} {}", path.display()))
    {
        let _ = std::fs::remove_file(temporary);
        return Err(error);
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("setting permissions on {what} {}", path.display()))?;
    if let Some(dir) = path.parent() {
        sync_dir(dir).with_context(|| format!("syncing directory {}", dir.display()))?;
    }
    Ok(())
}

/// Writes `value` as JSON to `journal_path` through `temporary`, then syncs the directory.
pub(crate) fn write_json_atomic(
    journal_path: &Path,
    temporary: &Path,
    value: &impl serde::Serialize,
    what: &str,
) -> Result<()> {
    let body = serde_json::to_vec(value).with_context(|| format!("serializing {what}"))?;
    write_atomic(journal_path, temporary, &body, 0o600, what)
}

/// Reads a JSON file without following its final path component.
pub(crate) fn read_json_file<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let body = read_regular_nofollow(path)?;
    serde_json::from_slice(&body).with_context(|| format!("parsing {}", path.display()))
}

/// Creates `temporary` exclusively with `mode`, writes `data` and fsyncs it.
pub(crate) fn write_temp(temporary: &Path, data: &[u8], mode: u32) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(temporary)
        .with_context(|| format!("creating {}", temporary.display()))?;
    let result = file
        .write_all(data)
        .with_context(|| format!("writing {}", temporary.display()))
        .and_then(|()| {
            file.sync_all()
                .with_context(|| format!("syncing {}", temporary.display()))
        });
    drop(file);
    if result.is_err() {
        let _ = std::fs::remove_file(temporary);
    }
    result
}

/// Reads a regular file without following its final path component.
pub(crate) fn read_regular_nofollow(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    if !file
        .metadata()
        .with_context(|| format!("reading metadata for {}", path.display()))?
        .is_file()
    {
        bail!("{} is not a regular file", path.display());
    }
    let mut contents = Vec::new();
    file.read_to_end(&mut contents)
        .with_context(|| format!("reading {}", path.display()))?;
    Ok(contents)
}

/// Opens a private file for writing, creating or truncating it.
pub(crate) fn open_private(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))
}

/// Formats a byte count for human-readable output.
pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}
