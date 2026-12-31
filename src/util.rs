use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};

pub(crate) mod bwrap;
mod config;
pub(crate) mod host_fs;
mod limits;
pub(crate) mod process;
pub(crate) mod sandbox;
pub use config::Conf;
pub(crate) use limits::apply_limits;
pub(crate) use limits::ensure_free_space;
pub(crate) use limits::ensure_free_space_for;
pub use limits::{build_timeout_seconds, default_limits, set_limits, Limits};
pub(crate) use process::{become_subreaper, stop_build_descendants, trusted_program};
pub use process::{jobs, run_logged_as, set_jobs};
pub use sandbox::{build_confinement, sandbox_enabled, SandboxPolicy};

use std::path::Path;

/// Build logs kept per package.
pub const BUILD_LOGS_PER_PACKAGE: usize = 50;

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
pub(crate) fn sync_filesystem(path: &Path) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let handle = std::fs::File::open(path)?;
    // Safety: the descriptor is valid for the duration of the call.
    if unsafe { libc::syncfs(handle.as_raw_fd()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex(&hasher.finalize())
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file =
        std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    sha256_file_handle(&mut file).with_context(|| format!("reading {}", path.display()))
}

/// Hashes an already-open file from the start and rewinds it.
pub fn sha256_file_handle(file: &mut std::fs::File) -> Result<String> {
    use std::io::{Read, Seek, SeekFrom};
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        crate::progress::tick();
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(hex(&hasher.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Serializes store mutations; held for a mutating command's lifetime.
pub struct StateLock {
    // Drop order: the external lock is released after the state lock.
    _file: std::fs::File,
    _external: std::fs::File,
}

pub(crate) type WriteLock = StateLock;

static QUIET: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Silences the progress lines a long command prints while it works.
pub fn set_quiet(quiet: bool) {
    QUIET.store(quiet, std::sync::atomic::Ordering::Relaxed);
}

/// Answers whether progress notes are suppressed.
pub(crate) fn is_quiet() -> bool {
    QUIET.load(std::sync::atomic::Ordering::Relaxed)
}

/// One line about what a command is doing.
pub fn note(text: &str) {
    if !QUIET.load(std::sync::atomic::Ordering::Relaxed) {
        crate::progress::pause_for_output();
        eprintln!("{text}");
    }
}

/// Reports a recoverable problem; always printed, even with `--quiet`.
pub fn warn(arguments: std::fmt::Arguments<'_>) {
    crate::progress::pause_for_output();
    eprintln!("warning: {arguments}");
}

/// True for a lowercase hexadecimal digit.
pub fn is_lower_hex_digit(c: char) -> bool {
    c.is_ascii_digit() || ('a'..='f').contains(&c)
}

/// True for a 64-character hexadecimal SHA-256 digest (either case).
pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// True when `c` is a character allowed in a lowercase SHA-256 digest.
pub fn is_lower_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn running_as_root() -> bool {
    // Safety: getuid and geteuid read the process credentials.
    unsafe { libc::getuid() == 0 && libc::geteuid() == 0 }
}

/// True when the process has real and effective uid zero.
pub(crate) fn is_root() -> bool {
    running_as_root()
}

/// Root, or the invoking account when running unprivileged (user scope).
pub(crate) fn trusted_owner(uid: u32) -> bool {
    if uid == 0 {
        return true;
    }
    let euid = unsafe { libc::geteuid() };
    euid != 0 && uid == euid
}

/// Refuses to fork when other threads are running.
pub(crate) fn require_single_threaded() -> anyhow::Result<()> {
    {
        let count = std::fs::read_dir("/proc/self/task")
            .context("counting process threads in /proc/self/task")?
            .count();
        require_single_threaded_with_count(count)
    }
}

fn require_single_threaded_with_count(count: usize) -> anyhow::Result<()> {
    if count > 1 {
        anyhow::bail!("refusing to fork with {count} threads running");
    }
    Ok(())
}

pub(crate) fn private_dir() -> Result<std::path::PathBuf> {
    use std::os::unix::fs::DirBuilderExt as _;

    let base = std::env::temp_dir();
    for attempt in 0..64u32 {
        let path = base.join(format!("portalis-{}-{attempt}", std::process::id()));
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("creating {}", path.display()));
            }
        }
    }
    bail!("no free temporary directory name under {}", base.display())
}

/// Removes `portalis-<pid>-<attempt>` directories left by dead processes.
pub(crate) fn cleanup_private_dirs() {
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    let current = std::process::id();
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Some((pid, _)) = private_dir_name(&name) else {
            continue;
        };
        if pid == current || process_is_alive(pid) {
            continue;
        }
        let path = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !metadata.file_type().is_dir() {
            continue;
        }
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() } {
            continue;
        }
        let _ = std::fs::remove_dir_all(&path);
    }
}

fn private_dir_name(name: &str) -> Option<(u32, u32)> {
    let rest = name.strip_prefix("portalis-")?;
    let (pid, attempt) = rest.split_once('-')?;
    if attempt.is_empty() || attempt.contains('-') {
        return None;
    }
    Some((pid.parse().ok()?, attempt.parse().ok()?))
}

fn process_is_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    if unsafe { libc::kill(pid as i32, 0) } == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

pub(crate) fn chown_tree(path: &Path, uid: u32, gid: u32) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
    {
        bail!("refusing to chown symlink {}", path.display());
    }
    if let Err(error) = std::os::unix::fs::lchown(path, Some(uid), Some(gid)) {
        if error.kind() != std::io::ErrorKind::NotFound {
            return Err(error).with_context(|| format!("chown {}", path.display()));
        }
    }
    for entry in walkdir::WalkDir::new(path)
        .follow_links(false)
        .follow_root_links(false)
    {
        let entry = entry?;
        let metadata = entry.path().symlink_metadata()?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.uid() != uid || metadata.gid() != gid {
            if let Err(error) = std::os::unix::fs::lchown(entry.path(), Some(uid), Some(gid)) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    return Err(error).with_context(|| format!("chown {}", entry.path().display()));
                }
            }
        }
        if entry.file_type().is_dir() {
            let mode = metadata.permissions().mode() | 0o700;
            std::fs::set_permissions(entry.path(), std::fs::Permissions::from_mode(mode))
                .with_context(|| format!("setting the mode of {}", entry.path().display()))?;
        }
    }
    Ok(())
}

pub(crate) fn chown_dir(path: &Path, uid: u32, gid: u32) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let metadata =
        std::fs::symlink_metadata(path).with_context(|| format!("reading {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("refusing to chown non-directory {}", path.display());
    }
    let name = CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("invalid path {}", path.display()))?;
    // Safety: the C string is valid for the duration of the call.
    if unsafe { libc::chown(name.as_ptr(), uid, gid) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("chown {}", path.display()));
    }
    Ok(())
}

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

pub(crate) fn declared_groups(
    paths: &crate::paths::Paths,
    allowed_setgid: &[String],
) -> Result<std::collections::HashMap<String, u32>> {
    let mut groups = std::collections::HashMap::new();
    for entry in allowed_setgid {
        let (path, group) = entry
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("install.setgid entry {entry} names no group"))?;
        let gid = if group.chars().all(|character| character.is_ascii_digit()) {
            group
                .parse::<u32>()
                .with_context(|| format!("install.setgid gid {group} does not fit in 32 bits"))?
        } else {
            resolve_group(paths, group)?
        };
        groups.insert(normalize_relative(path), gid);
    }
    Ok(groups)
}

pub(crate) fn check_setgid_groups(
    paths: &crate::paths::Paths,
    allowed_setgid: &[String],
) -> Result<()> {
    declared_groups(paths, allowed_setgid)?;
    Ok(())
}

fn resolve_group(paths: &crate::paths::Paths, name: &str) -> Result<u32> {
    let file = paths.target_root().join("etc/group");
    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            bail!(
                "the system has no group named {name} ({} is missing)",
                file.display()
            )
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", file.display())),
    };
    for line in text.lines() {
        let mut fields = line.split(':');
        if fields.next() != Some(name) {
            continue;
        }
        let _password = fields.next();
        let gid = fields
            .next()
            .ok_or_else(|| anyhow::anyhow!("{} has a short line for {name}", file.display()))?;
        return gid
            .trim()
            .parse::<u32>()
            .with_context(|| format!("gid for {name} in {}", file.display()));
    }
    bail!("the system has no group named {name} in {}", file.display())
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

/// Writes `value` as JSON to `journal_path` through `temporary`, then syncs the directory.
pub(crate) fn write_json_atomic(
    journal_path: &Path,
    temporary: &Path,
    value: &impl serde::Serialize,
    what: &str,
) -> Result<()> {
    let body = serde_json::to_vec(value).with_context(|| format!("serializing {what}"))?;
    write_temp(temporary, &body, 0o600)?;
    if let Err(error) = std::fs::rename(temporary, journal_path)
        .with_context(|| format!("publishing {}", journal_path.display()))
    {
        let _ = std::fs::remove_file(temporary);
        return Err(error);
    }
    if let Some(dir) = journal_path.parent() {
        sync_dir(dir)?;
    }
    Ok(())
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

pub fn lock_state(paths: &crate::paths::Paths) -> Result<StateLock> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let timeout = std::time::Duration::from_secs(30);

    // Lock order: acquire the external lock before the state lock.
    let external_path = paths.cross_process_lock_file();
    if let Some(parent) = external_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let external = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&external_path)
        .with_context(|| format!("opening {}", external_path.display()))?;
    if let Err(error) = external.set_permissions(std::fs::Permissions::from_mode(0o600)) {
        warn(format_args!("{}: {error}", external_path.display()));
    }
    lock_exclusive(&external, &external_path, timeout)?;
    mark_lock_activity(&external);

    std::fs::create_dir_all(paths.state_dir())?;
    let path = paths.lock_file();
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    if let Err(error) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
        warn(format_args!("{}: {error}", path.display()));
    }
    lock_exclusive(&file, &path, timeout)?;
    Ok(StateLock {
        _external: external,
        _file: file,
    })
}

fn mark_lock_activity(file: &std::fs::File) {
    use std::os::unix::io::AsRawFd;
    let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else {
        return;
    };
    let times = [
        libc::timespec {
            tv_sec: now.as_secs() as _,
            tv_nsec: now.subsec_nanos() as _,
        },
        libc::timespec {
            tv_sec: now.as_secs() as _,
            tv_nsec: now.subsec_nanos() as _,
        },
    ];
    // Safety: futimens only reads the two timespec values and the valid descriptor.
    unsafe {
        libc::futimens(file.as_raw_fd(), times.as_ptr());
    }
}

fn lock_exclusive(file: &std::fs::File, path: &Path, timeout: std::time::Duration) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    let started = std::time::Instant::now();
    let mut waiting = false;
    loop {
        // Safety: flock only reads the valid file descriptor; it does not touch
        // memory and the descriptor stays open through the returned guard.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock && !waiting {
            waiting = true;
            note(&format!(
                "waiting  another operation holds {}",
                path.display()
            ));
        }
        if error.kind() != std::io::ErrorKind::WouldBlock {
            bail!("cannot lock {}: {error}", path.display());
        }
        if started.elapsed() >= timeout {
            return Err(crate::error::Coded::new(
                crate::error::Code::LockTimeout,
                format!(
                    "cannot lock {}: another command has held it for {}s",
                    path.display(),
                    timeout.as_secs()
                ),
            )
            .into());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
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

/// User id that builds and unpacks run as.
pub const BUILD_UID: u32 = 65534;
/// Group id that builds and unpacks run as.
pub const BUILD_GID: u32 = 65534;

