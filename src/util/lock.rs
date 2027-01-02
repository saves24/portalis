//! State locking and global output helpers.

use anyhow::{bail, Context, Result};
use std::path::Path;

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

pub(crate) fn lock_exclusive(
    file: &std::fs::File,
    path: &Path,
    timeout: std::time::Duration,
) -> Result<()> {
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
