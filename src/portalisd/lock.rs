//! Cross-process initialization lock, stored under the configuration directory.

use anyhow::{bail, Context, Result};
use std::fs::OpenOptions;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::time::{Duration, Instant};

use crate::paths::Paths;

const LOCK_TIMEOUT: Duration = Duration::from_secs(30);

pub struct InitLock {
    _file: std::fs::File,
}

impl InitLock {
    pub fn acquire(paths: &Paths) -> Result<Self> {
        let path = paths.cross_process_lock_file();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .with_context(|| format!("opening {}", path.display()))?;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        let started = Instant::now();
        loop {
            // Safety: flock only inspects the valid file descriptor; the lock is
            // released when InitLock and its file descriptor are dropped.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                return Ok(Self { _file: file });
            }
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::WouldBlock {
                bail!("cannot lock {}: {error}", path.display());
            }
            if started.elapsed() >= LOCK_TIMEOUT {
                bail!(
                    "cannot lock {}: another operation has held it for {}s",
                    path.display(),
                    LOCK_TIMEOUT.as_secs()
                );
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// Non-blocking shared lock over `/etc/portalis/write.lock`; lets read-only
/// scans fail fast with "busy" while writers hold it exclusively.
pub struct ReadLock {
    _file: std::fs::File,
}

impl ReadLock {
    pub fn try_acquire(paths: &Paths) -> Result<Option<Self>> {
        let path = paths.cross_process_lock_file();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .with_context(|| format!("opening {} for reading", path.display()))?;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        // Safety: flock only inspects a valid descriptor; READ locks are
        // released when ReadLock and its file descriptor are dropped.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(Some(Self { _file: file }));
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock {
            return Ok(None);
        }
        Err(error).with_context(|| format!("read-locking {}", path.display()))
    }
}
