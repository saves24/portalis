//! Lifecycle seccomp filter helpers.

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

/// Syscalls blocked for lifecycle scripts: kernel module loading, BPF, perf
/// events, userfaultfd, keyring operations, reboot, swap, and mount control.
const LIFECYCLE_BLOCKED_SYSCALLS: &[i64] = &[
    libc::SYS_kexec_load,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_userfaultfd,
    libc::SYS_open_by_handle_at,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_keyctl,
    libc::SYS_reboot,
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
];

/// Cached probe result: whether bwrap plus the kernel accept `--seccomp`.
static LIFECYCLE_SECCOMP_AVAILABLE: OnceLock<bool> = OnceLock::new();

/// Creates a memfd holding the raw cBPF lifecycle seccomp filter and rewinds
/// it to the start. The fd is created without CLOEXEC so the bwrap child
/// inherits it; the caller closes it once the child has exited.
pub(super) fn lifecycle_seccomp_memfd() -> std::io::Result<i32> {
    let filter = crate::runtime::seccomp::build_filter(LIFECYCLE_BLOCKED_SYSCALLS);
    let bytes = crate::runtime::seccomp::filter_bytes(&filter);
    // SAFETY: `name` is a valid NUL-terminated C string and flags is 0.
    let fd = unsafe { libc::memfd_create(c"portalis-lifecycle-seccomp".as_ptr(), 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let result = (|| -> std::io::Result<()> {
        let mut written = 0usize;
        while written < bytes.len() {
            // SAFETY: `bytes.as_ptr().add(written)` points into the buffer and
            // the length is bounded by the remaining bytes.
            let written_now = unsafe {
                libc::write(
                    fd,
                    bytes.as_ptr().add(written).cast::<std::ffi::c_void>(),
                    bytes.len() - written,
                )
            };
            if written_now < 0 {
                return Err(std::io::Error::last_os_error());
            }
            written += written_now as usize;
        }
        // SAFETY: rewinding the memfd to the start for bwrap.
        if unsafe { libc::lseek(fd, 0, libc::SEEK_SET) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    })();
    if result.is_err() {
        // SAFETY: closing the memfd we just created after a write failure.
        unsafe { libc::close(fd) };
    }
    result.map(|()| fd)
}

/// Probes (once per process, cached in a `OnceLock`) whether bwrap and the
/// kernel support `--seccomp` using the same unshare wrapping as lifecycle
/// fallbacks. Warns once on failure and never blocks the install.
pub(super) fn lifecycle_seccomp_available(unshare: &Option<PathBuf>) -> bool {
    *LIFECYCLE_SECCOMP_AVAILABLE.get_or_init(|| {
        let available = (|| -> bool {
            let bwrap = match crate::util::trusted_program("bwrap") {
                Some(program) => program,
                None => return false,
            };
            let fd = match lifecycle_seccomp_memfd() {
                Ok(fd) => fd,
                Err(_) => return false,
            };
            let args = vec![
                "--ro-bind".to_string(),
                "/".to_string(),
                "/".to_string(),
                "--seccomp".to_string(),
                fd.to_string(),
                "--".to_string(),
                "/bin/true".to_string(),
            ];
            let mut command = if let Some(unshare) = unshare {
                let mut command = Command::new(unshare);
                command
                    .arg("--user")
                    .arg("--map-users=0:0:4294967295")
                    .arg("--map-groups=0:0:4294967295")
                    .arg("--")
                    .arg(&bwrap)
                    .args(&args);
                command
            } else {
                let mut command = Command::new(&bwrap);
                command.arg("--unshare-all");
                command.args(&args);
                command
            };
            let status = command
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            // SAFETY: closing the probe memfd after the probe child exited.
            unsafe { libc::close(fd) };
            status.map(|status| status.success()).unwrap_or(false)
        })();
        if !available {
            crate::say!(
                "warning: seccomp is unavailable for lifecycle scripts; continuing without seccomp"
            );
        }
        available
    })
}
