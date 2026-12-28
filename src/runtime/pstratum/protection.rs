//! Runtime sandbox protections for pstratum: environment sanitization and
//! resource limits.

use std::process::Command;

/// Cap for inherited limits; RLIMIT_INFINITY is replaced by this value, and
/// inherited limits are only tightened, never raised.
const HARD_CAP: libc::rlim_t = 4096;

/// Resource limits to apply for a spawned target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RuntimeLimits {
    pub no_file: u64,
    pub processes: u64,
}

fn inherited_limit(resource: u32) -> Option<u64> {
    let mut rlimit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes into a properly aligned &mut rlimit.
    let rc = unsafe { libc::getrlimit(resource as _, &mut rlimit) };
    if rc != 0 {
        return None;
    }
    let soft = if rlimit.rlim_cur == libc::RLIM_INFINITY {
        HARD_CAP
    } else {
        rlimit.rlim_cur
    };
    let hard = if rlimit.rlim_max == libc::RLIM_INFINITY {
        HARD_CAP
    } else {
        rlimit.rlim_max
    };
    let capped = soft.min(hard).min(HARD_CAP);
    if capped == 0 {
        return None;
    }
    Some(capped)
}

/// Compute runtime limits from inherited rlimits, capped at HARD_CAP; 0 means
/// "do not set".
#[allow(clippy::unnecessary_cast)]
pub(super) fn runtime_limits() -> RuntimeLimits {
    RuntimeLimits {
        no_file: inherited_limit(libc::RLIMIT_NOFILE as u32).unwrap_or(0),
        processes: inherited_limit(libc::RLIMIT_NPROC as u32).unwrap_or(0),
    }
}

const DANGEROUS_ENV_VARS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "LD_DEBUG",
    "LD_DEBUG_OUTPUT",
    "LD_PROFILE",
    "LD_USE_LOAD_BIAS",
    "GCONV_PATH",
    "GETCONF_DIR",
    "HOSTALIASES",
    "LOCALDOMAIN",
    "LOCPATH",
    "MALLOC_TRACE",
    "NIS_PATH",
    "NLSPATH",
    "RESOLV_HOST_CONF",
    "RES_OPTIONS",
    "PYTHONPATH",
    "PYTHONHOME",
    "PERL5LIB",
    "PERL5OPT",
    "RUBYLIB",
    "RUBYOPT",
    "NODE_PATH",
    "TMPDIR",
    "TMP",
    "TEMP",
];

/// Strip loader/interpreter injection variables from the child environment;
/// PATH is kept, TMPDIR is no longer kept (callers must set it explicitly if
/// needed).
pub(super) fn sanitize_environment(command: &mut Command) {
    for name in DANGEROUS_ENV_VARS {
        command.env_remove(name);
    }
}

/// Human-readable list of protections applied to the target.
pub(super) fn protection_labels(limits: RuntimeLimits, privileged_target: bool) -> Vec<String> {
    let mut labels = vec!["env_sanitized".to_string()];
    if !privileged_target {
        labels.push("no_new_privs".to_string());
        labels.push("capabilities_cleared".to_string());
    }
    labels.push("seccomp_minimal".to_string());
    if limits.no_file > 0 {
        labels.push(format!("rlimit_nofile={}", limits.no_file));
    }
    if limits.processes > 0 {
        labels.push(format!("rlimit_nproc={}", limits.processes));
    }
    labels
}

fn set_limit(resource: u32, value: u64) -> std::io::Result<()> {
    let rlimit = libc::rlimit {
        rlim_cur: value as libc::rlim_t,
        rlim_max: value as libc::rlim_t,
    };
    // SAFETY: setrlimit reads a properly aligned &rlimit.
    let rc = unsafe { libc::setrlimit(resource as _, &rlimit) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Apply rlimits to the current process (must run in the forked child before
/// exec). Values of 0 are skipped.
#[allow(clippy::unnecessary_cast)]
pub(super) fn apply_runtime_limits(limits: RuntimeLimits) -> std::io::Result<()> {
    if limits.no_file > 0 {
        set_limit(libc::RLIMIT_NOFILE as u32, limits.no_file)?;
    }
    if limits.processes > 0 {
        set_limit(libc::RLIMIT_NPROC as u32, limits.processes)?;
    }
    Ok(())
}

/// Linux capability v3 header/data layout used by the capset syscall.
#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const CAP_HEADER_VERSION: u32 = 0x2008_0522;
const PR_CAP_AMBIENT: libc::c_int = 47;
const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;

/// seccomp filter constants.
const SECCOMP_MODE_FILTER: libc::c_int = 2;

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const super::seccomp::SockFilter,
}

#[cfg(target_arch = "x86_64")]
const SYS_KEXEC_FILE_LOAD: i64 = libc::SYS_kexec_file_load;
#[cfg(target_arch = "aarch64")]
const SYS_KEXEC_FILE_LOAD: i64 = 294;

/// Syscalls blocked by the minimal filter.
#[cfg(target_arch = "x86_64")]
const BLOCKED_SYSCALLS: &[i64] = &[
    libc::SYS_kexec_load,
    SYS_KEXEC_FILE_LOAD,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_reboot,
    libc::SYS_acct,
    libc::SYS_iopl,
    libc::SYS_ioperm,
];

#[cfg(not(target_arch = "x86_64"))]
const BLOCKED_SYSCALLS: &[i64] = &[
    libc::SYS_kexec_load,
    SYS_KEXEC_FILE_LOAD,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_reboot,
    libc::SYS_acct,
];

/// Install a seccomp-bpf filter: kill on arch mismatch, EPERM for blocked
/// syscalls, and allow all others.
pub(super) fn install_minimal_seccomp() -> std::io::Result<()> {
    let prog = super::seccomp::build_filter(BLOCKED_SYSCALLS);
    let prog = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    // SAFETY: prctl copies the fixed-length filter program synchronously.
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER as libc::c_ulong,
            &prog as *const SockFprog as libc::c_ulong,
            0u64,
            0u64,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Apply the pre-exec sandbox: no_new_privs + capability wipe for unprivileged
/// targets, then seccomp and rlimits. Call in the forked child before exec.
pub(super) fn apply_child_protections(
    limits: RuntimeLimits,
    privileged_target: bool,
    seccomp_installed: bool,
) -> std::io::Result<()> {
    if !privileged_target {
        // SAFETY: prctl with PR_SET_NO_NEW_PRIVS takes no pointer args.
        let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }

        // Clear ambient capabilities.
        // SAFETY: PR_CAP_AMBIENT_CLEAR_ALL ignores operand pointers.
        let rc = unsafe { libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }

        // Zero effective/permitted/inheritable sets via capset.
        let header = CapHeader {
            version: CAP_HEADER_VERSION,
            pid: 0,
        };
        let data = [CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }; 2];
        // SAFETY: capset reads header + two CapData entries from properly
        // aligned stack memory.
        let rc = unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }

    if !seccomp_installed {
        install_minimal_seccomp()?;
    }
    apply_runtime_limits(limits)
}
