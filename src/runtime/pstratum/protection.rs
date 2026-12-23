//! Runtime sandbox protections for pstratum: environment sanitization and
//! resource limits. seccomp/capabilities are handled by a later task.

use std::process::Command;

/// Cap applied to inherited limits; RLIMIT_INFINITY or unattainable caps are
/// replaced by this value when sane, otherwise the limit is unset (0).
/// Inherited limits are only tightened, never raised.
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
    // Only tighten: never raise a limit above what the parent already had.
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

/// Compute runtime limits from inherited rlimits, capped at 4096. Inherited
/// limits are only tightened, never raised (e.g. soft=512, hard=1M stays 512).
/// A limit of 0 means "do not set" (e.g. RLIM_INFINITY handled via cap, or
/// getrlimit failure).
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
];

/// Strip loader/interpreter injection variables from the child environment.
/// TMPDIR and PATH are intentionally kept.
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

// ---------------------------------------------------------------------------
// pre_exec sandbox: no_new_privs, capability clearing, minimal seccomp-bpf.
// ---------------------------------------------------------------------------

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

/// seccomp filter constants (avoid depending on linux/seccomp.h).
const SECCOMP_MODE_FILTER: libc::c_int = 2;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

// BPF instruction classes/ops.
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64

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

/// Compile a fixed seccomp-bpf filter that kills the process on arch
/// mismatch, allows only the blocked-list's complements via JEQ skips, and
/// returns EPERM for every blocked syscall.
fn install_minimal_seccomp() -> std::io::Result<()> {
    const N: usize = 6 + BLOCKED_SYSCALLS.len();
    let n = BLOCKED_SYSCALLS.len();
    // Layout: arch load/check/kill, nr load, one JEQ per blocked syscall
    // (match jumps to ERRNO, mismatch falls through), ALLOW, ERRNO(EPERM).
    let mut prog: [SockFilter; N] = [SockFilter {
        code: 0,
        jt: 0,
        jf: 0,
        k: 0,
    }; N];
    let mut i = 0;
    prog[i] = SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 4,
    };
    i += 1;
    prog[i] = SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1,
        jf: 0,
        k: AUDIT_ARCH,
    };
    i += 1;
    prog[i] = SockFilter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    };
    i += 1;
    prog[i] = SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    };
    i += 1;
    for (idx, nr) in BLOCKED_SYSCALLS.iter().enumerate() {
        prog[i] = SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: (n - idx) as u8,
            jf: 0,
            k: *nr as u32,
        };
        i += 1;
    }
    prog[i] = SockFilter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    };
    i += 1;
    prog[i] = SockFilter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO | (libc::EPERM as u32),
    };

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

/// Apply the full pre-exec sandbox: no_new_privs + capability wipe for
/// unprivileged targets, then seccomp and rlimits for everyone.
/// Must be called in the forked child, immediately before exec.
pub(super) fn apply_child_protections(
    limits: RuntimeLimits,
    privileged_target: bool,
) -> std::io::Result<()> {
    if !privileged_target {
        // SAFETY: prctl with PR_SET_NO_NEW_PRIVS takes no pointer args.
        let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }

        // Clear ambient capabilities.
        // SAFETY: PR_CAP_AMBIENT_CLEAR_ALL ignores operand pointers.
        let rc = unsafe {
            libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)
        };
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

    install_minimal_seccomp()?;
    apply_runtime_limits(limits)
}
