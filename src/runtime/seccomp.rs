//! Shared seccomp-bpf builder: a minimal deny-list filter that returns EPERM
//! (never kills the process) for blocked syscalls, kills on architecture
//! mismatch, and allows everything else.

/// cBPF instruction, matching the kernel's sock_filter layout.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

// seccomp data return values.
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

/// BPF_RET instruction (return action in `k`).
const BPF_RET: u16 = 0x06;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64

/// Build a seccomp-bpf program from a deny list: kill on arch mismatch,
/// EPERM for each blocked syscall number, allow everything else.
pub(crate) fn build_filter(blocked: &[i64]) -> Vec<SockFilter> {
    let n = blocked.len();
    // Layout: arch load/check/kill, nr load, one JEQ per blocked syscall,
    // ALLOW, ERRNO(EPERM).
    let mut prog: Vec<SockFilter> = Vec::with_capacity(6 + n);
    prog.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 4,
    });
    prog.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1,
        jf: 0,
        k: AUDIT_ARCH,
    });
    prog.push(SockFilter {
        code: BPF_RET,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });
    prog.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    });
    for (idx, nr) in blocked.iter().enumerate() {
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: (n - idx) as u8,
            jf: 0,
            k: *nr as u32,
        });
    }
    prog.push(SockFilter {
        code: BPF_RET,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    prog.push(SockFilter {
        code: BPF_RET,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO | (libc::EPERM as u32),
    });
    prog
}

/// Serialize a filter program into raw cBPF bytes for writing into a
/// memfd/pipe handed to `bwrap --seccomp`.
#[allow(dead_code)]
pub(crate) fn filter_bytes(filter: &[SockFilter]) -> Vec<u8> {
    let mut out = Vec::with_capacity(std::mem::size_of_val(filter));
    for inst in filter {
        out.extend_from_slice(&inst.code.to_ne_bytes());
        out.push(inst.jt);
        out.push(inst.jf);
        out.extend_from_slice(&inst.k.to_ne_bytes());
    }
    out
}

/// Close inherited file descriptors 3 and above in the forked child before
/// exec. Prefers close_range(2); on ENOSYS falls back to getrlimit
/// (RLIMIT_NOFILE) + per-fd close up to 65536. Callable from pre_exec: only
/// async-signal safe syscalls, no heap allocation.
pub(crate) fn close_inherited_fds() -> std::io::Result<()> {
    // SAFETY: close_range takes three primitive arguments; no pointers.
    let rc = unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) };
    if rc == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() != Some(libc::ENOSYS) {
        return Err(error);
    }
    let mut rlimit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes into a properly aligned &mut rlimit.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlimit) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let limit = rlimit.rlim_cur.min(65536) as u32;
    let mut fd = 3u32;
    while fd < limit {
        // SAFETY: close takes a single fd int.
        let rc = unsafe { libc::close(fd as libc::c_int) };
        if rc != 0 {
            let error = std::io::Error::last_os_error();
            match error.raw_os_error() {
                // Already-closed or interrupted: keep scanning.
                Some(libc::EBADF) | Some(libc::EINTR) => {}
                _ => return Err(error),
            }
        }
        fd += 1;
    }
    Ok(())
}
