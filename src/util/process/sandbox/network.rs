//! The seccomp socket filter for offline steps.

/// Builds the seccomp filter for one offline step. Called before the fork.
pub(crate) fn socket_filter() -> std::io::Result<Vec<libc::sock_filter>> {
    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xc000003e;
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xc00000b7;
    #[cfg(target_arch = "arm")]
    const AUDIT_ARCH: u32 = 0x40000028;
    #[cfg(target_arch = "x86")]
    const AUDIT_ARCH: u32 = 0x40000003;
    #[cfg(target_arch = "riscv64")]
    const AUDIT_ARCH: u32 = 0xc00000f3;
    #[cfg(target_arch = "loongarch64")]
    const AUDIT_ARCH: u32 = 0xc0000102;
    #[cfg(target_arch = "powerpc64")]
    const AUDIT_ARCH: u32 = 0xc0000015;
    #[cfg(target_arch = "s390x")]
    const AUDIT_ARCH: u32 = 0x80000016;
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "powerpc64",
        target_arch = "s390x"
    )))]
    const AUDIT_ARCH: u32 = 0;
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    #[cfg(target_arch = "x86")]
    const SYS_SOCKETCALL: u32 = 102;
    const AF_INET: u32 = libc::AF_INET as u32;
    const AF_INET6: u32 = libc::AF_INET6 as u32;
    const AF_NETLINK: u32 = libc::AF_NETLINK as u32;
    const AF_PACKET: u32 = libc::AF_PACKET as u32;
    const AF_VSOCK: u32 = libc::AF_VSOCK as u32;
    if AUDIT_ARCH == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "socket filtering is not implemented for this architecture",
        ));
    }

    fn ins(code: u32, k: u32) -> libc::sock_filter {
        libc::sock_filter {
            code: code as u16,
            jt: 0,
            jf: 0,
            k,
        }
    }

    fn jump(code: u32, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
        libc::sock_filter {
            code: code as u16,
            jt,
            jf,
            k,
        }
    }

    let load = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
    let jeq = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
    let jset = libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K;
    let ret = libc::BPF_RET | libc::BPF_K;

    let mut filter = vec![
        ins(load, 4),
        jump(jeq, 1, 0, AUDIT_ARCH),
        ins(ret, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32),
        ins(load, 0),
        jump(jset, 0, 1, X32_SYSCALL_BIT),
        ins(ret, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32),
    ];
    // syscalls that can create a socket without entering SYS_socket
    #[cfg(target_arch = "x86")]
    let denied = vec![
        libc::SYS_io_uring_setup as u32,
        libc::SYS_io_uring_enter as u32,
        libc::SYS_io_uring_register as u32,
        SYS_SOCKETCALL,
    ];
    #[cfg(not(target_arch = "x86"))]
    let denied = vec![
        libc::SYS_io_uring_setup as u32,
        libc::SYS_io_uring_enter as u32,
        libc::SYS_io_uring_register as u32,
    ];
    for syscall in denied {
        filter.push(jump(jeq, 0, 1, syscall));
        filter.push(ins(ret, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32));
    }
    let socket_jump = filter.len();
    filter.push(jump(jeq, 0, 0, libc::SYS_socket as u32));
    let family_offset = if cfg!(target_endian = "big") { 20 } else { 16 };
    filter.push(ins(load, family_offset));
    for family in [AF_INET, AF_INET6, AF_NETLINK, AF_PACKET, AF_VSOCK] {
        filter.push(jump(jeq, 0, 1, family));
        filter.push(ins(ret, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32));
    }
    filter.push(ins(ret, libc::SECCOMP_RET_ALLOW));
    let allow = filter.len() - 1;
    filter[socket_jump].jf = (allow - socket_jump - 1) as u8;
    Ok(filter)
}

/// Blocks IPv4, IPv6, netlink, packet and vsock sockets in the calling process.
///
/// # Safety
///
/// Must run between fork and exec. `filter` was built before the fork and stays
/// alive in the child. The filter is installed for this process and its children
/// and cannot be removed afterwards.
pub(crate) fn install_socket_filter(filter: &mut [libc::sock_filter]) -> std::io::Result<()> {
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // Safety: both prctl calls configure this process only.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &program as *const libc::sock_fprog,
        ) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}
