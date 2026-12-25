//! RPM file capability text parsing.

use anyhow::{bail, Result};

pub(super) fn parse_capability_text(text: &str) -> Result<Vec<u8>> {
    let (cap_list, flags) = text.split_once('=').ok_or_else(|| {
        anyhow::anyhow!("RPM file capability entry has no flag separator: {text:?}")
    })?;
    let flags = flags.trim();
    if flags.is_empty()
        || !flags
            .chars()
            .all(|character| matches!(character, 'e' | 'p' | 'i'))
    {
        bail!("RPM file capability entry has invalid flags: {text:?}");
    }
    let mut permitted = [0u32; 2];
    let mut inheritable = [0u32; 2];
    for raw_name in cap_list.split(',') {
        let name = raw_name.trim();
        let lower = name.to_ascii_lowercase();
        let suffix = lower.strip_prefix("cap_").unwrap_or(&lower);
        let index = capability_number(suffix).ok_or_else(|| {
            anyhow::anyhow!("RPM file capability entry has an unknown capability: {name:?}")
        })?;
        let word = (index / 32) as usize;
        let bit = 1u32 << (index % 32);
        if flags.contains('p') {
            permitted[word] |= bit;
        }
        if flags.contains('i') {
            inheritable[word] |= bit;
        }
    }
    let magic: u32 = 0x0200_0000 | u32::from(flags.contains('e'));
    let mut value = Vec::with_capacity(20);
    value.extend_from_slice(&magic.to_le_bytes());
    value.extend_from_slice(&permitted[0].to_le_bytes());
    value.extend_from_slice(&inheritable[0].to_le_bytes());
    value.extend_from_slice(&permitted[1].to_le_bytes());
    value.extend_from_slice(&inheritable[1].to_le_bytes());
    crate::file_capability::validate_capability_xattr(&value)
        .map_err(|reason| anyhow::anyhow!("RPM file capability xattr is invalid: {reason}"))?;
    Ok(value)
}

pub(super) fn capability_number(name: &str) -> Option<u32> {
    const NAMES: [&str; 41] = [
        "chown",
        "dac_override",
        "dac_read_search",
        "fowner",
        "fsetid",
        "kill",
        "setgid",
        "setuid",
        "setpcap",
        "linux_immutable",
        "net_bind_service",
        "net_broadcast",
        "net_admin",
        "net_raw",
        "ipc_lock",
        "ipc_owner",
        "sys_module",
        "sys_rawio",
        "sys_chroot",
        "sys_ptrace",
        "sys_pacct",
        "sys_admin",
        "sys_boot",
        "sys_nice",
        "sys_resource",
        "sys_time",
        "sys_tty_config",
        "mknod",
        "lease",
        "audit_write",
        "audit_control",
        "setfcap",
        "mac_override",
        "mac_admin",
        "syslog",
        "wake_alarm",
        "block_suspend",
        "audit_read",
        "perfmon",
        "bpf",
        "checkpoint_restore",
    ];
    NAMES
        .iter()
        .position(|candidate| *candidate == name)
        .map(|index| index as u32)
}
