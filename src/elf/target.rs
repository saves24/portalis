//! Host ELF architecture compatibility checks.

use std::path::Path;

use super::info::elf_info;

/// ELF e_machine value for the host this binary targets; 0 when unknown.
pub(crate) fn host_machine() -> u16 {
    if cfg!(target_arch = "x86_64") {
        62
    } else if cfg!(target_arch = "aarch64") {
        183
    } else if cfg!(target_arch = "arm") {
        40
    } else if cfg!(target_arch = "x86") {
        3
    } else if cfg!(target_arch = "riscv64") {
        243
    } else {
        0
    }
}

pub(super) fn machine_name(machine: u16) -> &'static str {
    match machine {
        62 => "x86_64",
        183 => "aarch64",
        40 => "ARM",
        3 => "x86",
        243 => "RISC-V",
        _ => "unknown",
    }
}

/// Rejects a stage that contains ELF files for another architecture.
pub(crate) fn ensure_compatible_tree(root: &Path) -> anyhow::Result<()> {
    let host = host_machine();
    if host == 0 {
        return Ok(());
    }
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        // Skip architecture checks under usr/share; it holds arch-independent data.
        let rel = entry.path().strip_prefix(root).unwrap_or(entry.path());
        if rel.starts_with("usr/share") {
            continue;
        }
        let Some(info) = elf_info(entry.path()) else {
            continue;
        };
        if info.machine != host {
            anyhow::bail!(
                "package contains a {} ELF file, but this host is {}: {}",
                machine_name(info.machine),
                machine_name(host),
                entry.path().display()
            );
        }
    }
    Ok(())
}
