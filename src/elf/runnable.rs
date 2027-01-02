//! Checking that a bare executable ELF runs on this host.

use anyhow::Result;
use std::path::Path;

use super::header::is_elf;
use super::host_machine;
use super::info::{elf_info, ElfInfo};
use super::target::machine_name;

/// Reads a bare executable ELF and checks that this host can run it.
pub(crate) fn runnable_elf(path: &Path) -> Result<Option<ElfInfo>> {
    use goblin::elf::header::{ET_CORE, ET_DYN, ET_EXEC, ET_REL};
    if !is_elf(path) {
        return Ok(None);
    }
    let info = elf_info(path)
        .ok_or_else(|| anyhow::anyhow!("cannot read the ELF header of {}", path.display()))?;
    if info.e_type == ET_REL {
        anyhow::bail!(
            "{} is a relocatable object, not an executable",
            path.display()
        );
    }
    if info.e_type == ET_CORE {
        anyhow::bail!("{} is an ELF core dump, not an executable", path.display());
    }
    if info.e_type != ET_EXEC && info.e_type != ET_DYN {
        anyhow::bail!(
            "{} is not an executable ELF (e_type {})",
            path.display(),
            info.e_type
        );
    }
    if info.e_type == ET_DYN && info.entry == 0 && info.interpreter.is_none() {
        anyhow::bail!("{} is a shared library, not an executable", path.display());
    }
    let host_bits = usize::BITS as u8;
    if info.bits != host_bits {
        anyhow::bail!(
            "{} is a {}-bit ELF, but this host runs {}-bit programs",
            path.display(),
            info.bits,
            host_bits
        );
    }
    let host = host_machine();
    if host == 0 {
        anyhow::bail!(
            "cannot check a bare ELF architecture on {}",
            std::env::consts::ARCH
        );
    }
    if host != info.machine {
        anyhow::bail!(
            "{} targets ELF machine {} ({}), but this host is {}",
            path.display(),
            info.machine,
            machine_name(info.machine),
            machine_name(host)
        );
    }
    Ok(Some(info))
}
