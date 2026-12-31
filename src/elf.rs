//! ELF inspection: dependencies, run paths and the edges recorded for a package.

use anyhow::Result;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;

pub(crate) const VDSO_SONAMES: [&str; 2] = ["linux-vdso.so.1", "linux-gate.so.1"];

pub(crate) fn is_vdso(lib: &str) -> bool {
    VDSO_SONAMES.contains(&lib)
}

pub(crate) fn ldconfig_library_candidates() -> std::collections::HashMap<String, Vec<String>> {
    let mut map: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    let Some(ldconfig) = crate::util::trusted_program("ldconfig") else {
        return map;
    };
    let Ok(output) = Command::new(ldconfig).env_clear().arg("-p").output() else {
        return map;
    };
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let line = line.trim();
        let Some((name, rest)) = line.split_once(' ') else {
            continue;
        };
        let Some((_, path)) = rest.rsplit_once("=> ") else {
            continue;
        };
        let path = path.trim().to_string();
        let entry = map.entry(name.to_string()).or_default();
        if !entry.iter().any(|existing| existing == &path) {
            entry.push(path);
        }
    }
    map
}

pub(crate) fn find_ldconfig_library(
    candidates: &std::collections::HashMap<String, Vec<String>>,
    needed: &str,
    base: &str,
    bits: u8,
    machine: u16,
) -> Option<PathBuf> {
    for key in [needed, base] {
        let Some(paths) = candidates.get(key) else {
            continue;
        };
        for path in paths {
            let candidate = PathBuf::from(path);
            let resolved = candidate
                .canonicalize()
                .unwrap_or_else(|_| candidate.clone());
            if let Some(info) = elf_info(&resolved) {
                if info.bits == bits && info.machine == machine {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

/// Fields the manager reads from an ELF file.
pub(crate) struct ElfInfo {
    pub(crate) bits: u8,
    pub(crate) machine: u16,
    pub(crate) e_type: u16,
    pub(crate) entry: u64,
    pub(crate) needed: Vec<String>,
    pub(crate) soname: Option<String>,
    pub(crate) interpreter: Option<String>,
}

/// A binary above this size is not read. ELF headers and the dynamic section
/// live in the first pages; a larger build artifact is not worth a full read.
const ELF_READ_LIMIT: u64 = 64 * 1024 * 1024;

pub(crate) fn elf_info(path: &Path) -> Option<ElfInfo> {
    // A file above the size ceiling is left unread and answers "unknown".
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if !metadata.file_type().is_file() {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let file_metadata = file.metadata().ok()?;
    if !file_metadata.file_type().is_file() {
        return None;
    }
    let size = file_metadata.len();
    if size == 0 || size > usize::MAX as u64 {
        return None;
    }
    if size > ELF_READ_LIMIT {
        return parse_elf_streaming(&file, size);
    }
    if !root_owned_without_group_write(&file_metadata) {
        let mut data = Vec::new();
        let mut reader = std::io::Read::take(&file, size);
        std::io::Read::read_to_end(&mut reader, &mut data).ok()?;
        return parse_elf(&data);
    }
    // Read-only private mapping; unmapped before return.
    // Safety: the mapping is read-only, private, and unmapped before return.
    let data = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            size as usize,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        )
    };
    if data == libc::MAP_FAILED {
        return None;
    }
    // Safety: data is the live mapping created above, with exactly size bytes.
    let bytes = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), size as usize) };
    let info = parse_elf(bytes);
    // Safety: the mapping was created above and is no longer referenced.
    unsafe {
        libc::munmap(data, size as usize);
    }
    info
}

fn root_owned_without_group_write(metadata: &std::fs::Metadata) -> bool {
    metadata.uid() == 0 && metadata.mode() & 0o022 == 0
}

fn parse_elf(bytes: &[u8]) -> Option<ElfInfo> {
    let elf = goblin::elf::Elf::parse(bytes).ok()?;
    let needed = elf.libraries.iter().map(|name| name.to_string()).collect();
    let mut soname = None;
    if let Some(dynamic) = &elf.dynamic {
        for entry in &dynamic.dyns {
            let value = elf.dynstrtab.get_at(entry.d_val as usize);
            if entry.d_tag == goblin::elf::dynamic::DT_SONAME {
                soname = value.map(String::from);
            }
        }
    }
    Some(ElfInfo {
        bits: if elf.is_64 { 64 } else { 32 },
        machine: elf.header.e_machine,
        e_type: elf.header.e_type,
        entry: elf.entry,
        needed,
        soname,
        interpreter: elf.interpreter.map(|value| value.to_string()),
    })
}

struct Seg {
    p_vaddr: u64,
    p_offset: u64,
    p_filesz: u64,
}

/// Streaming parse for files above [`ELF_READ_LIMIT`]: reads only the ELF
/// header, program headers, PT_INTERP and PT_DYNAMIC via pread, resolving
/// dynstr through PT_LOAD segments. Conservative: any surprise answers None.
fn parse_elf_streaming(file: &std::fs::File, size: u64) -> Option<ElfInfo> {
    use std::os::unix::fs::FileExt;

    const MAX_PHNUM: u64 = 4096;
    const MAX_DYNAMIC_BYTES: u64 = 1024 * 1024;
    const MAX_STRING: u64 = 4096;
    const MAX_DYNSTR: u64 = 16 * 1024 * 1024;

    let mut ident = [0u8; 16];
    file.read_exact_at(&mut ident, 0).ok()?;
    if &ident[..4] != b"\x7fELF" || ident[5] != 1 {
        return None;
    }
    let is64 = match ident[4] {
        2 => true,
        1 => false,
        _ => return None,
    };

    let mut hdr = [0u8; 64];
    file.read_exact_at(&mut hdr, 16).ok()?;
    let e_type = u16::from_le_bytes(hdr[0..2].try_into().ok()?);
    let e_machine = u16::from_le_bytes(hdr[2..4].try_into().ok()?);
    let entry = if is64 {
        u64::from_le_bytes(hdr[8..16].try_into().ok()?)
    } else {
        u64::from(u32::from_le_bytes(hdr[8..12].try_into().ok()?))
    };
    let e_phoff = if is64 {
        u64::from_le_bytes(hdr[16..24].try_into().ok()?)
    } else {
        u64::from(u32::from_le_bytes(hdr[12..16].try_into().ok()?))
    };
    let e_phentsize = if is64 {
        u16::from_le_bytes(hdr[38..40].try_into().ok()?)
    } else {
        u16::from_le_bytes(hdr[26..28].try_into().ok()?)
    };
    let e_phnum = if is64 {
        u16::from_le_bytes(hdr[40..42].try_into().ok()?)
    } else {
        u16::from_le_bytes(hdr[28..30].try_into().ok()?)
    };
    let min_phentsize: u16 = if is64 { 56 } else { 32 };
    if u64::from(e_phnum) > MAX_PHNUM || e_phentsize < min_phentsize || e_phoff >= size {
        return None;
    }

    let mut segs: Vec<Seg> = Vec::new();
    let mut interp_offset: Option<(u64, u64)> = None;
    let mut dynamic_offset: Option<(u64, u64)> = None;
    let mut phbuf = vec![0u8; e_phentsize as usize];
    for i in 0..u64::from(e_phnum) {
        let base = e_phoff.checked_add(i.checked_mul(e_phentsize as u64)?)?;
        if base + e_phentsize as u64 > size {
            return None;
        }
        file.read_exact_at(&mut phbuf, base).ok()?;
        let (p_type, p_offset, p_vaddr, p_filesz) = if is64 {
            (
                u32::from_le_bytes(phbuf[0..4].try_into().ok()?),
                u64::from_le_bytes(phbuf[8..16].try_into().ok()?),
                u64::from_le_bytes(phbuf[16..24].try_into().ok()?),
                u64::from_le_bytes(phbuf[32..40].try_into().ok()?),
            )
        } else {
            (
                u32::from_le_bytes(phbuf[0..4].try_into().ok()?),
                u64::from(u32::from_le_bytes(phbuf[4..8].try_into().ok()?)),
                u64::from(u32::from_le_bytes(phbuf[8..12].try_into().ok()?)),
                u64::from(u32::from_le_bytes(phbuf[16..20].try_into().ok()?)),
            )
        };
        if p_filesz > size || p_offset > size.saturating_sub(p_filesz) {
            return None;
        }
        match p_type {
            1 => segs.push(Seg {
                p_vaddr,
                p_offset,
                p_filesz,
            }),
            3 => {
                if p_filesz > MAX_STRING || p_filesz == 0 {
                    return None;
                }
                interp_offset = Some((p_offset, p_filesz));
            }
            2 => {
                if p_filesz > MAX_DYNAMIC_BYTES {
                    return None;
                }
                dynamic_offset = Some((p_offset, p_filesz));
            }
            _ => {}
        }
    }

    let mut needed = Vec::new();
    let mut soname = None;
    if let Some((dyn_off, dyn_filesz)) = dynamic_offset {
        let entry_size: u64 = if is64 { 16 } else { 8 };
        if dyn_filesz % entry_size != 0 {
            return None;
        }
        let mut dynbuf = vec![0u8; dyn_filesz as usize];
        file.read_exact_at(&mut dynbuf, dyn_off).ok()?;
        let mut strtab: Option<u64> = None;
        let mut strsz: Option<u64> = None;
        let mut needed_offsets = Vec::new();
        let mut soname_offset: Option<u64> = None;
        for chunk in dynbuf.chunks_exact(entry_size as usize) {
            let (d_tag, d_val) = if is64 {
                (
                    i64::from_le_bytes(chunk[0..8].try_into().ok()?),
                    u64::from_le_bytes(chunk[8..16].try_into().ok()?),
                )
            } else {
                (
                    i32::from_le_bytes(chunk[0..4].try_into().ok()?) as i64,
                    u64::from(u32::from_le_bytes(chunk[4..8].try_into().ok()?)),
                )
            };
            match d_tag {
                0 => break,
                1 => needed_offsets.push(d_val),
                5 => strtab = Some(d_val),
                10 => strsz = Some(d_val),
                14 => soname_offset = Some(d_val),
                _ => {}
            }
        }
        if let (Some(strtab), Some(strsz)) = (strtab, strsz) {
            if strsz > MAX_DYNSTR {
                return None;
            }
            let dynstr_file_off = vaddr_to_file_offset(&segs, strtab)?;
            if dynstr_file_off > size || strsz > size - dynstr_file_off {
                return None;
            }
            let read_string = |off: u64| -> Option<String> {
                if off >= strsz {
                    return None;
                }
                let start = dynstr_file_off.checked_add(off)?;
                let count = std::cmp::min(
                    MAX_STRING,
                    std::cmp::min(size.saturating_sub(start), strsz - off),
                );
                if count == 0 {
                    return None;
                }
                let mut guard = vec![0u8; count as usize];
                file.read_exact_at(&mut guard, start).ok()?;
                let end = guard.iter().position(|&b| b == 0)?;
                Some(String::from_utf8_lossy(&guard[..end]).into_owned())
            };
            for off in needed_offsets {
                needed.push(read_string(off)?);
            }
            if let Some(off) = soname_offset {
                soname = Some(read_string(off)?);
            }
        } else if !needed_offsets.is_empty() || soname_offset.is_some() {
            return None;
        }
    }

    let mut interpreter = None;
    if let Some((off, filesz)) = interp_offset {
        if off + filesz > size {
            return None;
        }
        let mut buf = vec![0u8; filesz as usize];
        file.read_exact_at(&mut buf, off).ok()?;
        let end = buf.iter().position(|&b| b == 0).unwrap_or(filesz as usize);
        interpreter = Some(String::from_utf8_lossy(&buf[..end]).into_owned());
    }

    Some(ElfInfo {
        bits: if is64 { 64 } else { 32 },
        machine: e_machine,
        e_type,
        entry,
        needed,
        soname,
        interpreter,
    })
}

fn vaddr_to_file_offset(segs: &[Seg], vaddr: u64) -> Option<u64> {
    for seg in segs {
        let end = seg.p_vaddr.checked_add(seg.p_filesz)?;
        if vaddr >= seg.p_vaddr && vaddr < end {
            return Some(seg.p_offset + (vaddr - seg.p_vaddr));
        }
    }
    None
}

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

fn machine_name(machine: u16) -> &'static str {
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


pub(crate) fn elf_header(path: &Path) -> Option<[u8; 18]> {
    use std::io::Read;
    let mut header = [0u8; 18];
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if !metadata.file_type().is_file() {
        return None;
    }
    let mut file = std::fs::File::open(path).ok()?;
    file.read_exact(&mut header).ok()?;
    (&header[..4] == b"\x7fELF").then_some(header)
}

pub(crate) fn is_elf(path: &Path) -> bool {
    elf_header(path).is_some()
}

