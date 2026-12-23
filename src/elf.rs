//! ELF inspection: dependencies, run paths and the edges recorded for a package.

use anyhow::Result;
use std::io::Read;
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
    pub(crate) runpath: Option<Vec<String>>,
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
    if size == 0 || size > ELF_READ_LIMIT || size > usize::MAX as u64 {
        return None;
    }
    if !root_owned_without_group_write(&file_metadata) {
        let mut data = Vec::new();
        let mut reader = &file;
        reader.read_to_end(&mut data).ok()?;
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
    let mut runpath = None;
    let mut soname = None;
    if let Some(dynamic) = &elf.dynamic {
        for entry in &dynamic.dyns {
            let value = elf.dynstrtab.get_at(entry.d_val as usize);
            match entry.d_tag {
                goblin::elf::dynamic::DT_RUNPATH | goblin::elf::dynamic::DT_RPATH => {
                    runpath = value.map(|text| text.split(':').map(String::from).collect());
                }
                goblin::elf::dynamic::DT_SONAME => {
                    soname = value.map(String::from);
                }
                _ => {}
            }
        }
    }
    Some(ElfInfo {
        bits: if elf.is_64 { 64 } else { 32 },
        machine: elf.header.e_machine,
        e_type: elf.header.e_type,
        entry: elf.entry,
        needed,
        runpath,
        soname,
        interpreter: elf.interpreter.map(|value| value.to_string()),
    })
}

/// Host architecture as an ELF machine number, when it is one this build knows.
fn host_machine() -> Option<u16> {
    use goblin::elf::header::{
        EM_386, EM_AARCH64, EM_ARM, EM_LOONGARCH, EM_PPC64, EM_RISCV, EM_S390, EM_X86_64,
    };
    match std::env::consts::ARCH {
        "x86_64" => Some(EM_X86_64),
        "x86" => Some(EM_386),
        "aarch64" => Some(EM_AARCH64),
        "arm" => Some(EM_ARM),
        "riscv64" => Some(EM_RISCV),
        "loongarch64" => Some(EM_LOONGARCH),
        "powerpc64" => Some(EM_PPC64),
        "s390x" => Some(EM_S390),
        _ => None,
    }
}

/// Reads a bare executable ELF and checks that this host can run it.
pub(crate) fn runnable_elf(path: &Path) -> Result<Option<ElfInfo>> {
    use goblin::elf::header::{ET_CORE, ET_DYN, ET_EXEC, ET_REL};
    if !is_elf(path) {
        return Ok(None);
    }
    let info = elf_info(path).ok_or_else(|| {
        anyhow::anyhow!(
            "cannot read the ELF header of {} (the file may be larger than 64 MiB)",
            path.display()
        )
    })?;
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
    match host_machine() {
        Some(machine) if machine == info.machine => Ok(Some(info)),
        Some(_) => anyhow::bail!(
            "{} targets ELF machine {}, but this host is {}",
            path.display(),
            info.machine,
            std::env::consts::ARCH
        ),
        None => anyhow::bail!(
            "cannot check a bare ELF architecture on {}",
            std::env::consts::ARCH
        ),
    }
}

#[cfg(test)]
pub(crate) fn dynamic_elf_for_tests() -> PathBuf {
    // A statically linked test binary has no NEEDED entries of its own. Use a
    // real dynamically linked system ELF to keep the dependency-closure tests
    // meaningful without depending on the test runner's link mode.
    const CANDIDATES: &[&str] = &[
        "/usr/bin/env",
        "/bin/sh",
        "/usr/bin/python3",
        "/usr/bin/perl",
        "/lib/aarch64-linux-gnu/libc.so.6",
        "/lib/x86_64-linux-gnu/libc.so.6",
        "/usr/lib/aarch64-linux-gnu/libc.so.6",
        "/usr/lib/x86_64-linux-gnu/libc.so.6",
    ];
    for candidate in CANDIDATES {
        let path = PathBuf::from(candidate);
        if elf_info(&path).is_some_and(|info| !info.needed.is_empty() && info.interpreter.is_some())
        {
            return path;
        }
    }
    panic!(
        "tests need a dynamically linked system ELF; tried {}",
        CANDIDATES.join(", ")
    );
}

pub(crate) fn elf_needed(path: &Path) -> Option<(Vec<String>, Vec<PathBuf>, u8)> {
    let info = elf_info(path)?;
    let runpath = info
        .runpath
        .unwrap_or_default()
        .into_iter()
        .map(PathBuf::from)
        .collect();
    Some((info.needed, runpath, info.bits))
}

pub(crate) fn elf_interpreter(path: &Path) -> Option<String> {
    let info = elf_info(path)?;
    let value = info.interpreter?;
    Path::new(&value)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
}

pub(crate) fn host_library_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = ldconfig_library_candidates()
        .into_values()
        .flatten()
        .filter_map(|path| Path::new(&path).canonicalize().ok())
        .filter_map(|path| path.parent().map(|dir| dir.to_path_buf()))
        .collect();
    dirs.sort();
    dirs.dedup();
    dirs
}

pub(crate) fn runpath_is_isolated(store: &Path, entry: &str, host_dirs: &[PathBuf]) -> bool {
    if entry.starts_with('$') {
        // Accepts only `$ORIGIN` without parent components.
        return (entry == "$ORIGIN" || entry.starts_with("$ORIGIN/"))
            && !entry.split('/').any(|part| part == "..");
    }
    let entry = Path::new(entry);
    if !entry.is_absolute()
        || entry
            .components()
            .any(|part| part == std::path::Component::ParentDir)
    {
        return false;
    }
    if entry.starts_with(store) {
        return true;
    }
    // Rejects host library directories and shared writable directories.
    if host_dirs.is_empty() {
        return false;
    }
    if host_dirs.iter().any(|dir| entry.starts_with(dir)) {
        return false;
    }
    !["/tmp", "/var/tmp", "/dev/shm", "/run"]
        .iter()
        .any(|dir| entry.starts_with(dir))
}

pub(crate) fn store_path_for(store: &Path, absolute: &str) -> PathBuf {
    store.join(absolute.trim_start_matches('/'))
}

pub(crate) fn elf_soname(path: &Path) -> Option<String> {
    elf_info(path)?.soname
}

pub(crate) fn file_provides_soname(
    store: &Path,
    files: &[crate::recipe::ManifestFile],
    lib: &str,
) -> bool {
    files.iter().any(|file| {
        Path::new(&file.path)
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name == lib)
            && elf_soname(&store_path_for(store, &file.path)).as_deref() == Some(lib)
    })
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn ldconfig_candidate_selection_filters_by_elf_architecture() {
        let work = tempfile::tempdir().unwrap();
        let source = dynamic_elf_for_tests();
        let info = elf_info(&source).expect("host ELF header");
        let right = work.path().join("libdemo.so.1");
        let wrong = work.path().join("libdemo-wrong.so.1");
        std::fs::copy(&source, &right).unwrap();
        std::fs::copy(&source, &wrong).unwrap();
        let mut bytes = std::fs::read(&wrong).unwrap();
        let wrong_machine = info.machine.wrapping_add(1);
        bytes[18..20].copy_from_slice(&wrong_machine.to_le_bytes());
        std::fs::write(&wrong, bytes).unwrap();
        let patched = elf_info(&wrong).expect("patched ELF header");
        assert_eq!(patched.machine, wrong_machine);

        let mut candidates = HashMap::new();
        candidates.insert(
            "libdemo.so.1".to_string(),
            vec![
                wrong.to_string_lossy().to_string(),
                right.to_string_lossy().to_string(),
            ],
        );
        let found = find_ldconfig_library(
            &candidates,
            "libdemo.so.1",
            "libdemo.so.1",
            info.bits,
            info.machine,
        )
        .expect("matching architecture");
        assert_eq!(found, right);
    }

    #[test]
    fn ldconfig_candidate_selection_returns_none_for_wrong_architectures_only() {
        let work = tempfile::tempdir().unwrap();
        let source = dynamic_elf_for_tests();
        let info = elf_info(&source).expect("host ELF header");
        let wrong = work.path().join("libdemo-wrong.so.1");
        std::fs::copy(&source, &wrong).unwrap();
        let mut bytes = std::fs::read(&wrong).unwrap();
        let wrong_machine = info.machine.wrapping_add(1);
        bytes[18..20].copy_from_slice(&wrong_machine.to_le_bytes());
        std::fs::write(&wrong, bytes).unwrap();

        // The only candidate is for a different architecture, so no library is
        // selected even though the soname matches.
        let mut candidates = HashMap::new();
        candidates.insert(
            "libdemo.so.1".to_string(),
            vec![wrong.to_string_lossy().to_string()],
        );
        assert!(find_ldconfig_library(
            &candidates,
            "libdemo.so.1",
            "libdemo.so.1",
            info.bits,
            info.machine,
        )
        .is_none());

        // With multiple candidates, the architecture-matching one is chosen
        // even when listed after mismatched entries.
        let right = work.path().join("libdemo-right.so.1");
        std::fs::copy(&source, &right).unwrap();
        candidates
            .get_mut("libdemo.so.1")
            .unwrap()
            .push(right.to_string_lossy().to_string());
        let found = find_ldconfig_library(
            &candidates,
            "libdemo.so.1",
            "libdemo.so.1",
            info.bits,
            info.machine,
        )
        .expect("matching architecture among candidates");
        assert_eq!(found, right);
    }
}
