//! Host shared libraries discovered through ldconfig.

use std::path::PathBuf;
use std::process::Command;

use super::info::elf_info;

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
