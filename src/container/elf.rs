//! ELF closure over a container plan.

use anyhow::Result;
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};

use super::plan::{PlanEntry, PlanEntryKind};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct ElfClosure {
    pub(crate) entries: Vec<PlanEntry>,
    pub(crate) missing: Vec<String>,
}

pub(crate) fn close(entries: Vec<PlanEntry>, roots: &[PathBuf]) -> Result<ElfClosure> {
    if roots.is_empty() {
        return Ok(ElfClosure {
            entries,
            missing: Vec::new(),
        });
    }
    let by_name = provider_map(&entries);
    let by_target: BTreeMap<String, PlanEntry> = entries
        .iter()
        .map(|entry| (entry.target.clone(), entry.clone()))
        .collect();
    let mut queue = VecDeque::new();
    let mut missing = Vec::new();
    for root in roots {
        let key = root.to_string_lossy().to_string();
        match by_target.get(&key) {
            Some(entry) => queue.push_back(entry.clone()),
            None => missing.push(key),
        }
    }
    let mut kept: BTreeMap<String, PlanEntry> = BTreeMap::new();
    while let Some(entry) = queue.pop_front() {
        if kept.contains_key(&entry.target) {
            continue;
        }
        kept.insert(entry.target.clone(), entry.clone());
        if let PlanEntryKind::Symlink { target } = &entry.kind {
            for alias in &entries {
                if basename(&alias.target) == basename(target) {
                    queue.push_back(alias.clone());
                }
            }
            continue;
        }
        let Some(info) = crate::elf::elf_info(&entry.source) else {
            continue;
        };
        for needed in info.needed {
            if crate::elf::is_vdso(&needed) {
                continue;
            }
            match provider(&by_name, &needed) {
                Some(provider) => queue.push_back(provider.clone()),
                None => missing.push(needed.clone()),
            }
            for entry in &entries {
                if basename(&entry.target) == basename(&needed) {
                    queue.push_back(entry.clone());
                }
            }
        }
        if let Some(interpreter) = info.interpreter {
            match provider(&by_name, &interpreter) {
                Some(provider) => queue.push_back(provider.clone()),
                None => missing.push(interpreter.clone()),
            }
            for entry in &entries {
                if basename(&entry.target) == basename(&interpreter) {
                    queue.push_back(entry.clone());
                }
            }
        }
    }
    Ok(ElfClosure {
        entries: kept.into_values().collect(),
        missing,
    })
}

fn provider_map(entries: &[PlanEntry]) -> BTreeMap<String, PlanEntry> {
    let mut map = BTreeMap::new();
    for entry in entries {
        if let Some(name) = basename(&entry.target) {
            map.entry(name.to_string()).or_insert_with(|| entry.clone());
        }
        if let PlanEntryKind::Symlink { target } = &entry.kind {
            if let Some(name) = basename(target) {
                map.entry(name.to_string()).or_insert_with(|| entry.clone());
            }
        }
    }
    map
}

fn provider<'a>(map: &'a BTreeMap<String, PlanEntry>, name: &str) -> Option<&'a PlanEntry> {
    let name = basename(name)?;
    map.get(name)
}

fn basename(path: &str) -> Option<&str> {
    Path::new(path).file_name().and_then(|name| name.to_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::plan::PlanEntryOrigin;

    fn file(target: &str, source: PathBuf) -> PlanEntry {
        PlanEntry {
            source,
            target: target.to_string(),
            host_path: None,
            mode: 0,
            kind: PlanEntryKind::File {
                sha256: "00".into(),
            },
            origin: PlanEntryOrigin::Host,
        }
    }

    #[test]
    fn closes_over_the_running_binary() {
        // Static musl test executables have no NEEDED entries; use a real
        // dynamically linked ELF so the closure logic is still exercised.
        let exe = crate::elf::dynamic_elf_for_tests();
        let info = crate::elf::elf_info(&exe).unwrap();
        let mut entries = vec![file(&exe.to_string_lossy(), exe.clone())];
        for needed in &info.needed {
            let name = basename(needed).unwrap();
            entries.push(file(
                &format!("/usr/lib/{name}"),
                PathBuf::from("/nonexistent"),
            ));
        }
        if let Some(interpreter) = &info.interpreter {
            let name = basename(interpreter).unwrap();
            entries.push(file(&format!("/lib/{name}"), PathBuf::from("/nonexistent")));
        }
        let closure = close(entries, &[exe]).unwrap();
        assert!(closure.missing.is_empty(), "{:?}", closure.missing);
        assert!(closure.entries.len() > 1);
    }

    #[test]
    fn reports_a_library_without_a_provider() {
        let exe = crate::elf::dynamic_elf_for_tests();
        let info = crate::elf::elf_info(&exe).unwrap();
        assert!(!info.needed.is_empty());
        let closure = close(vec![file(&exe.to_string_lossy(), exe.clone())], &[exe]).unwrap();
        assert!(!closure.missing.is_empty());
    }
}
