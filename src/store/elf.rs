//! ELF closure over a store plan.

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
    let mut by_target: BTreeMap<&str, usize> = BTreeMap::new();
    let mut by_name: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_target_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut unnamed: Vec<usize> = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        by_target.entry(entry.target.as_str()).or_insert(index);
        match basename(&entry.target) {
            Some(name) => {
                by_target_name
                    .entry(name.to_string())
                    .or_default()
                    .push(index);
                by_name.entry(name.to_string()).or_insert(index);
            }
            None => unnamed.push(index),
        }
        if let PlanEntryKind::Symlink { target } = &entry.kind {
            if let Some(name) = basename(target) {
                by_name.entry(name.to_string()).or_insert(index);
            }
        }
    }
    let mut queue = VecDeque::new();
    let mut missing = Vec::new();
    for root in roots {
        let key = root.to_string_lossy().to_string();
        match by_target.get(key.as_str()) {
            Some(index) => queue.push_back(*index),
            None => missing.push(key),
        }
    }
    let mut kept: BTreeMap<String, usize> = BTreeMap::new();
    while let Some(index) = queue.pop_front() {
        let entry = &entries[index];
        if kept.contains_key(&entry.target) {
            continue;
        }
        kept.insert(entry.target.clone(), index);
        if let PlanEntryKind::Symlink { target } = &entry.kind {
            enqueue_target_aliases(&mut queue, target, &by_target_name, &unnamed);
            continue;
        }
        let Some(info) = crate::elf::elf_info(&entry.source) else {
            continue;
        };
        for needed in info.needed {
            if crate::elf::is_vdso(&needed) {
                continue;
            }
            enqueue_provider(
                &mut queue,
                &mut missing,
                &needed,
                &by_name,
                &by_target_name,
                &unnamed,
            );
        }
        if let Some(interpreter) = info.interpreter {
            enqueue_provider(
                &mut queue,
                &mut missing,
                &interpreter,
                &by_name,
                &by_target_name,
                &unnamed,
            );
        }
    }
    Ok(ElfClosure {
        entries: kept
            .into_values()
            .map(|index| entries[index].clone())
            .collect(),
        missing,
    })
}

fn enqueue_target_aliases(
    queue: &mut VecDeque<usize>,
    target: &str,
    by_target_name: &BTreeMap<String, Vec<usize>>,
    unnamed: &[usize],
) {
    match basename(target) {
        Some(name) => {
            if let Some(aliases) = by_target_name.get(name) {
                queue.extend(aliases.iter().copied());
            }
        }
        None => queue.extend(unnamed.iter().copied()),
    }
}

fn enqueue_provider(
    queue: &mut VecDeque<usize>,
    missing: &mut Vec<String>,
    name: &str,
    by_name: &BTreeMap<String, usize>,
    by_target_name: &BTreeMap<String, Vec<usize>>,
    unnamed: &[usize],
) {
    let Some(base) = basename(name) else {
        queue.extend(unnamed.iter().copied());
        if !missing.iter().any(|entry| entry == name) {
            missing.push(name.to_string());
        }
        return;
    };
    match by_name.get(base) {
        Some(index) => queue.push_back(*index),
        None => {
            if !missing.iter().any(|entry| entry == name) {
                missing.push(name.to_string());
            }
        }
    }
    if let Some(aliases) = by_target_name.get(base) {
        queue.extend(aliases.iter().copied());
    }
}

fn basename(path: &str) -> Option<&str> {
    Path::new(path).file_name().and_then(|name| name.to_str())
}

