//! Archive layout and command candidate analysis.

use anyhow::{bail, Result};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::store::command_paths::is_command_path;

use super::entries::*;
use super::types::*;
use super::units::*;

fn add_layout_mapping(
    mappings: &mut Vec<PathMapping>,
    used_targets: &mut BTreeSet<String>,
    warnings: &mut Vec<String>,
    from: String,
    to: String,
    kind: MappingKind,
) {
    if let Err(error) = add_mapping(mappings, used_targets, from, to, kind) {
        warnings.push(format!("skipped layout mapping: {error:#}"));
    }
}

/// Analyzes a private extracted stage tree without changing it.
pub(crate) fn analyze_stage(root: &Path, package_name: &str) -> Result<ArchiveAnalysis> {
    if !root.is_dir() {
        bail!("archive stage is not a directory: {}", root.display());
    }
    let entries = collect_entries(root)?;
    let dirs = top_level_dirs(&entries);
    let has_usr = dirs.contains("usr");
    let has_rootless = ROOTLESS_DIRS.iter().any(|name| dirs.contains(*name));
    let flat_executables: Vec<&EntryInfo> = entries
        .iter()
        .filter(|entry| {
            entry.is_top_level()
                && entry.executable_file()
                && executable_path_kind(&entry.path).is_ok_and(|runnable| runnable)
        })
        .collect();
    let layout = if has_usr {
        LayoutKind::Rooted
    } else if has_rootless {
        LayoutKind::Rootless
    } else if !flat_executables.is_empty() {
        LayoutKind::Flat
    } else if dirs.contains("opt") {
        LayoutKind::Opt
    } else {
        LayoutKind::Rooted
    };

    let mut mappings = Vec::new();
    let mut used_targets = BTreeSet::new();
    let mut warnings = Vec::new();

    if layout == LayoutKind::Rootless {
        for name in ROOTLESS_DIRS {
            if dirs.contains(name) {
                add_layout_mapping(
                    &mut mappings,
                    &mut used_targets,
                    &mut warnings,
                    logical(name),
                    format!("/usr/{name}"),
                    MappingKind::Move,
                );
            }
        }
    }

    let mut unit_files = Vec::new();
    let mut unit_refs = Vec::new();
    let mut config_paths = BTreeSet::new();
    let mut data_paths = BTreeSet::new();
    for entry in &entries {
        if !is_unit_file(entry)? {
            continue;
        }
        let source = logical(&entry.rel);
        let target = if standard_unit_path(&entry.rel) {
            source.clone()
        } else {
            let name = entry
                .file_name()
                .ok_or_else(|| anyhow::anyhow!("systemd unit has no file name: {}", entry.rel))?;
            format!("/usr/lib/systemd/system/{name}")
        };
        if target != source {
            add_layout_mapping(
                &mut mappings,
                &mut used_targets,
                &mut warnings,
                source.clone(),
                target,
                MappingKind::Move,
            );
        }
        if let Ok(text) = fs::read_to_string(&entry.path) {
            unit_refs.extend(unit_exec_paths(&text));
            let (unit_config, unit_data) = unit_path_hints(&text);
            config_paths.extend(unit_config);
            data_paths.extend(unit_data);
        }
        unit_files.push(source);
    }

    for entry in &flat_executables {
        let name = entry.name();
        if is_installer_name(name) {
            continue;
        }
        let command = command_name_for(name);
        let target = format!("/usr/bin/{command}");
        add_layout_mapping(
            &mut mappings,
            &mut used_targets,
            &mut warnings,
            logical(&entry.rel),
            target,
            MappingKind::Link,
        );
    }

    for entry in &entries {
        if !entry.is_top_level() || entry.is_dir || !entry.is_symlink {
            continue;
        }
        let Ok(link_target) = fs::read_link(&entry.path) else {
            continue;
        };
        let Some(source_target) = resolve_relative_link(&link_target) else {
            continue;
        };
        let Some(mapped) = mapped_target(&source_target, &mappings) else {
            continue;
        };
        let prefix = if mapped.starts_with("/usr/lib/") {
            "/usr/lib"
        } else if mapped.starts_with("/usr/bin/") {
            "/usr/bin"
        } else {
            continue;
        };
        let name = entry.name();
        if is_installer_name(name) {
            continue;
        }
        add_layout_mapping(
            &mut mappings,
            &mut used_targets,
            &mut warnings,
            logical(&entry.rel),
            format!("{prefix}/{name}"),
            MappingKind::Move,
        );
    }

    for entry in &entries {
        if !entry.is_top_level() || entry.is_dir || entry.is_symlink {
            continue;
        }
        let Some(info) = crate::elf::elf_info(&entry.path) else {
            continue;
        };
        let library = info.soname.is_some()
            || (info.e_type == goblin::elf::header::ET_DYN
                && info.entry == 0
                && info.interpreter.is_none());
        if !library {
            continue;
        }
        let name = entry.name();
        let target = format!("/usr/lib/{name}");
        add_layout_mapping(
            &mut mappings,
            &mut used_targets,
            &mut warnings,
            logical(&entry.rel),
            target,
            MappingKind::Move,
        );
    }

    let mut commands = Vec::new();
    for entry in &entries {
        if !entry.executable_file() {
            continue;
        }
        let source = logical(&entry.rel);
        let mapped = mapped_target(&source, &mappings);
        if layout == LayoutKind::Flat && mapped.is_none() {
            continue;
        }
        let target = mapped.unwrap_or_else(|| source.clone());
        if layout != LayoutKind::Flat && !is_command_path(&target) {
            continue;
        }
        match executable_path_kind(&entry.path) {
            Ok(true) => {}
            Ok(false) => continue,
            Err(error) => {
                warnings.push(format!(
                    "skipped command candidate {}: {error:#}; the software may be incompatible with this host",
                    target
                ));
                continue;
            }
        }
        let name = Path::new(&target)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            continue;
        }
        let mut score = 0;
        let ref_match = unit_refs.iter().any(|reference| {
            let reference = reference.trim();
            let reference_name = Path::new(reference)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or(reference);
            reference == source || reference == target || reference_name == name
        });
        if ref_match {
            score += 50;
        }
        if name == package_name {
            score += 30;
        }
        if target.starts_with("/usr/bin/") || target.starts_with("/usr/sbin/") {
            score += 10;
        }
        if target.contains("/libexec/") || target.starts_with("/opt/") {
            score -= 20;
        }
        commands.push(CommandCandidate {
            target,
            name,
            score,
        });
    }
    commands.sort_by(|left, right| {
        right
            .score
            .cmp(&left.score)
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.target.cmp(&right.target))
    });

    let primary = match commands.as_slice() {
        [best] if best.score > 0 => Some(best.target.clone()),
        [best, next, ..] if best.score > 0 && next.score < best.score => Some(best.target.clone()),
        _ => None,
    };

    if commands.len() > 1 && primary.is_none() {
        let names = commands
            .iter()
            .map(|command| command.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        warnings.push(format!(
            "multiple command candidates in a flat archive; no unique primary entry: {names}"
        ));
    }

    for entry in &entries {
        if entry.is_dir {
            continue;
        }
        let source = logical(&entry.rel);
        let target = mapped_target(&source, &mappings).unwrap_or(source);
        if target.starts_with("/etc/") {
            config_paths.insert(target.clone());
        }
        if target.starts_with("/var/lib/")
            || target.starts_with("/var/log/")
            || target.starts_with("/var/cache/")
        {
            data_paths.insert(target);
        }
    }

    Ok(ArchiveAnalysis {
        layout,
        mappings,
        commands,
        primary,
        units: unit_files,
        config_paths: config_paths.into_iter().collect(),
        data_paths: data_paths.into_iter().collect(),
        warnings,
    })
}
