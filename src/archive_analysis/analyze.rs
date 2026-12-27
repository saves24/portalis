//! Archive layout and command candidate analysis.

use anyhow::{bail, Result};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path};

use crate::store::command_paths::is_command_path;

use super::entries::*;
use super::types::*;
use super::units::*;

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
            entry.rel.split('/').count() == 1
                && entry.executable_file()
                && executable_path_kind(&entry.path).ok().flatten().is_some()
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
                if let Err(error) = add_mapping(
                    &mut mappings,
                    &mut used_targets,
                    logical(name),
                    format!("/usr/{name}"),
                ) {
                    warnings.push(format!("skipped layout mapping: {error:#}"));
                }
            }
        }
    }

    let mut unit_files = Vec::new();
    for entry in &entries {
        if !is_unit_file(entry)? {
            continue;
        }
        let source = logical(&entry.rel);
        let target = if standard_unit_path(&entry.rel) {
            source.clone()
        } else {
            let name = Path::new(&entry.rel)
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| anyhow::anyhow!("systemd unit has no file name: {}", entry.rel))?;
            format!("/usr/lib/systemd/system/{name}")
        };
        if target != source {
            if let Err(error) = add_mapping(
                &mut mappings,
                &mut used_targets,
                source.clone(),
                target.clone(),
            ) {
                warnings.push(format!("skipped layout mapping: {error:#}"));
            }
        }
        unit_files.push(UnitCandidate { source });
    }

    for entry in &flat_executables {
        let name = Path::new(&entry.rel)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(&entry.rel);
        if is_installer_name(name) {
            continue;
        }
        let command = command_name_for(name);
        let target = format!("/usr/bin/{command}");
        if let Err(error) = add_link_mapping(
            &mut mappings,
            &mut used_targets,
            logical(&entry.rel),
            target,
        ) {
            warnings.push(format!("skipped layout mapping: {error:#}"));
        }
    }

    for entry in &entries {
        if entry.rel.split('/').count() != 1 || entry.is_dir || !entry.is_symlink {
            continue;
        }
        let Ok(link_target) = fs::read_link(&entry.path) else {
            continue;
        };
        if link_target.is_absolute() {
            continue;
        }
        let mut resolved = Vec::new();
        let mut valid = true;
        for component in link_target.components() {
            match component {
                Component::CurDir => {}
                Component::Normal(name) => resolved.push(name.to_string_lossy().to_string()),
                Component::ParentDir => {
                    if resolved.pop().is_none() {
                        valid = false;
                        break;
                    }
                }
                Component::RootDir | Component::Prefix(_) => {
                    valid = false;
                    break;
                }
            }
        }
        if !valid || resolved.is_empty() {
            continue;
        }
        let source_target = format!("/{}", resolved.join("/"));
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
        let name = Path::new(&entry.rel)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(&entry.rel);
        if is_installer_name(name) {
            continue;
        }
        if let Err(error) = add_mapping(
            &mut mappings,
            &mut used_targets,
            logical(&entry.rel),
            format!("{prefix}/{name}"),
        ) {
            warnings.push(format!("skipped layout mapping: {error:#}"));
        }
    }

    for entry in &entries {
        if entry.rel.split('/').count() != 1 || entry.is_dir || entry.is_symlink {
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
        let name = Path::new(&entry.rel)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(&entry.rel);
        let target = format!("/usr/lib/{name}");
        if let Err(error) = add_mapping(
            &mut mappings,
            &mut used_targets,
            logical(&entry.rel),
            target,
        ) {
            warnings.push(format!("skipped layout mapping: {error:#}"));
        }
    }

    let unit_refs = unit_reference_paths(&entries, &unit_files);

    let mut commands = Vec::new();
    for entry in &entries {
        if entry.is_dir || entry.is_symlink || !entry.executable_file() {
            continue;
        }
        let source = logical(&entry.rel);
        let mapped = mapped_target(&source, &mappings);
        let target = mapped.clone().unwrap_or_else(|| source.clone());
        if layout != LayoutKind::Flat && !is_command_path(&target) {
            continue;
        }
        if layout == LayoutKind::Flat && mapped.is_none() {
            continue;
        }
        match executable_path_kind(&entry.path) {
            Ok(Some(_)) => {}
            Ok(None) => continue,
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

    let primary = {
        let mut best: Option<&CommandCandidate> = None;
        let mut tied = false;
        for command in &commands {
            match best {
                None => best = Some(command),
                Some(current) if command.score > current.score => {
                    best = Some(command);
                    tied = false;
                }
                Some(current) if command.score == current.score => tied = true,
                _ => {}
            }
        }
        best.filter(|command| !tied && command.score > 0)
            .map(|command| command.target.clone())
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

    let mut config_paths = BTreeSet::new();
    let mut data_paths = BTreeSet::new();
    for entry in &entries {
        if entry.is_dir {
            continue;
        }
        let source = logical(&entry.rel);
        let target = mapped_target(&source, &mappings).unwrap_or_else(|| source.clone());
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
    for unit in &unit_files {
        let path = root.join(relative(&unit.source));
        if let Ok(text) = fs::read_to_string(path) {
            let (unit_config, unit_data) = unit_path_hints(&text);
            config_paths.extend(unit_config);
            data_paths.extend(unit_data);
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
