//! Applying analyzed archive layout and rewriting unit files.

mod tree;
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use tree::move_tree;

use super::entries::*;
use super::types::*;
use super::units::*;

pub(crate) fn apply_layout(root: &Path, analysis: &ArchiveAnalysis) -> Result<()> {
    if analysis.mappings.is_empty() && analysis.units.is_empty() {
        return Ok(());
    }
    let mut path_map = BTreeMap::new();
    let mut move_map = BTreeMap::new();
    for mapping in &analysis.mappings {
        path_map.insert(mapping.from.clone(), mapping.to.clone());
        if mapping.kind == MappingKind::Move {
            move_map.insert(mapping.from.clone(), mapping.to.clone());
        }
    }
    let mut command_map = BTreeMap::new();
    let mut duplicate_names = BTreeSet::new();
    for command in &analysis.commands {
        if command_map
            .insert(command.name.clone(), command.target.clone())
            .is_some()
        {
            duplicate_names.insert(command.name.clone());
        }
    }
    for duplicate in duplicate_names {
        command_map.remove(&duplicate);
    }

    for unit in &analysis.units {
        let source = root.join(relative(unit));
        let Ok(text) = fs::read_to_string(&source) else {
            continue;
        };
        let rewritten = rewrite_unit_text(&text, &path_map, &command_map);
        if rewritten != text {
            let mode = fs::symlink_metadata(&source)?.permissions().mode() & 0o7777;
            fs::write(&source, rewritten)
                .with_context(|| format!("rewriting unit {}", source.display()))?;
            fs::set_permissions(&source, fs::Permissions::from_mode(mode))?;
        }
    }

    if analysis.mappings.is_empty() {
        return Ok(());
    }

    let parent = root
        .parent()
        .ok_or_else(|| anyhow::anyhow!("archive stage has no parent: {}", root.display()))?;
    let root_mode = fs::symlink_metadata(root)?.permissions().mode() & 0o7777;
    let mut sequence = 0u32;
    let mapped = loop {
        let candidate = parent.join(format!(
            ".portalis-layout-{}-{}",
            std::process::id(),
            sequence
        ));
        sequence += 1;
        match fs::create_dir(&candidate) {
            Ok(()) => break candidate,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("creating {}", candidate.display()))
            }
        }
    };
    if let Err(error) = move_tree(root, &mapped, "", &move_map) {
        let _ = fs::remove_dir_all(&mapped);
        return Err(error);
    }
    fs::rename(&mapped, root).with_context(|| format!("replacing {}", root.display()))?;
    fs::set_permissions(root, fs::Permissions::from_mode(root_mode))?;

    // Create relative symlinks for Link mappings at their mapped locations.
    for mapping in analysis
        .mappings
        .iter()
        .filter(|mapping| mapping.kind == MappingKind::Link)
    {
        let link = root.join(relative(&mapping.to));
        if fs::symlink_metadata(&link).is_ok() {
            bail!("layout link target already exists: {}", link.display());
        }
        let target = root.join(relative(&mapping.from));
        let link_dir = link
            .parent()
            .ok_or_else(|| anyhow::anyhow!("layout link has no parent: {}", link.display()))?;
        fs::create_dir_all(link_dir)?;
        let depth = link_dir
            .strip_prefix(root)
            .map(|rest| rest.components().count().max(1))
            .unwrap_or(1);
        let relative_target = format!("{}{}", "../".repeat(depth), relative(&mapping.from));
        std::os::unix::fs::symlink(&relative_target, &link)
            .with_context(|| format!("linking {} to {}", link.display(), target.display()))?;
    }
    Ok(())
}
