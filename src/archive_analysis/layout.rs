//! Applying analyzed archive layout and rewriting unit files.

use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::entries::*;
use super::types::*;
use super::units::*;

pub(super) fn move_tree(
    src_root: &Path,
    dst_root: &Path,
    rel: &str,
    mappings: &BTreeMap<String, String>,
) -> Result<()> {
    let src_dir = if rel.is_empty() {
        src_root.to_path_buf()
    } else {
        src_root.join(rel)
    };
    let dst_dir = if rel.is_empty() {
        dst_root.to_path_buf()
    } else {
        dst_root.join(rel)
    };
    if !dst_dir.exists() {
        fs::create_dir_all(&dst_dir)?;
        let mode = fs::symlink_metadata(&src_dir)?.permissions().mode() & 0o7777;
        fs::set_permissions(&dst_dir, fs::Permissions::from_mode(mode))
            .with_context(|| format!("setting permissions on {}", dst_dir.display()))?;
    }
    let mut children: Vec<_> = fs::read_dir(&src_dir)
        .with_context(|| format!("reading {}", src_dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()?;
    children.sort_by_key(|child| child.file_name().to_string_lossy().into_owned());
    for child in children {
        let name = child.file_name().to_string_lossy().to_string();
        let child_rel = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        let source = child.path();
        let kind = child.file_type()?;
        if let Some(target) = mappings.get(&logical(&child_rel)) {
            let target_rel = relative(target);
            let destination = dst_root.join(target_rel);
            if destination.exists() {
                bail!("layout mapping target already exists: {target}");
            }
            let parent = destination
                .parent()
                .ok_or_else(|| anyhow::anyhow!("layout target has no parent: {target}"))?;
            fs::create_dir_all(parent)?;
            fs::rename(&source, &destination).with_context(|| {
                format!("mapping {} to {}", source.display(), destination.display())
            })?;
        } else if kind.is_dir() {
            move_tree(src_root, dst_root, &child_rel, mappings)?;
        } else {
            let destination = dst_root.join(&child_rel);
            if destination.exists() {
                bail!("layout target already exists: {}", destination.display());
            }
            let parent = destination
                .parent()
                .ok_or_else(|| anyhow::anyhow!("layout target has no parent"))?;
            fs::create_dir_all(parent)?;
            fs::rename(&source, &destination).with_context(|| {
                format!("moving {} to {}", source.display(), destination.display())
            })?;
        }
    }
    fs::remove_dir(&src_dir).with_context(|| format!("removing {}", src_dir.display()))?;
    Ok(())
}

/// Rewrites unit ExecStart paths and applies the in-memory layout to the stage.
pub(crate) fn apply_layout(root: &Path, analysis: &ArchiveAnalysis) -> Result<()> {
    if analysis.mappings.is_empty() && analysis.units.is_empty() {
        return Ok(());
    }
    let path_map: BTreeMap<String, String> = analysis
        .mappings
        .iter()
        .map(|mapping| (mapping.from.clone(), mapping.to.clone()))
        .collect();
    // move_tree only receives Move mappings; Link mappings stay at their original relative path.
    let move_map: BTreeMap<String, String> = analysis
        .mappings
        .iter()
        .filter(|mapping| mapping.kind == MappingKind::Move)
        .map(|mapping| (mapping.from.clone(), mapping.to.clone()))
        .collect();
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
        let source = root.join(relative(&unit.source));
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
    let mappings = move_map;
    if let Err(error) = move_tree(root, &mapped, "", &mappings) {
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
        let mut relative_target = String::new();
        for _ in 0..depth {
            relative_target.push_str("../");
        }
        relative_target.push_str(relative(&mapping.from));
        std::os::unix::fs::symlink(&relative_target, &link)
            .with_context(|| format!("linking {} to {}", link.display(), target.display()))?;
    }
    Ok(())
}
