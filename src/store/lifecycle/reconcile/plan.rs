//! File-kind reconciliation and stage var directory alignment.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use super::collect_paths;

pub(super) fn reconcile_file_kind(
    path: &Path,
    _target: &str,
) -> Result<crate::store::plan::PlanEntryKind> {
    let sha256 = crate::util::sha256_file(path)?;
    Ok(crate::store::plan::PlanEntryKind::File { sha256 })
}

pub(crate) fn reconcile_plan(
    plan: &mut crate::store::plan::StorePlan,
    stage_root: &Path,
) -> Result<()> {
    let mut paths = Vec::new();
    collect_paths(stage_root, stage_root, &mut paths)?;
    paths.sort();
    let existing_targets: std::collections::BTreeSet<String> =
        paths.iter().map(|(target, _)| target.clone()).collect();
    plan.entries
        .retain(|entry| existing_targets.contains(&entry.target));
    let mut owners = std::collections::BTreeMap::new();
    let mut inode_groups: std::collections::BTreeMap<(u64, u64), Vec<String>> =
        std::collections::BTreeMap::new();
    for (target, path) in &paths {
        let metadata = fs::symlink_metadata(path)
            .with_context(|| format!("inspecting lifecycle output {}", path.display()))?;
        owners.insert(
            target.clone(),
            (metadata.uid(), metadata.gid(), metadata.mtime() as u32),
        );
        if metadata.file_type().is_file() {
            inode_groups
                .entry((metadata.dev(), metadata.ino()))
                .or_default()
                .push(target.clone());
        }
    }
    let mut hardlinks = std::collections::BTreeMap::new();
    for group in inode_groups.values() {
        if group.len() < 2 {
            continue;
        }
        let representative = group.iter().min().cloned().unwrap_or_default();
        for alias in group {
            if alias != &representative {
                hardlinks.insert(alias.clone(), representative.clone());
            }
        }
    }
    plan.owners = owners;
    plan.hardlinks = hardlinks;
    for (target, path) in paths {
        if target == "/manifest.json" {
            continue;
        }
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("inspecting lifecycle output {}", path.display()))?;
        let raw_mode = if metadata.file_type().is_symlink() {
            0o777
        } else {
            metadata.permissions().mode() & 0o7777
        };
        let special_mode = if metadata.file_type().is_symlink() {
            0
        } else {
            raw_mode & 0o6000
        };
        let mode = raw_mode & !0o6000;
        let actual_capability = if metadata.file_type().is_file() {
            match crate::file_capability::inspect_regular_path(&path) {
                crate::file_capability::FileCapabilityState::Absent => None,
                crate::file_capability::FileCapabilityState::Present { raw } => {
                    Some(crate::file_capability::encode_capability_hex(&raw))
                }
                state => bail!(
                    "lifecycle output {target}: security.capability cannot be inspected safely: {}",
                    state.description()
                ),
            }
        } else {
            None
        };
        if special_mode != 0 {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).with_context(|| {
                format!("removing privilege bits from lifecycle output {target}")
            })?;
        }
        if let Some(existing) = plan.entries.iter_mut().find(|entry| entry.target == target) {
            if special_mode != 0 {
                existing.original_mode = Some(raw_mode);
            }
            if let Some(actual_capability) = actual_capability.as_ref() {
                existing.original_capability = Some(actual_capability.clone());
            }
        }
        if metadata.file_type().is_symlink() {
            let link = fs::read_link(&path)?;
            let Some(link_text) = link.to_str() else {
                bail!("package script produced a non-UTF-8 symlink target: {target}");
            };
            crate::store::root::validate_link(&target, link_text)
                .with_context(|| format!("invalid lifecycle symlink {target}"))?;
        } else if !metadata.is_dir() && !metadata.is_file() {
            bail!(
                "package script produced an unsupported special file at {target} (mode {:o})",
                mode & 0o170000
            );
        }
        if let Some(existing) = plan.entries.iter().find(|entry| entry.target == target) {
            if metadata.file_type().is_symlink() {
                let link = fs::read_link(&path)?.to_string_lossy().to_string();
                if existing.kind
                    == (crate::store::plan::PlanEntryKind::Symlink {
                        target: link.clone(),
                    })
                    && existing.mode == mode
                {
                    continue;
                }
                let entry = crate::store::plan::PlanEntry {
                    source: path,
                    target,
                    host_path: existing.host_path.clone(),
                    package: Some(plan.metadata.name.clone()),
                    original_mode: existing
                        .original_mode
                        .or((special_mode != 0).then_some(raw_mode)),
                    original_capability: None,
                    identity: None,
                    mode,
                    kind: crate::store::plan::PlanEntryKind::Symlink { target: link },
                    origin: crate::store::plan::PlanEntryOrigin::Package,
                };
                plan.entries.retain(|item| item.target != entry.target);
                plan.insert_entry(entry)?;
            } else if metadata.is_dir() {
                if existing.kind == crate::store::plan::PlanEntryKind::Directory
                    && existing.mode == mode
                {
                    continue;
                }
                let entry = crate::store::plan::PlanEntry {
                    source: path,
                    target,
                    host_path: existing.host_path.clone(),
                    package: Some(plan.metadata.name.clone()),
                    original_mode: existing
                        .original_mode
                        .or((special_mode != 0).then_some(raw_mode)),
                    original_capability: None,
                    identity: None,
                    mode,
                    kind: crate::store::plan::PlanEntryKind::Directory,
                    origin: crate::store::plan::PlanEntryOrigin::Package,
                };
                plan.entries.retain(|item| item.target != entry.target);
                plan.insert_entry(entry)?;
            } else if metadata.is_file() {
                let kind = reconcile_file_kind(&path, &target)?;
                if existing.kind == kind && existing.mode == mode {
                    continue;
                }
                let same_kind = existing.kind == kind;
                let entry = crate::store::plan::PlanEntry {
                    source: path,
                    target,
                    host_path: existing.host_path.clone(),
                    package: Some(plan.metadata.name.clone()),
                    original_mode: existing
                        .original_mode
                        .or((special_mode != 0).then_some(raw_mode)),
                    original_capability: if same_kind {
                        existing
                            .original_capability
                            .clone()
                            .or_else(|| actual_capability.clone())
                    } else {
                        actual_capability.clone()
                    },
                    identity: None,
                    mode,
                    kind,
                    origin: crate::store::plan::PlanEntryOrigin::Package,
                };
                plan.entries.retain(|item| item.target != entry.target);
                plan.insert_entry(entry)?;
            }
            continue;
        }
        let kind = if metadata.file_type().is_symlink() {
            crate::store::plan::PlanEntryKind::Symlink {
                target: fs::read_link(&path)?.to_string_lossy().to_string(),
            }
        } else if metadata.is_dir() {
            crate::store::plan::PlanEntryKind::Directory
        } else if metadata.is_file() {
            reconcile_file_kind(&path, &target)?
        } else {
            continue;
        };
        plan.insert_entry(crate::store::plan::PlanEntry {
            source: path,
            target,
            host_path: None,
            package: Some(plan.metadata.name.clone()),
            original_mode: (special_mode != 0).then_some(raw_mode),
            original_capability: actual_capability.clone(),
            identity: None,
            mode,
            kind,
            origin: crate::store::plan::PlanEntryOrigin::Package,
        })?;
    }
    Ok(())
}

/// Copy host uid/gid/mode onto stage var directories left at default root:root 0755.
pub(crate) fn align_stage_var_dirs(
    paths: &crate::paths::Paths,
    plan: &crate::store::plan::StorePlan,
    stage_root: &Path,
) -> Result<()> {
    let var_root = stage_root.join("var");
    let Ok(metadata) = fs::symlink_metadata(&var_root) else {
        return Ok(());
    };
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Ok(());
    }
    align_var_dirs_recursive(paths, plan, &var_root, "/var")
}

pub(super) fn align_var_dirs_recursive(
    paths: &crate::paths::Paths,
    plan: &crate::store::plan::StorePlan,
    dir: &Path,
    target: &str,
) -> Result<()> {
    for entry in fs::read_dir(dir)
        .with_context(|| format!("scanning lifecycle var dir {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("inspecting lifecycle var dir {}", path.display()))?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            continue;
        }
        let child_target = format!("{}/{}", target, entry.file_name().to_string_lossy());
        let in_plan = plan
            .entries
            .iter()
            .any(|entry| entry.target == child_target);
        if !in_plan
            && metadata.uid() == 0
            && metadata.gid() == 0
            && metadata.permissions().mode() & 0o7777 == 0o755
        {
            let host_path = paths.under_path(Path::new(&child_target));
            match fs::symlink_metadata(&host_path) {
                Ok(host_metadata)
                    if host_metadata.is_dir() && !host_metadata.file_type().is_symlink() =>
                {
                    if unsafe { libc::geteuid() } == 0 {
                        let host_uid = host_metadata.uid();
                        let host_gid = host_metadata.gid();
                        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
                            .with_context(|| format!("non-UTF-8 path {}", path.display()))?;
                        // Safety: c_path is a valid NUL-terminated CString holding the
                        // filesystem path, and uid/gid are plain integers.
                        let rc = unsafe { libc::chown(c_path.as_ptr(), host_uid, host_gid) };
                        if rc != 0 {
                            return Err(std::io::Error::last_os_error()).with_context(|| {
                                format!("chowning lifecycle var dir {}", path.display())
                            })?;
                        }
                    }
                    fs::set_permissions(
                        &path,
                        fs::Permissions::from_mode(host_metadata.permissions().mode() & 0o7777),
                    )
                    .with_context(|| format!("aligning mode of {}", path.display()))?;
                }
                _ => {}
            }
        }
        align_var_dirs_recursive(paths, plan, &path, &child_target)?;
    }
    Ok(())
}
