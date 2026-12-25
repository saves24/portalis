//! Builds the `<staging>/sw` symlink tree from active profile members' plan
//! entries. Lower member priority wins; members are processed in priority
//! ascending order, then member name ascending. Equal-priority collisions on
//! different physical targets are a hard error.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use crate::paths::Paths;
use crate::store::layout::Manifest;
use crate::store::plan::PlanEntryKind;

use super::model::ProfileMember;

/// Maps an absolute store-plan target to its sw-relative path.
fn mapped_target(target: &str) -> Option<String> {
    // Reject targets with parent-directory components.
    if Path::new(target)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    const PREFIXES: &[(&str, &str)] = &[
        ("/usr/bin/", "bin/"),
        ("/usr/sbin/", "sbin/"),
        ("/usr/lib/", "lib/"),
        ("/usr/lib64/", "lib64/"),
        ("/usr/libexec/", "libexec/"),
        ("/usr/share/", "share/"),
        ("/bin/", "bin/"),
        ("/sbin/", "sbin/"),
        ("/lib/", "lib/"),
        ("/lib64/", "lib64/"),
        ("/opt/", "opt/"),
        ("/srv/", "srv/"),
    ];
    for (prefix, mapped) in PREFIXES {
        if let Some(rest) = target.strip_prefix(prefix) {
            if !rest.is_empty() {
                return Some(format!("{mapped}{rest}"));
            }
        }
    }
    None
}

/// Resolves a plan entry target inside the store root; the result must stay
/// within `store_root`.
fn store_relative(store_root: &Path, base: &Path, target: &str) -> Result<PathBuf> {
    crate::store::root::lexical_store_resolve(store_root, base, target)
}

/// A placement recorded for the tree being built.
#[derive(Clone)]
struct Placement {
    priority: i32,
    name: String,
    store_id: String,
    physical: String,
    symlink_target: Option<String>,
}

/// Creates the `<staging>/sw` symlink tree from active profile members.
/// Returns the sorted list of created relative link paths.
pub(crate) fn build_tree(
    _paths: &Paths,
    staging: &Path,
    members: &[(ProfileMember, PathBuf, Manifest)],
) -> Result<Vec<String>> {
    let sw = staging.join("sw");
    fs::create_dir_all(&sw).with_context(|| format!("creating {}", sw.display()))?;

    // Process members in priority ascending order, then member name ascending.
    let mut ordered: Vec<&(ProfileMember, PathBuf, Manifest)> = members
        .iter()
        .filter(|(member, _, _)| member.active)
        .collect();
    ordered.sort_by(|a, b| {
        a.0.priority
            .cmp(&b.0.priority)
            .then_with(|| a.0.name.cmp(&b.0.name))
    });

    let mut created: Vec<String> = Vec::new();
    let mut placed: std::collections::HashMap<String, Placement> = std::collections::HashMap::new();

    for (member, store_root, manifest) in ordered {
        for entry in &manifest.plan.entries {
            // Skip dependency-layer entries (host packages copied into the
            // store); only mirror the software's own entries and usrmerge
            // links (package == None).
            if entry
                .package
                .as_deref()
                .is_some_and(|package| package != manifest.plan.metadata.name)
            {
                continue;
            }
            let Some(relative) = mapped_target(&entry.target) else {
                continue;
            };
            let link_path = sw.join(&relative);
            if let Some(parent) = link_path.parent() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }

            match &entry.kind {
                PlanEntryKind::Directory => {
                    fs::create_dir_all(&link_path)
                        .with_context(|| format!("creating directory {}", link_path.display()))?;
                    continue;
                }
                PlanEntryKind::File { .. } | PlanEntryKind::Symlink { .. } => {}
            }

            // Resolve the physical target inside the store root.
            let physical = match &entry.kind {
                PlanEntryKind::Symlink { target } => {
                    let base = if target.starts_with('/') {
                        store_root.to_path_buf()
                    } else {
                        // Relative target resolves against the entry target's directory.
                        let base = store_root.join(
                            Path::new(&entry.target)
                                .parent()
                                .map(|p| p.to_string_lossy().into_owned())
                                .unwrap_or_default()
                                .trim_start_matches('/'),
                        );
                        base
                    };
                    store_relative(store_root, &base, target).with_context(|| {
                        format!(
                            "member {} symlink {} -> {}",
                            member.name, entry.target, target
                        )
                    })?
                }
                _ => store_relative(store_root, store_root, &entry.target)
                    .with_context(|| format!("member {} entry {}", member.name, entry.target))?,
            };
            if !physical.is_absolute() {
                bail!(
                    "member {} entry {} does not resolve inside store root",
                    member.name,
                    entry.target
                );
            }
            crate::store::root::validate_store_path(store_root, &physical).with_context(|| {
                format!(
                    "member {} entry {} resolves outside store via symlinks",
                    member.name, entry.target
                )
            })?;

            let physical_text = physical.to_string_lossy().into_owned();
            let current_symlink_target = match &entry.kind {
                PlanEntryKind::Symlink { target } => Some(target.clone()),
                _ => None,
            };
            let existing = placed.get(&relative);
            if let Some(existing) = existing {
                if existing.physical == physical_text {
                    continue;
                }
                if member.priority < existing.priority {
                    // Lower priority wins; replace existing placement.
                } else if member.priority > existing.priority {
                    continue;
                } else {
                    // Equal priority: identical symlinks or identical regular
                    // files are non-conflicting duplicates.
                    let mut identical = false;
                    if let (Some(existing_symlink_target), Some(current_symlink_target)) = (
                        existing.symlink_target.as_ref(),
                        current_symlink_target.as_ref(),
                    ) {
                        if existing_symlink_target == current_symlink_target {
                            identical = true;
                        }
                    }
                    if !identical {
                        if let (Ok(existing_link), Ok(current_link)) =
                            (fs::read_link(&existing.physical), fs::read_link(&physical))
                        {
                            if existing_link == current_link
                                && fs::symlink_metadata(&existing.physical)
                                    .map(|m| m.is_symlink())
                                    .unwrap_or(false)
                                && fs::symlink_metadata(&physical)
                                    .map(|m| m.is_symlink())
                                    .unwrap_or(false)
                            {
                                identical = true;
                            }
                        }
                    }
                    if identical {
                        continue;
                    }
                    if let (Ok(existing_meta), Ok(current_meta)) =
                        (fs::metadata(&existing.physical), fs::metadata(&physical))
                    {
                        if existing_meta.is_file() && current_meta.is_file() {
                            use std::os::unix::fs::PermissionsExt;
                            let existing_mode = existing_meta.permissions().mode() & 0o7777;
                            let current_mode = current_meta.permissions().mode() & 0o7777;
                            if existing_mode == current_mode {
                                if let (Ok(existing_bytes), Ok(current_bytes)) =
                                    (fs::read(&existing.physical), fs::read(&physical))
                                {
                                    identical = existing_bytes == current_bytes;
                                }
                            }
                        }
                    }
                    if identical {
                        continue;
                    }
                    bail!(
                        "profile tree conflict: equal priority {} for {}: member {} (store {}, priority {}) -> {} vs member {} (store {}, priority {}) -> {}",
                        member.priority,
                        relative,
                        existing.name,
                        existing.store_id,
                        existing.priority,
                        existing.physical,
                        member.name,
                        member.store_id,
                        member.priority,
                        physical_text
                    );
                }
            } else if link_path.symlink_metadata().is_ok()
                && fs::read_link(&link_path).ok().as_deref() == Some(physical.as_path())
            {
                placed.insert(
                    relative.clone(),
                    Placement {
                        priority: member.priority,
                        name: member.name.clone(),
                        store_id: member.store_id.clone(),
                        physical: physical_text,
                        symlink_target: current_symlink_target,
                    },
                );
                created.push(relative);
                continue;
            } else if link_path.symlink_metadata().is_ok() {
                // Pre-existing entry: replace it.
            }

            // Atomic replace via temp symlink + rename.
            let tmp = link_path.with_file_name(format!(
                ".{}.tmp-{}",
                link_path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "link".to_string()),
                std::process::id()
            ));
            let _ = fs::remove_file(&tmp);
            symlink(&physical, &tmp)
                .with_context(|| format!("creating symlink {}", tmp.display()))?;
            fs::rename(&tmp, &link_path).with_context(|| {
                format!("renaming {} to {}", tmp.display(), link_path.display())
            })?;

            placed.insert(
                relative.clone(),
                Placement {
                    priority: member.priority,
                    name: member.name.clone(),
                    store_id: member.store_id.clone(),
                    physical: physical_text,
                    symlink_target: current_symlink_target,
                },
            );
            created.push(relative);
        }
    }

    created.sort();
    created.dedup();
    Ok(created)
}
