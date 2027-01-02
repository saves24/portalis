//! Builds the profile generation sw symlink tree.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use crate::paths::Paths;
use crate::store::layout::Manifest;
use crate::store::plan::PlanEntryKind;

use super::model::ProfileMember;

fn mapped_target(target: &str) -> Option<String> {
    if Path::new(target)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    // Map both `/usr/<name>/...` and `/<name>/...` targets to `<name>/...`.
    for (name, canonical) in crate::usrmerge::USRMERGE_DIRS {
        for prefix in [format!("{canonical}/"), format!("/{name}/")] {
            if let Some(rest) = target.strip_prefix(prefix.as_str()) {
                if !rest.is_empty() {
                    return Some(format!("{name}/{rest}"));
                }
            }
        }
    }
    const SW_PREFIXES: &[(&str, &str)] = &[
        ("/usr/libexec/", "libexec/"),
        ("/usr/share/", "share/"),
        ("/opt/", "opt/"),
        ("/srv/", "srv/"),
    ];
    for (prefix, mapped) in SW_PREFIXES {
        if let Some(rest) = target.strip_prefix(prefix) {
            if !rest.is_empty() {
                return Some(format!("{mapped}{rest}"));
            }
        }
    }
    None
}

fn store_relative(store_root: &Path, base: &Path, target: &str) -> Result<PathBuf> {
    crate::store::root::lexical_store_resolve(store_root, base, target)
}

#[derive(Clone)]
struct Placement {
    name: String,
    store_id: String,
    physical: String,
    symlink_target: Option<String>,
}

struct Tree {
    placed: std::collections::HashMap<String, Placement>,
    created: Vec<String>,
    pending_sync: std::collections::BTreeSet<PathBuf>,
}

impl Tree {
    fn place_link(
        &mut self,
        member: &ProfileMember,
        relative: &str,
        link_path: &Path,
        physical: &Path,
        physical_text: &str,
        symlink_target: Option<&str>,
    ) -> Result<bool> {
        let existing = self.placed.get(relative).cloned();
        if let Some(existing) = existing {
            if existing.physical == physical_text {
                return Ok(true);
            }
            {
                let mut identical = false;
                if let (Some(existing_symlink_target), Some(current_symlink_target)) =
                    (existing.symlink_target.as_ref(), symlink_target)
                {
                    if existing_symlink_target == current_symlink_target {
                        identical = true;
                    }
                }
                if !identical {
                    if let (Ok(existing_link), Ok(current_link)) =
                        (fs::read_link(&existing.physical), fs::read_link(physical))
                    {
                        if existing_link == current_link
                            && fs::symlink_metadata(&existing.physical)
                                .map(|m| m.is_symlink())
                                .unwrap_or(false)
                            && fs::symlink_metadata(physical)
                                .map(|m| m.is_symlink())
                                .unwrap_or(false)
                        {
                            identical = true;
                        }
                    }
                }
                if identical {
                    return Ok(true);
                }
                if let (Ok(existing_meta), Ok(current_meta)) =
                    (fs::metadata(&existing.physical), fs::metadata(physical))
                {
                    if existing_meta.is_file() && current_meta.is_file() {
                        use std::os::unix::fs::PermissionsExt;
                        let existing_mode = existing_meta.permissions().mode() & 0o7777;
                        let current_mode = current_meta.permissions().mode() & 0o7777;
                        if existing_mode == current_mode {
                            if let (Ok(existing_bytes), Ok(current_bytes)) =
                                (fs::read(&existing.physical), fs::read(physical))
                            {
                                identical = existing_bytes == current_bytes;
                            }
                        }
                    }
                }
                if identical {
                    return Ok(true);
                }
                crate::util::warn(format_args!(
                    "profile path conflict: /{} from {} (store {}) overrides/conflicts with {} (store {}); keeping first",
                    relative,
                    member.name,
                    member.store_id,
                    existing.name,
                    existing.store_id
                ));
                return Ok(false);
            }
        } else if link_path.symlink_metadata().is_ok()
            && fs::read_link(link_path).ok().as_deref() == Some(physical)
        {
            self.placed.insert(
                relative.to_string(),
                Placement {
                    name: member.name.clone(),
                    store_id: member.store_id.as_str().to_string(),
                    physical: physical_text.to_string(),
                    symlink_target: symlink_target.map(|t| t.to_string()),
                },
            );
            self.created.push(relative.to_string());
            return Ok(true);
        } else if link_path.symlink_metadata().is_ok() {
        }

        let tmp = link_path.with_file_name(format!(
            ".{}.tmp-{}",
            link_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "link".to_string()),
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);
        symlink(physical, &tmp).with_context(|| format!("creating symlink {}", tmp.display()))?;
        fs::rename(&tmp, link_path)
            .with_context(|| format!("renaming {} to {}", tmp.display(), link_path.display()))?;
        if let Some(parent) = link_path.parent() {
            self.pending_sync.insert(parent.to_path_buf());
        }

        self.placed.insert(
            relative.to_string(),
            Placement {
                name: member.name.clone(),
                store_id: member.store_id.as_str().to_string(),
                physical: physical_text.to_string(),
                symlink_target: symlink_target.map(|t| t.to_string()),
            },
        );
        self.created.push(relative.to_string());
        Ok(true)
    }
}

pub(crate) fn build_tree(
    _paths: &Paths,
    staging: &Path,
    members: &[(ProfileMember, PathBuf, Manifest)],
) -> Result<Vec<String>> {
    let sw = staging.join("sw");
    fs::create_dir_all(&sw).with_context(|| format!("creating {}", sw.display()))?;

    let mut ordered: Vec<&(ProfileMember, PathBuf, Manifest)> = members
        .iter()
        .filter(|(member, _, _)| member.active)
        .collect();
    ordered.sort_by(|a, b| a.0.name.cmp(&b.0.name));

    // Index FHS entry targets -> providing store roots so relative symlink
    // targets that live in another activated store can be resolved there.
    let mut target_index: std::collections::HashMap<String, &Path> =
        std::collections::HashMap::new();
    for (_, store_root, manifest) in &ordered {
        for entry in manifest.package_entries() {
            target_index
                .entry(entry.target.clone())
                .or_insert_with(|| store_root.as_path());
        }
    }

    let mut tree = Tree {
        placed: std::collections::HashMap::new(),
        created: Vec::new(),
        pending_sync: std::collections::BTreeSet::new(),
    };

    for (member, store_root, manifest) in ordered {
        for entry in manifest.package_entries() {
            let Some(canonical) = mapped_target(&entry.target) else {
                continue;
            };
            let mut relatives = vec![canonical];
            if let Some(host_path) = entry.host_path.as_deref() {
                if let Some(alias) = mapped_target(host_path) {
                    if alias != relatives[0] {
                        relatives.push(alias);
                    }
                }
            }

            // Create canonical and host_path compatibility links.
            let mut canonical_placed = true;
            for (index, relative) in relatives.iter().enumerate() {
                if index > 0 && !canonical_placed {
                    // Do not create an alias when canonical placement was skipped.
                    continue;
                }
                let link_path = sw.join(relative);
                if let Some(parent) = link_path.parent() {
                    fs::create_dir_all(parent)
                        .with_context(|| format!("creating {}", parent.display()))?;
                }

                match &entry.kind {
                    PlanEntryKind::Directory => {
                        fs::create_dir_all(&link_path).with_context(|| {
                            format!("creating directory {}", link_path.display())
                        })?;
                        continue;
                    }
                    PlanEntryKind::File { .. } | PlanEntryKind::Symlink { .. } => {}
                }

                let mut physical_root = store_root.as_path();
                let physical = match &entry.kind {
                    PlanEntryKind::Symlink { target } => {
                        let base = if target.starts_with('/') {
                            store_root.to_path_buf()
                        } else {
                            let base = store_root.join(
                                Path::new(&entry.target)
                                    .parent()
                                    .map(|p| p.to_string_lossy().into_owned())
                                    .unwrap_or_default()
                                    .trim_start_matches('/'),
                            );
                            base
                        };
                        let resolved =
                            store_relative(store_root, &base, target).with_context(|| {
                                format!(
                                    "member {} symlink {} -> {}",
                                    member.name, entry.target, target
                                )
                            })?;
                        if fs::symlink_metadata(&resolved).is_err() {
                            // Dangling inside this store: the target may be
                            // provided by another activated store. Compute the
                            // symlink's FHS path and look it up in the index.
                            let fhs = if target.starts_with('/') {
                                target.clone()
                            } else {
                                let parent = Path::new(&entry.target)
                                    .parent()
                                    .map(|p| p.to_string_lossy().into_owned())
                                    .unwrap_or_default();
                                let joined = if parent.starts_with('/') {
                                    format!("{parent}/{}", target.trim_start_matches('/'))
                                } else {
                                    format!("/{parent}/{target}")
                                };
                                store_relative(Path::new("/"), Path::new("/"), &joined)
                                    .with_context(|| {
                                        format!(
                                            "member {} symlink {} -> {}",
                                            member.name, entry.target, target
                                        )
                                    })?
                                    .to_string_lossy()
                                    .into_owned()
                            };
                            if let Some(other_root) = target_index.get(&fhs) {
                                if *other_root != store_root.as_path() {
                                    physical_root = other_root;
                                    store_relative(other_root, other_root, &fhs).with_context(
                                        || {
                                            format!(
                                                "member {} symlink {} -> {} (store {})",
                                                member.name, entry.target, target, member.store_id
                                            )
                                        },
                                    )?
                                } else {
                                    resolved
                                }
                            } else {
                                resolved
                            }
                        } else {
                            resolved
                        }
                    }
                    _ => store_relative(store_root, store_root, &entry.target).with_context(
                        || format!("member {} entry {}", member.name, entry.target),
                    )?,
                };
                if !physical.is_absolute() {
                    bail!(
                        "member {} entry {} does not resolve inside store root",
                        member.name,
                        entry.target
                    );
                }
                crate::store::root::validate_store_path(physical_root, &physical).with_context(
                    || {
                        format!(
                            "member {} entry {} resolves outside store via symlinks",
                            member.name, entry.target
                        )
                    },
                )?;

                let physical_text = physical.to_string_lossy().into_owned();
                let current_symlink_target = match &entry.kind {
                    PlanEntryKind::Symlink { target } => Some(target.as_str()),
                    _ => None,
                };
                let placed_now = tree.place_link(
                    member,
                    relative,
                    &link_path,
                    &physical,
                    &physical_text,
                    current_symlink_target,
                )?;
                if index == 0 {
                    canonical_placed = placed_now;
                }
            }
        }
    }

    for directory in &tree.pending_sync {
        crate::util::sync_dir(directory)?;
    }

    let mut created: Vec<String> = tree.created;
    created.sort();
    created.dedup();
    Ok(created)
}

