use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::Result;

use super::symlink::{map_link_target, resolve_plan_symlink_target};
use super::{PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan};

pub(super) fn entry_identity(entry: &PlanEntry) -> Option<(u64, u64)> {
    if let Some(identity) = entry.identity {
        return Some(identity);
    }
    match entry.kind {
        PlanEntryKind::File { .. } => fs::symlink_metadata(&entry.source)
            .ok()
            .filter(|metadata| metadata.file_type().is_file())
            .map(|metadata| (metadata.dev(), metadata.ino())),
        PlanEntryKind::Symlink { .. } => fs::metadata(&entry.source)
            .ok()
            .map(|metadata| (metadata.dev(), metadata.ino())),
        PlanEntryKind::Directory => None,
    }
}

pub(super) fn is_self_alias_symlink(entry: &PlanEntry, group_target: &str) -> bool {
    // Ignore symlinks that point back to the group target itself.
    match &entry.kind {
        PlanEntryKind::Symlink { target } => target == group_target,
        _ => false,
    }
}

pub(super) fn command_group_can_merge(
    entries: &[PlanEntry],
    group: &[usize],
    group_target: &str,
) -> bool {
    let indices: Vec<usize> = group
        .iter()
        .copied()
        .filter(|&index| !is_self_alias_symlink(&entries[index], group_target))
        .collect();
    if indices.len() < 2 {
        return true;
    }
    let first = &entries[indices[0]];
    for &index in &indices[1..] {
        let other = &entries[index];
        if first.mode != other.mode {
            return false;
        }
        match (&first.kind, &other.kind) {
            (PlanEntryKind::File { sha256: left }, PlanEntryKind::File { sha256: right }) => {
                if left != right {
                    return false;
                }
                let (Some(left_id), Some(right_id)) =
                    (entry_identity(first), entry_identity(other))
                else {
                    return false;
                };
                if left_id != right_id {
                    // Distinct inodes merge only for identical command files
                    // from the same package.
                    let same_package = first.origin == PlanEntryOrigin::Package
                        && other.origin == PlanEntryOrigin::Package
                        && first.package.is_some()
                        && first.package == other.package;
                    if !same_package {
                        return false;
                    }
                }
            }
            (PlanEntryKind::Symlink { target: left }, PlanEntryKind::Symlink { target: right }) => {
                if left != right {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

impl StorePlan {
    pub(crate) fn is_complete(&self) -> bool {
        self.missing.is_empty()
    }

    /// Moves package-owned command files into `/usr/bin`, preserving the
    /// original host path on the entry. Dependencies keep their paths.
    pub(crate) fn unify_commands(&mut self) -> Result<Option<(String, String)>> {
        let mut renames = BTreeMap::new();
        for entry in &mut self.entries {
            if entry.origin != PlanEntryOrigin::Package
                || !crate::store::command_paths::is_command_entry(
                    &entry.kind,
                    entry.mode,
                    &entry.target,
                )
            {
                continue;
            }
            let original = entry.target.clone();
            let Some(name) = std::path::Path::new(&original)
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_string)
            else {
                continue;
            };
            let target = format!("/usr/bin/{name}");
            entry.host_path = Some(original.clone());
            if let PlanEntryKind::Symlink { target: link } = &mut entry.kind {
                *link = map_link_target(&original, link)?;
            }
            entry.target = target.clone();
            renames.insert(original, target.clone());
        }

        let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for index in 0..self.entries.len() {
            groups
                .entry(self.entries[index].target.clone())
                .or_default()
                .push(index);
        }
        let mut removed = vec![false; self.entries.len()];
        for (target, group) in &groups {
            if group.len() < 2 {
                continue;
            }
            if !command_group_can_merge(&self.entries, group, target) {
                anyhow::bail!("two command files would both become {target}");
            }
            let mut ordered = group.clone();
            ordered.sort_by_key(|&index| {
                let entry = &self.entries[index];
                (
                    is_self_alias_symlink(entry, target),
                    entry
                        .host_path
                        .clone()
                        .unwrap_or_else(|| entry.target.clone()),
                    index,
                )
            });
            for &index in &ordered[1..] {
                removed[index] = true;
            }
        }
        let old_owners = std::mem::take(&mut self.owners);
        let mut owners = BTreeMap::new();
        for (index, entry) in self.entries.iter().enumerate() {
            if removed[index] {
                continue;
            }
            let original = entry
                .host_path
                .clone()
                .unwrap_or_else(|| entry.target.clone());
            if let Some(metadata) = old_owners
                .get(&original)
                .or_else(|| old_owners.get(&entry.target))
            {
                owners.insert(entry.target.clone(), *metadata);
            }
        }
        self.owners = owners;

        let old_hardlinks = std::mem::take(&mut self.hardlinks);
        let kept_targets: BTreeSet<String> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(index, _)| !removed[*index])
            .map(|(_, entry)| entry.target.clone())
            .collect();
        let remap = |target: &str| -> String {
            renames
                .get(target)
                .cloned()
                .unwrap_or_else(|| target.to_string())
        };
        for (alias, representative) in old_hardlinks {
            let alias_new = remap(&alias);
            let representative_new = remap(&representative);
            if alias_new != representative_new
                && kept_targets.contains(&alias_new)
                && kept_targets.contains(&representative_new)
            {
                self.hardlinks.insert(alias_new, representative_new);
            }
        }
        self.hardlinks.retain(|alias, representative| {
            alias != representative
                && kept_targets.contains(alias)
                && kept_targets.contains(representative)
        });

        let kept_entries: Vec<PlanEntry> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(index, _)| !removed[*index])
            .map(|(_, entry)| entry.clone())
            .collect();
        self.entries = kept_entries;

        let mut primary: Option<(String, String)> = None;
        for entry in &self.entries {
            let Some(host_path) = &entry.host_path else {
                continue;
            };
            if std::path::Path::new(&entry.target)
                .file_name()
                .and_then(|name| name.to_str())
                == Some(self.metadata.name.as_str())
            {
                primary = Some((host_path.clone(), entry.target.clone()));
                break;
            }
        }
        if primary.is_none() {
            primary = self
                .entries
                .iter()
                .find(|entry| entry.host_path.is_some())
                .map(|entry| {
                    (
                        entry.host_path.clone().unwrap_or_default(),
                        entry.target.clone(),
                    )
                });
        }
        Ok(primary)
    }

    /// Records declared setuid/setgid metadata and keeps the host-visible
    /// store tree free of directly executable privilege bits.
    pub(crate) fn normalize_privileges(&mut self) -> Result<()> {
        let mut preserved: Vec<(String, Option<String>, u32, u32)> = Vec::new();
        for entry in &mut self.entries {
            if entry.mode & 0o6000 == 0 {
                continue;
            }
            let original = entry.mode;
            entry.mode &= !0o6000;
            if entry.original_mode.is_none() {
                entry.original_mode = Some(original);
            }
            preserved.push((
                entry.target.clone(),
                entry.package.clone(),
                original,
                entry.mode,
            ));
        }
        if !preserved.is_empty() {
            let names: Vec<String> = preserved
                .iter()
                .take(5)
                .map(|(target, package, original, effective)| {
                    format!(
                        "{} ({:o}->{:o}, {})",
                        target,
                        original,
                        effective,
                        package.as_deref().unwrap_or("unknown")
                    )
                })
                .collect();
            let suffix = if preserved.len() > 5 {
                format!(", +{}", preserved.len() - 5)
            } else {
                String::new()
            };
            crate::util::warn(format_args!(
                "preserved setuid/setgid metadata for {} store entr{}: {}{}; runtime applies it from the store manifest",
                preserved.len(),
                if preserved.len() == 1 { "y" } else { "ies" },
                names.join(", "),
                suffix
            ));
        }
        Ok(())
    }

    pub(crate) fn retain_elf_closure(&mut self, roots: &[PathBuf]) -> Result<Vec<String>> {
        let package_entries: Vec<PlanEntry> = self
            .entries
            .iter()
            .filter(|entry| entry.origin == PlanEntryOrigin::Package)
            .cloned()
            .collect();
        let host_entries: Vec<PlanEntry> = self
            .entries
            .iter()
            .filter(|entry| entry.origin == PlanEntryOrigin::Host)
            .cloned()
            .collect();
        if roots.is_empty() {
            return Ok(Vec::new());
        }
        let symlink_lookup: BTreeMap<String, PlanEntry> = host_entries
            .iter()
            .cloned()
            .chain(package_entries.iter().cloned())
            .map(|entry| (entry.target.clone(), entry))
            .collect();
        let mut closure_input = host_entries;
        closure_input.extend(package_entries.iter().cloned());
        let required = crate::store::elf::close(closure_input, roots)?;
        if !required.missing.is_empty() {
            return Ok(required.missing);
        }
        let mut merged: BTreeMap<String, PlanEntry> = package_entries
            .iter()
            .filter(|entry| !roots.iter().any(|root| root == Path::new(&entry.target)))
            .map(|entry| (entry.target.clone(), entry.clone()))
            .collect();
        for entry in required.entries {
            merged.insert(entry.target.clone(), entry);
        }
        let mut added = true;
        while added {
            added = false;
            let pending: Vec<PlanEntry> = merged
                .values()
                .filter_map(|entry| {
                    let PlanEntryKind::Symlink { target } = &entry.kind else {
                        return None;
                    };
                    let resolved = resolve_plan_symlink_target(&entry.target, target)?;
                    if merged.contains_key(&resolved) {
                        return None;
                    }
                    symlink_lookup.get(&resolved).cloned()
                })
                .collect();
            for entry in pending {
                if merged.insert(entry.target.clone(), entry).is_none() {
                    added = true;
                }
            }
        }
        self.entries = merged.into_values().collect();
        let present: BTreeSet<String> = self
            .entries
            .iter()
            .map(|entry| entry.target.clone())
            .collect();
        self.owners.retain(|target, _| present.contains(target));
        self.hardlinks.retain(|alias, representative| {
            present.contains(alias) && present.contains(representative)
        });
        Ok(Vec::new())
    }

    pub(crate) fn insert_entry(&mut self, entry: PlanEntry) -> Result<()> {
        if let Some(existing) = self.entries.iter().find(|item| item.target == entry.target) {
            if existing == &entry {
                return Ok(());
            }
            if matches!(existing.kind, PlanEntryKind::Directory)
                && matches!(entry.kind, PlanEntryKind::Directory)
            {
                return Ok(());
            }
            anyhow::bail!("two sources map different content to {}", entry.target);
        }
        self.entries.push(entry);
        Ok(())
    }
}
