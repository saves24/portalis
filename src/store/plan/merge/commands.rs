//! Command path unification and grouping helpers.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;

use super::super::symlink::{map_link_target, resolve_plan_symlink_target};
use super::super::{PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan};

impl StorePlan {
    /// Moves package-owned command files into `/usr/bin`, preserving the
    /// original host path on the entry. Dependencies keep their paths.
    pub(crate) fn unify_commands(&mut self) -> Result<Option<(String, String)>> {
        let directory_targets: BTreeSet<String> = self
            .entries
            .iter()
            .filter(|entry| matches!(entry.kind, PlanEntryKind::Directory))
            .map(|entry| entry.target.clone())
            .collect();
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
            // Symlinks that resolve to a plan directory are directory aliases,
            // not commands; leave them untouched instead of renaming them.
            if let PlanEntryKind::Symlink { target: link } = &entry.kind {
                let resolved = resolve_plan_symlink_target(&entry.target, link);
                if resolved.is_some_and(|path| directory_targets.contains(&path)) {
                    continue;
                }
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
            entry.target = target;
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
                crate::util::warn(format_args!(
                    "two command files would both become {target}; keeping first"
                ));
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
}

pub(crate) fn is_self_alias_symlink(entry: &PlanEntry, group_target: &str) -> bool {
    // Ignore symlinks that point back to the group target itself.
    match &entry.kind {
        PlanEntryKind::Symlink { target } => target == group_target,
        _ => false,
    }
}

pub(crate) fn command_group_can_merge(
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
                // Identical command files merge only from the same package.
                let same_package = first.origin == PlanEntryOrigin::Package
                    && other.origin == PlanEntryOrigin::Package
                    && first.package.is_some()
                    && first.package == other.package;
                if !same_package {
                    return false;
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
