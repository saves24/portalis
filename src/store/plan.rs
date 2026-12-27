//! Dependency resolution for store plans.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use super::depends::Dependency;
use super::host::{HostIndex, HostPackage};

mod fingerprint;
mod resolve;
mod symlink;
pub(crate) use fingerprint::plan_fingerprint;
pub(crate) use resolve::resolve;
pub(crate) use symlink::{add_usrmerge_host_links, map_link_target, resolve_plan_symlink_target};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PackageMetadata {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) depends: Vec<Dependency>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MissingDependency {
    pub(crate) required_by: String,
    pub(crate) package: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Resolution {
    pub(crate) packages: Vec<HostPackage>,
    pub(crate) missing: Vec<MissingDependency>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum PlanEntryKind {
    File { sha256: String },
    Directory,
    Symlink { target: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum PlanEntryOrigin {
    Host,
    Package,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PlanEntry {
    #[serde(skip)]
    pub(crate) source: PathBuf,
    pub(crate) target: String,
    #[serde(default)]
    pub(crate) host_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) package: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) original_mode: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) original_capability: Option<String>,
    #[serde(skip)]
    pub(crate) identity: Option<(u64, u64)>,
    pub(crate) mode: u32,
    pub(crate) kind: PlanEntryKind,
    pub(crate) origin: PlanEntryOrigin,
}

impl PlanEntry {
    /// Special mode bits declared by the package, including when the physical
    /// store entry has those bits removed for host safety.
    pub(crate) fn declared_special_mode(&self) -> Option<u32> {
        let original = self.original_mode.unwrap_or(self.mode);
        (original & 0o6000 != 0).then_some(original)
    }
}

impl StorePlan {
    pub(crate) fn entry(&self, target: &str) -> Option<&PlanEntry> {
        self.entries.iter().find(|entry| entry.target == target)
    }

    pub(crate) fn privileged_entries(&self) -> Vec<&PlanEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.declared_special_mode().is_some())
            .collect()
    }

    /// Maps each store path that must carry a declared `security.capability`
    /// value to the exact bytes to apply, as root-relative paths. Hardlink
    /// aliases share the capability of their representative.
    pub(crate) fn expected_capabilities(&self) -> Result<BTreeMap<PathBuf, Vec<u8>>> {
        fn relative_target(target: &str) -> Result<PathBuf> {
            let path = Path::new(target);
            let relative = path.strip_prefix("/").unwrap_or(path);
            if relative.components().next().is_none() {
                bail!("store entry {target} has no usable store path");
            }
            for component in relative.components() {
                if matches!(component, Component::ParentDir) {
                    bail!("store entry {target} escapes the store root");
                }
            }
            Ok(relative.to_path_buf())
        }
        let mut expected: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        for entry in &self.entries {
            let Some(hex) = entry.original_capability.as_deref() else {
                continue;
            };
            if !matches!(entry.kind, PlanEntryKind::File { .. }) {
                bail!(
                    "store entry {} declares a capability but is not a regular file",
                    entry.target
                );
            }
            let raw = crate::file_capability::decode_capability_hex(hex).with_context(|| {
                format!("decoding the capability for store entry {}", entry.target)
            })?;
            let relative = relative_target(&entry.target)?;
            expected.insert(relative, raw);
        }
        for (alias, representative) in &self.hardlinks {
            let alias_raw = self
                .entry(alias)
                .and_then(|entry| entry.original_capability.as_deref())
                .map(|hex| {
                    crate::file_capability::decode_capability_hex(hex)
                        .with_context(|| format!("decoding the capability for store entry {alias}"))
                })
                .transpose()?;
            let representative_raw = self
                .entry(representative)
                .and_then(|entry| entry.original_capability.as_deref())
                .map(|hex| {
                    crate::file_capability::decode_capability_hex(hex).with_context(|| {
                        format!("decoding the capability for store entry {representative}")
                    })
                })
                .transpose()?;
            if alias_raw.is_none() && representative_raw.is_none() {
                continue;
            }
            if let (Some(alias_raw), Some(representative_raw)) = (&alias_raw, &representative_raw) {
                if alias_raw != representative_raw {
                    bail!(
                        "hardlink group {alias} -> {representative} disagrees on capability values"
                    );
                }
            }
            let raw = alias_raw
                .or(representative_raw)
                .expect("one side has a capability");
            expected.insert(relative_target(alias)?, raw.clone());
            expected.insert(relative_target(representative)?, raw);
        }
        Ok(expected)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StorePlan {
    pub(crate) metadata: PackageMetadata,
    pub(crate) packages: Vec<HostPackage>,
    pub(crate) entries: Vec<PlanEntry>,
    pub(crate) missing: Vec<MissingDependency>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) package_lifecycle: Vec<crate::store::lifecycle::PackageLifecycle>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) owners: BTreeMap<String, (u32, u32, u32)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) hardlinks: BTreeMap<String, String>,
}

/// Directories whose contents are writable at runtime or are user/configuration
/// data. Extra files there are not treated as image tampering.
pub(crate) fn is_runtime_path(path: &Path) -> bool {
    matches!(
        path.components().next(),
        Some(std::path::Component::Normal(name))
            if matches!(
                name.to_str(),
                Some("tmp" | "var" | "run" | "home" | "root" | "dev" | "proc" | "sys")
            )
    )
}

fn entry_identity(entry: &PlanEntry) -> Option<(u64, u64)> {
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

fn is_self_alias_symlink(entry: &PlanEntry, group_target: &str) -> bool {
    // Ignore symlinks that point back to the group target itself.
    match &entry.kind {
        PlanEntryKind::Symlink { target } => target == group_target,
        _ => false,
    }
}

fn command_group_can_merge(entries: &[PlanEntry], group: &[usize], group_target: &str) -> bool {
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
        let required = super::elf::close(closure_input, roots)?;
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

type StoredPrivilegeMetadata = BTreeMap<String, (Option<u32>, Option<String>)>;

pub(crate) fn build_plan(metadata: &PackageMetadata, host: &dyn HostIndex) -> Result<StorePlan> {
    let resolution = if host.uses_packages() {
        resolve(metadata, host)?
    } else {
        Resolution::default()
    };
    let mut by_target: BTreeMap<String, PlanEntry> = BTreeMap::new();
    for package in &resolution.packages {
        let store_metadata: Option<StoredPrivilegeMetadata> = package
            .root
            .as_deref()
            .and_then(|root| {
                crate::store::layout::read_manifest_file(&root.join("manifest.json")).ok()
            })
            .map(|manifest| {
                manifest
                    .plan
                    .entries
                    .into_iter()
                    .map(|entry| {
                        (
                            entry.target,
                            (entry.original_mode, entry.original_capability),
                        )
                    })
                    .filter(|(_, (mode, capability))| mode.is_some() || capability.is_some())
                    .collect()
            });
        for source in &package.files {
            let Some(mut entry) = plan_entry(source, package.root.as_deref(), true)? else {
                continue;
            };
            if is_host_identity_target(&entry.target) {
                continue;
            }
            entry.package = Some(package.name.clone());
            if let Some((mode, capability)) = store_metadata
                .as_ref()
                .and_then(|metadata| metadata.get(&entry.target))
            {
                if entry.original_mode.is_none() {
                    entry.original_mode = *mode;
                }
                if entry.original_capability.is_none() {
                    entry.original_capability = capability.clone();
                }
            }
            if let Some(existing) = by_target.get(&entry.target) {
                let same_symlink = match (&existing.kind, &entry.kind) {
                    (
                        PlanEntryKind::Symlink { target: left },
                        PlanEntryKind::Symlink { target: right },
                    ) => {
                        normalized_symlink_target(&entry.target, left)
                            == normalized_symlink_target(&entry.target, right)
                    }
                    _ => false,
                };
                if existing.mode != entry.mode || (existing.kind != entry.kind && !same_symlink) {
                    anyhow::bail!(
                        "two host packages map different content to {}",
                        entry.target
                    );
                }
                continue;
            }
            by_target.insert(entry.target.clone(), entry);
        }
    }
    for source in host.libraries()? {
        let target = source.to_string_lossy().to_string();
        if is_host_identity_target(&target) || by_target.contains_key(&target) {
            continue;
        }
        let Some(entry) = plan_entry(&source, None, false)? else {
            continue;
        };
        if by_target.contains_key(&entry.target) {
            continue;
        }
        by_target.insert(entry.target.clone(), entry);
    }
    let entries: Vec<PlanEntry> = by_target.into_values().collect();
    let mut owners = std::collections::BTreeMap::new();
    let mut groups: BTreeMap<(u64, u64), Vec<String>> = BTreeMap::new();
    for entry in &entries {
        if Path::new(&entry.target)
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::CurDir))
        {
            continue;
        }
        let metadata = fs::symlink_metadata(&entry.source)
            .with_context(|| format!("reading {}", entry.source.display()))?;
        owners.insert(
            entry.target.clone(),
            (metadata.uid(), metadata.gid(), metadata.mtime() as u32),
        );
        if metadata.file_type().is_file() {
            groups
                .entry((metadata.dev(), metadata.ino()))
                .or_default()
                .push(entry.target.clone());
        }
    }
    let mut hardlinks = std::collections::BTreeMap::new();
    for group in groups.values() {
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
    Ok(StorePlan {
        metadata: metadata.clone(),
        packages: resolution.packages,
        entries,
        missing: resolution.missing,
        package_lifecycle: Vec::new(),
        owners,
        hardlinks,
    })
}

pub(crate) fn normalized_symlink_target(link: &str, target: &str) -> String {
    let target_path = Path::new(target);
    let resolved = if target_path.is_absolute() {
        target_path.to_path_buf()
    } else {
        Path::new(link)
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join(target_path)
    };
    let mut normalized = std::path::PathBuf::from("/");
    for component in resolved.components() {
        match component {
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::Normal(name) => normalized.push(name),
            std::path::Component::Prefix(_) => {}
        }
    }
    normalized.to_string_lossy().into_owned()
}

pub(crate) fn is_host_identity_target(target: &str) -> bool {
    matches!(
        target,
        "/etc/passwd"
            | "/etc/group"
            | "/etc/shadow"
            | "/etc/gshadow"
            | "/etc/subuid"
            | "/etc/subgid"
            | "/etc/nsswitch.conf"
            | "/etc/hosts"
            | "/etc/hostname"
            | "/etc/resolv.conf"
    )
}

use symlink::canonical_usrmerge_target;

fn plan_entry(
    source: &Path,
    root: Option<&Path>,
    package_origin: bool,
) -> Result<Option<PlanEntry>> {
    let metadata = match fs::symlink_metadata(source) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            crate::util::warn(format_args!(
                "host file {} is listed by the package database but is missing; skipping it",
                source.display()
            ));
            return Ok(None);
        }
        Err(error) => return Err(anyhow::anyhow!("reading {}: {error}", source.display())),
    };
    if root.is_none() && host_source_is_portalis_owned(source) {
        return Ok(None);
    }
    let target = match root {
        Some(root) => {
            let relative = source.strip_prefix(root).with_context(|| {
                format!("mapping {} under {}", source.display(), root.display())
            })?;
            let relative = relative.to_string_lossy();
            if relative.is_empty() {
                return Ok(None);
            }
            format!("/{}", relative.trim_start_matches('/'))
        }
        None => source.to_string_lossy().to_string(),
    };
    let mode = metadata.permissions().mode() & 0o7777;
    let mut original_capability = None;
    let kind = if metadata.is_dir() {
        PlanEntryKind::Directory
    } else if metadata.file_type().is_symlink() {
        let target = fs::read_link(source)
            .map_err(|error| anyhow::anyhow!("reading link {}: {error}", source.display()))?;
        PlanEntryKind::Symlink {
            target: target.to_string_lossy().to_string(),
        }
    } else if metadata.is_file() {
        let capability = match crate::file_capability::inspect_regular_path(source) {
            crate::file_capability::FileCapabilityState::Absent => None,
            crate::file_capability::FileCapabilityState::Present { raw } => {
                Some(crate::file_capability::encode_capability_hex(&raw))
            }
            other => anyhow::bail!(
                "cannot inspect package source {}: {}",
                source.display(),
                other.description()
            ),
        };
        let sha256 = if capability.is_some() {
            crate::store::cas::hash_verified_source_allow_capability(source)?
        } else {
            crate::store::cas::hash_verified_source(source)?
        };
        if capability.is_some() {
            original_capability = capability;
        }
        PlanEntryKind::File { sha256 }
    } else {
        anyhow::bail!("unsupported host file type: {}", source.display());
    };
    let identity = if metadata.file_type().is_file() {
        Some((metadata.dev(), metadata.ino()))
    } else if metadata.file_type().is_symlink() {
        fs::metadata(source)
            .ok()
            .map(|target| (target.dev(), target.ino()))
    } else {
        None
    };
    let target = canonical_usrmerge_target(target);
    Ok(Some(PlanEntry {
        source: source.to_path_buf(),
        target,
        host_path: None,
        package: None,
        original_mode: None,
        original_capability,
        identity,
        mode,
        kind,
        origin: if package_origin {
            PlanEntryOrigin::Package
        } else {
            PlanEntryOrigin::Host
        },
    }))
}

fn host_source_is_portalis_owned(source: &Path) -> bool {
    let var_root = Path::new(crate::paths::VAR_ROOT);
    if source.starts_with(var_root) {
        return true;
    }
    let Ok(symlink) = fs::symlink_metadata(source) else {
        return false;
    };
    if !symlink.file_type().is_symlink() {
        return false;
    }
    if let Ok(resolved) = fs::canonicalize(source) {
        return resolved.starts_with(var_root);
    }
    let Ok(link_target) = fs::read_link(source) else {
        return false;
    };
    let joined = if link_target.is_absolute() {
        link_target
    } else {
        source.parent().unwrap_or(Path::new("/")).join(link_target)
    };
    let mut normalized = PathBuf::from("/");
    for component in joined.components() {
        match component {
            Component::ParentDir => {
                normalized.pop();
            }
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => normalized.push(name),
            Component::Prefix(_) => {}
        }
    }
    normalized.starts_with(var_root)
}
