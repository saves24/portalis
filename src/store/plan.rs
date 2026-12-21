//! Dependency resolution for store plans.
use super::command_paths::is_command_path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use super::cas::CasStore;
use super::depends::{applies_to, Dependency};
use super::host::{HostIndex, HostPackage};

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

impl Resolution {
    pub(crate) fn is_complete(&self) -> bool {
        self.missing.is_empty()
    }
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

fn lexical_absolute(base: &str, target: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !target.starts_with('/') {
        for component in Path::new(base)
            .parent()
            .unwrap_or(Path::new("/"))
            .components()
        {
            if let Component::Normal(name) = component {
                parts.push(name.to_string_lossy().into_owned());
            }
        }
    }
    for component in Path::new(target).components() {
        match component {
            Component::RootDir => parts.clear(),
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop();
            }
            Component::Normal(name) => parts.push(name.to_string_lossy().into_owned()),
            Component::Prefix(_) => {}
        }
    }
    format!("/{}", parts.join("/"))
}

impl StorePlan {
    pub(crate) fn entry(&self, target: &str) -> Option<&PlanEntry> {
        self.entries.iter().find(|entry| entry.target == target)
    }

    pub(crate) fn target_requires_privileged_runtime(&self, target: &str) -> bool {
        let mut current = target.to_string();
        let mut seen = BTreeSet::new();
        while seen.insert(current.clone()) {
            let entry = self.entry(&current).or_else(|| {
                self.entries
                    .iter()
                    .find(|entry| entry.host_path.as_deref() == Some(current.as_str()))
            });
            let Some(entry) = entry else {
                return false;
            };
            if entry.declared_special_mode().is_some() {
                return true;
            }
            match &entry.kind {
                PlanEntryKind::Symlink { target: link } => {
                    current = lexical_absolute(&entry.target, link);
                }
                _ => return false,
            }
        }
        false
    }

    pub(crate) fn privileged_entries(&self) -> Vec<&PlanEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.declared_special_mode().is_some())
            .collect()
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

fn normalize_lexical(path: &Path) -> Result<PathBuf> {
    let mut result = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => result.push(name),
            Component::ParentDir => {
                if !result.pop() {
                    anyhow::bail!("path climbs out of the root: {}", path.display());
                }
            }
            Component::Prefix(_) => {
                anyhow::bail!("unsupported path prefix: {}", path.display())
            }
        }
    }
    Ok(result)
}

fn relative_from(from_dir: &Path, target: &Path) -> String {
    fn normal_parts(path: &Path) -> Vec<&OsStr> {
        path.components()
            .filter_map(|component| match component {
                Component::Normal(name) => Some(name),
                _ => None,
            })
            .collect()
    }
    let from = normal_parts(from_dir);
    let to = normal_parts(target);
    let common = from
        .iter()
        .zip(to.iter())
        .take_while(|(left, right)| left == right)
        .count();
    let mut result: Vec<String> = Vec::new();
    for _ in common..from.len() {
        result.push("..".into());
    }
    for part in &to[common..] {
        result.push(part.to_string_lossy().into_owned());
    }
    if result.is_empty() {
        ".".into()
    } else {
        result.join("/")
    }
}

fn map_link_target(original: &str, link: &str) -> Result<String> {
    let parent = Path::new(original).parent().unwrap_or(Path::new("/"));
    let resolved = if link.starts_with('/') {
        PathBuf::from(link)
    } else {
        parent.join(link)
    };
    let normalized = normalize_lexical(&resolved)?;
    let text = normalized.to_string_lossy();
    if is_command_path(&text) {
        if let Some(name) = normalized.file_name().and_then(|name| name.to_str()) {
            return Ok(format!("/usr/bin/{name}"));
        }
    }
    if link.starts_with('/') {
        Ok(text.into_owned())
    } else {
        Ok(relative_from(Path::new("/usr/bin"), &normalized))
    }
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

fn command_group_can_merge(entries: &[PlanEntry], group: &[usize]) -> bool {
    let first = &entries[group[0]];
    for &index in &group[1..] {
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
                    return false;
                }
            }
            (PlanEntryKind::Symlink { target: left }, PlanEntryKind::Symlink { target: right }) => {
                if left != right || entry_identity(first) != entry_identity(other) {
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
                || entry.mode & 0o111 == 0
                || !matches!(
                    entry.kind,
                    PlanEntryKind::File { .. } | PlanEntryKind::Symlink { .. }
                )
            {
                continue;
            }
            let original = entry.target.clone();
            if !is_command_path(&original) {
                continue;
            }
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
            if !command_group_can_merge(&self.entries, group) {
                anyhow::bail!("two command files would both become {target}");
            }
            let mut ordered = group.clone();
            ordered.sort_by_key(|&index| {
                let entry = &self.entries[index];
                (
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
                && existing.mode == entry.mode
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

pub(crate) fn build_plan(
    metadata: &PackageMetadata,
    host: &dyn HostIndex,
    cas: &CasStore,
) -> Result<StorePlan> {
    let resolution = if host.uses_packages() {
        resolve(metadata, host)?
    } else {
        Resolution::default()
    };
    if !resolution.is_complete() {
        return Ok(StorePlan {
            metadata: metadata.clone(),
            packages: resolution.packages,
            entries: Vec::new(),
            missing: resolution.missing,
            package_lifecycle: Vec::new(),
            owners: std::collections::BTreeMap::new(),
            hardlinks: std::collections::BTreeMap::new(),
        });
    }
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
            let Some(mut entry) = plan_entry(source, package.root.as_deref(), true, cas)? else {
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
                if existing.kind != entry.kind || existing.mode != entry.mode {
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
        let Some(entry) = plan_entry(&source, None, false, cas)? else {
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
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners,
        hardlinks,
    })
}

fn is_host_identity_target(target: &str) -> bool {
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

/// Adds host usrmerge compatibility links so dynamic ELF interpreters and
/// shebangs reach the canonical `/usr` paths stored in the store.
pub(crate) fn add_usrmerge_host_links(plan: &mut StorePlan) -> Result<()> {
    let needed = plan.entries.iter().any(|entry| {
        entry.target.starts_with("/usr/bin/")
            || entry.target.starts_with("/usr/sbin/")
            || entry.target.starts_with("/usr/lib/")
            || entry.target.starts_with("/usr/lib64/")
    });
    if !needed {
        return Ok(());
    }
    for name in ["bin", "sbin", "lib", "lib64"] {
        let target = format!("/{name}");
        let alias_prefix = format!("/{name}/");
        if plan
            .entries
            .iter()
            .any(|entry| entry.target == target || entry.target.starts_with(&alias_prefix))
        {
            continue;
        }
        let source = Path::new(&target);
        let Ok(metadata) = fs::symlink_metadata(source) else {
            continue;
        };
        if !metadata.file_type().is_symlink() {
            continue;
        }
        let Ok(link) = fs::read_link(source) else {
            continue;
        };
        let Some(link_text) = link.to_str() else {
            continue;
        };
        let normalized = link_text.trim_start_matches('/').trim_end_matches('/');
        if normalized != format!("usr/{name}") {
            continue;
        }
        plan.insert_entry(PlanEntry {
            source: source.to_path_buf(),
            target,
            host_path: None,
            package: None,
            original_mode: None,
            original_capability: None,
            identity: None,
            mode: metadata.permissions().mode() & 0o7777,
            kind: PlanEntryKind::Symlink {
                target: link_text.to_string(),
            },
            origin: PlanEntryOrigin::Host,
        })?;
    }
    Ok(())
}

fn canonical_usrmerge_target(target: String) -> String {
    for (alias, canonical) in [
        ("/bin/", "/usr/bin/"),
        ("/sbin/", "/usr/sbin/"),
        ("/lib/", "/usr/lib/"),
        ("/lib64/", "/usr/lib64/"),
    ] {
        if let Some(rest) = target.strip_prefix(alias) {
            return format!("{canonical}{rest}");
        }
    }
    target
}

fn plan_entry(
    source: &Path,
    root: Option<&Path>,
    package_origin: bool,
    cas: &CasStore,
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
    let kind = if metadata.is_dir() {
        PlanEntryKind::Directory
    } else if metadata.file_type().is_symlink() {
        let target = fs::read_link(source)
            .map_err(|error| anyhow::anyhow!("reading link {}: {error}", source.display()))?;
        PlanEntryKind::Symlink {
            target: target.to_string_lossy().to_string(),
        }
    } else if metadata.is_file() {
        PlanEntryKind::File {
            sha256: cas.add_file(source)?,
        }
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
        original_capability: None,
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

pub(crate) fn resolve(root: &PackageMetadata, host: &dyn HostIndex) -> Result<Resolution> {
    let mut state = State::default();
    let architecture = host.architecture()?;
    let profiles = host.build_profiles()?;
    prefetch_dependencies(host, &root.depends);
    for dependency in &root.depends {
        state.visit_group(dependency, &root.name, host, &architecture, &profiles)?;
    }
    Ok(Resolution {
        packages: state.packages.into_values().collect(),
        missing: state.missing,
    })
}

fn prefetch_dependencies(host: &dyn HostIndex, dependencies: &[Dependency]) {
    let names: Vec<String> = dependencies
        .iter()
        .flat_map(|dependency| dependency.alternatives.iter())
        .map(|alternative| alternative.package.clone())
        .collect();
    host.prefetch(&names);
}

#[derive(Default)]
struct State {
    packages: BTreeMap<String, HostPackage>,
    seen: BTreeSet<String>,
    missing: Vec<MissingDependency>,
}

impl State {
    fn visit_group(
        &mut self,
        dependency: &Dependency,
        required_by: &str,
        host: &dyn HostIndex,
        architecture: &str,
        profiles: &BTreeSet<String>,
    ) -> Result<()> {
        let applicable: Vec<_> = dependency
            .alternatives
            .iter()
            .filter(|alternative| applies_to(alternative, architecture, profiles))
            .collect();
        if applicable.is_empty() {
            return Ok(());
        }
        let mut selected = None;
        for alternative in &applicable {
            if let Some(package) =
                host.package(&alternative.package, alternative.constraint.as_ref())?
            {
                selected = Some(package);
                break;
            }
        }
        let Some(package) = selected else {
            let package = dependency
                .alternatives
                .iter()
                .filter(|alternative| applies_to(alternative, architecture, profiles))
                .map(|alternative| alternative.package.as_str())
                .collect::<Vec<_>>()
                .join(" | ");
            self.missing.push(MissingDependency {
                required_by: required_by.to_string(),
                package,
            });
            return Ok(());
        };
        self.visit_package(package, host, architecture, profiles)
    }

    fn visit_package(
        &mut self,
        package: HostPackage,
        host: &dyn HostIndex,
        architecture: &str,
        profiles: &BTreeSet<String>,
    ) -> Result<()> {
        if !self.seen.insert(package.name.clone()) {
            return Ok(());
        }
        let name = package.name.clone();
        let dependencies = package.depends.clone();
        prefetch_dependencies(host, &dependencies);
        self.packages.insert(name.clone(), package);
        for dependency in dependencies {
            self.visit_group(&dependency, &name, host, architecture, profiles)?;
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn empty_test_plan() -> StorePlan {
    StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: Vec::new(),
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    }
}

#[cfg(test)]
mod tests;
