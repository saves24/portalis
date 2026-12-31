//! Dependency resolution for store plans.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use super::depends::Dependency;
use super::host::{HostIndex, HostPackage};

mod entries;
mod fingerprint;
mod merge;
mod resolve;
mod symlink;
use entries::*;
pub(crate) use entries::{is_host_identity_target, normalized_symlink_target};
pub(crate) use fingerprint::plan_fingerprint;
pub(crate) use resolve::resolve;
pub(crate) use symlink::add_usrmerge_host_links;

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

