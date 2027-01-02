//! Dependency resolution for store plans.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use super::depends::Dependency;
use super::host::{HostIndex, HostPackage};

mod entries;
mod fingerprint;
mod merge;
mod resolve;
mod symlink;
pub(crate) use entries::append_host_library_file;
pub(crate) use entries::append_package_entries;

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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) provides: Vec<String>,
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
    /// value to the exact bytes to apply, as root-relative paths.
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
            let Some(mut entry) =
                plan_entry(source, package.root.as_deref(), package.root.is_some())?
            else {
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
                if matches!(existing.kind, PlanEntryKind::Directory)
                    && matches!(entry.kind, PlanEntryKind::Directory)
                {
                    continue;
                }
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
                if same_symlink {
                    continue;
                }
                let usrmerge_alias = |link: &str| -> bool {
                    matches!(link, "/usr/lib" | "/usr/bin" | "/usr/sbin" | "/usr/lib64")
                };
                let host_alias_target = |target: &str| -> bool {
                    matches!(target, "/lib" | "/bin" | "/sbin" | "/lib64")
                };
                let usrmerge_symlink_dir = match (&existing.kind, &entry.kind) {
                    (PlanEntryKind::Directory, PlanEntryKind::Symlink { target }) => {
                        host_alias_target(&entry.target)
                            && usrmerge_alias(&normalized_symlink_target(&entry.target, target))
                    }
                    (PlanEntryKind::Symlink { target }, PlanEntryKind::Directory) => {
                        host_alias_target(&existing.target)
                            && usrmerge_alias(&normalized_symlink_target(&existing.target, target))
                    }
                    _ => false,
                };
                if usrmerge_symlink_dir {
                    if matches!(existing.kind, PlanEntryKind::Symlink { .. }) {
                        continue;
                    }
                    by_target.insert(entry.target.clone(), entry);
                    continue;
                }
                if existing.mode != entry.mode || (existing.kind != entry.kind && !same_symlink) {
                    crate::util::warn(format_args!(
                        "two host packages map different content to {}; keeping first",
                        entry.target
                    ));
                    continue;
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
        let Some(entry) = plan_host_library_entry(&source)? else {
            continue;
        };
        if by_target.contains_key(&entry.target) {
            continue;
        }
        by_target.insert(entry.target.clone(), entry);
    }
    let entries: Vec<PlanEntry> = by_target.into_values().collect();
    Ok(StorePlan {
        metadata: metadata.clone(),
        packages: resolution.packages,
        entries,
        missing: resolution.missing,
        package_lifecycle: Vec::new(),
    })
}

