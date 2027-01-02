//! Adds a package payload to a store plan.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

use super::plan::{PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan};

#[derive(Default)]
pub(crate) struct DeclaredPayloadMetadata {
    pub(crate) mode: u32,
    pub(crate) capability: Option<Vec<u8>>,
}

pub(crate) type PayloadMetadata = std::collections::BTreeMap<String, DeclaredPayloadMetadata>;

pub(crate) fn add_package_payload(
    plan: &mut StorePlan,
    archive: &Path,
) -> Result<(Vec<PathBuf>, tempfile::TempDir)> {
    let work = tempfile::tempdir().with_context(|| "creating a temporary payload directory")?;
    let payload_root = work.path().join("root");
    fs::create_dir(&payload_root)
        .with_context(|| format!("creating {}", payload_root.display()))?;
    let metadata = if crate::store::deb::is_deb(archive) {
        let Some(member) = crate::distro::deb::data_member(archive, work.path())? else {
            bail!("{} holds no data.tar member", archive.display());
        };
        let metadata = package_payload_metadata(&member)?;
        crate::distro::deb::extract_member(&member, &payload_root).with_context(|| {
            format!(
                "extracting package {} {} from {}",
                plan.metadata.name,
                plan.metadata.version,
                archive.display()
            )
        })?;
        metadata
    } else {
        extract_payload(archive, work.path(), &payload_root).with_context(|| {
            format!(
                "extracting package {} {} from {}",
                plan.metadata.name,
                plan.metadata.version,
                archive.display()
            )
        })?;
        PayloadMetadata::new()
    };
    let roots = add_payload_root(plan, &payload_root)?;
    apply_declared_metadata(plan, metadata);
    Ok((roots, work))
}

fn package_payload_metadata(payload: &Path) -> Result<PayloadMetadata> {
    let mut metadata = PayloadMetadata::new();
    for member in crate::distro::deb::list_members(payload)? {
        let raw = member.path.trim_start_matches('/');
        let mut raw = raw;
        while let Some(rest) = raw.strip_prefix("./") {
            raw = rest;
        }
        let target = format!("/{}", raw.trim_end_matches('/'));
        if target == "/" {
            continue;
        }
        metadata.insert(
            target,
            DeclaredPayloadMetadata {
                mode: member.mode & 0o7777,
                capability: member.capability,
            },
        );
    }
    Ok(metadata)
}

pub(crate) fn declared_metadata_from_archive(archive: &Path) -> Result<PayloadMetadata> {
    let mut file =
        fs::File::open(archive).with_context(|| format!("opening {}", archive.display()))?;
    let members = crate::archive::member_modes(&mut file, None)?;
    let mut metadata = PayloadMetadata::new();
    for member in members {
        let mut raw = member.path.trim_start_matches('/');
        while let Some(rest) = raw.strip_prefix("./") {
            raw = rest;
        }
        let target = format!("/{}", raw.trim_end_matches('/'));
        if target == "/" {
            continue;
        }
        metadata.insert(
            target,
            DeclaredPayloadMetadata {
                mode: member.mode & 0o7777,
                capability: member.capability,
            },
        );
    }
    Ok(metadata)
}

pub(crate) fn apply_declared_metadata(plan: &mut StorePlan, metadata: PayloadMetadata) {
    let positions: std::collections::HashMap<String, usize> = plan
        .entries
        .iter()
        .enumerate()
        .map(|(index, entry)| (entry.target.clone(), index))
        .collect();
    for (target, declared) in metadata {
        let Some(index) = positions.get(&target).copied() else {
            continue;
        };
        if plan.entries[index].origin != crate::store::plan::PlanEntryOrigin::Package {
            continue;
        }
        let entry = &mut plan.entries[index];
        if !matches!(entry.kind, PlanEntryKind::Symlink { .. }) {
            entry.mode = declared.mode;
        }
        if let Some(capability) = declared.capability {
            entry.original_capability =
                Some(crate::file_capability::encode_capability_hex(&capability));
        }
    }
}

/// Adds every entry below `payload_root` to the plan.
pub(crate) fn add_payload_root(plan: &mut StorePlan, payload_root: &Path) -> Result<Vec<PathBuf>> {
    crate::file_capability::ensure_tree_absent(payload_root, "payload before CAS")?;
    crate::archive::validate_tree_links(payload_root, true)?;
    let mut roots = Vec::new();
    for entry in WalkDir::new(payload_root)
        .follow_links(false)
        .follow_root_links(false)
    {
        let entry = entry.with_context(|| format!("walking {}", payload_root.display()))?;
        let path = entry.path();
        if path == payload_root {
            continue;
        }
        let relative = path
            .strip_prefix(payload_root)
            .with_context(|| format!("taking a relative path for {}", path.display()))?;
        if relative.as_os_str().is_empty() {
            continue;
        }
        let target = format!(
            "/{}",
            relative
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("package path is not UTF-8: {}", path.display()))?
        );
        let metadata =
            fs::symlink_metadata(path).with_context(|| format!("reading {}", path.display()))?;
        let mode = metadata.permissions().mode() & 0o7777;
        let (source, kind) = if metadata.is_dir() {
            (path.to_path_buf(), PlanEntryKind::Directory)
        } else if metadata.file_type().is_symlink() {
            let target =
                fs::read_link(path).with_context(|| format!("reading link {}", path.display()))?;
            (
                path.to_path_buf(),
                PlanEntryKind::Symlink {
                    target: target
                        .to_str()
                        .ok_or_else(|| {
                            anyhow::anyhow!("symlink target is not UTF-8: {}", path.display())
                        })?
                        .to_string(),
                },
            )
        } else if metadata.is_file() {
            let hash = crate::store::hash::hash_verified_source(path)?;
            let source = path.to_path_buf();
            if crate::elf::is_elf(&source) {
                roots.push(PathBuf::from(&target));
            }
            (source, PlanEntryKind::File { sha256: hash })
        } else {
            bail!("unsupported package entry: {}", path.display());
        };
        plan.insert_entry(PlanEntry {
            source,
            target,
            host_path: None,
            package: Some(plan.metadata.name.clone()),
            original_mode: None,
            original_capability: None,
            mode,
            kind,
            origin: PlanEntryOrigin::Package,
        })?;
    }
    Ok(roots)
}

fn extract_payload(archive: &Path, work: &Path, destination: &Path) -> Result<()> {
    let payload = crate::distro::deb::data_member(archive, work)?
        .ok_or_else(|| anyhow::anyhow!("{} holds no data.tar member", archive.display()))?;
    crate::distro::deb::extract_member(&payload, destination)
        .with_context(|| format!("extracting the payload of {}", archive.display()))
}

