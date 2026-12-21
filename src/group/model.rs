//! On-disk model for Application Groups: group record, generation snapshots.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::paths::Paths;
use crate::util;

pub(crate) const GROUP_SCHEMA: u32 = 1;
pub(crate) const SNAPSHOT_SCHEMA: u32 = 1;
pub(crate) const RESOLVER_VERSION: u32 = 1;
/// Number of generations kept on disk.
pub(crate) const KEEP_GENERATIONS: u64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Role {
    Main,
    Support,
}

impl Role {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Role::Main => "main",
            Role::Support => "support",
        }
    }

    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "main" => Some(Role::Main),
            "support" => Some(Role::Support),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct GroupRecord {
    pub(crate) schema: u32,
    pub(crate) name: String,
    pub(crate) main_software: String,
    pub(crate) created: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SnapshotMember {
    pub(crate) role: Role,
    pub(crate) required: bool,
    pub(crate) software: String,
    #[serde(default)]
    pub(crate) store_id: String,
    #[serde(default)]
    pub(crate) directory: String,
    #[serde(default)]
    pub(crate) manifest_fingerprint: String,
    #[serde(default)]
    pub(crate) units: Vec<String>,
    #[serde(default)]
    pub(crate) missing: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Snapshot {
    pub(crate) schema: u32,
    pub(crate) group: String,
    pub(crate) generation: u64,
    #[serde(default)]
    pub(crate) content_sha256: String,
    pub(crate) resolver_version: u32,
    pub(crate) members: Vec<SnapshotMember>,
    pub(crate) created: String,
}

impl Snapshot {
    /// Hash of the immutable member list (generation and creation time excluded).
    pub(crate) fn compute_content_sha(&self) -> String {
        let mut canonical = self.clone();
        canonical.content_sha256.clear();
        canonical.generation = 0;
        canonical.created.clear();
        canonical
            .members
            .sort_by(|a, b| a.software.cmp(&b.software));
        let text = serde_json::to_string(&canonical).unwrap_or_default();
        util::sha256_bytes(text.as_bytes())
    }

    pub(crate) fn with_content_hash(mut self) -> Self {
        self.content_sha256 = self.compute_content_sha();
        self
    }

    pub(crate) fn required_missing(&self) -> Vec<&str> {
        self.members
            .iter()
            .filter(|m| m.required && m.missing)
            .map(|m| m.software.as_str())
            .collect()
    }
}

pub(crate) fn validate_group_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 64
        && name.chars().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_' || c == '.'
        })
        && !name.starts_with('.')
}

pub(crate) fn app_groups_root(paths: &Paths) -> PathBuf {
    paths.under_path(Path::new(crate::paths::APPGROUPS_DIR))
}

pub(crate) fn group_dir(paths: &Paths, group: &str) -> PathBuf {
    app_groups_root(paths).join(group)
}

pub(crate) fn group_record_path(paths: &Paths, group: &str) -> PathBuf {
    group_dir(paths, group).join("group.json")
}

pub(crate) fn current_path(paths: &Paths, group: &str) -> PathBuf {
    group_dir(paths, group).join("current")
}

pub(crate) fn snapshots_dir(paths: &Paths, group: &str) -> PathBuf {
    group_dir(paths, group).join("snapshots")
}

pub(crate) fn snapshot_dir(paths: &Paths, group: &str, generation: u64) -> PathBuf {
    snapshots_dir(paths, group).join(generation.to_string())
}

pub(crate) fn snapshot_path(paths: &Paths, group: &str, generation: u64) -> PathBuf {
    snapshot_dir(paths, group, generation).join("snapshot.json")
}

/// Persistent group-scoped /var upper directory.
pub(crate) fn group_var_dir(paths: &Paths, group: &str) -> PathBuf {
    group_dir(paths, group).join("var")
}

/// Writes bytes atomically to `path` with explicit mode and fsyncs the parent dir.
pub(crate) fn write_atomic(path: &Path, body: &[u8], mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("path has no parent: {}", path.display()))?;
    if !parent.is_dir() {
        bail!("parent directory does not exist: {}", parent.display());
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid file name: {}", path.display()))?;
    let tmp = parent.join(format!(".{name}.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(mode)
        .open(&tmp)
        .with_context(|| format!("creating {}", tmp.display()))?;
    file.write_all(body)
        .with_context(|| format!("writing {}", tmp.display()))?;
    file.sync_all()
        .with_context(|| format!("syncing {}", tmp.display()))?;
    drop(file);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, path).with_context(|| format!("renaming into {}", path.display()))?;
    util::sync_dir(parent)?;
    Ok(())
}

/// Writes bytes atomically to `path` with mode 0600 and fsyncs the parent dir.
pub(crate) fn write_private_atomic(path: &Path, body: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("path has no parent: {}", path.display()))?;
    if !parent.is_dir() {
        bail!("parent directory does not exist: {}", parent.display());
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid file name: {}", path.display()))?;
    let tmp = parent.join(format!(".{name}.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("creating {}", tmp.display()))?;
    file.write_all(body)
        .with_context(|| format!("writing {}", tmp.display()))?;
    file.sync_all()
        .with_context(|| format!("syncing {}", tmp.display()))?;
    drop(file);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    fs::rename(&tmp, path).with_context(|| format!("renaming into {}", path.display()))?;
    util::sync_dir(parent)?;
    Ok(())
}

/// Ensures a root-owned real directory exists (creating it when absent).
pub(crate) fn ensure_real_directory(path: &Path, mode: u32) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            bail!("refusing non-directory or symlink at {}", path.display());
        }
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        if !parent.exists() {
            ensure_real_directory(parent, 0o755)?;
        }
    }
    fs::create_dir(path).with_context(|| format!("creating {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    if let Some(parent) = path.parent() {
        util::sync_dir(parent)?;
    }
    Ok(())
}

pub(crate) fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let meta =
        fs::symlink_metadata(path).with_context(|| format!("inspecting {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    let body = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let value: T =
        serde_json::from_slice(&body).with_context(|| format!("parsing {}", path.display()))?;
    Ok(value)
}

pub(crate) fn read_group_record(paths: &Paths, group: &str) -> Option<GroupRecord> {
    read_json::<GroupRecord>(&group_record_path(paths, group)).ok()
}

pub(crate) fn read_current(paths: &Paths, group: &str) -> Option<(u64, String)> {
    let body = fs::read_to_string(current_path(paths, group)).ok()?;
    let mut parts = body.split_whitespace();
    let generation = parts.next()?.parse::<u64>().ok()?;
    let sha = parts.next().unwrap_or_default().to_string();
    Some((generation, sha))
}

pub(crate) fn read_snapshot(paths: &Paths, group: &str, generation: u64) -> Result<Snapshot> {
    read_json::<Snapshot>(&snapshot_path(paths, group, generation))
}

pub(crate) fn current_snapshot(paths: &Paths, group: &str) -> Option<Snapshot> {
    let (generation, _) = read_current(paths, group)?;
    read_snapshot(paths, group, generation).ok()
}

/// Projection of a store manifest that the group snapshot binds to.
pub(crate) fn manifest_fingerprint(manifest: &crate::store::layout::Manifest) -> String {
    #[derive(Serialize)]
    struct Projection<'a> {
        id: &'a str,
        archive_sha256: &'a str,
        entry: &'a Option<String>,
        commands: &'a [String],
        plan: PlanProjection<'a>,
        runtime_capability: &'a Option<crate::store::detect::RuntimeCapability>,
    }
    #[derive(Serialize)]
    struct PlanProjection<'a> {
        metadata: &'a crate::store::plan::PackageMetadata,
        entries: Vec<EntryProjection<'a>>,
        owners: &'a std::collections::BTreeMap<String, (u32, u32, u32)>,
        hardlinks: &'a std::collections::BTreeMap<String, String>,
    }
    #[derive(Serialize)]
    struct EntryProjection<'a> {
        target: &'a str,
        mode: u32,
        kind: &'a crate::store::plan::PlanEntryKind,
        origin: crate::store::plan::PlanEntryOrigin,
        package: &'a Option<String>,
    }
    let plan = PlanProjection {
        metadata: &manifest.plan.metadata,
        entries: manifest
            .plan
            .entries
            .iter()
            .map(|entry| EntryProjection {
                target: &entry.target,
                mode: entry.mode,
                kind: &entry.kind,
                origin: entry.origin,
                package: &entry.package,
            })
            .collect(),
        owners: &manifest.plan.owners,
        hardlinks: &manifest.plan.hardlinks,
    };
    let projection = Projection {
        id: &manifest.id,
        archive_sha256: &manifest.archive_sha256,
        entry: &manifest.entry,
        commands: &manifest.commands,
        plan,
        runtime_capability: &manifest.runtime_capability,
    };
    let text = serde_json::to_string(&projection).unwrap_or_default();
    util::sha256_bytes(text.as_bytes())
}
