//! Store manifest metadata used for execution identity and capabilities.

use super::config::owner_allowed;
use super::protocol::RuntimePermissions;
use super::record::PstratumConfig;
use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

const MAX_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
struct ManifestPlan {
    entries: Vec<ManifestEntry>,
    #[serde(default)]
    owners: BTreeMap<String, (u32, u32, u32)>,
}

#[derive(Debug, Clone, Deserialize)]
struct ManifestEntry {
    target: String,
    #[serde(default)]
    original_mode: Option<u32>,
    #[serde(default)]
    original_capability: Option<String>,
    #[serde(default)]
    mode: u32,
}

fn default_network() -> bool {
    true
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
struct ManifestRuntime {
    #[serde(default = "default_network")]
    network: bool,
    #[serde(default, flatten)]
    permissions: RuntimePermissions,
}

#[derive(Debug, Clone, Deserialize)]
struct Manifest {
    plan: ManifestPlan,
    #[serde(default)]
    runtime: ManifestRuntime,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ExecutionMetadata {
    pub(crate) setuid: bool,
    pub(crate) setgid: bool,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mode: u32,
    pub(crate) capabilities: Option<crate::file_capability_exec::ExecCapabilities>,
    pub(crate) capability_raw: Option<Vec<u8>>,
}

impl ExecutionMetadata {
    pub(crate) fn has_privilege(&self) -> bool {
        self.setuid || self.setgid || self.capabilities.is_some()
    }
}

fn validate_target(value: &str) -> Result<()> {
    if value.is_empty() || value.contains('\0') || !value.starts_with('/') {
        bail!("store manifest target is not an absolute path: {value:?}");
    }
    for component in Path::new(value).components() {
        if !matches!(
            component,
            std::path::Component::RootDir | std::path::Component::Normal(_)
        ) {
            bail!("store manifest target contains a non-normal component: {value:?}");
        }
    }
    Ok(())
}

fn validate_parent(root: &Path) -> Result<()> {
    let metadata =
        fs::symlink_metadata(root).with_context(|| format!("inspecting {}", root.display()))?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
        bail!("store root is not a real directory: {}", root.display());
    }
    if !owner_allowed(metadata.uid()) || metadata.mode() & 0o022 != 0 {
        bail!(
            "store root must be owned by the scope owner and not group/other writable: {}",
            root.display()
        );
    }
    Ok(())
}

fn read_manifest(root: &Path) -> Result<Option<Manifest>> {
    validate_parent(root)?;
    let path = root.join("manifest.json");
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("opening {}", path.display())),
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("inspecting {}", path.display()))?;
    if !metadata.file_type().is_file() {
        bail!("store manifest is not a regular file: {}", path.display());
    }
    if !owner_allowed(metadata.uid()) || metadata.mode() & 0o022 != 0 {
        bail!(
            "store manifest must be owned by the scope owner and not group/other writable: {}",
            path.display()
        );
    }
    if metadata.size() > MAX_MANIFEST_BYTES {
        bail!("store manifest is too large: {}", path.display());
    }
    let mut body = Vec::new();
    file.take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut body)
        .with_context(|| format!("reading {}", path.display()))?;
    if body.len() as u64 > MAX_MANIFEST_BYTES {
        bail!("store manifest is too large: {}", path.display());
    }
    let manifest: Manifest =
        serde_json::from_slice(&body).with_context(|| format!("parsing {}", path.display()))?;
    Ok(Some(manifest))
}

/// Validates the store manifest's runtime policy against the launcher config.
pub(crate) fn validate_runtime_policy(root: &Path, config: &PstratumConfig) -> Result<()> {
    let manifest = read_manifest(root)?.ok_or_else(|| {
        anyhow!(
            "store manifest is missing from {}",
            root.join("manifest.json").display()
        )
    })?;
    if config.network != manifest.runtime.network {
        bail!("pstratum configuration network policy does not match the store manifest");
    }
    if config.permissions != manifest.runtime.permissions {
        bail!("pstratum configuration permissions do not match the store manifest");
    }
    Ok(())
}

pub(crate) fn execution_metadata(
    root: &Path,
    executable_relative: &str,
) -> Result<Option<ExecutionMetadata>> {
    validate_target(executable_relative)?;
    let manifest = match read_manifest(root)? {
        Some(manifest) => manifest,
        None => return Ok(None),
    };
    let mut matches = manifest
        .plan
        .entries
        .iter()
        .filter(|entry| entry.target == executable_relative);
    let Some(entry) = matches.next() else {
        return Ok(None);
    };
    if matches.next().is_some() {
        bail!("store manifest has duplicate entries for target {executable_relative}");
    }
    validate_target(&entry.target)?;
    if entry.mode & 0o6000 != 0 {
        bail!(
            "store manifest executable mode must not carry special bits: {:o}",
            entry.mode
        );
    }
    let original = entry.original_mode.unwrap_or(entry.mode);
    let setuid = original & 0o4000 != 0;
    let setgid = original & 0o2000 != 0;
    if setuid || setgid || entry.original_capability.is_some() {
        let relative = Path::new(&entry.target).strip_prefix("/")?;
        let mut current = root.to_path_buf();
        let components: Vec<_> = relative.components().collect();
        for component in components.iter().take(components.len().saturating_sub(1)) {
            current.push(component.as_os_str());
            let metadata = fs::symlink_metadata(&current)
                .with_context(|| format!("inspecting ancestor {}", current.display()))?;
            if metadata.file_type().is_symlink()
                || !metadata.file_type().is_dir()
                || !owner_allowed(metadata.uid())
                || metadata.mode() & 0o022 != 0
            {
                bail!(
                    "privileged store executable {} has an unsafe ancestor {}",
                    entry.target,
                    current.display()
                );
            }
        }
    }
    let owners = manifest.plan.owners.get(&entry.target).copied();
    if (setuid || setgid) && owners.is_none() {
        bail!(
            "store manifest entry {} declares special identity bits without an owner",
            entry.target
        );
    }
    let (uid, gid, _) = owners.unwrap_or((0, 0, 0));
    if (setuid && uid == u32::MAX) || (setgid && gid == u32::MAX) {
        bail!(
            "store manifest entry {} declares an invalid identity",
            entry.target
        );
    }
    let capability_raw = match &entry.original_capability {
        Some(encoded) => Some(crate::file_capability::decode_capability_hex(encoded)?),
        None => None,
    };
    let capabilities = match &capability_raw {
        Some(raw) => Some(crate::file_capability_exec::exec_capabilities(raw)?),
        None => None,
    };
    Ok(Some(ExecutionMetadata {
        setuid,
        setgid,
        uid,
        gid,
        mode: original & 0o7777,
        capabilities,
        capability_raw,
    }))
}
