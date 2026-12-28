//! Manifest file reading, atomic writing and validation.

use anyhow::{bail, Context, Result};
use std::fs;
use std::io::Write;
use std::path::Path;

use super::store_paths::{fingerprinted_store_id, store_id};
use super::types::*;
use crate::store::plan::StorePlan;

/// Updates the detected runtime capability in an already written manifest.
pub(crate) fn record_runtime_capability(
    path: &Path,
    capability: crate::store::detect::RuntimeCapability,
) -> Result<()> {
    let mut manifest = read_manifest_file(path)?;
    manifest.commands = capability.commands.clone();
    manifest.runtime_capability = Some(capability);
    write_manifest_file(path, &manifest)
}

/// Reads only the runtime policy section from a manifest file, failing loudly
/// on any problem instead of degrading silently.
pub(crate) fn read_runtime_policy(path: &std::path::Path) -> Result<super::types::RuntimePolicy> {
    #[derive(serde::Deserialize, Default)]
    struct Envelope {
        #[serde(default)]
        runtime: super::types::RuntimePolicy,
    }
    let body = read_manifest_body(path)?;
    let envelope: Envelope =
        serde_json::from_slice(&body).context("parsing store manifest runtime policy")?;
    Ok(envelope.runtime)
}

/// Records the runtime policy in an already written manifest.
pub(crate) fn record_runtime_policy(
    path: &std::path::Path,
    runtime: super::types::RuntimePolicy,
) -> Result<()> {
    let mut manifest = read_manifest_file(path)?;
    manifest.runtime = runtime;
    write_manifest_file(path, &manifest)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn write_manifest_at_with_host_payload(
    path: &std::path::Path,
    id: &str,
    archive_sha256: String,
    entry: Option<String>,
    host_entry: Option<String>,
    plan: &StorePlan,
    _active: bool,
    payload_cas: bool,
) -> Result<()> {
    write_manifest_at_with_payload_and_fingerprint(
        path,
        id,
        archive_sha256,
        entry,
        host_entry,
        plan,
        payload_cas,
        Some(crate::store::plan::plan_fingerprint(plan)),
    )
}

#[allow(clippy::too_many_arguments)]
fn write_manifest_at_with_payload_and_fingerprint(
    path: &std::path::Path,
    id: &str,
    archive_sha256: String,
    entry: Option<String>,
    host_entry: Option<String>,
    plan: &StorePlan,
    payload_cas: bool,
    plan_fingerprint: Option<String>,
) -> Result<()> {
    write_manifest_file(
        path,
        &Manifest {
            id: id.to_string(),
            archive_sha256,
            entry,
            commands: Vec::new(),
            host_entry,
            plan: plan.clone(),
            runtime_capability: None,
            payload_cas,
            plan_fingerprint,
            runtime: Default::default(),
        },
    )
}

fn expected_layout_owner() -> u32 {
    unsafe { libc::geteuid() }
}

fn validate_manifest_parent(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("manifest path has no parent: {}", path.display()))?;
    let metadata = std::fs::symlink_metadata(parent)
        .with_context(|| format!("reading manifest parent {}", parent.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!(
            "manifest parent is not a real directory: {}",
            parent.display()
        );
    }
    let expected = expected_layout_owner();
    if metadata.uid() != expected {
        bail!(
            "manifest parent {} must be owned by uid {expected}, found {}",
            parent.display(),
            metadata.uid()
        );
    }
    let mode = metadata.permissions().mode() & 0o7777;
    if mode & 0o022 != 0 {
        bail!(
            "manifest parent {} must not be group/other writable (mode {mode:o})",
            parent.display()
        );
    }
    Ok(())
}

fn validate_manifest_file(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("reading manifest metadata {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        bail!(
            "manifest is not a regular file without symlinks: {}",
            path.display()
        );
    }
    let expected = expected_layout_owner();
    if metadata.uid() != expected {
        bail!(
            "manifest {} must be owned by uid {expected}, found {}",
            path.display(),
            metadata.uid()
        );
    }
    let mode = metadata.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 || mode & 0o400 == 0 {
        bail!(
            "manifest {} has unsafe permissions {:o}; expected owner-only mode",
            path.display(),
            mode
        );
    }
    validate_manifest_parent(path)
}

fn ensure_manifest_parent(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("manifest path has no parent: {}", path.display()))?;
    let mut current = std::path::PathBuf::new();
    for component in parent.components() {
        current.push(component.as_os_str());
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                bail!("refusing symlinked manifest parent {}", current.display());
            }
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => bail!(
                "manifest parent path is not a directory: {}",
                current.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&current)
                    .with_context(|| format!("creating manifest parent {}", current.display()))?;
                std::fs::set_permissions(&current, std::fs::Permissions::from_mode(0o755))
                    .with_context(|| format!("setting permissions on {}", current.display()))?;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", current.display()));
            }
        }
    }
    validate_manifest_parent(path)
}

pub(super) fn write_manifest_file(path: &std::path::Path, manifest: &Manifest) -> Result<()> {
    let body = serde_json::to_vec_pretty(manifest).context("serializing the store manifest")?;
    ensure_manifest_parent(path)?;
    let temporary = write_manifest_temp(path, &body)?;
    if let Err(error) =
        fs::rename(&temporary, path).with_context(|| format!("publishing {}", path.display()))
    {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    if let Some(parent) = path.parent() {
        crate::util::sync_dir(parent)?;
    }
    validate_manifest_file(path)?;
    Ok(())
}

fn write_manifest_temp(path: &std::path::Path, body: &[u8]) -> Result<std::path::PathBuf> {
    ensure_manifest_parent(path)?;
    let temporary = path.with_file_name(format!(
        ".{}.{}.tmp",
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "manifest".into()),
        std::process::id()
    ));
    let mut file = crate::util::create_private(&temporary)?;
    let result = (|| -> Result<()> {
        file.write_all(body)
            .with_context(|| format!("writing {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("flushing {}", temporary.display()))?;
        Ok(())
    })();
    drop(file);
    if let Err(error) = result {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    validate_manifest_file(&temporary)?;
    Ok(temporary)
}

fn read_manifest_body(path: &Path) -> Result<Vec<u8>> {
    validate_manifest_parent(path)?;
    validate_manifest_file(path)?;
    crate::util::read_regular_nofollow(path)
        .with_context(|| format!("reading store manifest {}", path.display()))
}

/// Reads a manifest without assuming that its directory is named after the ID.
pub(crate) fn read_manifest_file(path: &Path) -> Result<Manifest> {
    let body = read_manifest_body(path)?;
    let manifest: Manifest = serde_json::from_slice(&body).context("parsing the store manifest")?;
    validate_manifest(&manifest)?;
    Ok(manifest)
}

fn validate_manifest(manifest: &Manifest) -> Result<()> {
    if manifest.id.len() > 64
        || manifest.id.is_empty()
        || !manifest.id.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
        })
    {
        anyhow::bail!("invalid store id in manifest: {:?}", manifest.id);
    }
    for command in &manifest.commands {
        if !command.starts_with('/')
            || command.split('/').any(|part| part == "..")
            || command.chars().any(char::is_control)
        {
            anyhow::bail!("invalid command path in store manifest: {command:?}");
        }
        let Some(entry) = manifest
            .plan
            .entries
            .iter()
            .find(|entry| &entry.target == command)
        else {
            anyhow::bail!("store manifest command is not in the plan: {command:?}");
        };
        if entry.origin != crate::store::plan::PlanEntryOrigin::Package
            || !crate::store::command_paths::is_command_entry(&entry.kind, entry.mode, command)
        {
            anyhow::bail!("store manifest command is not a package executable: {command:?}");
        }
    }
    if !crate::recipe::valid_package_name(&manifest.plan.metadata.name) {
        anyhow::bail!(
            "invalid package name in store manifest: {:?}",
            manifest.plan.metadata.name
        );
    }
    if manifest.archive_sha256.len() != 64
        || !manifest
            .archive_sha256
            .chars()
            .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase())
    {
        anyhow::bail!("invalid archive SHA-256 in store manifest: {}", manifest.id);
    }
    if let Some(fingerprint) = &manifest.plan_fingerprint {
        if fingerprint.len() != 64
            || !fingerprint
                .chars()
                .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase())
        {
            anyhow::bail!("invalid plan fingerprint in store manifest: {fingerprint:?}");
        }
        if crate::store::plan::plan_fingerprint(&manifest.plan) != *fingerprint {
            anyhow::bail!(
                "plan fingerprint does not match the manifest plan: {}",
                manifest.id
            );
        }
        if fingerprinted_store_id(
            &manifest.plan.metadata.name,
            &manifest.plan.metadata.version,
            &manifest.archive_sha256,
            fingerprint,
        ) != manifest.id
        {
            anyhow::bail!(
                "store id does not match its manifest metadata: {}",
                manifest.id
            );
        }
    } else if store_id(
        &manifest.plan.metadata.name,
        &manifest.plan.metadata.version,
        &manifest.archive_sha256,
    ) != manifest.id
    {
        anyhow::bail!(
            "store id does not match its manifest metadata: {}",
            manifest.id
        );
    }
    Ok(())
}
