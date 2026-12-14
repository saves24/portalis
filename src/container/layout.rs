//! On-disk layout for containers.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use super::permission_data::PermissionSet;
use super::plan::{ContainerPlan, PlanEntryKind};
use crate::paths::Paths;

/// One host integration artifact owned by a container. The path is a logical
/// host path; verification resolves it through `Paths::under_path`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HostIntegrationEntry {
    pub(crate) path: String,
    pub(crate) mode: u32,
    pub(crate) kind: PlanEntryKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Manifest {
    pub(crate) id: String,
    pub(crate) archive_sha256: String,
    pub(crate) entry: Option<String>,
    #[serde(default)]
    pub(crate) commands: Vec<String>,
    #[serde(default)]
    pub(crate) host_entry: Option<String>,
    pub(crate) plan: ContainerPlan,
    #[serde(default)]
    pub(crate) permissions: PermissionSet,
    #[serde(default)]
    pub(crate) active: bool,
    /// Portalis-owned host integration artifacts (launchers, service configs,
    /// boot/runtime integration files). Actual host integration creation is a
    /// later executor feature; verification consumes this ownership list.
    #[serde(default)]
    pub(crate) host_integration: Vec<HostIntegrationEntry>,
    #[serde(default)]
    pub(crate) runtime_capability: Option<super::detect::RuntimeCapability>,
}

#[derive(Debug, Clone)]
pub(crate) struct ContainerEntry {
    pub(crate) id: String,
    pub(crate) manifest: Manifest,
    pub(crate) path: PathBuf,
    pub(crate) archived: bool,
}

/// The user-facing selector for a container: `<name>@<short-id>`.
pub(crate) fn selector(name: &str, id: &str) -> String {
    format!("{}@{}", printable(name), short_id(id))
}

/// Strips terminal control characters from package-controlled display text.
pub(crate) fn printable(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_control() {
                '?'
            } else {
                character
            }
        })
        .collect()
}

/// The 12-character hash suffix of a container directory name.
pub(crate) fn short_id(id: &str) -> &str {
    let Some((_, tail)) = id.rsplit_once('-') else {
        return id;
    };
    if tail.len() == 12 && tail.chars().all(|character| character.is_ascii_hexdigit()) {
        tail
    } else {
        id
    }
}

/// Parses `<software>@<short-id>`.
pub(crate) fn parse_selector(value: &str) -> Result<(String, String)> {
    let Some((name, short)) = value.split_once('@') else {
        anyhow::bail!("selector must be <software>@<id>: {value}");
    };
    if name.is_empty() || short.is_empty() || short.contains('@') {
        anyhow::bail!("selector must be <software>@<id>: {value}");
    }
    if !crate::recipe::valid_package_name(name) {
        anyhow::bail!("invalid software name in selector: {name}");
    }
    if short.len() != 12 || !short.chars().all(|character| character.is_ascii_hexdigit()) {
        anyhow::bail!("container id must be 12 lowercase hexadecimal characters: {short}");
    }
    if short
        .chars()
        .any(|character| character.is_ascii_uppercase())
    {
        anyhow::bail!("container id must be lowercase: {short}");
    }
    Ok((name.to_string(), short.to_string()))
}

/// Reads every published container, including archived versions.
pub(crate) fn list_entries(paths: &Paths) -> Result<Vec<ContainerEntry>> {
    let mut found = Vec::new();
    collect_entries(&containers(paths), false, &mut found)?;
    collect_entries(&archive_containers(paths), true, &mut found)?;
    found.sort_by(|left, right| {
        left.manifest
            .plan
            .metadata
            .name
            .cmp(&right.manifest.plan.metadata.name)
            .then_with(|| left.id.cmp(&right.id))
            .then_with(|| left.archived.cmp(&right.archived))
    });
    Ok(found)
}

fn collect_entries(root: &Path, archived: bool, found: &mut Vec<ContainerEntry>) -> Result<()> {
    let groups = match fs::read_dir(root) {
        Ok(groups) => groups,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", root.display())),
    };
    for group in groups {
        let group = group?;
        let group_path = group.path();
        let Some(group_name) = group_path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if group_name.starts_with('.') || !group.file_type()?.is_dir() {
            continue;
        }
        // Legacy one-level layout: containers/<id>/root/manifest.json.
        let legacy_manifest = group_path.join("root").join("manifest.json");
        if legacy_manifest.exists() {
            if let Ok(manifest) = read_manifest_file(&legacy_manifest) {
                found.push(ContainerEntry {
                    id: manifest.id.clone(),
                    manifest,
                    path: group_path.join("root"),
                    archived,
                });
                continue;
            }
        }
        let direct_manifest = group_path.join("manifest.json");
        if direct_manifest.exists() {
            if let Ok(manifest) = read_manifest_file(&direct_manifest) {
                found.push(ContainerEntry {
                    id: manifest.id.clone(),
                    manifest,
                    path: group_path,
                    archived,
                });
                continue;
            }
        }
        let versions = match fs::read_dir(&group_path) {
            Ok(versions) => versions,
            Err(error) => {
                crate::util::warn(format_args!(
                    "container group {} could not be read ({error:#}); skipping it",
                    group_path.display()
                ));
                continue;
            }
        };
        for version in versions {
            let version = version?;
            let path = version.path();
            if !version.file_type()?.is_dir() {
                continue;
            }
            let Some(dir_name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if dir_name.starts_with('.') {
                continue;
            }
            let manifest_path = path.join("manifest.json");
            if !manifest_path.exists() {
                // A legacy `containers/<id>/root` tree is handled by migration.
                continue;
            }
            match read_manifest_file(&manifest_path) {
                Ok(manifest) => {
                    if manifest.plan.metadata.name != group_name {
                        crate::util::warn(format_args!(
                            "container {} is stored under {}, but its manifest names {}; skipping it",
                            manifest.id,
                            group_path.display(),
                            manifest.plan.metadata.name
                        ));
                        continue;
                    }
                    found.push(ContainerEntry {
                        id: manifest.id.clone(),
                        manifest,
                        path,
                        archived,
                    });
                }
                Err(error) => {
                    crate::util::warn(format_args!(
                        "container {} could not be read ({error:#}); skipping it",
                        path.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Reads the machine-readable active-container marker from a bare launcher.
pub(crate) fn active_id(paths: &Paths, name: &str) -> Result<Option<String>> {
    let active_entries: Vec<ContainerEntry> = list_entries(paths)?
        .into_iter()
        .filter(|entry| !entry.archived && entry.manifest.plan.metadata.name == name)
        .collect();
    let flagged: Vec<_> = active_entries
        .iter()
        .filter(|entry| entry.manifest.active)
        .collect();
    if flagged.len() > 1 {
        anyhow::bail!("more than one active container for {name}");
    }
    if let Some(entry) = flagged.first() {
        return Ok(Some(entry.id.clone()));
    }
    for entry in active_entries {
        let path = launcher_path(paths, &entry.manifest);
        match read_launcher_id(&path)? {
            Some(id) => return Ok(Some(id)),
            None if path.exists() => {
                let body = crate::util::read_regular_nofollow(&path)?;
                if looks_like_portalis_launcher(&body) {
                    return legacy_active_id(paths, name, &path, &body);
                }
            }
            None => {}
        }
        let qualified = qualified_launcher(paths, name, short_id(&entry.id));
        if let Some(id) = read_launcher_id(&qualified)? {
            return Ok(Some(id));
        }
    }
    let legacy = bare_launcher(paths, name);
    if legacy.exists() {
        let body = crate::util::read_regular_nofollow(&legacy)?;
        return legacy_active_id(paths, name, &legacy, &body);
    }
    Ok(None)
}

fn looks_like_portalis_launcher(body: &[u8]) -> bool {
    body.starts_with(b"#!/bin/sh\n# moirse launcher for ")
        || body
            .split(|byte| *byte == b'\n')
            .any(|line| line.starts_with(b"# portalis-container-id="))
}

pub(crate) fn mark_active(paths: &Paths, id: &str, active: bool) -> Result<()> {
    if !list_entries(paths)?.into_iter().any(|entry| entry.id == id) {
        anyhow::bail!("container {id} is not published");
    }
    let path = manifest(paths, id);
    let mut manifest = read_manifest_file(&path)?;
    if manifest.active == active {
        return Ok(());
    }
    manifest.active = active;
    write_manifest_file(&path, &manifest)
}

fn read_launcher_id(path: &Path) -> Result<Option<String>> {
    let body = match crate::util::read_regular_nofollow(path) {
        Ok(body) => body,
        Err(error)
            if error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            }) =>
        {
            return Ok(None)
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    parse_launcher_id(path, &body)
}

fn parse_launcher_id(path: &Path, body: &[u8]) -> Result<Option<String>> {
    let mut ids = body
        .split(|byte| *byte == b'\n')
        .filter_map(|line| line.strip_prefix(b"# portalis-container-id="));
    let Some(id) = ids.next() else {
        return Ok(None);
    };
    let id = std::str::from_utf8(id).context("container id marker is not UTF-8")?;
    if id.is_empty()
        || !id.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
        })
        || ids.next().is_some()
    {
        anyhow::bail!("{} has an invalid container id marker", path.display());
    }
    Ok(Some(id.to_string()))
}

fn legacy_active_id(paths: &Paths, name: &str, path: &Path, body: &[u8]) -> Result<Option<String>> {
    if let Some(id) = parse_launcher_id(path, body)? {
        return Ok(Some(id));
    }
    let entries: Vec<_> = list_entries(paths)?
        .into_iter()
        .filter(|entry| entry.manifest.plan.metadata.name == name)
        .collect();
    let mut matched = Vec::new();
    for entry in entries {
        let Some(target) = entry.manifest.entry.as_deref() else {
            continue;
        };
        let policy = entry.manifest.permissions.policy()?;
        let generated = super::launcher::legacy_script(
            &entry.id,
            name,
            &root(paths, &entry.id),
            target,
            &policy,
        )?;
        let marker = format!("# portalis-container-id={}\n", entry.id);
        let legacy = generated.replace(&marker, "");
        if legacy.as_bytes() == body {
            matched.push(entry.id);
        }
    }
    match matched.as_slice() {
        [id] => Ok(Some(id.clone())),
        [] => anyhow::bail!(
            "{} is a legacy launcher without a valid container id marker; it does not exactly match a known launcher. Refusing to infer active state",
            path.display()
        ),
        _ => anyhow::bail!(
            "{} is a legacy launcher that matches multiple containers. Refusing to infer active state",
            path.display()
        ),
    }
}

/// Finds one container by its user-facing selector. Active containers win
/// over archived versions with the same short ID.
pub(crate) fn find_selector(paths: &Paths, value: &str) -> Result<ContainerEntry> {
    let (name, short) = parse_selector(value)?;
    let matches = |entry: &&ContainerEntry| {
        entry.manifest.plan.metadata.name == name && short_id(&entry.id) == short
    };
    let entries = list_entries(paths)?;
    let active: Vec<_> = entries.iter().filter(|entry| !entry.archived).filter(matches).collect();
    if active.len() == 1 {
        return Ok(active[0].clone());
    }
    if active.len() > 1 {
        anyhow::bail!("container selector is ambiguous: {value}");
    }
    let archived: Vec<_> = entries.iter().filter(|entry| entry.archived).filter(matches).collect();
    match archived.len() {
        1 => Ok(archived[0].clone()),
        0 => anyhow::bail!("no container for {value}"),
        _ => anyhow::bail!("container selector is ambiguous: {value}"),
    }
}

/// The stable on-disk directory name for one container ID.
pub(crate) fn directory_name(name: &str, version: &str, id: &str) -> String {
    format!("{name}-{version}@{}", short_id(id))
}

pub(crate) fn active_container_path(paths: &Paths, name: &str, directory: &str) -> PathBuf {
    containers(paths).join(name).join(directory)
}

pub(crate) fn archive_container_path(paths: &Paths, name: &str, directory: &str) -> PathBuf {
    archive_containers(paths).join(name).join(directory)
}

/// Legacy bare launcher path, used by migration and by the old-name fallback.
pub(crate) fn bare_launcher(paths: &Paths, name: &str) -> PathBuf {
    paths.under_path(Path::new(&format!("/usr/local/bin/{name}")))
}

/// The host launcher for a container's primary command.
pub(crate) fn launcher_path(paths: &Paths, manifest: &Manifest) -> PathBuf {
    match manifest.host_entry.as_deref() {
        Some(path) if path.starts_with('/') => paths.under_path(Path::new(path)),
        _ => bare_launcher(paths, &manifest.plan.metadata.name),
    }
}

pub(crate) fn qualified_launcher(paths: &Paths, name: &str, short: &str) -> PathBuf {
    paths.under_path(Path::new(&format!("/usr/local/bin/{name}@{short}")))
}

/// Command targets exposed by a container. New manifests record the full
/// command list; older manifests fall back to the single legacy entry.
pub(crate) fn launcher_commands(manifest: &Manifest) -> Vec<String> {
    let mut commands = manifest.commands.clone();
    if commands.is_empty() {
        if let Some(entry) = &manifest.entry {
            commands.push(entry.clone());
        }
    }
    commands.sort();
    commands.dedup();
    commands
}

/// Returns the host command name used for a container command target.
pub(crate) fn command_name(target: &str) -> Option<String> {
    if !target.starts_with('/') {
        return None;
    }
    let name = Path::new(target).file_name()?.to_string_lossy().to_string();
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('@')
        || name.contains('/')
        || name.chars().any(char::is_control)
    {
        return None;
    }
    Some(name)
}

pub(crate) fn command_bare_launcher(paths: &Paths, command: &str) -> PathBuf {
    paths.under_path(Path::new(&format!("/usr/local/bin/{command}")))
}

pub(crate) fn command_qualified_launcher(paths: &Paths, command: &str, short: &str) -> PathBuf {
    paths.under_path(Path::new(&format!("/usr/local/bin/{command}@{short}")))
}


pub(crate) fn container_id(name: &str, version: &str, archive_sha: &str) -> String {
    format!(
        "{}-{}-{}",
        sanitise(name, "pkg"),
        sanitise(version, "0"),
        archive_sha.get(..12).unwrap_or(archive_sha)
    )
}

fn sanitise(value: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        if character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_') {
            out.push(character);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed
    }
}

pub(crate) fn containers(paths: &Paths) -> PathBuf {
    paths.containers_dir()
}

pub(crate) fn archive_containers(paths: &Paths) -> PathBuf {
    paths.archive_containers()
}

/// Content hashes referenced by published container manifests.
pub(crate) fn referenced_cas(paths: &Paths) -> Result<HashSet<String>> {
    let mut referenced = HashSet::new();
    for entry in list_entries(paths)? {
        for planned in &entry.manifest.plan.entries {
            if let super::plan::PlanEntryKind::File { sha256 } = &planned.kind {
                referenced.insert(sha256.clone());
            }
        }
    }
    Ok(referenced)
}

pub(crate) fn cas(paths: &Paths) -> PathBuf {
    paths.host_deps_dir()
}

/// Resolves a published container's version directory by its full ID.
pub(crate) fn directory(paths: &Paths, id: &str) -> PathBuf {
    if let Ok(entries) = list_entries(paths) {
        if let Some(entry) = entries.into_iter().find(|entry| entry.id == id) {
            return entry.path;
        }
    }
    let legacy = containers(paths).join(id);
    if legacy.join("root/manifest.json").is_file() {
        return legacy.join("root");
    }
    legacy
}

pub(crate) fn root(paths: &Paths, id: &str) -> PathBuf {
    directory(paths, id)
}

pub(crate) fn manifest(paths: &Paths, id: &str) -> PathBuf {
    directory(paths, id).join("manifest.json")
}

fn manifest_backup_path(path: &Path) -> PathBuf {
    path.with_extension("json.bak")
}

pub(crate) fn write_manifest(paths: &Paths, id: &str, manifest: &Manifest) -> Result<()> {
    write_manifest_file(&manifest_path(paths, id), manifest)
}

/// Updates the detected runtime capability in an already written manifest.
pub(crate) fn record_runtime_capability(
    path: &Path,
    capability: super::detect::RuntimeCapability,
) -> Result<()> {
    let mut manifest = read_manifest_file(path)?;
    manifest.commands = capability.commands.clone();
    manifest.runtime_capability = Some(capability);
    write_manifest_file(path, &manifest)
}

pub(crate) fn manifest_path(paths: &Paths, id: &str) -> std::path::PathBuf {
    manifest(paths, id)
}

#[cfg(test)]
pub(crate) fn write_manifest_at(
    path: &std::path::Path,
    id: &str,
    archive_sha256: String,
    entry: Option<String>,
    plan: &ContainerPlan,
) -> Result<()> {
    write_manifest_at_with_permissions(
        path,
        id,
        archive_sha256,
        entry,
        plan,
        PermissionSet::default(),
    )
}

#[cfg(test)]
pub(crate) fn write_manifest_at_with_permissions(
    path: &std::path::Path,
    id: &str,
    archive_sha256: String,
    entry: Option<String>,
    plan: &ContainerPlan,
    permissions: PermissionSet,
) -> Result<()> {
    write_manifest_at_with_host(
        path,
        id,
        archive_sha256,
        entry,
        None,
        plan,
        permissions,
    )
}

pub(crate) fn write_manifest_at_with_host(
    path: &std::path::Path,
    id: &str,
    archive_sha256: String,
    entry: Option<String>,
    host_entry: Option<String>,
    plan: &ContainerPlan,
    permissions: PermissionSet,
) -> Result<()> {
    write_manifest_at_with_host_active(
        path,
        id,
        archive_sha256,
        entry,
        host_entry,
        plan,
        permissions,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn write_manifest_at_with_host_active(
    path: &std::path::Path,
    id: &str,
    archive_sha256: String,
    entry: Option<String>,
    host_entry: Option<String>,
    plan: &ContainerPlan,
    permissions: PermissionSet,
    active: bool,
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
            permissions,
            active,
            host_integration: Vec::new(),
            runtime_capability: None,
        },
    )
}

fn write_manifest_file(path: &std::path::Path, manifest: &Manifest) -> Result<()> {
    let body = serde_json::to_vec_pretty(manifest).context("serializing the container manifest")?;
    write_manifest_bytes(path, &body)?;
    write_manifest_bytes(&manifest_backup_path(path), &body)
        .context("writing the container manifest backup")?;
    Ok(())
}

fn write_manifest_bytes(path: &std::path::Path, body: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let temporary = path.with_file_name(format!(
        ".{}.{}.tmp",
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "manifest".into()),
        std::process::id()
    ));
    let mut created = false;
    let result = (|| -> Result<()> {
        let mut file = crate::util::create_private(&temporary)?;
        created = true;
        file.write_all(body)
            .with_context(|| format!("writing {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("flushing {}", temporary.display()))?;
        fs::rename(&temporary, path).with_context(|| format!("publishing {}", path.display()))?;
        if let Some(parent) = path.parent() {
            crate::util::sync_dir(parent)
                .with_context(|| format!("syncing {}", parent.display()))?;
        }
        Ok(())
    })();
    if result.is_err() && created {
        let _ = fs::remove_file(&temporary);
    }
    result
}

pub(crate) fn read_manifest(paths: &Paths, id: &str) -> Result<Manifest> {
    read_manifest_at(&manifest(paths, id), id)
}

/// Reads and validates a manifest at a specific path, for callers that must
/// check an older layout before moving it.
pub(crate) fn read_manifest_bytes(paths: &Paths, id: &str) -> Result<Vec<u8>> {
    read_manifest_bytes_at(&manifest(paths, id), id)
}

fn read_manifest_bytes_at(path: &Path, id: &str) -> Result<Vec<u8>> {
    if id.is_empty()
        || id == "."
        || id == ".."
        || !id.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
        })
    {
        anyhow::bail!("invalid container id: {id:?}");
    }
    read_manifest_body(path)
}

fn read_manifest_body(path: &Path) -> Result<Vec<u8>> {
    let body = match crate::util::read_regular_nofollow(path) {
        Ok(body) => body,
        Err(error)
            if error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            }) =>
        {
            let backup = manifest_backup_path(path);
            crate::util::warn(format_args!(
                "container manifest {} is missing; using backup {}",
                path.display(),
                backup.display()
            ));
            crate::util::read_regular_nofollow(&backup).with_context(|| {
                format!("reading container manifest backup {}", backup.display())
            })?
        }
        Err(error) => return Err(error),
    };
    Ok(body)
}

/// Reads a manifest without assuming that its directory is named after the ID.
pub(crate) fn read_manifest_file(path: &Path) -> Result<Manifest> {
    let body = read_manifest_body(path)?;
    let manifest: Manifest =
        serde_json::from_slice(&body).context("parsing the container manifest")?;
    validate_manifest(&manifest)?;
    Ok(manifest)
}

pub(crate) fn read_manifest_at(path: &Path, id: &str) -> Result<Manifest> {
    let manifest = read_manifest_file(path)?;
    if manifest.id != id {
        anyhow::bail!(
            "container manifest id does not match its directory: {} != {id}",
            manifest.id
        );
    }
    Ok(manifest)
}

fn validate_manifest(manifest: &Manifest) -> Result<()> {
    if manifest.id.len() > 64
        || manifest.id.is_empty()
        || !manifest.id.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
        })
    {
        anyhow::bail!("invalid container id in manifest: {:?}", manifest.id);
    }
    for command in &manifest.commands {
        if !command.starts_with('/')
            || command.split('/').any(|part| part == "..")
            || command.chars().any(char::is_control)
        {
            anyhow::bail!("invalid command path in container manifest: {command:?}");
        }
        let Some(entry) = manifest.plan.entries.iter().find(|entry| &entry.target == command) else {
            anyhow::bail!("container manifest command is not in the plan: {command:?}");
        };
        let in_command_directory = [
            "/usr/bin/",
            "/usr/sbin/",
            "/usr/local/bin/",
            "/usr/local/sbin/",
            "/bin/",
            "/sbin/",
        ]
        .iter()
        .any(|prefix| command.starts_with(prefix));
        if entry.origin != super::plan::PlanEntryOrigin::Package
            || !matches!(
                entry.kind,
                PlanEntryKind::File { .. } | PlanEntryKind::Symlink { .. }
            )
            || entry.mode & 0o111 == 0
            || !in_command_directory
        {
            anyhow::bail!("container manifest command is not a package executable: {command:?}");
        }
    }
    if !crate::recipe::valid_package_name(&manifest.plan.metadata.name) {
        anyhow::bail!(
            "invalid package name in container manifest: {:?}",
            manifest.plan.metadata.name
        );
    }
    if manifest.archive_sha256.len() != 64
        || !manifest
            .archive_sha256
            .chars()
            .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase())
    {
        anyhow::bail!(
            "invalid archive SHA-256 in container manifest: {}",
            manifest.id
        );
    }
    if container_id(
        &manifest.plan.metadata.name,
        &manifest.plan.metadata.version,
        &manifest.archive_sha256,
    ) != manifest.id
    {
        anyhow::bail!(
            "container id does not match its manifest metadata: {}",
            manifest.id
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn makes_a_stable_id() {
        assert_eq!(
            container_id("less", "590:2", "0123456789abcdef"),
            "less-590_2-0123456789ab"
        );
        assert_eq!(
            container_id("bad name", "1", "0123456789abcdef"),
            "bad_name-1-0123456789ab"
        );
    }

    #[test]
    fn builds_and_parses_user_selectors() {
        let id = "app-1-0123456789ab";
        assert_eq!(short_id(id), "0123456789ab");
        assert_eq!(selector("app", id), "app@0123456789ab");
        assert_eq!(
            parse_selector("app@0123456789ab").unwrap(),
            ("app".to_string(), "0123456789ab".to_string())
        );
        assert!(parse_selector("app").is_err());
        assert!(parse_selector("app@0123456789AB").is_err());
        assert!(parse_selector("app@short").is_err());
        assert!(parse_selector("bad name@0123456789ab").is_err());
    }

    #[test]
    fn places_state_below_the_root() {
        let paths = Paths::at("/tmp/portalis-layout-test");
        assert_eq!(
            containers(&paths),
            PathBuf::from("/tmp/portalis-layout-test/portalis/containers")
        );
        assert_eq!(
            root(&paths, "app-1-abcdef"),
            PathBuf::from("/tmp/portalis-layout-test/portalis/containers/app-1-abcdef")
        );
    }

    #[test]
    fn a_manifest_does_not_persist_host_source_paths() {
        use crate::container::plan::{PackageMetadata, PlanEntry, PlanEntryKind, PlanEntryOrigin};
        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        let archive_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let id = container_id("app", "1", archive_sha256);
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: vec![PlanEntry {
                source: std::path::PathBuf::from("/host/store/usr/bin/app"),
                target: "/usr/bin/app".into(),
                host_path: None,
                mode: 0o755,
                kind: PlanEntryKind::Directory,
                origin: PlanEntryOrigin::Package,
            }],
            missing: Vec::new(),
        };
        let path = manifest(&paths, &id);
        write_manifest_at(&path, &id, archive_sha256.into(), None, &plan).unwrap();
        let body = std::fs::read_to_string(&path).unwrap();
        assert!(
            !body.contains("/host/store"),
            "a host source path was persisted:\n{body}"
        );
        assert!(body.contains("\"/usr/bin/app\""));
    }

    #[test]
    fn writes_and_reads_a_manifest() {
        use crate::container::plan::PackageMetadata;
        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        let archive_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let id = container_id("app", "1", archive_sha256);
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: Vec::new(),
            missing: Vec::new(),
        };
        write_manifest_at(
            &manifest(&paths, &id),
            &id,
            archive_sha256.into(),
            Some("/usr/bin/app".into()),
            &plan,
        )
        .unwrap();
        let manifest = read_manifest(&paths, &id).unwrap();
        assert_eq!(manifest.id, id);
        assert_eq!(manifest.archive_sha256, archive_sha256);
        assert_eq!(manifest.entry, Some("/usr/bin/app".into()));
        assert_eq!(manifest.plan.metadata.name, "app");

        let path = super::manifest(&paths, &id);
        let mut damaged = read_manifest(&paths, &id).unwrap();
        damaged.id = "different-id".into();
        std::fs::write(&path, serde_json::to_vec(&damaged).unwrap()).unwrap();
        assert!(read_manifest(&paths, &id).is_err());
        damaged.id = id.clone();
        damaged.plan.metadata.name = "../escape".into();
        std::fs::write(&path, serde_json::to_vec(&damaged).unwrap()).unwrap();
        assert!(read_manifest(&paths, &id).is_err());
    }

    #[test]
    fn a_missing_manifest_uses_its_backup() {
        use crate::container::plan::PackageMetadata;

        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        let archive_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let id = container_id("app", "1", archive_sha256);
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: Vec::new(),
            missing: Vec::new(),
        };
        let path = manifest(&paths, &id);
        write_manifest_at(&path, &id, archive_sha256.into(), None, &plan).unwrap();
        let backup = manifest_backup_path(&path);
        assert!(backup.is_file(), "the manifest backup was not written");
        std::fs::remove_file(&path).unwrap();

        let recovered = read_manifest(&paths, &id).unwrap();
        assert_eq!(recovered.archive_sha256, archive_sha256);
        assert_eq!(recovered.plan.metadata.name, "app");

        std::fs::remove_file(&backup).unwrap();
        assert!(
            list_entries(&paths).unwrap().is_empty(),
            "a container with neither manifest nor backup was not skipped"
        );
    }

    #[test]
    fn version_rollback_switches_a_unique_container() {
        use crate::container::plan::PackageMetadata;

        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        let archive_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let id = container_id("app", "1.0", archive_sha256);
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1.0".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: Vec::new(),
            missing: Vec::new(),
        };
        write_manifest_at(
            &manifest(&paths, &id),
            &id,
            archive_sha256.into(),
            Some("/usr/bin/app".into()),
            &plan,
        )
        .unwrap();

        let selected = super::super::switch::rollback_version(&paths, "app", "1.0").unwrap();
        assert_eq!(selected, selector("app", &id));
        let launcher = bare_launcher(&paths, "app");
        let body = std::fs::read_to_string(&launcher).unwrap();
        assert!(body.contains(&format!("# portalis-container-id={id}")));
    }

    #[test]
    fn active_id_comes_from_a_machine_readable_marker() {
        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        let launcher = bare_launcher(&paths, "app");
        std::fs::create_dir_all(launcher.parent().unwrap()).unwrap();
        std::fs::write(
            &launcher,
            "#!/bin/sh\n# portalis-container-id=app-1-abcdef123456\n",
        )
        .unwrap();
        assert_eq!(
            active_id(&paths, "app").unwrap().as_deref(),
            Some("app-1-abcdef123456")
        );
        std::fs::write(&launcher, "#!/bin/sh\n").unwrap();
        assert!(active_id(&paths, "app").is_err());
        std::fs::remove_file(&launcher).unwrap();
        let external = work.path().join("external-launcher");
        std::fs::write(
            &external,
            "#!/bin/sh\n# portalis-container-id=app-1-abcdef123456\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&external, &launcher).unwrap();
        assert!(active_id(&paths, "app").is_err());
    }

    #[test]
    fn identifies_an_exact_legacy_launcher_for_existing_containers() {
        use crate::container::plan::{ContainerPlan, PackageMetadata};

        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        let archive_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let id = container_id("app", "1", archive_sha256);
        let directory = directory(&paths, &id);
        std::fs::create_dir_all(&directory).unwrap();
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: Vec::new(),
            missing: Vec::new(),
        };
        write_manifest_at(
            &manifest(&paths, &id),
            &id,
            archive_sha256.into(),
            Some("/usr/bin/app".into()),
            &plan,
        )
        .unwrap();
        let generated = super::super::launcher::legacy_script(
            &id,
            "app",
            &root(&paths, &id),
            "/usr/bin/app",
            &super::super::permission_data::PermissionSet::default()
                .policy()
                .unwrap(),
        )
        .unwrap();
        let legacy = generated.replace(&format!("# portalis-container-id={id}\n"), "");
        let launcher = bare_launcher(&paths, "app");
        std::fs::create_dir_all(launcher.parent().unwrap()).unwrap();
        std::fs::write(&launcher, legacy).unwrap();

        assert_eq!(
            active_id(&paths, "app").unwrap().as_deref(),
            Some(id.as_str())
        );
        let selector = selector("app", &id);
        assert!(
            super::super::switch::which(&paths, "app")
                .unwrap()
                .iter()
                .any(|line| line.starts_with("* ")),
            "which did not recognize the legacy launcher as active"
        );
        super::super::switch::switch(&paths, &selector).unwrap();
        let migrated = std::fs::read_to_string(&launcher).unwrap();
        assert!(migrated.contains(&format!("# portalis-container-id={id}")));
        crate::container::remove::remove(&paths, &selector).unwrap();
        assert!(!launcher.exists());
        assert!(!directory.exists());
    }

    #[test]
    fn damaged_manifests_are_reported_instead_of_hidden() {
        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        let broken = directory(&paths, "broken");
        std::fs::create_dir_all(&broken).unwrap();
        std::fs::write(manifest(&paths, "broken"), b"{").unwrap();
        assert!(
            list_entries(&paths).unwrap().is_empty(),
            "a damaged manifest was not skipped"
        );
    }
    #[test]
    fn a_manifest_command_missing_from_the_plan_is_rejected() {
        use crate::container::plan::{ContainerPlan, PackageMetadata};

        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        let archive_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let id = container_id("app", "1", archive_sha256);
        let path = manifest(&paths, &id);
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: Vec::new(),
            missing: Vec::new(),
        };
        write_manifest_at(&path, &id, archive_sha256.into(), None, &plan).unwrap();
        let mut damaged: Manifest = read_manifest(&paths, &id).unwrap();
        damaged.commands = vec!["/usr/bin/app".into()];
        write_manifest_file(&path, &damaged).unwrap();
        assert!(read_manifest(&paths, &id).is_err());
    }

}
