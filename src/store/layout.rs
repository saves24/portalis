//! On-disk layout for stores.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use super::plan::{PlanEntryKind, StorePlan};
use crate::paths::Paths;

/// One host integration artifact owned by a store. The path is a logical
/// host path; verification resolves it through `Paths::under_path`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DependencyLayer {
    pub(crate) store_id: String,
}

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
    pub(crate) plan: StorePlan,
    #[serde(default)]
    pub(crate) active: bool,
    /// Portalis-owned host integration artifacts (launchers, service configs,
    /// boot/runtime integration files). Actual host integration creation is a
    /// later executor feature; verification consumes this ownership list.
    #[serde(default)]
    pub(crate) host_integration: Vec<HostIntegrationEntry>,
    #[serde(default)]
    pub(crate) runtime_capability: Option<super::detect::RuntimeCapability>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) dependency_layers: Vec<DependencyLayer>,
}

#[derive(Debug, Clone)]
pub(crate) struct StoreEntry {
    pub(crate) id: String,
    pub(crate) manifest: Manifest,
    pub(crate) path: PathBuf,
    pub(crate) archived: bool,
}

/// The user-facing selector for a store: `<name>@<short-id>`.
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

/// The 12-character hash suffix of a store directory name.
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
        anyhow::bail!("store id must be 12 lowercase hexadecimal characters: {short}");
    }
    if short
        .chars()
        .any(|character| character.is_ascii_uppercase())
    {
        anyhow::bail!("store id must be lowercase: {short}");
    }
    Ok((name.to_string(), short.to_string()))
}

/// Reads every published store, including archived versions.
fn ensure_child_directory(base: &Path, parent: &Path, label: &str) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    if parent.parent() != Some(base) {
        bail!(
            "{label} {} is not a direct child of {}",
            parent.display(),
            base.display()
        );
    }
    let expected = unsafe { libc::geteuid() };
    let check_dir = |path: &Path| -> Result<()> {
        let metadata = std::fs::symlink_metadata(path)
            .with_context(|| format!("reading {label} {}", path.display()))?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("{label} is not a real directory: {}", path.display());
        }
        if metadata.uid() != expected {
            bail!(
                "{label} {} must be owned by uid {expected}, found {}",
                path.display(),
                metadata.uid()
            );
        }
        let mode = metadata.permissions().mode() & 0o7777;
        if mode & 0o022 != 0 {
            bail!(
                "{label} {} must not be group/other writable (mode {mode:o})",
                path.display()
            );
        }
        Ok(())
    };
    check_dir(base)?;
    match std::fs::symlink_metadata(parent) {
        Ok(_) => check_dir(parent),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o755);
            builder
                .create(parent)
                .with_context(|| format!("creating {label} {}", parent.display()))?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755))
                .with_context(|| format!("setting permissions on {}", parent.display()))?;
            check_dir(parent)
        }
        Err(error) => Err(error).with_context(|| format!("reading {}", parent.display())),
    }
}

pub(crate) fn ensure_store_parent(paths: &Paths, parent: &Path) -> Result<()> {
    ensure_child_directory(&stores(paths), parent, "store parent")
}

pub(crate) fn ensure_archive_parent(paths: &Paths, parent: &Path) -> Result<()> {
    ensure_child_directory(&archive_stores(paths), parent, "archive parent")
}

pub(crate) fn list_entries(paths: &Paths) -> Result<Vec<StoreEntry>> {
    let mut found = Vec::new();
    collect_entries(&stores(paths), false, &mut found)?;
    collect_entries(&archive_stores(paths), true, &mut found)?;
    sort_entries(&mut found);
    Ok(found)
}

/// Reads active stores without opening the private archive directory.
pub(crate) fn list_active_entries(paths: &Paths) -> Result<Vec<StoreEntry>> {
    let mut found = Vec::new();
    collect_entries(&stores(paths), false, &mut found)?;
    sort_entries(&mut found);
    Ok(found)
}

fn sort_entries(found: &mut [StoreEntry]) {
    found.sort_by(|left, right| {
        left.manifest
            .plan
            .metadata
            .name
            .cmp(&right.manifest.plan.metadata.name)
            .then_with(|| left.id.cmp(&right.id))
            .then_with(|| left.archived.cmp(&right.archived))
    });
}

fn collect_entries(root: &Path, archived: bool, found: &mut Vec<StoreEntry>) -> Result<()> {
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
        let versions = match fs::read_dir(&group_path) {
            Ok(versions) => versions,
            Err(error) => {
                crate::util::warn(format_args!(
                    "store group {} could not be read ({error:#}); skipping it",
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
                continue;
            }
            match read_manifest_file(&manifest_path) {
                Ok(manifest) => {
                    if manifest.plan.metadata.name != group_name {
                        crate::util::warn(format_args!(
                            "store {} is stored under {}, but its manifest names {}; skipping it",
                            manifest.id,
                            group_path.display(),
                            manifest.plan.metadata.name
                        ));
                        continue;
                    }
                    found.push(StoreEntry {
                        id: manifest.id.clone(),
                        manifest,
                        path,
                        archived,
                    });
                }
                Err(error) => {
                    crate::util::warn(format_args!(
                        "store {} could not be read ({error:#}); skipping it",
                        path.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Validates exact dependency-layer references and rejects cycles or missing stores.
pub(crate) fn validate_dependency_layers(
    paths: &Paths,
    app_id: Option<&str>,
    layers: &[DependencyLayer],
) -> Result<()> {
    let entries = list_entries(paths)?;
    let by_id: std::collections::BTreeMap<&str, &StoreEntry> = entries
        .iter()
        .map(|entry| (entry.id.as_str(), entry))
        .collect();
    let mut visiting = std::collections::BTreeSet::new();
    let mut visited = std::collections::BTreeSet::new();
    fn visit<'a>(
        id: &'a str,
        app_id: Option<&'a str>,
        by_id: &std::collections::BTreeMap<&'a str, &'a StoreEntry>,
        visiting: &mut std::collections::BTreeSet<&'a str>,
        visited: &mut std::collections::BTreeSet<&'a str>,
    ) -> Result<()> {
        if app_id == Some(id) {
            bail!("dependency layer cycle references {id}");
        }
        if visited.contains(id) {
            return Ok(());
        }
        if !visiting.insert(id) {
            bail!("dependency layer cycle detected at {id}");
        }
        let entry = by_id
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("dependency layer store does not exist: {id}"))?;
        if entry.manifest.id != id {
            bail!("dependency layer manifest id does not match {id}");
        }
        for layer in &entry.manifest.dependency_layers {
            visit(&layer.store_id, app_id, by_id, visiting, visited)?;
        }
        visiting.remove(id);
        visited.insert(id);
        Ok(())
    }
    for layer in layers {
        let id = layer.store_id.as_str();
        if id.is_empty()
            || id.chars().any(|character| {
                character.is_control()
                    || !(character.is_ascii_alphanumeric()
                        || matches!(character, '.' | '-' | '_' | '@'))
            })
        {
            bail!("invalid dependency layer store id: {id:?}");
        }
        visit(id, app_id, &by_id, &mut visiting, &mut visited)?;
    }
    Ok(())
}

/// Reads the machine-readable active-store marker from a bare launcher.
pub(crate) fn active_id(paths: &Paths, name: &str) -> Result<Option<String>> {
    let active_entries: Vec<StoreEntry> = list_active_entries(paths)?
        .into_iter()
        .filter(|entry| !entry.archived && entry.manifest.plan.metadata.name == name)
        .collect();
    let flagged: Vec<_> = active_entries
        .iter()
        .filter(|entry| entry.manifest.active)
        .collect();
    if flagged.len() > 1 {
        anyhow::bail!("more than one active store for {name}");
    }
    if let Some(entry) = flagged.first() {
        let bare = launcher_path(paths, &entry.manifest);
        let qualified = qualified_launcher(paths, name, short_id(&entry.id));
        for launcher in [&bare, &qualified] {
            if let Some(marker) = read_launcher_id(launcher)? {
                if marker != entry.id {
                    anyhow::bail!(
                        "active store marker mismatch for {name}: manifest says {}, launcher {} says {}",
                        entry.id,
                        launcher.display(),
                        marker
                    );
                }
            }
        }
        return Ok(Some(entry.id.clone()));
    }
    let no_active_entries = active_entries.is_empty();
    for entry in active_entries {
        let path = launcher_path(paths, &entry.manifest);
        if let Some(id) = read_launcher_id(&path)? {
            return Ok(Some(id));
        }
        let qualified = qualified_launcher(paths, name, short_id(&entry.id));
        if let Some(id) = read_launcher_id(&qualified)? {
            return Ok(Some(id));
        }
    }
    if no_active_entries {
        let bare = bare_launcher(paths, name);
        let body = match crate::util::read_regular_nofollow(&bare) {
            Ok(body) => body,
            Err(error)
                if error.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
                }) =>
            {
                return Ok(None);
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("reading active launcher {}", bare.display()));
            }
        };
        if let Some(id) = parse_launcher_id(&bare, &body)? {
            return Ok(Some(id));
        }
        if looks_like_portalis_launcher(&body) {
            anyhow::bail!(
                "the active launcher for {name} has no store id marker: {}",
                bare.display()
            );
        }
    }
    Ok(None)
}

pub(crate) fn mark_active(paths: &Paths, id: &str, active: bool) -> Result<()> {
    if active {
        let entries = list_entries(paths)?;
        let entry = entries
            .iter()
            .find(|entry| entry.id == id)
            .ok_or_else(|| anyhow::anyhow!("store {id} is not published"))?;
        crate::file_capability::ensure_tree_absent(
            &entry.path,
            &format!("store {id} before activation"),
        )?;
    }
    if !list_entries(paths)?.into_iter().any(|entry| entry.id == id) {
        anyhow::bail!("store {id} is not published");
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

fn looks_like_portalis_launcher(body: &[u8]) -> bool {
    body.starts_with(b"#!/bin/sh\n# moirse launcher for ")
        || body.split(|byte| *byte == b'\n').any(|line| {
            line.starts_with(b"# portalis-store-id=") || line.starts_with(b"# runtime=pstratum")
        })
}

fn parse_launcher_id(path: &Path, body: &[u8]) -> Result<Option<String>> {
    let mut ids = body
        .split(|byte| *byte == b'\n')
        .filter_map(|line| line.strip_prefix(b"# portalis-store-id="));
    let Some(id) = ids.next() else {
        return Ok(None);
    };
    let id = std::str::from_utf8(id).context("store id marker is not UTF-8")?;
    if id.is_empty()
        || !id.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
        })
        || ids.next().is_some()
    {
        anyhow::bail!("{} has an invalid store id marker", path.display());
    }
    Ok(Some(id.to_string()))
}

/// Finds one store by its user-facing selector. Active stores win
/// over archived versions with the same short ID.
pub(crate) fn find_selector(paths: &Paths, value: &str) -> Result<StoreEntry> {
    let (name, short) = parse_selector(value)?;
    let matches = |entry: &&StoreEntry| {
        entry.manifest.plan.metadata.name == name && short_id(&entry.id) == short
    };
    let entries = list_entries(paths)?;
    let active: Vec<_> = entries
        .iter()
        .filter(|entry| !entry.archived)
        .filter(matches)
        .collect();
    if active.len() == 1 {
        return Ok(active[0].clone());
    }
    if active.len() > 1 {
        anyhow::bail!("store selector is ambiguous: {value}");
    }
    let archived: Vec<_> = entries
        .iter()
        .filter(|entry| entry.archived)
        .filter(matches)
        .collect();
    match archived.len() {
        1 => Ok(archived[0].clone()),
        0 => anyhow::bail!("no store for {value}"),
        _ => anyhow::bail!("store selector is ambiguous: {value}"),
    }
}

/// The stable on-disk directory name for one store ID.
pub(crate) fn directory_name(name: &str, version: &str, id: &str) -> String {
    format!("{name}-{}@{}", sanitise(version, "0"), short_id(id))
}

pub(crate) fn active_store_path(paths: &Paths, name: &str, directory: &str) -> PathBuf {
    stores(paths).join(name).join(directory)
}

pub(crate) fn archive_store_path(paths: &Paths, name: &str, directory: &str) -> PathBuf {
    archive_stores(paths).join(name).join(directory)
}

/// Legacy bare launcher path, used by migration and by the old-name fallback.
pub(crate) fn bare_launcher(paths: &Paths, name: &str) -> PathBuf {
    paths.under_path(Path::new(&format!("/usr/local/bin/{name}")))
}

/// The host launcher for a store's primary command.
pub(crate) fn launcher_path(paths: &Paths, manifest: &Manifest) -> PathBuf {
    match manifest.host_entry.as_deref() {
        Some(path) if path.starts_with('/') => paths.under_path(Path::new(path)),
        _ => bare_launcher(paths, &manifest.plan.metadata.name),
    }
}

pub(crate) fn qualified_launcher(paths: &Paths, name: &str, short: &str) -> PathBuf {
    paths.under_path(Path::new(&format!("/usr/local/bin/{name}@{short}")))
}

/// Command targets exposed by a store. New manifests record the full
/// command list; single-entry manifests fall back to the entry field.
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

/// Returns the host command name used for a store command target.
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

pub(crate) fn store_id(name: &str, version: &str, archive_sha: &str) -> String {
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

pub(crate) fn stores(paths: &Paths) -> PathBuf {
    paths.stores_dir()
}

pub(crate) fn archive_stores(paths: &Paths) -> PathBuf {
    paths.archive_stores()
}

/// Content hashes referenced by published store manifests.
/// Finds the archived store for an exact software version and archive digest.
pub(crate) fn archived_store_matching(
    paths: &Paths,
    name: &str,
    version: &str,
    digest: &str,
) -> Result<Option<StoreEntry>> {
    let expected_id = store_id(name, version, digest);
    let matches: Vec<StoreEntry> = list_entries(paths)?
        .into_iter()
        .filter(|entry| {
            entry.archived
                && entry.id == expected_id
                && entry.manifest.plan.metadata.name == name
                && entry.manifest.plan.metadata.version == version
                && entry.manifest.archive_sha256.eq_ignore_ascii_case(digest)
        })
        .collect();
    match matches.as_slice() {
        [] => Ok(None),
        [entry] => Ok(Some(entry.clone())),
        _ => bail!(
            "more than one archived store matches {} {}",
            printable(name),
            printable(version)
        ),
    }
}

pub(crate) fn referenced_cas(paths: &Paths) -> Result<HashSet<String>> {
    let mut referenced = HashSet::new();
    for entry in list_entries_strict(paths)? {
        for planned in &entry.manifest.plan.entries {
            if let super::plan::PlanEntryKind::File { sha256 } = &planned.kind {
                referenced.insert(sha256.clone());
            }
        }
    }
    Ok(referenced)
}

/// Reads every published store manifest and fails on the first unreadable,
/// invalid or misplaced store instead of silently dropping its references.
pub(crate) fn list_entries_strict(paths: &Paths) -> Result<Vec<StoreEntry>> {
    let mut found = Vec::new();
    collect_entries_strict(&stores(paths), false, &mut found)?;
    collect_entries_strict(&archive_stores(paths), true, &mut found)?;
    sort_entries(&mut found);
    Ok(found)
}

fn collect_entries_strict(root: &Path, archived: bool, found: &mut Vec<StoreEntry>) -> Result<()> {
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
        let versions = fs::read_dir(&group_path)
            .with_context(|| format!("reading {}", group_path.display()))?;
        for version in versions {
            let version = version?;
            let path = version.path();
            let Some(dir_name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if dir_name.starts_with('.') || !version.file_type()?.is_dir() {
                continue;
            }
            let manifest_path = path.join("manifest.json");
            let manifest = read_manifest_file(&manifest_path).with_context(|| {
                format!(
                    "store manifest {} could not be read while collecting CAS references",
                    manifest_path.display()
                )
            })?;
            if manifest.plan.metadata.name != group_name {
                bail!(
                    "store {} is stored under {}, but its manifest names {}",
                    manifest.id,
                    group_path.display(),
                    manifest.plan.metadata.name
                );
            }
            found.push(StoreEntry {
                id: manifest.id.clone(),
                manifest,
                path,
                archived,
            });
        }
    }
    Ok(())
}

/// Lists store manifest errors without hiding the valid stores.
pub(crate) fn store_manifest_problems(paths: &Paths) -> Vec<String> {
    let mut problems = Vec::new();
    let mut seen_ids: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    for base in [stores(paths), archive_stores(paths)] {
        let groups = match fs::read_dir(&base) {
            Ok(groups) => groups,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                problems.push(format!(
                    "store manifest scan could not read {}: {error}",
                    printable(&base.display().to_string())
                ));
                continue;
            }
        };
        for group in groups.flatten() {
            let group_path = group.path();
            let Some(group_name) = group_path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if group_name.starts_with('.') {
                continue;
            }
            let Ok(metadata) = fs::symlink_metadata(&group_path) else {
                continue;
            };
            if !metadata.file_type().is_dir() {
                continue;
            }
            let Ok(versions) = fs::read_dir(&group_path) else {
                continue;
            };
            for version in versions.flatten() {
                let path = version.path();
                let Some(dir_name) = path.file_name().and_then(|name| name.to_str()) else {
                    continue;
                };
                if dir_name.starts_with('.') {
                    continue;
                }
                let Ok(metadata) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    continue;
                }
                let manifest_path = path.join("manifest.json");
                match read_manifest_file(&manifest_path) {
                    Ok(manifest) => {
                        if manifest.plan.metadata.name != group_name {
                            problems.push(format!(
                                "STORE {} manifest {} names {}, but is stored under {}",
                                printable(&manifest.id),
                                printable(&manifest_path.display().to_string()),
                                printable(&manifest.plan.metadata.name),
                                printable(&group_path.display().to_string())
                            ));
                        }
                        if let Some(first) = seen_ids
                            .insert(manifest.id.clone(), manifest_path.display().to_string())
                        {
                            problems.push(format!(
                                "STORE {} appears in multiple store locations: {} and {}",
                                printable(&manifest.id),
                                printable(&first),
                                printable(&manifest_path.display().to_string())
                            ));
                        }
                    }
                    Err(error) => problems.push(format!(
                        "STORE {} manifest {} could not be read: {error:#}",
                        printable(dir_name),
                        printable(&manifest_path.display().to_string())
                    )),
                }
            }
        }
    }
    problems
}

pub(crate) fn cas(paths: &Paths) -> PathBuf {
    paths.host_deps_dir()
}

/// Resolves a published store's version directory by its full ID.
pub(crate) fn directory(paths: &Paths, id: &str) -> PathBuf {
    if let Ok(entries) = list_entries(paths) {
        if let Some(entry) = entries.into_iter().find(|entry| entry.id == id) {
            return entry.path;
        }
    }
    stores(paths).join(id)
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

/// Rewrites an existing manifest file (and its backup) in place.
pub(crate) fn write_existing_manifest(path: &Path, manifest: &Manifest) -> Result<()> {
    write_manifest_file(path, manifest)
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
    plan: &StorePlan,
) -> Result<()> {
    write_manifest_at_with_host(path, id, archive_sha256, entry, None, plan)
}

pub(crate) fn write_manifest_at_with_host(
    path: &std::path::Path,
    id: &str,
    archive_sha256: String,
    entry: Option<String>,
    host_entry: Option<String>,
    plan: &StorePlan,
) -> Result<()> {
    write_manifest_at_with_host_active(path, id, archive_sha256, entry, host_entry, plan, false)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn write_manifest_at_with_host_active(
    path: &std::path::Path,
    id: &str,
    archive_sha256: String,
    entry: Option<String>,
    host_entry: Option<String>,
    plan: &StorePlan,
    active: bool,
) -> Result<()> {
    write_manifest_at_with_host_layers(
        path,
        id,
        archive_sha256,
        entry,
        host_entry,
        plan,
        active,
        Vec::new(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn write_manifest_at_with_host_layers(
    path: &std::path::Path,
    id: &str,
    archive_sha256: String,
    entry: Option<String>,
    host_entry: Option<String>,
    plan: &StorePlan,
    active: bool,
    dependency_layers: Vec<DependencyLayer>,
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
            active,
            host_integration: Vec::new(),
            runtime_capability: None,
            dependency_layers,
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

fn write_manifest_file(path: &std::path::Path, manifest: &Manifest) -> Result<()> {
    write_manifest_file_with_hook(path, manifest, |_| Ok(()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ManifestWriteStage {
    AfterTemporaryFilesWritten,
    BeforeBackupRename,
    AfterBackupRename,
    BeforePrimaryRename,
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

fn write_manifest_file_with_hook<F>(
    path: &std::path::Path,
    manifest: &Manifest,
    mut hook: F,
) -> Result<()>
where
    F: FnMut(ManifestWriteStage) -> Result<()>,
{
    let body = serde_json::to_vec_pretty(manifest).context("serializing the store manifest")?;
    let backup = manifest_backup_path(path);
    ensure_manifest_parent(path)?;
    ensure_manifest_parent(&backup)?;
    let primary_tmp = write_manifest_temp(path, &body)?;
    let backup_tmp = match write_manifest_temp(&backup, &body) {
        Ok(path) => path,
        Err(error) => {
            let _ = fs::remove_file(&primary_tmp);
            return Err(error);
        }
    };
    let cleanup = |primary: &std::path::Path, backup: &std::path::Path| {
        let _ = fs::remove_file(primary);
        let _ = fs::remove_file(backup);
    };
    if let Err(error) = hook(ManifestWriteStage::AfterTemporaryFilesWritten) {
        cleanup(&primary_tmp, &backup_tmp);
        return Err(error);
    }
    if let Err(error) = hook(ManifestWriteStage::BeforeBackupRename) {
        cleanup(&primary_tmp, &backup_tmp);
        return Err(error);
    }
    if let Err(error) =
        fs::rename(&backup_tmp, &backup).with_context(|| format!("publishing {}", backup.display()))
    {
        cleanup(&primary_tmp, &backup_tmp);
        return Err(error);
    }
    if let Some(parent) = backup.parent() {
        crate::util::sync_dir(parent)?;
    }
    if let Err(error) = hook(ManifestWriteStage::AfterBackupRename) {
        let _ = fs::remove_file(&primary_tmp);
        return Err(error);
    }
    if let Err(error) = hook(ManifestWriteStage::BeforePrimaryRename) {
        let _ = fs::remove_file(&primary_tmp);
        return Err(error);
    }
    if let Err(error) =
        fs::rename(&primary_tmp, path).with_context(|| format!("publishing {}", path.display()))
    {
        let _ = fs::remove_file(&primary_tmp);
        return Err(error);
    }
    if let Some(parent) = path.parent() {
        crate::util::sync_dir(parent)?;
    }
    validate_manifest_file(path)?;
    validate_manifest_file(&backup)?;
    Ok(())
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
        anyhow::bail!("invalid store id: {id:?}");
    }
    read_manifest_body(path)
}

fn read_manifest_body(path: &Path) -> Result<Vec<u8>> {
    validate_manifest_parent(path)?;
    let body = match validate_manifest_file(path) {
        Ok(()) => match crate::util::read_regular_nofollow(path) {
            Ok(body) => body,
            Err(error)
                if error.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
                }) =>
            {
                manifest_backup_body(path)?
            }
            Err(error) => return Err(error),
        },
        Err(error)
            if error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            }) =>
        {
            manifest_backup_body(path)?
        }
        Err(error) => return Err(error),
    };
    Ok(body)
}

fn manifest_backup_body(path: &Path) -> Result<Vec<u8>> {
    let backup = manifest_backup_path(path);
    crate::util::warn(format_args!(
        "store manifest {} is missing; using backup {}",
        path.display(),
        backup.display()
    ));
    validate_manifest_file(&backup)?;
    crate::util::read_regular_nofollow(&backup)
        .with_context(|| format!("reading store manifest backup {}", backup.display()))
}

/// Reads a manifest without assuming that its directory is named after the ID.
pub(crate) fn read_manifest_file(path: &Path) -> Result<Manifest> {
    let body = read_manifest_body(path)?;
    let manifest: Manifest = serde_json::from_slice(&body).context("parsing the store manifest")?;
    validate_manifest(&manifest)?;
    Ok(manifest)
}

pub(crate) fn read_manifest_at(path: &Path, id: &str) -> Result<Manifest> {
    let manifest = read_manifest_file(path)?;
    if manifest.id != id {
        anyhow::bail!(
            "store manifest id does not match its directory: {} != {id}",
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
        if entry.origin != super::plan::PlanEntryOrigin::Package
            || !matches!(
                entry.kind,
                PlanEntryKind::File { .. } | PlanEntryKind::Symlink { .. }
            )
            || entry.mode & 0o111 == 0
            || !super::command_paths::is_command_path(command)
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
    if store_id(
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

#[cfg(test)]
mod manifest_security_tests;
#[cfg(test)]
mod tests;
