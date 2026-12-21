//! Host entry planning, execution and ownership records.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use super::layout::{self, HostIntegrationEntry, Manifest};
use super::plan::PlanEntryKind;
use crate::paths::Paths;

fn logical_path(paths: &Paths, actual: &Path) -> Result<String> {
    if paths.root == Path::new("/") {
        return Ok(actual.to_string_lossy().to_string());
    }
    let relative = actual
        .strip_prefix(&paths.root)
        .with_context(|| format!("{} is outside {}", actual.display(), paths.root.display()))?;
    Ok(format!("/{}", relative.to_string_lossy()))
}

/// A host-entry action restricted to command entry directories.
#[derive(Debug, Clone)]
pub(crate) enum HostEntryAction {
    WriteFile {
        path: String,
        bytes: Vec<u8>,
        mode: u32,
    },
    Symlink {
        path: String,
        target: String,
    },
    Remove {
        path: String,
    },
}

const LAUNCHER_ROOT: &str = "/usr/local/lib/portalis/launchers/";

const ENTRY_ROOTS: [&str; 11] = [
    "/usr/local/bin",
    "/usr/local/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/usr/games",
    "/bin",
    "/sbin",
    "/usr/local/lib/systemd/system",
    "/usr/local/lib/sysusers.d",
    "/usr/local/lib/tmpfiles.d",
    "/usr/local/lib/portalis/launchers",
];

const HOST_INTEGRATION_PREFIXES: [&str; 3] = [
    "/usr/local/lib/systemd/system/",
    "/usr/local/lib/sysusers.d/",
    "/usr/local/lib/tmpfiles.d/",
];

pub(crate) fn is_managed_host_integration_path(path: &str) -> bool {
    HOST_INTEGRATION_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
        && validate_entry_path(path).is_ok()
}

pub(crate) fn is_portalis_launcher_body(path: &Path) -> bool {
    match fs::read(path) {
        Ok(body) => {
            body.starts_with(b"#!/bin/sh\n# moirse launcher for ")
                || body
                    .split(|byte| *byte == b'\n')
                    .any(|line| line.starts_with(b"# portalis-store-id="))
        }
        Err(_) => false,
    }
}

/// Returns whether a bare command launcher conflicts with an existing host command.
pub(crate) fn bare_launcher_conflict(
    paths: &Paths,
    command: &str,
    software: &str,
    id: &str,
    entries: &[layout::StoreEntry],
) -> Result<bool> {
    const ROOTS: [&str; 7] = [
        "/usr/local/bin",
        "/usr/local/sbin",
        "/usr/bin",
        "/usr/sbin",
        "/usr/games",
        "/bin",
        "/sbin",
    ];
    for root in ROOTS {
        let path = paths.under_path(Path::new(&format!("{root}/{command}")));
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            return Ok(true);
        }
        if !is_portalis_launcher_body(&path) {
            return Ok(true);
        }
        let owner = fs::read(&path)
            .ok()
            .and_then(|body| launcher_owner_id(&body));
        let same_software = match owner.as_deref() {
            Some(owner) => {
                owner == id
                    || entries.iter().any(|entry| {
                        entry.id == owner && entry.manifest.plan.metadata.name == software
                    })
            }
            // Accept markerless launchers only for the same software.
            None => {
                path == layout::bare_launcher(paths, software)
                    || entries.iter().any(|entry| {
                        entry.manifest.plan.metadata.name == software
                            && layout::launcher_path(paths, &entry.manifest) == path
                    })
            }
        };
        if !same_software {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn launcher_owner_id(body: &[u8]) -> Option<String> {
    body.split(|byte| *byte == b'\n')
        .find_map(|line| line.strip_prefix(b"# portalis-store-id="))
        .and_then(|value| std::str::from_utf8(value).ok())
        .map(str::to_string)
}

fn is_portalis_unit_body(path: &Path) -> bool {
    unit_owner_id(path).is_some()
}

fn unit_owner_id(path: &Path) -> Option<String> {
    let body = fs::read(path).ok()?;
    body.split(|byte| *byte == b'\n')
        .find_map(|line| line.strip_prefix(b"# portalis-store-id="))
        .and_then(|value| std::str::from_utf8(value).ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn store_path_owner(paths: &Paths, target: &Path) -> Result<Option<(String, String, bool)>> {
    let text = target.to_string_lossy();
    for entry in layout::list_entries(paths)? {
        let short = layout::short_id(&entry.id);
        if text.contains(&format!("@{short}")) {
            return Ok(Some((
                entry.id,
                entry.manifest.plan.metadata.name,
                entry.archived,
            )));
        }
    }
    Ok(None)
}

fn store_id_identity(paths: &Paths, id: &str) -> Result<Option<(String, bool)>> {
    Ok(layout::list_entries(paths)?
        .into_iter()
        .find(|entry| entry.id == id)
        .map(|entry| (entry.manifest.plan.metadata.name, entry.archived)))
}

fn manifest_host_entry_hash(paths: &Paths, id: &str, logical: &str) -> Result<Option<String>> {
    let manifest = layout::read_manifest(paths, id)?;
    Ok(manifest
        .host_integration
        .iter()
        .find(|entry| entry.path == logical)
        .and_then(|entry| match &entry.kind {
            PlanEntryKind::File { sha256 } => Some(sha256.clone()),
            _ => None,
        }))
}

fn prune_empty_launcher_parents(paths: &Paths, actual: &Path) {
    let launcher_root = paths.under_path(Path::new("/usr/local/lib/portalis/launchers"));
    let mut current = actual.parent();
    while let Some(directory) = current {
        if !directory.starts_with(&launcher_root) {
            break;
        }
        if fs::remove_dir(directory).is_err() {
            break;
        }
        current = directory.parent();
    }
}

fn sha256_file_if_present(path: &Path) -> Option<String> {
    fs::symlink_metadata(path)
        .ok()
        .filter(|metadata| metadata.file_type().is_file())
        .and_then(|_| crate::util::sha256_file(path).ok())
}

pub(crate) fn validate_entry_path(value: &str) -> Result<String> {
    if value.is_empty()
        || value.chars().any(char::is_control)
        || value.split('/').any(|part| part == "..")
    {
        bail!("invalid host entry path: {value}");
    }
    let path = Path::new(value);
    if !path.is_absolute() {
        bail!("host entry path must be absolute: {value}");
    }
    let allowed = ENTRY_ROOTS.iter().any(|root| {
        path == Path::new(root)
            || path
                .strip_prefix(root)
                .is_ok_and(|rest| !rest.as_os_str().is_empty())
    });
    if !allowed {
        bail!("host entry path is outside the low-risk entry roots: {value}");
    }
    Ok(value.to_string())
}

fn ensure_parent_directory(path: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("host entry has no parent: {}", path.display()))?;
    if !parent.exists() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating host entry parent {}", parent.display()))?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o755)).with_context(|| {
            format!(
                "setting permissions on host entry parent {}",
                parent.display()
            )
        })?;
    }
    let metadata = fs::symlink_metadata(parent)
        .with_context(|| format!("reading host entry parent {}", parent.display()))?;
    let checked_metadata = if metadata.file_type().is_symlink() {
        // Allow merged-usr command directory symlinks without following
        // arbitrary host-directory symlinks.
        let target = fs::canonicalize(parent)
            .with_context(|| format!("resolving host entry parent {}", parent.display()))?;
        let same_name = target.file_name() == parent.file_name();
        if !target.is_dir() || !same_name {
            bail!(
                "host entry parent is an unsupported symlink: {}",
                parent.display()
            );
        }
        fs::symlink_metadata(&target)
            .with_context(|| format!("reading resolved host entry parent {}", target.display()))?
    } else if !metadata.is_dir() {
        bail!(
            "host entry parent is not a real directory: {}",
            parent.display()
        );
    } else {
        metadata
    };
    let expected = unsafe { libc::geteuid() };
    if checked_metadata.uid() != expected {
        bail!(
            "host entry parent {} must be owned by uid {expected}, found {}",
            parent.display(),
            checked_metadata.uid()
        );
    }
    let mode = checked_metadata.permissions().mode() & 0o7777;
    if mode & 0o022 != 0 {
        bail!(
            "host entry parent {} must not be group/other writable (mode {mode:o})",
            parent.display()
        );
    }
    if !path.starts_with(parent) {
        bail!("host entry escapes its parent: {}", path.display());
    }
    Ok(())
}

#[derive(Debug)]
enum Backup {
    Missing,
    File { bytes: Vec<u8>, mode: u32 },
    Symlink { target: std::path::PathBuf },
}

fn backup(path: &Path) -> Result<Backup> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            let target = fs::read_link(path)
                .with_context(|| format!("reading symlink {}", path.display()))?;
            Ok(Backup::Symlink { target })
        }
        Ok(metadata) if metadata.file_type().is_file() => {
            let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
            let mode = metadata.permissions().mode() & 0o7777;
            Ok(Backup::File { bytes, mode })
        }
        Ok(_) => bail!(
            "host entry is not a regular file or symlink: {}",
            path.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Backup::Missing),
        Err(error) => Err(error).with_context(|| format!("inspecting {}", path.display())),
    }
}

fn restore(path: &Path, previous: &Backup) -> Result<()> {
    let _ = fs::remove_file(path);
    match previous {
        Backup::Missing => {}
        Backup::File { bytes, mode } => write_file(path, bytes, *mode)?,
        Backup::Symlink { target } => {
            ensure_parent_directory(path)?;
            std::os::unix::fs::symlink(target, path)
                .with_context(|| format!("restoring symlink {}", path.display()))?;
            if let Some(parent) = path.parent() {
                let _ = crate::util::sync_dir(parent);
            }
        }
    }
    Ok(())
}

fn write_file(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    write_file_impl(path, bytes, mode, true)
}

fn write_file_impl(path: &Path, bytes: &[u8], mode: u32, sync: bool) -> Result<()> {
    ensure_parent_directory(path)?;
    let parent = path.parent().expect("validated parent");
    let temporary = parent.join(format!(
        ".{}.portalis-host.{}",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("entry"),
        std::process::id()
    ));
    let _ = fs::remove_file(&temporary);
    let mut file = crate::util::create_private(&temporary)?;
    use std::io::Write;
    file.write_all(bytes)
        .with_context(|| format!("writing {}", temporary.display()))?;
    if sync {
        file.sync_all()
            .with_context(|| format!("syncing {}", temporary.display()))?;
    }
    drop(file);
    fs::set_permissions(&temporary, fs::Permissions::from_mode(mode & 0o7777))
        .with_context(|| format!("setting mode on {}", temporary.display()))?;
    fs::rename(&temporary, path).with_context(|| format!("publishing {}", path.display()))?;
    if sync {
        let _ = crate::util::sync_dir(parent);
    }
    Ok(())
}

fn package_tracking_present(manifest: &Manifest) -> bool {
    manifest
        .plan
        .entries
        .iter()
        .any(|entry| entry.package.is_some())
}

fn root_package_owns(manifest: &Manifest, target: &str) -> Option<bool> {
    if let Some(entry) = manifest
        .plan
        .entries
        .iter()
        .find(|entry| entry.target == target)
    {
        if let Some(package) = &entry.package {
            return Some(package == &manifest.plan.metadata.name);
        }
    }
    if package_tracking_present(manifest) {
        Some(false)
    } else {
        None
    }
}

pub(crate) fn unit_belongs_to_manifest(manifest: &Manifest, target: &str) -> bool {
    match root_package_owns(manifest, target) {
        Some(owned) => owned,
        None => software_unit_matches(&manifest.plan.metadata.name, target),
    }
}

pub(crate) fn config_belongs_to_manifest(manifest: &Manifest, target: &str) -> bool {
    match root_package_owns(manifest, target) {
        Some(owned) => owned,
        None => software_config_matches(&manifest.plan.metadata.name, target),
    }
}

pub(crate) fn software_unit_matches(software: &str, target: &str) -> bool {
    let Some(name) = target.rsplit('/').next() else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    let software = software.to_ascii_lowercase();
    let Some(stem) = [
        ".service",
        ".socket",
        ".timer",
        ".path",
        ".mount",
        ".automount",
        ".target",
    ]
    .iter()
    .find_map(|suffix| name.strip_suffix(suffix)) else {
        return false;
    };
    stem == software
        || stem.starts_with(&format!("{software}-"))
        || stem.starts_with(&format!("{software}@"))
}

pub(crate) fn software_config_matches(software: &str, target: &str) -> bool {
    let Some(name) = target.rsplit('/').next() else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    let software = software.to_ascii_lowercase();
    let Some(stem) = name.strip_suffix(".conf") else {
        return false;
    };
    stem == software || stem.starts_with(&format!("{software}-"))
}

fn manifest_has_host_entry(paths: &Paths, id: &str, logical: &str) -> Result<bool> {
    let manifest = layout::read_manifest(paths, id)?;
    Ok(manifest
        .host_integration
        .iter()
        .any(|entry| entry.path == logical))
}

pub(crate) fn integrate_systemd_configs(
    paths: &Paths,
    id: &str,
    store_root: &Path,
    software: &str,
    targets: &[String],
    host_dir: &str,
) -> Result<Vec<String>> {
    let manifest = layout::read_manifest(paths, id)?;
    let canonical_root = fs::canonicalize(store_root)
        .with_context(|| format!("resolving {}", store_root.display()))?;
    let mut actions = Vec::new();
    let mut integrated = Vec::new();
    let mut replace_ownership: Vec<(String, PathBuf)> = Vec::new();
    for target in targets {
        if !config_belongs_to_manifest(&manifest, target) {
            continue;
        }
        let Some(name) = target.rsplit('/').next() else {
            continue;
        };
        let source_path = store_root.join(target.trim_start_matches('/'));
        let source = match fs::canonicalize(&source_path) {
            Ok(source) if source.starts_with(&canonical_root) => source,
            _ => continue,
        };
        let metadata = match fs::symlink_metadata(&source) {
            Ok(metadata) if metadata.file_type().is_file() => metadata,
            _ => continue,
        };
        if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            crate::util::warn(format_args!(
                "host configuration {} has an unsafe owner or mode and was not integrated",
                target
            ));
            continue;
        }
        let config_text = match fs::read_to_string(&source) {
            Ok(text) => text,
            Err(error) => {
                crate::util::warn(format_args!(
                    "host configuration {} could not be read and was not integrated: {error}",
                    target
                ));
                continue;
            }
        };
        let validation = if host_dir == "/usr/local/lib/sysusers.d" {
            crate::store::accounts::validate_sysusers_config(&config_text)
        } else if host_dir == "/usr/local/lib/tmpfiles.d" {
            crate::store::accounts::validate_tmpfiles_config(&config_text)
        } else {
            continue;
        };
        if let Err(error) = validation {
            crate::util::warn(format_args!(
                "host configuration {} was not integrated because it contains unsupported directives: {error:#}",
                target
            ));
            continue;
        }
        let logical = format!("{host_dir}/{name}");
        validate_entry_path(&logical)?;
        let actual = paths.under_path(Path::new(&logical));
        if let Ok(metadata) = fs::symlink_metadata(&actual) {
            if metadata.file_type().is_symlink() {
                let existing = fs::read_link(&actual).ok();
                if existing.as_deref() == Some(source.as_path()) {
                    if !manifest_has_host_entry(paths, id, &logical)? {
                        actions.push(HostEntryAction::Symlink {
                            path: logical.clone(),
                            target: source.to_string_lossy().to_string(),
                        });
                    }
                    integrated.push(name.to_string());
                    continue;
                }
                if let Some(target) = existing.as_deref() {
                    let owner = if is_portalis_store_target(paths, target) {
                        store_path_owner(paths, target)?
                    } else {
                        None
                    };
                    match owner {
                        Some((owner_id, owner_software, owner_archived))
                            if owner_id == id || (owner_software == software && owner_archived) =>
                        {
                            replace_ownership.push((logical.clone(), target.to_path_buf()));
                        }
                        _ => {
                            crate::util::warn(format_args!(
                                "host config {logical} is already owned by another store or unowned integration; skipping"
                            ));
                            continue;
                        }
                    }
                } else {
                    continue;
                }
            } else {
                crate::util::warn(format_args!(
                    "host config {logical} already exists; skipping config integration"
                ));
                continue;
            }
        }
        actions.push(HostEntryAction::Symlink {
            path: logical,
            target: source.to_string_lossy().to_string(),
        });
        integrated.push(name.to_string());
    }
    if !actions.is_empty() {
        apply_entry_plan(paths, id, &actions)?;
    }
    for (logical, target) in replace_ownership {
        release_target_manifest_ownership(paths, &logical, &target)?;
    }
    if !integrated.is_empty() && paths.root == Path::new("/") {
        let configs: Vec<String> = integrated
            .iter()
            .map(|name| format!("{host_dir}/{name}"))
            .collect();
        if host_dir == "/usr/local/lib/sysusers.d" {
            run_host_config_tool(paths, "systemd-sysusers", &configs);
        } else if host_dir == "/usr/local/lib/tmpfiles.d" {
            let mut arguments = vec!["--create".to_string()];
            arguments.extend(configs);
            run_host_config_tool(paths, "systemd-tmpfiles", &arguments);
        }
    }
    Ok(integrated)
}

fn run_host_config_tool(paths: &Paths, program: &str, arguments: &[String]) {
    if paths.root != Path::new("/") {
        return;
    }
    let Some(path) = crate::util::trusted_program(program) else {
        crate::util::warn(format_args!(
            "host integration helper {program} is not available"
        ));
        return;
    };
    let result = std::process::Command::new(path)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .args(arguments)
        .output();
    match result {
        Ok(output) if output.status.success() => {}
        Ok(output) => crate::util::warn(format_args!(
            "{program} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )),
        Err(error) => crate::util::warn(format_args!("{program} failed: {error}")),
    }
}

fn is_portalis_store_target(paths: &Paths, target: &Path) -> bool {
    let stores = paths.under_path(Path::new("/portalis/stores"));
    let archive = paths.under_path(Path::new("/portalis/archive/stores"));
    target.starts_with(&stores) || target.starts_with(&archive)
}

fn release_target_manifest_ownership(paths: &Paths, logical: &str, target: &Path) -> Result<()> {
    let stores = paths.under_path(Path::new("/portalis/stores"));
    let archive = paths.under_path(Path::new("/portalis/archive/stores"));
    let relative = target
        .strip_prefix(&stores)
        .or_else(|_| target.strip_prefix(&archive));
    let Ok(relative) = relative else {
        return Ok(());
    };
    let mut components = relative.components();
    let (Some(first), Some(second)) = (components.next(), components.next()) else {
        return Ok(());
    };
    for base in [&stores, &archive] {
        let candidate = base.join(first).join(second).join("manifest.json");
        if !candidate.is_file() {
            continue;
        }
        let mut manifest = layout::read_manifest_file(&candidate)?;
        let before = manifest.host_integration.len();
        manifest
            .host_integration
            .retain(|entry| entry.path != logical);
        if manifest.host_integration.len() != before {
            layout::write_manifest(paths, &manifest.id, &manifest)?;
        }
        break;
    }
    Ok(())
}

/// Automatically links matching systemd units into the host unit search path./// Automatically links matching systemd units into the host unit search path.
/// Units stay disabled; the user decides whether to enable or disable them.
/// Returns matching integration items that are present in the store but
/// were not integrated into the host.
pub(crate) fn pending_integration(manifest: &crate::store::layout::Manifest) -> Vec<String> {
    let Some(capability) = manifest.runtime_capability.as_ref() else {
        return Vec::new();
    };
    let integrated = |prefix: &str| -> std::collections::BTreeSet<String> {
        manifest
            .host_integration
            .iter()
            .filter_map(|entry| entry.path.strip_prefix(prefix).map(str::to_string))
            .collect()
    };
    let services = integrated("/usr/local/lib/systemd/system/");
    let sysusers = integrated("/usr/local/lib/sysusers.d/");
    let tmpfiles = integrated("/usr/local/lib/tmpfiles.d/");
    let pending = |label: &str, paths: Vec<&String>| -> Option<String> {
        if paths.is_empty() {
            return None;
        }
        let names: Vec<String> = paths
            .iter()
            .filter_map(|path| path.rsplit('/').next().map(str::to_string))
            .collect();
        let shown: Vec<String> = names.iter().take(3).cloned().collect();
        let suffix = if names.len() > 3 {
            format!(", +{}", names.len() - 3)
        } else {
            String::new()
        };
        Some(format!(
            "{} {label}: {}{}",
            names.len(),
            shown.join(", "),
            suffix
        ))
    };
    let mut out = Vec::new();
    let list = capability
        .services
        .iter()
        .filter(|path| unit_belongs_to_manifest(manifest, path))
        .filter(|path| {
            !path
                .rsplit('/')
                .next()
                .is_some_and(|name| services.contains(name))
        })
        .collect();
    if let Some(item) = pending("systemd unit(s)", list) {
        out.push(item);
    }
    let list = capability
        .sysusers
        .iter()
        .filter(|path| config_belongs_to_manifest(manifest, path))
        .filter(|path| {
            !path
                .rsplit('/')
                .next()
                .is_some_and(|name| sysusers.contains(name))
        })
        .collect();
    if let Some(item) = pending("sysusers file(s)", list) {
        out.push(item);
    }
    let list = capability
        .tmpfiles
        .iter()
        .filter(|path| config_belongs_to_manifest(manifest, path))
        .filter(|path| {
            !path
                .rsplit('/')
                .next()
                .is_some_and(|name| tmpfiles.contains(name))
        })
        .collect();
    if let Some(item) = pending("tmpfiles file(s)", list) {
        out.push(item);
    }
    out
}

fn view_host_target(host: &Path) -> Option<PathBuf> {
    let metadata = fs::symlink_metadata(host).ok()?;
    if metadata.file_type().is_symlink() {
        let resolved = fs::canonicalize(host).ok()?;
        return resolved.is_dir().then_some(resolved);
    }
    metadata.is_dir().then(|| host.to_path_buf())
}

fn view_mount_specs(store_root: &Path) -> Result<Vec<(String, String, bool)>> {
    let mut specs = Vec::new();
    for name in ["etc", "usr", "lib", "lib64", "bin", "sbin", "opt", "srv"] {
        let store = store_root.join(name);
        let Ok(metadata) = fs::symlink_metadata(&store) else {
            continue;
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            continue;
        }
        let host = Path::new("/").join(name);
        let Some(target) = view_host_target(&host) else {
            continue;
        };
        specs.push((name.to_string(), target.to_string_lossy().to_string(), true));
    }
    let store_var = store_root.join("var");
    if let Ok(metadata) = fs::symlink_metadata(&store_var) {
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("refusing a symlinked or non-directory store /var");
        }
        let host_var = Path::new("/var");
        if host_var.is_dir() && !fs::symlink_metadata(host_var)?.file_type().is_symlink() {
            specs.push(("var".to_string(), "/var".to_string(), false));
        }
    }
    Ok(specs)
}

fn view_unit_name(store_root: &Path) -> String {
    let key = crate::runtime::protocol::store_view_key(store_root);
    let sanitized: String = key
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
                ch
            } else {
                '-'
            }
        })
        .collect();
    format!("portalis-view-{sanitized}.service")
}

fn pstratum_program(paths: &Paths) -> PathBuf {
    match crate::runtime::backend::select_for(paths) {
        Ok(Some(selection)) => selection.path,
        _ => paths.pstratum(),
    }
}

fn prepared_view_actions(
    paths: &Paths,
    id: &str,
    store_root: &Path,
    software: &str,
    unit: &str,
) -> Result<Vec<HostEntryAction>> {
    let specs = view_mount_specs(store_root)?;
    if specs.is_empty() {
        bail!(
            "store {} has no directories to expose through a prepared view",
            store_root.display()
        );
    }
    let root_text = store_root.to_string_lossy();
    if root_text.is_empty()
        || root_text
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        bail!("store root cannot be used in systemd unit arguments: {root_text:?}");
    }
    let view_key = crate::runtime::protocol::store_view_key(store_root);
    let pstratum = pstratum_program(paths);
    let pstratum_text = pstratum.to_string_lossy();
    if pstratum_text
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        bail!("pstratum path cannot be used in systemd unit arguments: {pstratum_text:?}");
    }
    let view_unit = view_unit_name(store_root);
    let unit_bytes = format!(
        "# portalis-store-id={id}\n[Unit]\nDescription=Portalis store view for {software}\nStopWhenUnneeded=yes\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart={pstratum_text} --portalis-internal-lifecycle prepare {root_text}\nExecStop={pstratum_text} --portalis-internal-lifecycle release {root_text}\n"
    );
    let logical_view = format!(
        "{}/{}",
        crate::runtime::protocol::logical_view_base(),
        view_key
    );
    let mut dropin = format!(
        "# portalis-store-id={id}\n[Unit]\nRequires={view_unit}\nAfter={view_unit}\nBindsTo={view_unit}\n\n[Service]\n"
    );
    for (name, destination, readonly) in specs {
        let source = format!("{logical_view}/{name}");
        if readonly {
            dropin.push_str(&format!("BindReadOnlyPaths={source}:{destination}\n"));
        } else {
            dropin.push_str(&format!("BindPaths={source}:{destination}\n"));
        }
    }
    let view_unit_path = format!("/usr/local/lib/systemd/system/{view_unit}");
    let dropin_path = format!("/usr/local/lib/systemd/system/{unit}.d/portalis-view.conf");
    validate_entry_path(&view_unit_path)?;
    validate_entry_path(&dropin_path)?;
    Ok(vec![
        HostEntryAction::WriteFile {
            path: view_unit_path,
            bytes: unit_bytes.into_bytes(),
            mode: 0o644,
        },
        HostEntryAction::WriteFile {
            path: dropin_path,
            bytes: dropin.into_bytes(),
            mode: 0o644,
        },
    ])
}

pub(crate) fn integrate_systemd_units(
    paths: &Paths,
    id: &str,
    store_root: &Path,
    software: &str,
    units: &[String],
) -> Result<Vec<String>> {
    let manifest = layout::read_manifest(paths, id)?;
    let canonical_root = fs::canonicalize(store_root)
        .with_context(|| format!("resolving {}", store_root.display()))?;
    let mut actions = Vec::new();
    let mut action_paths = std::collections::BTreeSet::new();
    let mut integrated = Vec::new();
    let mut replace_ownership: Vec<(String, PathBuf)> = Vec::new();
    for target in units {
        if !unit_belongs_to_manifest(&manifest, target) {
            continue;
        }
        let Some(name) = target.rsplit('/').next() else {
            continue;
        };
        let source_path = store_root.join(target.trim_start_matches('/'));
        let source = match fs::canonicalize(&source_path) {
            Ok(source) if source.starts_with(&canonical_root) => source,
            _ => continue,
        };
        let metadata = match fs::symlink_metadata(&source) {
            Ok(metadata) if metadata.file_type().is_file() => metadata,
            _ => continue,
        };
        if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            crate::util::warn(format_args!(
                "systemd unit {name} for {software} has an unsafe owner or mode and was not integrated"
            ));
            continue;
        }
        let logical = format!("/usr/local/lib/systemd/system/{name}");
        validate_entry_path(&logical)?;
        let unit_text = match fs::read_to_string(&source) {
            Ok(text) => text,
            Err(error) => {
                crate::util::warn(format_args!(
                    "systemd unit {name} for {software} was not integrated: reading unit failed: {error}"
                ));
                continue;
            }
        };
        let analysis = crate::store::systemd::analyze_unit_for_store(
            software,
            name,
            &manifest.id,
            store_root,
            &unit_text,
            &manifest.plan,
        );
        let mut unsafe_launcher = false;
        for exec in &analysis.exec_starts {
            let Some(launcher) = exec.launcher.as_deref() else {
                continue;
            };
            if exec.rewritten || launcher.starts_with(LAUNCHER_ROOT) {
                continue;
            }
            let actual_launcher = paths.under_path(Path::new(launcher));
            let body = crate::store::install::read_optional_entry(&actual_launcher)?;
            let owned = body.as_deref().is_some_and(|body| {
                crate::store::install::is_portalis_launcher(body)
                    && crate::store::host_integration::launcher_owner_id(body)
                        .is_some_and(|owner| owner == id)
            });
            if !owned {
                crate::util::warn(format_args!(
                    "host unit {logical} was not integrated because ExecStart executable {} has no verified Portalis launcher",
                    exec.executable
                ));
                unsafe_launcher = true;
                break;
            }
        }
        if unsafe_launcher {
            continue;
        }
        let launchers: Vec<String> = analysis
            .exec_starts
            .iter()
            .filter_map(|exec| exec.launcher.clone())
            .collect();
        let environment =
            crate::store::systemd::host_environment_diagnostics(software, name, &launchers);
        let dropins = crate::store::systemd::dropin_diagnostics(paths, software, name);
        for diagnostic in analysis
            .diagnostics
            .iter()
            .chain(environment.iter())
            .chain(dropins.iter())
            .filter(|diagnostic| diagnostic.blocking || diagnostic.warning)
        {
            crate::util::warn(format_args!("{}", diagnostic.render()));
        }
        if analysis.blocking {
            crate::util::warn(format_args!(
                "host unit {logical} was not integrated because the unit configuration is unsupported by the current Portalis runtime"
            ));
            continue;
        }
        if analysis.prepared_view
            && analysis.exec_starts.iter().any(|exec| {
                exec.store_target
                    .as_deref()
                    .is_some_and(|target| manifest.plan.target_requires_privileged_runtime(target))
            })
        {
            crate::util::warn(format_args!(
                "host unit {logical} was not integrated because privileged targets cannot create a private mount namespace under the unit sandbox restrictions"
            ));
            continue;
        }
        let mut launcher_actions = Vec::new();
        let mut seen_launchers = std::collections::BTreeSet::new();
        for exec in &analysis.exec_starts {
            let Some(launcher_path) = exec.launcher.as_deref() else {
                continue;
            };
            let Some(target) = exec.store_target.as_deref() else {
                continue;
            };
            if !launcher_path.starts_with(LAUNCHER_ROOT) || !exec.rewritten {
                continue;
            }
            if !seen_launchers.insert(launcher_path.to_string()) {
                continue;
            }
            let runtime = match crate::runtime::backend::select_for(paths)? {
                Some(selection) => selection,
                None => crate::runtime::backend::RuntimeSelection {
                    path: paths.pstratum(),
                    version: None,
                },
            };
            let body = crate::store::launcher::render_with_runtime(
                &runtime,
                &manifest.id,
                software,
                store_root,
                target,
            )?;
            validate_entry_path(launcher_path)?;
            launcher_actions.push(HostEntryAction::WriteFile {
                path: launcher_path.to_string(),
                bytes: body.into_bytes(),
                mode: 0o755,
            });
        }
        let rewritten_unit = analysis
            .rewritten
            .map(|text| format!("# portalis-store-id={id}\n{text}").into_bytes());
        let actual = paths.under_path(Path::new(&logical));
        if let Ok(metadata) = fs::symlink_metadata(&actual) {
            if metadata.file_type().is_symlink() {
                let existing = fs::read_link(&actual).ok();
                if existing.as_deref() == Some(source.as_path())
                    && rewritten_unit.is_none()
                    && !analysis.prepared_view
                {
                    if !manifest_has_host_entry(paths, id, &logical)? {
                        actions.push(HostEntryAction::Symlink {
                            path: logical.clone(),
                            target: source.to_string_lossy().to_string(),
                        });
                    }
                    integrated.push(name.to_string());
                    continue;
                }
                let owner = match existing.as_deref() {
                    Some(target) if is_portalis_store_target(paths, target) => {
                        store_path_owner(paths, target)?
                    }
                    _ => None,
                };
                match owner {
                    Some((owner_id, owner_software, owner_archived))
                        if owner_id == id || (owner_software == software && owner_archived) =>
                    {
                        if rewritten_unit.is_none() && existing.as_deref() != Some(source.as_path())
                        {
                            if let Some(target) = existing.as_deref() {
                                replace_ownership.push((logical.clone(), target.to_path_buf()));
                            }
                        }
                    }
                    _ => {
                        crate::util::warn(format_args!(
                            "host unit {logical} is already owned by another store or unowned integration; skipping"
                        ));
                        continue;
                    }
                }
            } else if metadata.file_type().is_file() {
                let owned = manifest_has_host_entry(paths, id, &logical)?;
                if owned {
                    if let Some(expected_hash) = manifest_host_entry_hash(paths, id, &logical)? {
                        if sha256_file_if_present(&actual).as_deref()
                            != Some(expected_hash.as_str())
                        {
                            crate::util::warn(format_args!(
                                "host unit {logical} was modified after Portalis created it; skipping service integration"
                            ));
                            continue;
                        }
                    }
                } else {
                    let marker = unit_owner_id(&actual);
                    let allowed = match marker.as_deref() {
                        Some(owner_id) if owner_id == id => true,
                        Some(owner_id) => store_id_identity(paths, owner_id)?.is_some_and(
                            |(owner_software, owner_archived)| {
                                owner_software == software && owner_archived
                            },
                        ),
                        None => false,
                    };
                    if !allowed {
                        crate::util::warn(format_args!(
                            "host unit {logical} already exists or belongs to another store; skipping service integration"
                        ));
                        continue;
                    }
                }
            } else {
                crate::util::warn(format_args!(
                    "host unit {logical} already exists; skipping service integration"
                ));
                continue;
            }
        }
        for action in launcher_actions {
            let path = match &action {
                HostEntryAction::WriteFile { path, .. }
                | HostEntryAction::Symlink { path, .. }
                | HostEntryAction::Remove { path } => path.clone(),
            };
            if action_paths.insert(path) {
                actions.push(action);
            }
        }
        if analysis.prepared_view {
            for action in prepared_view_actions(paths, id, store_root, software, name)? {
                let path = match &action {
                    HostEntryAction::WriteFile { path, .. }
                    | HostEntryAction::Symlink { path, .. }
                    | HostEntryAction::Remove { path } => path.clone(),
                };
                if action_paths.insert(path) {
                    actions.push(action);
                }
            }
        }
        if let Some(bytes) = rewritten_unit {
            actions.push(HostEntryAction::WriteFile {
                path: logical,
                bytes,
                mode: 0o644,
            });
        } else {
            actions.push(HostEntryAction::Symlink {
                path: logical,
                target: source.to_string_lossy().to_string(),
            });
        }
        integrated.push(name.to_string());
    }
    if !actions.is_empty() {
        apply_entry_plan(paths, id, &actions)?;
    }
    for (logical, target) in replace_ownership {
        release_target_manifest_ownership(paths, &logical, &target)?;
    }
    if !integrated.is_empty() {
        reload_systemd(paths);
    }
    Ok(integrated)
}

fn reload_systemd(paths: &Paths) {
    if paths.root != Path::new("/") {
        return;
    }
    let Some(systemctl) = crate::util::trusted_program("systemctl") else {
        return;
    };
    let result = std::process::Command::new(systemctl)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .args(["daemon-reload"])
        .output();
    match result {
        Ok(output) if output.status.success() => {}
        Ok(output) => crate::util::warn(format_args!(
            "systemctl daemon-reload failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )),
        Err(error) => crate::util::warn(format_args!("systemctl daemon-reload failed: {error}")),
    }
}

fn view_unit_from_path(path: &str) -> Option<String> {
    let name = path.strip_prefix("/usr/local/lib/systemd/system/")?;
    if name.contains('/') || !name.starts_with("portalis-view-") || !name.ends_with(".service") {
        return None;
    }
    Some(name.to_string())
}

fn stop_systemd_units(paths: &Paths, units: &std::collections::BTreeSet<String>) {
    if paths.root != Path::new("/") || units.is_empty() {
        return;
    }
    let Some(systemctl) = crate::util::trusted_program("systemctl") else {
        return;
    };
    for unit in units {
        let result = std::process::Command::new(&systemctl)
            .env_clear()
            .env("LC_ALL", "C")
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .args(["stop", unit.as_str()])
            .output();
        match result {
            Ok(output) if output.status.success() => {}
            Ok(output) => crate::util::warn(format_args!(
                "systemctl stop {unit} failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )),
            Err(error) => crate::util::warn(format_args!("systemctl stop {unit} failed: {error}")),
        }
    }
}

fn release_view_direct(paths: &Paths, store_root: &Path) {
    if paths.root != Path::new("/") || !store_root.is_absolute() {
        return;
    }
    let binary = pstratum_program(paths);
    if !binary.is_file() {
        return;
    }
    let root_text = store_root.to_string_lossy();
    let result = std::process::Command::new(&binary)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .args([
            "--portalis-internal-lifecycle",
            "release",
            root_text.as_ref(),
        ])
        .output();
    match result {
        Ok(output) if output.status.success() => {}
        Ok(output) => crate::util::warn(format_args!(
            "view release for {} failed: {}",
            store_root.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        )),
        Err(error) => crate::util::warn(format_args!(
            "view release for {} failed: {error}",
            store_root.display()
        )),
    }
}

fn prune_empty_dropin_parent(path: &Path) {
    let Some(parent) = path.parent() else {
        return;
    };
    let Some(name) = parent.file_name().and_then(|name| name.to_str()) else {
        return;
    };
    if name.ends_with(".d") {
        let _ = fs::remove_dir(parent);
    }
}

/// Removes host systemd/sysusers/tmpfiles links for a store that has just
/// been archived, and clears their ownership from the archived manifest.
pub(crate) fn release_archived_host_integration(
    paths: &Paths,
    id: &str,
    old_active: &Path,
    archived: &Path,
) -> Result<()> {
    let mut manifest = layout::read_manifest(paths, id)?;
    let view_units: std::collections::BTreeSet<String> = manifest
        .host_integration
        .iter()
        .filter_map(|entry| view_unit_from_path(&entry.path))
        .collect();
    stop_systemd_units(paths, &view_units);
    if !view_units.is_empty() {
        release_view_direct(paths, old_active);
    }
    let before = manifest.host_integration.len();
    let mut removed = false;
    let mut removed_paths = std::collections::BTreeSet::new();
    for entry in &manifest.host_integration {
        if (!HOST_INTEGRATION_PREFIXES
            .iter()
            .any(|prefix| entry.path.starts_with(prefix))
            && !entry.path.starts_with(LAUNCHER_ROOT))
            || validate_entry_path(&entry.path).is_err()
        {
            continue;
        }
        let actual = paths.under_path(Path::new(&entry.path));
        let Ok(metadata) = fs::symlink_metadata(&actual) else {
            continue;
        };
        if metadata.file_type().is_symlink() {
            let Ok(target) = fs::read_link(&actual) else {
                continue;
            };
            if target.starts_with(old_active) || target.starts_with(archived) {
                fs::remove_file(&actual).with_context(|| format!("removing {}", entry.path))?;
                if entry.path.starts_with(LAUNCHER_ROOT) {
                    prune_empty_launcher_parents(paths, &actual);
                }
                prune_empty_dropin_parent(&actual);
                removed_paths.insert(entry.path.clone());
                removed = true;
            }
        } else if metadata.file_type().is_file() {
            let PlanEntryKind::File { sha256 } = &entry.kind else {
                continue;
            };
            if sha256_file_if_present(&actual).as_deref() == Some(sha256.as_str()) {
                fs::remove_file(&actual).with_context(|| format!("removing {}", entry.path))?;
                if entry.path.starts_with(LAUNCHER_ROOT) {
                    prune_empty_launcher_parents(paths, &actual);
                }
                prune_empty_dropin_parent(&actual);
                removed_paths.insert(entry.path.clone());
                removed = true;
            }
        }
    }
    manifest
        .host_integration
        .retain(|entry| !removed_paths.contains(&entry.path));
    if manifest.host_integration.len() != before {
        layout::write_manifest(paths, id, &manifest)?;
    }
    if removed {
        crate::util::sync_filesystem(&paths.root)
            .with_context(|| format!("syncing {}", paths.root.display()))?;
        reload_systemd(paths);
    }
    Ok(())
}

/// Removes systemd unit links that point into a store being deleted.
pub(crate) fn release_systemd_units(
    paths: &Paths,
    store_root: &Path,
    manifest: &Manifest,
) -> Result<()> {
    release_host_integration(
        paths,
        store_root,
        &manifest.plan.metadata.name,
        &manifest.host_integration,
    )
}

pub(crate) fn release_host_integration(
    paths: &Paths,
    store_root: &Path,
    software: &str,
    host_integration: &[HostIntegrationEntry],
) -> Result<()> {
    let mut removed = false;
    let mut systemd_units = std::collections::BTreeSet::new();
    let view_units: std::collections::BTreeSet<String> = host_integration
        .iter()
        .filter_map(|entry| view_unit_from_path(&entry.path))
        .collect();
    stop_systemd_units(paths, &view_units);
    if !view_units.is_empty() {
        release_view_direct(paths, store_root);
    }
    for entry in host_integration {
        if validate_entry_path(&entry.path).is_err() {
            continue;
        }
        if let Some(unit) = entry.path.strip_prefix("/usr/local/lib/systemd/system/") {
            if !unit.contains('/') {
                systemd_units.insert(unit.to_string());
            }
        }
        let Some(name) = HOST_INTEGRATION_PREFIXES
            .iter()
            .find_map(|prefix| entry.path.strip_prefix(prefix))
            .or_else(|| entry.path.strip_prefix(LAUNCHER_ROOT))
        else {
            continue;
        };
        let actual = paths.under_path(Path::new(&entry.path));
        let Ok(metadata) = fs::symlink_metadata(&actual) else {
            continue;
        };
        let owned_regular = if metadata.file_type().is_file() {
            match &entry.kind {
                PlanEntryKind::File { sha256 } => {
                    sha256_file_if_present(&actual).as_deref() == Some(sha256.as_str())
                }
                PlanEntryKind::Symlink { .. } => false,
                _ => false,
            }
        } else {
            false
        };
        if owned_regular {
            fs::remove_file(&actual).with_context(|| format!("removing {name}"))?;
            if entry.path.starts_with(LAUNCHER_ROOT) {
                prune_empty_launcher_parents(paths, &actual);
            }
            prune_empty_dropin_parent(&actual);
            removed = true;
            continue;
        }
        if !metadata.file_type().is_symlink() {
            continue;
        }
        let Ok(target) = fs::read_link(&actual) else {
            continue;
        };
        let mut roots = vec![store_root.to_path_buf()];
        if let Some(dir_name) = store_root.file_name() {
            let dir_name = dir_name.to_string_lossy();
            roots.push(layout::active_store_path(paths, software, &dir_name));
            roots.push(layout::archive_store_path(paths, software, &dir_name));
        }
        if !roots.iter().any(|root| target.starts_with(root)) {
            continue;
        }
        fs::remove_file(&actual).with_context(|| format!("removing {name}"))?;
        if entry.path.starts_with(LAUNCHER_ROOT) {
            prune_empty_launcher_parents(paths, &actual);
        }
        prune_empty_dropin_parent(&actual);
        removed = true;
    }
    for unit in systemd_units {
        if remove_systemd_enable_links(paths, store_root, &unit)? {
            removed = true;
        }
    }
    if removed {
        crate::util::sync_filesystem(&paths.root)
            .with_context(|| format!("syncing {}", paths.root.display()))?;
        reload_systemd(paths);
    }
    Ok(())
}

fn remove_systemd_enable_links(paths: &Paths, store_root: &Path, unit: &str) -> Result<bool> {
    let etc = paths.under_path(Path::new("/etc/systemd/system"));
    let host_unit = paths.under_path(Path::new(&format!("/usr/local/lib/systemd/system/{unit}")));
    let mut candidates = vec![etc.join(unit)];
    if let Ok(entries) = fs::read_dir(&etc) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name.ends_with(".wants") || name.ends_with(".requires") {
                candidates.push(entry.path().join(unit));
            }
        }
    }
    let mut removed = false;
    for candidate in candidates {
        let Ok(metadata) = fs::symlink_metadata(&candidate) else {
            continue;
        };
        if !metadata.file_type().is_symlink() {
            continue;
        }
        let Ok(target) = fs::read_link(&candidate) else {
            continue;
        };
        if target != host_unit && !target.starts_with(store_root) {
            continue;
        }
        fs::remove_file(&candidate).with_context(|| format!("removing {}", candidate.display()))?;
        removed = true;
    }
    Ok(removed)
}

/// Applies host-entry actions transactionally and records ownership in the manifest.
pub(crate) fn apply_entry_plan(paths: &Paths, id: &str, actions: &[HostEntryAction]) -> Result<()> {
    let original_manifest = layout::read_manifest(paths, id)?;
    let mut manifest = original_manifest.clone();
    let mut applied: Vec<(std::path::PathBuf, Backup)> = Vec::new();
    let result = (|| -> Result<()> {
        for action in actions {
            let (logical, target) = match action {
                HostEntryAction::WriteFile { path, .. } => {
                    (path.as_str(), paths.under_path(Path::new(path)))
                }
                HostEntryAction::Symlink { path, .. } => {
                    (path.as_str(), paths.under_path(Path::new(path)))
                }
                HostEntryAction::Remove { path } => {
                    (path.as_str(), paths.under_path(Path::new(path)))
                }
            };
            let logical = validate_entry_path(logical)?;
            let owned = manifest
                .host_integration
                .iter()
                .any(|entry| entry.path == logical);
            let exists = fs::symlink_metadata(&target).is_ok();
            let replaceable_launcher = exists
                && matches!(action, HostEntryAction::WriteFile { .. })
                && is_portalis_launcher_body(&target);
            let replaceable_symlink = exists
                && matches!(action, HostEntryAction::Symlink { .. })
                && fs::read_link(&target)
                    .ok()
                    .is_some_and(|link| is_portalis_store_target(paths, &link));
            let replaceable_unit = exists
                && matches!(
                    action,
                    HostEntryAction::WriteFile { .. } | HostEntryAction::Symlink { .. }
                )
                && is_portalis_unit_body(&target);
            if exists
                && !owned
                && !replaceable_launcher
                && !replaceable_symlink
                && !replaceable_unit
            {
                bail!("refusing to overwrite unowned host entry: {logical}");
            }
            match action {
                HostEntryAction::WriteFile { bytes, mode, .. } => {
                    applied.push((target.clone(), backup(&target)?));
                    write_file_impl(&target, bytes, *mode, false)?;
                    let sha256 = crate::util::sha256_bytes(bytes);
                    manifest
                        .host_integration
                        .retain(|entry| entry.path != logical);
                    manifest.host_integration.push(HostIntegrationEntry {
                        path: logical,
                        mode: *mode & 0o7777,
                        kind: PlanEntryKind::File { sha256 },
                    });
                }
                HostEntryAction::Symlink { target: link, .. } => {
                    applied.push((target.clone(), backup(&target)?));
                    if exists {
                        fs::remove_file(&target).with_context(|| format!("removing {logical}"))?;
                    }
                    ensure_parent_directory(&target)?;
                    std::os::unix::fs::symlink(link, &target)
                        .with_context(|| format!("creating symlink {logical}"))?;
                    if let Some(parent) = target.parent() {
                        let _ = crate::util::sync_dir(parent);
                    }
                    manifest
                        .host_integration
                        .retain(|entry| entry.path != logical);
                    manifest.host_integration.push(HostIntegrationEntry {
                        path: logical,
                        mode: 0o777,
                        kind: PlanEntryKind::Symlink {
                            target: link.clone(),
                        },
                    });
                }
                HostEntryAction::Remove { .. } => {
                    if exists {
                        applied.push((target.clone(), backup(&target)?));
                        fs::remove_file(&target).with_context(|| format!("removing {logical}"))?;
                        if let Some(parent) = target.parent() {
                            let _ = crate::util::sync_dir(parent);
                        }
                    }
                    manifest
                        .host_integration
                        .retain(|entry| entry.path != logical);
                }
            }
        }
        crate::util::sync_filesystem(&paths.root)
            .with_context(|| format!("syncing {}", paths.root.display()))?;
        layout::write_manifest(paths, id, &manifest)
    })();
    if let Err(error) = result {
        // Restore host entries before restoring the old manifest.
        for (path, previous) in applied.iter().rev() {
            let _ = restore(path, previous);
        }
        let _ = layout::write_manifest(paths, id, &original_manifest);
        return Err(error);
    }
    Ok(())
}

/// Installs one launcher and records its ownership in the manifest.
pub(crate) fn write_launcher(
    paths: &Paths,
    id: &str,
    launcher: &Path,
    name: &str,
    root: &Path,
    target: &str,
) -> Result<()> {
    write_launcher_pair(paths, id, launcher, launcher, name, root, target, false)
}

/// Records an existing host integration file in a manifest.
pub(crate) fn record_existing_file(
    paths: &Paths,
    manifest: &mut Manifest,
    actual: &Path,
) -> Result<()> {
    let metadata = fs::symlink_metadata(actual)
        .with_context(|| format!("reading host integration {}", actual.display()))?;
    if !metadata.file_type().is_file() {
        bail!(
            "host integration {} is not a regular file",
            actual.display()
        );
    }
    let path = logical_path(paths, actual)?;
    let mode = metadata.permissions().mode() & 0o7777;
    let sha256 = crate::util::sha256_file(actual)
        .with_context(|| format!("hashing host integration {}", actual.display()))?;
    manifest.host_integration.retain(|entry| entry.path != path);
    manifest.host_integration.push(HostIntegrationEntry {
        path,
        mode,
        kind: PlanEntryKind::File { sha256 },
    });
    Ok(())
}

/// Writes one host entry file and records its ownership.
pub(crate) fn write_entry_file(
    paths: &Paths,
    id: &str,
    entry: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<()> {
    let logical = logical_path(paths, entry)?;
    validate_entry_path(&logical)?;
    apply_entry_plan(
        paths,
        id,
        &[HostEntryAction::WriteFile {
            path: logical,
            bytes: bytes.to_vec(),
            mode,
        }],
    )
}

pub(crate) struct LauncherSpec {
    pub(crate) qualified: std::path::PathBuf,
    pub(crate) bare: Option<std::path::PathBuf>,
    pub(crate) target: String,
    pub(crate) activate_bare: bool,
}

/// Removes launcher ownership records without changing launcher files.
pub(crate) fn release_launcher_ownership(
    paths: &Paths,
    id: &str,
    launchers: &[std::path::PathBuf],
) -> Result<()> {
    if launchers.is_empty() {
        return Ok(());
    }
    let mut manifest = layout::read_manifest(paths, id)?;
    let mut changed = false;
    for launcher in launchers {
        let logical = logical_path(paths, launcher)?;
        let actual = paths.under_path(Path::new(&logical));
        let canonical = fs::canonicalize(&actual).ok();
        let before = manifest.host_integration.len();
        manifest.host_integration.retain(|entry| {
            if entry.path == logical {
                return false;
            }
            let entry_actual = paths.under_path(Path::new(&entry.path));
            let same = match (&canonical, fs::canonicalize(&entry_actual).ok()) {
                (Some(left), Some(right)) => *left == right,
                _ => false,
            };
            !same
        });
        changed |= manifest.host_integration.len() != before;
    }
    if changed {
        layout::write_manifest(paths, id, &manifest)?;
    }
    Ok(())
}

/// Writes qualified and optional bare launchers and removals in one transaction.
pub(crate) fn write_launchers(
    paths: &Paths,
    id: &str,
    root: &Path,
    name: &str,
    specs: &[LauncherSpec],
    removals: &[std::path::PathBuf],
) -> Result<()> {
    let manifest = layout::read_manifest_file(&root.join("manifest.json"))?;
    let runtime =
        if specs.is_empty() {
            None
        } else {
            Some(crate::runtime::backend::select_for(paths)?.ok_or_else(|| {
                anyhow::anyhow!("no store runtime is available; install pstratum")
            })?)
        };
    let mut actions = Vec::new();
    for spec in specs {
        let runtime = runtime
            .as_ref()
            .expect("runtime selected for launcher specs");
        let body = crate::store::launcher::render_with_runtime(
            runtime,
            &manifest.id,
            name,
            root,
            &spec.target,
        )?;
        let qualified_logical = logical_path(paths, &spec.qualified)?;
        validate_entry_path(&qualified_logical)?;
        actions.push(HostEntryAction::WriteFile {
            path: qualified_logical,
            bytes: body.clone().into_bytes(),
            mode: 0o755,
        });
        if spec.activate_bare {
            if let Some(bare) = &spec.bare {
                let bare_logical = logical_path(paths, bare)?;
                validate_entry_path(&bare_logical)?;
                actions.push(HostEntryAction::WriteFile {
                    path: bare_logical,
                    bytes: body.into_bytes(),
                    mode: 0o755,
                });
            }
        }
    }
    for removal in removals {
        let logical = logical_path(paths, removal)?;
        validate_entry_path(&logical)?;
        actions.push(HostEntryAction::Remove { path: logical });
    }
    if actions.is_empty() {
        return Ok(());
    }
    apply_entry_plan(paths, id, &actions)
}

/// Writes one qualified launcher and optional bare launcher transactionally.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_launcher_pair(
    paths: &Paths,
    id: &str,
    qualified: &Path,
    bare: &Path,
    name: &str,
    root: &Path,
    target: &str,
    activate_bare: bool,
) -> Result<()> {
    let manifest = layout::read_manifest_file(&root.join("manifest.json"))?;
    let body = crate::store::launcher::script(paths, &manifest.id, name, root, target)?;
    let bytes = body.into_bytes();
    let mut actions = Vec::with_capacity(2);
    let qualified_logical = logical_path(paths, qualified)?;
    validate_entry_path(&qualified_logical)?;
    actions.push(HostEntryAction::WriteFile {
        path: qualified_logical,
        bytes: bytes.clone(),
        mode: 0o755,
    });
    if activate_bare {
        let bare_logical = logical_path(paths, bare)?;
        validate_entry_path(&bare_logical)?;
        actions.push(HostEntryAction::WriteFile {
            path: bare_logical,
            bytes,
            mode: 0o755,
        });
    }
    apply_entry_plan(paths, id, &actions)
}

#[cfg(test)]
mod tests;
