use std::collections::BTreeMap;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};

use super::links::*;
use super::{EtcCandidate, EtcKind};
use crate::paths::Paths;
use crate::profile::model::{
    generation_dir, manifest_path_in_generation, profile_dir, profile_name, read_current_manifest,
    read_manifest,
};
use crate::store::layout::list_entries;
use crate::store::plan::{is_host_identity_target, PlanEntryKind};
use crate::util::host_fs::{self, HostConfigValue as EtcValue};

pub(super) fn etc_new_default_path(host: &Path) -> Option<PathBuf> {
    let name = host.file_name()?.to_str()?;
    Some(host.with_file_name(format!("{name}.portalis-new")))
}

pub(super) fn write_etc_new_default_file(
    candidate: &EtcCandidate,
    host: &Path,
    bytes: &[u8],
) -> Result<PathBuf> {
    let sidecar = etc_new_default_path(host)
        .ok_or_else(|| anyhow::anyhow!("cannot derive /etc sidecar path for {}", host.display()))?;
    match fs::symlink_metadata(&sidecar) {
        Ok(meta) if meta.file_type().is_file() => {
            let existing =
                fs::read(&sidecar).with_context(|| format!("reading {}", sidecar.display()))?;
            if existing != bytes {
                host_fs::replace_file(&host_spec(candidate), &sidecar, &existing, &meta, bytes)
                    .with_context(|| format!("replacing {}", sidecar.display()))?;
            }
        }
        Ok(_) => bail!(
            "cannot write {}: path exists and is not a regular file",
            sidecar.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            host_fs::create_file(&host_spec(candidate), &sidecar, bytes)
                .with_context(|| format!("creating {}", sidecar.display()))?;
        }
        Err(error) => {
            return Err(error).with_context(|| format!("inspecting {}", sidecar.display()));
        }
    }
    Ok(sidecar)
}

pub(super) fn write_etc_new_default_symlink(
    candidate: &EtcCandidate,
    host: &Path,
    target: &str,
) -> Result<PathBuf> {
    let sidecar = etc_new_default_path(host)
        .ok_or_else(|| anyhow::anyhow!("cannot derive /etc sidecar path for {}", host.display()))?;
    match fs::symlink_metadata(&sidecar) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let existing = fs::read_link(&sidecar)
                .with_context(|| format!("reading {}", sidecar.display()))?;
            if existing != Path::new(target) {
                bail!(
                    "cannot write {}: existing symlink points elsewhere",
                    sidecar.display()
                );
            }
        }
        Ok(_) => bail!(
            "cannot write {}: path exists and is not a symlink",
            sidecar.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            host_fs::create_symlink(&host_spec(candidate), &sidecar, target)
                .with_context(|| format!("creating {}", sidecar.display()))?;
        }
        Err(error) => {
            return Err(error).with_context(|| format!("inspecting {}", sidecar.display()));
        }
    }
    Ok(sidecar)
}

pub(super) fn normalize_etc_target(path: &Path) -> Result<PathBuf> {
    let mut out = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(part) => out.push(part),
            Component::ParentDir => {
                if !out.pop() {
                    bail!("path escapes root");
                }
            }
            Component::Prefix(_) => bail!("unsupported path prefix"),
        }
    }
    let text = out.to_string_lossy();
    if !text.starts_with("/etc/") {
        bail!("path is outside /etc");
    }
    Ok(out)
}

pub(super) fn validate_etc_target(target: &str) -> Result<()> {
    if !target.starts_with("/etc/") || target == "/etc" {
        bail!("target is outside /etc");
    }
    if target.contains('\0') || target.chars().any(char::is_control) {
        bail!("target contains control characters");
    }
    let path = Path::new(target);
    if !path.is_absolute() {
        bail!("target is not absolute");
    }
    if path
        .components()
        .any(|component| !matches!(component, Component::Normal(_) | Component::RootDir))
    {
        bail!("target has invalid components");
    }
    Ok(())
}

pub(super) fn validate_etc_link_target(paths: &Paths, link_path: &str, target: &str) -> Result<()> {
    if target.is_empty() || target.contains('\0') || target.chars().any(char::is_control) {
        bail!("invalid symlink target");
    }
    let link = Path::new(link_path);
    let parent = link
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing link parent"))?;
    let resolved = if Path::new(target).is_absolute() {
        PathBuf::from(target)
    } else {
        parent.join(target)
    };
    let normalized = normalize_etc_target(&resolved)?;
    let etc_root = paths.under_path(Path::new("/etc"));
    let host_target = paths.under_path(&normalized);
    let etc_canon = fs::canonicalize(&etc_root)?;
    let mut probe = host_target.as_path();
    while fs::symlink_metadata(probe).is_err() {
        let Some(parent) = probe.parent() else {
            bail!("target parent is missing");
        };
        probe = parent;
    }
    let target_exists = fs::symlink_metadata(&host_target).is_ok();
    let probe_canon = fs::canonicalize(probe)?;
    if !probe_canon.starts_with(&etc_canon) || (!target_exists && !probe_canon.is_dir()) {
        bail!("target parent escapes /etc");
    }
    if target_exists {
        let target_canon = fs::canonicalize(&host_target)?;
        if !target_canon.starts_with(&etc_canon) {
            bail!("target escapes /etc");
        }
    }
    Ok(())
}

pub(super) fn ensure_etc_parent(paths: &Paths, target: &str) -> Result<PathBuf> {
    validate_etc_target(target)?;
    let etc_root = paths.under_path(Path::new("/etc"));
    let meta = fs::symlink_metadata(&etc_root)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!("host /etc is not a real directory");
    }
    let host = paths.under_path(Path::new(target));
    let parent = host
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing host parent"))?;
    let mut current = etc_root;
    let rel = parent.strip_prefix(&current)?;
    for component in rel.components() {
        let Component::Normal(part) = component else {
            bail!("invalid parent component");
        };
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
            Ok(_) => bail!("{} is not a real directory", current.display()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current)?;
                fs::set_permissions(&current, fs::Permissions::from_mode(0o755))?;
                crate::util::sync_dir(&current)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(host)
}
pub(super) fn apply_etc_dir(candidate: &EtcCandidate, host: &Path) -> Result<()> {
    match fs::symlink_metadata(host) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => Ok(()),
        Ok(_) => bail!("target exists with another type"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(host)?;
            let dir = fs::OpenOptions::new()
                .read(true)
                .custom_flags(
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
                .open(host)?;
            if unsafe { libc::geteuid() } == 0 {
                // Safety: fchown only reads the descriptor and the given ids.
                if unsafe {
                    libc::fchown(
                        dir.as_raw_fd(),
                        candidate.uid as libc::uid_t,
                        candidate.gid as libc::gid_t,
                    )
                } != 0
                {
                    return Err(std::io::Error::last_os_error().into());
                }
            }
            // Safety: fchmod only reads the descriptor and the mode bits.
            if unsafe { libc::fchmod(dir.as_raw_fd(), candidate.mode & 0o7777) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            drop(dir);
            crate::util::sync_dir(host)?;
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

/// Sidecar state recording the sha256 of the default content this profile
/// last wrote for each (package, target) /etc file.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct EtcState {
    version: u32,
    #[serde(default)]
    hashes: BTreeMap<String, BTreeMap<String, String>>,
}

fn etc_state_path(paths: &Paths, name: &str) -> PathBuf {
    profile_dir(paths, name).join("etc-state.json")
}

fn load_etc_state(path: &Path) -> EtcState {
    crate::profile::state::read_state_file(path)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn record_etc_state_hash(
    state: &mut EtcState,
    path: &Path,
    package: &str,
    target: &str,
    sha256: &str,
) {
    state.version = 1;
    state
        .hashes
        .entry(package.to_string())
        .or_default()
        .insert(target.to_string(), sha256.to_string());
    match serde_json::to_vec(state) {
        Ok(bytes) => {
            if let Err(error) = crate::profile::state::write_state_file(path, &bytes) {
                crate::util::warn(format_args!(
                    "/etc state: failed to update {}: {error:#}",
                    path.display()
                ));
            }
        }
        Err(error) => crate::util::warn(format_args!(
            "/etc state: failed to serialize state: {error:#}"
        )),
    }
}

fn read_source_verified(candidate: &EtcCandidate, expected_sha256: &str) -> Result<Vec<u8>> {
    let bytes = std::fs::read(&candidate.source)
        .with_context(|| format!("reading source {}", candidate.source.display()))?;
    let actual = crate::util::sha256_bytes(&bytes);
    if actual != expected_sha256 {
        bail!(
            "store source {} changed after planning (sha256 {}, expected {})",
            candidate.source.display(),
            actual,
            expected_sha256
        );
    }
    Ok(bytes)
}

fn collect_old_etc_values(
    paths: &Paths,
    name: &str,
    entries: &[crate::store::layout::StoreEntry],
    old_generation: Option<u64>,
) -> Result<BTreeMap<(String, String), EtcValue>> {
    let old_manifest = old_generation.and_then(|generation| {
        let dir = generation_dir(paths, name, generation);
        read_manifest(&manifest_path_in_generation(&dir)).ok()
    });

    let mut old_values: BTreeMap<(String, String), EtcValue> = BTreeMap::new();
    if let Some(old_manifest) = old_manifest {
        for member in old_manifest.members.iter().filter(|member| member.active) {
            let Some(store) = entries.iter().find(|entry| entry.id == member.store_id.as_str()) else {
                continue;
            };
            for entry in store.manifest.package_entries() {
                if !entry.target.starts_with("/etc/") || is_host_identity_target(&entry.target) {
                    continue;
                }
                if validate_etc_target(&entry.target).is_err() {
                    continue;
                }
                let value = match &entry.kind {
                    PlanEntryKind::File { .. } => {
                        let source = store.path.join(entry.target.trim_start_matches('/'));
                        match fs::read(&source) {
                            Ok(bytes) => Some(EtcValue::File(bytes)),
                            Err(_) => None,
                        }
                    }
                    PlanEntryKind::Symlink { target } => Some(EtcValue::Symlink(target.clone())),
                    _ => None,
                };
                if let Some(value) = value {
                    old_values.insert((member.name.clone(), entry.target.clone()), value);
                }
            }
        }
    }
    Ok(old_values)
}

fn collect_etc_candidates(
    entries: &[crate::store::layout::StoreEntry],
    manifest: &crate::profile::model::ProfileManifest,
) -> (BTreeMap<String, EtcCandidate>, usize) {
    let mut members: Vec<&crate::profile::model::ProfileMember> = manifest
        .members
        .iter()
        .filter(|member| member.active)
        .collect();
    members.sort_by(|a, b| {
        (a.priority, a.name.as_str(), a.store_id.as_str()).cmp(&(
            b.priority,
            b.name.as_str(),
            b.store_id.as_str(),
        ))
    });

    let mut candidates: BTreeMap<String, EtcCandidate> = BTreeMap::new();
    let mut conflicts = 0usize;
    for member in members {
        let Some(store) = entries.iter().find(|entry| entry.id == member.store_id.as_str()) else {
            continue;
        };
        for entry in store.manifest.package_entries() {
            if !entry.target.starts_with("/etc/") || is_host_identity_target(&entry.target) {
                continue;
            }
            if validate_etc_target(&entry.target).is_err() {
                continue;
            }
            let kind = match &entry.kind {
                PlanEntryKind::Directory => EtcKind::Directory,
                PlanEntryKind::File { sha256 } => EtcKind::File {
                    sha256: sha256.clone(),
                },
                PlanEntryKind::Symlink { target } => EtcKind::Symlink {
                    target: target.clone(),
                },
            };
            let (uid, gid) = store
                .manifest
                .plan
                .owners
                .get(&entry.target)
                .map(|(uid, gid, _)| (*uid, *gid))
                .unwrap_or((0, 0));
            let candidate = EtcCandidate {
                package: member.name.clone(),
                target: entry.target.clone(),
                kind,
                mode: entry.original_mode.unwrap_or(entry.mode) & 0o7777,
                uid,
                gid,
                source: store.path.join(entry.target.trim_start_matches('/')),
            };
            match candidates.get(&candidate.target) {
                Some(existing)
                    if existing.kind != candidate.kind
                        || existing.mode != candidate.mode
                        || existing.uid != candidate.uid
                        || existing.gid != candidate.gid =>
                {
                    conflicts += 1;
                }
                Some(_) => {}
                None => {
                    candidates.insert(candidate.target.clone(), candidate);
                }
            }
        }
    }
    (candidates, conflicts)
}

fn apply_etc_directories(
    paths: &Paths,
    candidates: &BTreeMap<String, EtcCandidate>,
    skipped: &mut usize,
    issues: &mut Vec<(String, String)>,
) {
    for candidate in candidates
        .values()
        .filter(|candidate| matches!(candidate.kind, EtcKind::Directory))
    {
        match ensure_etc_parent(paths, &candidate.target)
            .and_then(|host| apply_etc_dir(candidate, &host))
        {
            Ok(()) => {}
            Err(error) => {
                *skipped += 1;
                issues.push((
                    candidate.target.clone(),
                    format!("failed to apply directory: {error:#}"),
                ));
            }
        }
    }
}

pub(crate) fn sync_etc(paths: &Paths, old_generation: Option<u64>) -> Result<()> {
    if !paths.allows_host_integration() {
        return Ok(());
    }
    let etc_root = paths.under_path(Path::new("/etc"));
    match fs::symlink_metadata(&etc_root) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
        _ => return Ok(()),
    }
    let name = profile_name(paths);
    let state_path = etc_state_path(paths, &name);
    let mut etc_state = load_etc_state(&state_path);
    let Some(manifest) = read_current_manifest(paths, &name)? else {
        return Ok(());
    };
    let entries = list_entries(paths)?;

    let old_values = collect_old_etc_values(paths, &name, &entries, old_generation)?;
    let (candidates, conflicts) = collect_etc_candidates(&entries, &manifest);

    let mut skipped = 0usize;
    let mut local_conflicts = 0usize;
    let mut failed = 0usize;
    let mut issues: Vec<(String, String)> = Vec::new();

    apply_etc_directories(paths, &candidates, &mut skipped, &mut issues);

    for candidate in candidates.values() {
        let (old_value, expected_meta, new_bytes, new_link) = match &candidate.kind {
            EtcKind::Directory => continue,
            EtcKind::File { sha256 } => {
                let host = match ensure_etc_parent(paths, &candidate.target) {
                    Ok(host) => host,
                    Err(error) => {
                        skipped += 1;
                        issues.push((
                            candidate.target.clone(),
                            format!("failed to prepare parent directory: {error:#}"),
                        ));
                        continue;
                    }
                };
                match fs::symlink_metadata(&host) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        let bytes = match read_source_verified(candidate, sha256) {
                            Ok(bytes) => bytes,
                            Err(error) => {
                                failed += 1;
                                issues.push((
                                    candidate.target.clone(),
                                    format!("failed to read source: {error:#}"),
                                ));
                                continue;
                            }
                        };
                        match create_host_file(candidate, &host, &bytes) {
                            Ok(()) => record_etc_state_hash(
                                &mut etc_state,
                                &state_path,
                                &candidate.package,
                                &candidate.target,
                                sha256,
                            ),
                            Err(error) => {
                                failed += 1;
                                issues.push((
                                    candidate.target.clone(),
                                    format!("failed to create: {error:#}"),
                                ));
                            }
                        }
                        continue;
                    }
                    Ok(meta) if meta.file_type().is_file() => {
                        let host_bytes = match fs::read(&host) {
                            Ok(bytes) => bytes,
                            Err(error) => {
                                failed += 1;
                                issues.push((
                                    candidate.target.clone(),
                                    format!("failed to read host file: {error}"),
                                ));
                                continue;
                            }
                        };
                        let bytes = match read_source_verified(candidate, sha256) {
                            Ok(bytes) => bytes,
                            Err(error) => {
                                failed += 1;
                                issues.push((
                                    candidate.target.clone(),
                                    format!("failed to read source: {error:#}"),
                                ));
                                continue;
                            }
                        };
                        let state_sha = etc_state
                            .hashes
                            .get(&candidate.package)
                            .and_then(|map| map.get(&candidate.target));
                        let old_value =
                            old_values.get(&(candidate.package.clone(), candidate.target.clone()));
                        let matches_previous_default = match state_sha {
                            Some(sha) => *sha == crate::util::sha256_bytes(&host_bytes),
                            None => match old_value {
                                Some(EtcValue::File(old_bytes)) => *old_bytes == host_bytes,
                                _ => false,
                            },
                        };
                        if matches_previous_default {
                            if bytes == host_bytes {
                                if state_sha.is_none() {
                                    record_etc_state_hash(
                                        &mut etc_state,
                                        &state_path,
                                        &candidate.package,
                                        &candidate.target,
                                        sha256,
                                    );
                                }
                                continue;
                            }
                            (host_bytes, meta, bytes, None)
                        } else {
                            if bytes == host_bytes {
                                record_etc_state_hash(
                                    &mut etc_state,
                                    &state_path,
                                    &candidate.package,
                                    &candidate.target,
                                    sha256,
                                );
                                continue;
                            }
                            local_conflicts += 1;
                            match write_etc_new_default_file(candidate, &host, &bytes) {
                                Ok(sidecar) => crate::util::warn(format_args!(
                                    "/etc conflict: {} from package {} differs from the package default; kept the host file and wrote the new default to {}",
                                    candidate.target, candidate.package, sidecar.display()
                                )),
                                Err(error) => {
                                    failed += 1;
                                    issues.push((
                                        candidate.target.clone(),
                                        format!("failed to write new default for locally modified file: {error:#}"),
                                    ));
                                    crate::util::warn(format_args!(
                                        "/etc conflict: {} from package {} differs from the package default; writing the new default failed: {error:#}",
                                        candidate.target, candidate.package
                                    ));
                                }
                            }
                            continue;
                        }
                    }
                    Ok(_) => {
                        if old_values
                            .contains_key(&(candidate.package.clone(), candidate.target.clone()))
                        {
                            local_conflicts += 1;
                            match read_source_verified(candidate, sha256)
                                .and_then(|bytes| write_etc_new_default_file(candidate, &host, &bytes))
                            {
                                Ok(sidecar) => crate::util::warn(format_args!(
                                    "/etc conflict: {} from package {} differs from the previous package default; kept the host path and wrote the new default to {}",
                                    candidate.target, candidate.package, sidecar.display()
                                )),
                                Err(error) => {
                                    failed += 1;
                                    issues.push((
                                        candidate.target.clone(),
                                        format!("failed to write new default for conflict with previous package default: {error:#}"),
                                    ));
                                    crate::util::warn(format_args!(
                                        "/etc conflict: {} from package {} differs from the previous package default; writing the new default failed: {error:#}",
                                        candidate.target, candidate.package
                                    ));
                                }
                            }
                        } else {
                            skipped += 1;
                            issues.push((
                                candidate.target.clone(),
                                "exists and is not managed by this package".to_string(),
                            ));
                        }
                        continue;
                    }
                    Err(error) => {
                        failed += 1;
                        issues.push((
                            candidate.target.clone(),
                            format!("failed to inspect host path: {error}"),
                        ));
                        continue;
                    }
                }
            }
            EtcKind::Symlink { target: new_target } => {
                let host = match ensure_etc_parent(paths, &candidate.target) {
                    Ok(host) => host,
                    Err(error) => {
                        skipped += 1;
                        issues.push((
                            candidate.target.clone(),
                            format!("failed to prepare parent directory: {error:#}"),
                        ));
                        continue;
                    }
                };
                if let Err(error) = validate_etc_link_target(paths, &candidate.target, new_target) {
                    issues.push((
                        candidate.target.clone(),
                        format!("invalid symlink target: {error:#}"),
                    ));
                    continue;
                }
                match fs::symlink_metadata(&host) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        match create_host_symlink(candidate, &host, new_target) {
                            Ok(()) => {}
                            Err(error) => {
                                failed += 1;
                                issues.push((
                                    candidate.target.clone(),
                                    format!("failed to create: {error:#}"),
                                ));
                            }
                        }
                        continue;
                    }
                    Ok(meta) if meta.file_type().is_symlink() => {
                        let old_value =
                            old_values.get(&(candidate.package.clone(), candidate.target.clone()));
                        let Some(EtcValue::Symlink(old_target)) = old_value else {
                            if old_value.is_some() {
                                local_conflicts += 1;
                                match write_etc_new_default_symlink(candidate, &host, new_target) {
                                    Ok(sidecar) => crate::util::warn(format_args!(
                                        "/etc conflict: {} from package {} differs from the previous package default; kept the host symlink and wrote the new default to {}",
                                        candidate.target, candidate.package, sidecar.display()
                                    )),
                                    Err(error) => {
                                        failed += 1;
                                        issues.push((
                                            candidate.target.clone(),
                                            format!("failed to write new default for conflict with previous package default: {error:#}"),
                                        ));
                                        crate::util::warn(format_args!(
                                            "/etc conflict: {} from package {} differs from the previous package default; writing the new default failed: {error:#}",
                                            candidate.target, candidate.package
                                        ));
                                    }
                                }
                            } else {
                                skipped += 1;
                                issues.push((
                                    candidate.target.clone(),
                                    "exists and is not managed by this package".to_string(),
                                ));
                            }
                            continue;
                        };
                        let current = match fs::read_link(&host) {
                            Ok(target) => Some(target),
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                            Err(error) => {
                                crate::util::warn(format_args!("{}: {error}", host.display()));
                                None
                            }
                        };
                        if current.as_deref() != Some(Path::new(old_target)) {
                            if current.as_deref() == Some(Path::new(new_target)) {
                                continue;
                            }
                            local_conflicts += 1;
                            match write_etc_new_default_symlink(candidate, &host, new_target) {
                                Ok(sidecar) => crate::util::warn(format_args!(
                                    "/etc conflict: {} from package {} was modified locally; kept the host symlink and wrote the new default to {}",
                                    candidate.target, candidate.package, sidecar.display()
                                )),
                                Err(error) => {
                                    failed += 1;
                                    issues.push((
                                        candidate.target.clone(),
                                        format!("failed to write new default for locally modified symlink: {error:#}"),
                                    ));
                                    crate::util::warn(format_args!(
                                        "/etc conflict: {} from package {} was modified locally; writing the new default failed: {error:#}",
                                        candidate.target, candidate.package
                                    ));
                                }
                            }
                            continue;
                        }
                        if new_target == old_target {
                            continue;
                        }
                        (
                            old_target.clone().into_bytes(),
                            meta,
                            Vec::new(),
                            Some(new_target.clone()),
                        )
                    }
                    Ok(_) => {
                        if old_values
                            .contains_key(&(candidate.package.clone(), candidate.target.clone()))
                        {
                            local_conflicts += 1;
                            match write_etc_new_default_symlink(candidate, &host, new_target) {
                                Ok(sidecar) => crate::util::warn(format_args!(
                                    "/etc conflict: {} from package {} differs from the previous package default; kept the host path and wrote the new default to {}",
                                    candidate.target, candidate.package, sidecar.display()
                                )),
                                Err(error) => {
                                    failed += 1;
                                    issues.push((
                                        candidate.target.clone(),
                                        format!("failed to write new default for conflict with previous package default: {error:#}"),
                                    ));
                                    crate::util::warn(format_args!(
                                        "/etc conflict: {} from package {} differs from the previous package default; writing the new default failed: {error:#}",
                                        candidate.target, candidate.package
                                    ));
                                }
                            }
                        } else {
                            skipped += 1;
                            issues.push((
                                candidate.target.clone(),
                                "exists and is not managed by this package".to_string(),
                            ));
                        }
                        continue;
                    }
                    Err(error) => {
                        failed += 1;
                        issues.push((
                            candidate.target.clone(),
                            format!("failed to inspect host path: {error}"),
                        ));
                        continue;
                    }
                }
            }
        };

        if let Some(new_target) = new_link {
            match replace_host_symlink(
                candidate,
                &paths.under_path(Path::new(&candidate.target)),
                &String::from_utf8_lossy(&old_value),
                &new_target,
            ) {
                Ok(()) => {}
                Err(error) => {
                    failed += 1;
                    issues.push((
                        candidate.target.clone(),
                        format!("failed to replace symlink: {error:#}"),
                    ));
                }
            }
        } else {
            match replace_host_file(
                candidate,
                &paths.under_path(Path::new(&candidate.target)),
                &old_value,
                &expected_meta,
                &new_bytes,
            ) {
                Ok(()) => record_etc_state_hash(
                    &mut etc_state,
                    &state_path,
                    &candidate.package,
                    &candidate.target,
                    &crate::util::sha256_bytes(&new_bytes),
                ),
                Err(error) => {
                    failed += 1;
                    issues.push((
                        candidate.target.clone(),
                        format!("failed to replace file: {error:#}"),
                    ));
                }
            }
        }
    }

    if skipped > 0 || failed > 0 || conflicts > 0 || local_conflicts > 0 {
        crate::util::warn(format_args!(
            "/etc sync skipped {skipped}, failed {failed}, conflicts {conflicts}, local conflicts {local_conflicts}"
        ));
    }
    if !issues.is_empty() {
        for (path, reason) in issues.iter().take(10) {
            crate::util::warn(format_args!("/etc sync: {path}: {reason}"));
        }
        if issues.len() > 10 {
            crate::util::warn(format_args!("... and {} more", issues.len() - 10));
        }
    }
    Ok(())
}
