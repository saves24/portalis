//! Syncs package-owned /var directories for the active profile.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::paths::Paths;
use crate::store::layout::list_entries;
use crate::store::plan::{PlanEntryKind, PlanEntryOrigin};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DirSpec {
    uid: u32,
    gid: u32,
    mode: u32,
}

const VAR_DIR_STATE_VERSION: u32 = 1;

// Standard shared /var directories; host metadata wins over package defaults.
const SHARED_VAR_DIRS: &[&str] = &[
    "/var",
    "/var/backups",
    "/var/cache",
    "/var/crash",
    "/var/lib",
    "/var/local",
    "/var/lock",
    "/var/log",
    "/var/mail",
    "/var/opt",
    "/var/run",
    "/var/spool",
    "/var/tmp",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct VarDirRecord {
    uid: u32,
    gid: u32,
    mode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct VarDirState {
    version: u32,
    #[serde(default)]
    created: BTreeMap<String, VarDirRecord>,
    #[serde(default)]
    skipped: BTreeSet<String>,
}

impl Default for VarDirState {
    fn default() -> Self {
        Self {
            version: VAR_DIR_STATE_VERSION,
            created: BTreeMap::new(),
            skipped: BTreeSet::new(),
        }
    }
}

/// Reads the skipped /var directory list from a var-dirs.json sidecar.
/// Returns an empty list when the state file is missing; propagates read
/// errors so callers can warn instead of failing.
pub(crate) fn read_skipped(path: &Path) -> Result<Vec<String>> {
    let state: Option<VarDirState> = super::state::read_state_file(path)?;
    Ok(state
        .map(|state| state.skipped.into_iter().collect())
        .unwrap_or_default())
}

fn state_path(paths: &Paths) -> PathBuf {
    super::model::profile_dir(paths, &super::model::profile_name(paths)).join("var-dirs.json")
}

fn load_state(paths: &Paths) -> Result<VarDirState> {
    let path = state_path(paths);
    let state: VarDirState = super::state::read_state_file(&path)?.unwrap_or_default();
    if state.version != VAR_DIR_STATE_VERSION {
        bail!(
            "{}: unexpected state version {} (expected {})",
            path.display(),
            state.version,
            VAR_DIR_STATE_VERSION
        );
    }
    Ok(state)
}

fn save_state(paths: &Paths, state: &VarDirState) -> Result<()> {
    let path = state_path(paths);
    if state.created.is_empty() && state.skipped.is_empty() {
        super::state::remove_state_file(&path)
    } else {
        let data = serde_json::to_vec_pretty(state).context("serializing var dir state")?;
        super::state::write_state_file(&path, &data)
    }
}

fn collect_specs(paths: &Paths) -> Result<BTreeMap<String, DirSpec>> {
    let manifest =
        match super::model::read_current_manifest(paths, &super::model::profile_name(paths))? {
            Some(manifest) => manifest,
            None => return Ok(BTreeMap::new()),
        };

    let entries = list_entries(paths)?;
    let mut specs: BTreeMap<String, DirSpec> = BTreeMap::new();
    for member in &manifest.members {
        if !member.active {
            continue;
        }
        let Some(store) = entries.iter().find(|entry| entry.id == member.store_id) else {
            continue;
        };
        for entry in &store.manifest.plan.entries {
            if entry.origin != PlanEntryOrigin::Package
                || !matches!(entry.kind, PlanEntryKind::Directory)
            {
                continue;
            }
            if entry.target != "/var" && !entry.target.starts_with("/var/") {
                continue;
            }
            let (uid, gid) = store
                .manifest
                .plan
                .owners
                .get(&entry.target)
                .map(|(u, g, _)| (*u, *g))
                .unwrap_or((0, 0));
            let raw_mode = entry.original_mode.unwrap_or(entry.mode);
            if raw_mode & 0o4000 != 0 {
                bail!(
                    "setuid directory not allowed: {} mode {:o}",
                    entry.target,
                    raw_mode
                );
            }
            let mode = raw_mode & 0o7777;
            // Shared dirs use host metadata when the host path is a real dir.
            let mut spec = DirSpec { uid, gid, mode };
            if SHARED_VAR_DIRS.contains(&entry.target.as_str()) {
                let host = paths.under_path(Path::new(&entry.target));
                if let Ok(meta) = fs::symlink_metadata(&host) {
                    if meta.is_dir() {
                        spec = DirSpec {
                            uid: meta.uid(),
                            gid: meta.gid(),
                            mode: meta.mode() & 0o7777,
                        };
                    }
                }
            }
            match specs.get(&entry.target) {
                Some(existing) if *existing != spec => bail!(
                    "conflicting /var directory metadata for {}: {:?} vs {:?}",
                    entry.target,
                    existing,
                    spec
                ),
                Some(_) => {}
                None => {
                    specs.insert(entry.target.clone(), spec);
                }
            }
        }
    }
    Ok(specs)
}

struct DirPlan {
    all_specs: BTreeMap<String, DirSpec>,
    missing: Vec<(String, DirSpec)>,
    host_paths: BTreeMap<String, PathBuf>,
    declared: BTreeSet<String>,
}

fn build_plan(paths: &Paths) -> Result<Option<DirPlan>> {
    if !paths.allows_host_integration() {
        return Ok(None);
    }
    let mut specs = collect_specs(paths)?;
    if specs.is_empty() {
        return Ok(None);
    }

    // Skip paths owned by allowed tmpfiles rules.
    let managed = super::host_integration::tmpfiles_managed_var_dirs(paths)?;
    for path in &managed {
        specs.remove(path);
    }
    if specs.is_empty() {
        return Ok(None);
    }

    let mut all_specs: BTreeMap<String, DirSpec> = BTreeMap::new();
    let default = DirSpec {
        uid: 0,
        gid: 0,
        mode: 0o755,
    };
    for (target, spec) in &specs {
        all_specs.insert(target.clone(), *spec);
        let mut current = PathBuf::from(target);
        while current.pop() {
            if current == Path::new("/") {
                break;
            }
            let key = current.to_string_lossy().into_owned();
            match specs.get(&key) {
                Some(declared) => {
                    all_specs.insert(key, *declared);
                }
                None => {
                    all_specs.entry(key).or_insert(default);
                }
            }
        }
    }

    for target in all_specs.keys() {
        validate_target(target)?;
    }

    // Existing paths must be real directories. Targets whose host metadata
    // mismatches their declared spec, or whose ancestry contains a symlink,
    // are skipped and recorded in the sidecar state instead of failing the
    // whole plan. Skipped targets never enter the creation flow, and neither
    // do their descendants.
    let mut missing: Vec<(String, DirSpec)> = Vec::new();
    let mut host_paths: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut skipped: BTreeSet<String> = BTreeSet::new();
    let mut live_specs: BTreeMap<String, DirSpec> = BTreeMap::new();
    for (target, spec) in &all_specs {
        let declared = specs.contains_key(target.as_str());
        let target_path = Path::new(target.as_str());
        let mut prefix = PathBuf::from("/");
        let mut chain = Vec::new();
        for component in target_path.components() {
            if let std::path::Component::Normal(part) = component {
                prefix.push(part);
                chain.push(prefix.clone());
            }
        }
        let ancestors = &chain[..chain.len().saturating_sub(1)];

        // A skipped ancestor blocks creation through it.
        if let Some(blocked) = ancestors
            .iter()
            .find(|ancestor| skipped.contains(&ancestor.to_string_lossy().into_owned()))
        {
            crate::util::warn(format_args!(
                "var-dirs: skipping {target}: ancestor {} was skipped",
                blocked.display()
            ));
            skipped.insert(target.clone());
            continue;
        }

        let mut skip_reason: Option<String> = None;
        for intermediate in ancestors {
            let host = paths.under_path(intermediate);
            match fs::symlink_metadata(&host) {
                Ok(meta) if meta.is_dir() => {}
                Ok(meta) if meta.is_symlink() => {
                    if intermediate == Path::new("/var") {
                        bail!("{} is a symlink: {:?}", host.display(), meta.file_type());
                    }
                    skip_reason = Some(format!(
                        "ancestor {} is a symlink: {:?}",
                        host.display(),
                        meta.file_type()
                    ));
                    break;
                }
                Ok(meta) => bail!(
                    "intermediate path component is not a real directory: {} ({:?})",
                    host.display(),
                    meta.file_type()
                ),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                Err(err) => {
                    return Err(err).with_context(|| format!("inspecting {}", host.display()));
                }
            }
        }

        if skip_reason.is_none() {
            let host = paths.under_path(target_path);
            match fs::symlink_metadata(&host) {
                Ok(meta) if meta.is_symlink() => {
                    if target_path == Path::new("/var") {
                        bail!("{} is a symlink: {:?}", host.display(), meta.file_type());
                    }
                    skip_reason = Some(format!(
                        "{} is a symlink: {:?}",
                        host.display(),
                        meta.file_type()
                    ));
                }
                Ok(meta) if !meta.is_dir() => {
                    bail!(
                        "expected real directory at {}: actual {:?}",
                        host.display(),
                        meta.file_type()
                    );
                }
                Ok(meta) => {
                    if declared {
                        let actual = DirSpec {
                            uid: meta.uid(),
                            gid: meta.gid(),
                            mode: meta.mode() & 0o7777,
                        };
                        if actual != *spec {
                            skip_reason = Some(format!(
                                "host metadata {:?} does not match declared spec {:?}",
                                actual, spec
                            ));
                        }
                    } else {
                        // Undeclared ancestors: root-owned real dirs, no group/other
                        // write unless sticky.
                        if meta.uid() != 0 {
                            bail!(
                                "undeclared ancestor {} must be owned by root, actual uid {}",
                                host.display(),
                                meta.uid()
                            );
                        }
                        let mode = meta.mode() & 0o7777;
                        if (mode & 0o022) != 0 && (mode & 0o1000) == 0 {
                            bail!(
                                "undeclared ancestor {} has mode {:04o}: group/other writable without sticky bit",
                                host.display(),
                                mode
                            );
                        }
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    missing.push((target.clone(), *spec));
                }
                Err(err) => {
                    return Err(err).with_context(|| format!("inspecting {}", host.display()));
                }
            }
        }

        if let Some(reason) = skip_reason {
            crate::util::warn(format_args!("var-dirs: skipping {target}: {reason}"));
            skipped.insert(target.clone());
            continue;
        }
        live_specs.insert(target.clone(), *spec);
        host_paths.insert(target.clone(), paths.under_path(target_path));
    }

    // Persist the skip set so doctor can report it; created records are kept.
    let mut state = load_state(paths)?;
    state.skipped = skipped;
    save_state(paths, &state)?;

    let declared: BTreeSet<String> = specs.keys().cloned().collect();
    Ok(Some(DirPlan {
        all_specs: live_specs,
        missing,
        host_paths,
        declared,
    }))
}

pub(crate) fn preflight(paths: &Paths) -> Result<()> {
    let _plan = match build_plan(paths)? {
        Some(plan) => plan,
        None => return Ok(()),
    };
    Ok(())
}

pub(crate) fn sync(paths: &Paths) -> Result<()> {
    let Some(plan) = build_plan(paths)? else {
        return Ok(());
    };
    let DirPlan {
        all_specs,
        missing,
        host_paths,
        declared,
    } = plan;

    let mut missing_sorted: Vec<&(String, DirSpec)> = missing.iter().collect();
    missing_sorted.sort_by_key(|(target, _)| Path::new(target).components().count());
    let mut created: Vec<(String, PathBuf)> = Vec::new();
    let create_result = (|| -> Result<()> {
        for (target, spec) in missing_sorted {
            let host = &host_paths[target];
            fs::create_dir(host)
                .with_context(|| format!("creating directory {}", host.display()))?;
            created.push((target.clone(), host.clone()));
            let file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(host)
                .with_context(|| format!("opening {}", host.display()))?;
            let meta = file.metadata()?;
            if !meta.is_dir() {
                bail!("{} is not a directory", host.display());
            }
            if meta.uid() != 0 {
                bail!("{} is not owned by root", host.display());
            }
            let fd = file.as_raw_fd();
            let rc = unsafe { libc::fchown(fd, spec.uid, spec.gid) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("fchown {}", host.display()));
            }
            let rc = unsafe { libc::fchmod(fd, spec.mode as libc::mode_t) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("fchmod {}", host.display()));
            }
            verify_one(host, *spec).with_context(|| format!("verifying {}", host.display()))?;
        }
        Ok(())
    })();
    if let Err(err) = create_result {
        rollback_created(&created);
        return Err(err);
    }

    if let Err(err) = (|| -> Result<()> {
        for (target, spec) in &all_specs {
            // Re-checks declared and newly created directories only.
            let is_new = missing.iter().any(|(t, _)| t == target);
            if !declared.contains(target) && !is_new {
                continue;
            }
            verify_one(&host_paths[target], *spec)
                .with_context(|| format!("final check {}", host_paths[target].display()))?;
        }
        Ok(())
    })() {
        rollback_created(&created);
        return Err(err);
    }

    let mut state = match load_state(paths) {
        Ok(state) => state,
        Err(err) => {
            rollback_created(&created);
            return Err(err);
        }
    };
    for (target, _) in &created {
        let spec = all_specs[target];
        state.created.insert(
            target.clone(),
            VarDirRecord {
                uid: spec.uid,
                gid: spec.gid,
                mode: spec.mode,
            },
        );
    }
    if let Err(err) = save_state(paths, &state) {
        rollback_created(&created);
        return Err(err);
    }
    Ok(())
}

// Remove newly created empty directories.
fn rollback_created(created: &[(String, PathBuf)]) {
    let mut rollback: Vec<&(String, PathBuf)> = created.iter().collect();
    rollback.sort_by_key(|(_, host)| std::cmp::Reverse(host.components().count()));
    for (_, host) in rollback {
        let _ = fs::remove_dir(host);
    }
}

// Remove only tracked real directories that are empty and unchanged.
fn prune_record(host: &Path, record: &VarDirRecord) -> bool {
    let meta = match fs::symlink_metadata(host) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return true,
        Err(error) => {
            crate::util::warn(format_args!(
                "var-dirs: inspecting {}: {error}; keeping record",
                host.display()
            ));
            return false;
        }
    };
    if !meta.is_dir() {
        crate::util::warn(format_args!(
            "var-dirs: {} is not a real directory ({:?}); keeping record",
            host.display(),
            meta.file_type()
        ));
        return false;
    }
    let actual = VarDirRecord {
        uid: meta.uid(),
        gid: meta.gid(),
        mode: meta.mode() & 0o7777,
    };
    if actual != *record {
        crate::util::warn(format_args!(
            "var-dirs: metadata mismatch for {}: expected {:?}, actual {:?}; keeping record",
            host.display(),
            record,
            actual
        ));
        return false;
    }
    match fs::read_dir(host) {
        Ok(mut entries) => {
            if entries.next().is_some() {
                crate::util::warn(format_args!(
                    "var-dirs: {} is not empty; keeping record",
                    host.display()
                ));
                return false;
            }
        }
        Err(error) => {
            crate::util::warn(format_args!(
                "var-dirs: reading {}: {error}; keeping record",
                host.display()
            ));
            return false;
        }
    }
    match fs::remove_dir(host) {
        Ok(()) => true,
        Err(error) => {
            crate::util::warn(format_args!(
                "var-dirs: removing {}: {error}; keeping record",
                host.display()
            ));
            false
        }
    }
}

pub(crate) fn cleanup_unused(paths: &Paths) -> Result<()> {
    if !paths.allows_host_integration() {
        return Ok(());
    }
    let mut state = load_state(paths)?;
    if state.created.is_empty() {
        return Ok(());
    }
    let desired: BTreeMap<String, DirSpec> = collect_specs(paths)?;

    let mut stale: Vec<(String, VarDirRecord)> = state
        .created
        .iter()
        .filter(|(target, _)| !desired.contains_key(*target))
        .map(|(target, record)| (target.clone(), record.clone()))
        .collect();
    stale.sort_by_key(|(target, _)| std::cmp::Reverse(Path::new(target).components().count()));
    for (target, record) in &stale {
        if let Err(error) = validate_cleanup_target(paths, target) {
            crate::util::warn(format_args!(
                "var-dirs: skipping {target}: {error}; keeping record"
            ));
            continue;
        }
        let host = paths.under_path(Path::new(target));
        if prune_record(&host, record) {
            state.created.remove(target);
        }
    }
    save_state(paths, &state)
}

pub(crate) fn cleanup_empty_profile(paths: &Paths, name: &str) -> Result<()> {
    let dir = super::model::profile_dir(paths, name);
    let path = dir.join("var-dirs.json");
    let mut state: VarDirState = match super::state::read_state_file(&path)? {
        Some(state) => state,
        None => return Ok(()),
    };
    let mut records: Vec<(String, VarDirRecord)> =
        std::mem::take(&mut state.created).into_iter().collect();
    records.sort_by_key(|(target, _)| std::cmp::Reverse(Path::new(target).components().count()));
    for (target, record) in &records {
        if let Err(error) = validate_cleanup_target(paths, target) {
            crate::util::warn(format_args!(
                "var-dirs: skipping {target}: {error}; keeping record"
            ));
            continue;
        }
        let host = paths.under_path(Path::new(target));
        prune_record(&host, record);
    }
    super::state::remove_state_file(&path)
}

fn validate_target(target: &str) -> Result<()> {
    if !target.starts_with("/var/") && target != "/var" {
        bail!("target not under /var: {target}");
    }
    if target.contains('\0') {
        bail!("target contains NUL: {target}");
    }
    if target.chars().any(|c| c.is_control()) {
        bail!("target contains control characters: {target}");
    }
    let path = Path::new(target);
    if !path.is_absolute() {
        bail!("target is not absolute: {target}");
    }
    for component in path.components() {
        if matches!(component, std::path::Component::ParentDir) {
            bail!("target contains '..': {target}");
        }
    }
    Ok(())
}

// Cleanup targets must stay under /var with a real-directory parent chain.
fn validate_cleanup_target(paths: &Paths, target: &str) -> Result<()> {
    validate_target(target)?;
    if target == "/var" {
        bail!("cleanup target must be under /var, not /var itself");
    }
    let mut prefix = PathBuf::from("/");
    for component in Path::new(target).components() {
        prefix.push(component.as_os_str());
        let host = paths.under_path(&prefix);
        match fs::symlink_metadata(&host) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!("{} is a symlink", host.display());
                }
                if !meta.is_dir() {
                    bail!("{} is not a real directory", host.display());
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(error).with_context(|| format!("stat {}", host.display()));
            }
        }
    }
    Ok(())
}

fn verify_one(host: &Path, spec: DirSpec) -> Result<()> {
    let meta = fs::symlink_metadata(host).with_context(|| format!("stat {}", host.display()))?;
    if !meta.is_dir() {
        bail!("{} is not a real directory", host.display());
    }
    let actual = DirSpec {
        uid: meta.uid(),
        gid: meta.gid(),
        mode: meta.mode() & 0o7777,
    };
    if actual != spec {
        bail!(
            "{}: expected {:?}, actual {:?}",
            host.display(),
            spec,
            actual
        );
    }
    Ok(())
}
