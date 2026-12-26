//! Syncs package-owned /var directories for the active profile.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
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
}

impl Default for VarDirState {
    fn default() -> Self {
        Self {
            version: VAR_DIR_STATE_VERSION,
            created: BTreeMap::new(),
        }
    }
}

fn state_path(paths: &Paths) -> PathBuf {
    super::model::profile_dir(paths, &super::model::profile_name(paths)).join("var-dirs.json")
}

fn load_state(paths: &Paths) -> Result<VarDirState> {
    load_state_file(&state_path(paths)).map(Option::unwrap_or_default)
}

// Sidecar must be a regular file owned by euid, not group/other writable, with matching version.
fn load_state_file(path: &Path) -> Result<Option<VarDirState>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("stat {}", path.display()));
        }
    };
    check_trusted_state_meta(path, &meta)?;
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let opened_meta = file
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?;
    check_trusted_state_meta(path, &opened_meta)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    let state: VarDirState =
        serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))?;
    if state.version != VAR_DIR_STATE_VERSION {
        bail!(
            "{}: unexpected state version {} (expected {})",
            path.display(),
            state.version,
            VAR_DIR_STATE_VERSION
        );
    }
    Ok(Some(state))
}

fn check_trusted_state_meta(path: &Path, meta: &fs::Metadata) -> Result<()> {
    if !meta.is_file() {
        bail!(
            "{}: not a regular file ({:?})",
            path.display(),
            meta.file_type()
        );
    }
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        bail!(
            "{}: untrusted owner (uid {}, expected euid {})",
            path.display(),
            meta.uid(),
            euid
        );
    }
    if meta.mode() & 0o022 != 0 {
        bail!(
            "{}: group/other writable (mode {:o})",
            path.display(),
            meta.mode() & 0o7777
        );
    }
    Ok(())
}

fn save_state(paths: &Paths, state: &VarDirState) -> Result<()> {
    let path = state_path(paths);
    let dir = path.parent().unwrap().to_path_buf();
    if state.created.is_empty() {
        match fs::remove_file(&path) {
            Ok(()) => sync_dir(&dir),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
        }
    } else {
        let tmp = dir.join(format!(".var-dirs-{}.tmp", std::process::id()));
        let data = serde_json::to_vec_pretty(state).context("serializing var dir state")?;
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o644)
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        file.write_all(&data)
            .with_context(|| format!("writing {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("syncing {}", tmp.display()))?;
        drop(file);
        fs::rename(&tmp, &path)
            .with_context(|| format!("renaming {} to {}", tmp.display(), path.display()))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))
            .with_context(|| format!("setting permissions on {}", path.display()))?;
        sync_dir(&dir)
    }
}

fn sync_dir(dir: &Path) -> Result<()> {
    let file = fs::File::open(dir).with_context(|| format!("opening {}", dir.display()))?;
    file.sync_all()
        .with_context(|| format!("syncing {}", dir.display()))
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
            let mode = entry.original_mode.unwrap_or(entry.mode) & 0o7777;
            if mode & 0o4000 != 0 {
                bail!(
                    "setuid directory not allowed: {} mode {:o}",
                    entry.target,
                    mode
                );
            }
            let spec = DirSpec { uid, gid, mode };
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
}

fn build_plan(paths: &Paths) -> Result<Option<DirPlan>> {
    if paths.is_user() {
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

    // Existing paths must be real directories with exact metadata.
    let mut missing: Vec<(String, DirSpec)> = Vec::new();
    let mut host_paths: BTreeMap<String, PathBuf> = BTreeMap::new();
    for (target, spec) in &all_specs {
        let target_path = Path::new(target.as_str());
        let mut prefix = PathBuf::from("/");
        let mut chain = Vec::new();
        for component in target_path.components() {
            if let std::path::Component::Normal(part) = component {
                prefix.push(part);
                chain.push(prefix.clone());
            }
        }
        for intermediate in &chain {
            let host = paths.under_path(intermediate);
            match fs::symlink_metadata(&host) {
                Ok(meta) if meta.is_dir() => {}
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

        let host = paths.under_path(Path::new(target));
        match fs::symlink_metadata(&host) {
            Ok(meta) => {
                if !meta.is_dir() {
                    bail!(
                        "expected real directory at {}: actual {:?}",
                        host.display(),
                        meta.file_type()
                    );
                }
                let actual = DirSpec {
                    uid: meta.uid(),
                    gid: meta.gid(),
                    mode: meta.mode() & 0o7777,
                };
                if actual != *spec {
                    bail!(
                        "metadata mismatch for {}: expected {:?}, actual {:?}",
                        host.display(),
                        spec,
                        actual
                    );
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                missing.push((target.clone(), *spec));
            }
            Err(err) => {
                return Err(err).with_context(|| format!("inspecting {}", host.display()));
            }
        }
        host_paths.insert(target.clone(), host);
    }

    Ok(Some(DirPlan {
        all_specs,
        missing,
        host_paths,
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
            // Set ownership before mode.
            set_owner(host, spec.uid, spec.gid)
                .with_context(|| format!("setting ownership on {}", host.display()))?;
            set_mode(host, spec.mode)
                .with_context(|| format!("setting mode on {}", host.display()))?;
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
    if paths.is_user() {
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
    let mut state: VarDirState = match load_state_file(&path)? {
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
    match fs::remove_file(&path) {
        Ok(()) => {
            let file =
                fs::File::open(&dir).with_context(|| format!("opening {}", dir.display()))?;
            file.sync_all()
                .with_context(|| format!("syncing {}", dir.display()))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
    }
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

fn set_owner(path: &Path, uid: u32, gid: u32) -> Result<()> {
    let bytes = path.as_os_str().as_bytes();
    let c_path = CString::new(bytes).context("path contains NUL")?;
    let rc = unsafe { libc::lchown(c_path.as_ptr(), uid, gid) };
    if rc != 0 {
        bail!(
            "lchown {} failed: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("chmod {}", path.display()))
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
