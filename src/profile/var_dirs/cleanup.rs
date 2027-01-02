//! /var directory cleanup and validation.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::paths::Paths;

use super::{
    collect_specs, load_state, prune_record, save_state, DirSpec, VarDirRecord, VarDirState,
};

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
    let dir = crate::profile::model::profile_dir(paths, name);
    let path = dir.join("var-dirs.json");
    let mut state: VarDirState = match crate::profile::state::read_state_file(&path)? {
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
    crate::profile::state::remove_state_file(&path)
}

pub(crate) fn validate_target(target: &str) -> Result<()> {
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
pub(crate) fn validate_cleanup_target(paths: &Paths, target: &str) -> Result<()> {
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

pub(crate) fn verify_one(host: &Path, spec: DirSpec) -> Result<()> {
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
