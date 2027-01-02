//! /var directory planning and preflight.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use super::state::*;
use super::validate_target;
use crate::paths::Paths;

pub(crate) struct DirPlan {
    pub(crate) all_specs: BTreeMap<String, DirSpec>,
    pub(crate) missing: Vec<(String, DirSpec)>,
    pub(crate) host_paths: BTreeMap<String, PathBuf>,
    pub(crate) declared: BTreeSet<String>,
}

pub(crate) fn build_plan(paths: &Paths) -> Result<Option<DirPlan>> {
    if !paths.allows_host_integration() {
        return Ok(None);
    }
    let mut specs = collect_specs(paths)?;
    if specs.is_empty() {
        return Ok(None);
    }

    // Skip paths owned by allowed tmpfiles rules.
    let managed = crate::profile::host_integration::tmpfiles_managed_var_dirs(paths)?;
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

    // Classifies declared directory targets as existing, missing, or skipped.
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
