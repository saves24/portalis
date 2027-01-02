//! /var directory specs and state storage.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::paths::Paths;
use crate::store::layout::list_entries;
use crate::store::plan::{PlanEntryKind, PlanEntryOrigin};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DirSpec {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mode: u32,
}

pub(crate) const VAR_DIR_STATE_VERSION: u32 = 1;

// Standard shared /var directories; host metadata wins over package defaults.
pub(crate) const SHARED_VAR_DIRS: &[&str] = &[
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
pub(crate) struct VarDirRecord {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VarDirState {
    pub(crate) version: u32,
    #[serde(default)]
    pub(crate) created: BTreeMap<String, VarDirRecord>,
    #[serde(default)]
    pub(crate) skipped: BTreeSet<String>,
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
    let state: Option<VarDirState> = crate::profile::state::read_state_file(path)?;
    Ok(state
        .map(|state| state.skipped.into_iter().collect())
        .unwrap_or_default())
}

pub(crate) fn state_path(paths: &Paths) -> PathBuf {
    crate::profile::model::profile_dir(paths, &crate::profile::model::profile_name(paths))
        .join("var-dirs.json")
}

pub(crate) fn load_state(paths: &Paths) -> Result<VarDirState> {
    let path = state_path(paths);
    let state: VarDirState = crate::profile::state::read_state_file(&path)?.unwrap_or_default();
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

pub(crate) fn save_state(paths: &Paths, state: &VarDirState) -> Result<()> {
    let path = state_path(paths);
    if state.created.is_empty() && state.skipped.is_empty() {
        crate::profile::state::remove_state_file(&path)
    } else {
        let data = serde_json::to_vec_pretty(state).context("serializing var dir state")?;
        crate::profile::state::write_state_file(&path, &data)
    }
}

pub(crate) fn collect_specs(paths: &Paths) -> Result<BTreeMap<String, DirSpec>> {
    let manifest = match crate::profile::model::read_current_manifest(
        paths,
        &crate::profile::model::profile_name(paths),
    )? {
        Some(manifest) => manifest,
        None => return Ok(BTreeMap::new()),
    };

    let entries = list_entries(paths)?;
    let mut specs: BTreeMap<String, DirSpec> = BTreeMap::new();
    for member in &manifest.members {
        if !member.active {
            continue;
        }
        let Some(store) = entries
            .iter()
            .find(|entry| entry.id == member.store_id.as_str())
        else {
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
            let mut spec = DirSpec {
                uid: 0,
                gid: 0,
                mode,
            };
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
