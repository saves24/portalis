use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use anyhow::{Context, Result};

use serde::{Deserialize, Serialize};

use crate::paths::Paths;

use crate::profile::model::profile_dir;

pub(crate) const HOST_LINK_STATE_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct HostLinkState {
    #[serde(default = "host_link_state_version")]
    pub(super) version: u32,
    #[serde(default)]
    pub(super) skipped: BTreeMap<String, SkippedLink>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(super) managed_dirs: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(super) selinux_modules: BTreeSet<String>,
}

fn host_link_state_version() -> u32 {
    HOST_LINK_STATE_VERSION
}

impl HostLinkState {
    pub(crate) fn cleared(previous: &HostLinkState) -> Self {
        Self {
            version: HOST_LINK_STATE_VERSION,
            skipped: previous.skipped.clone(),
            managed_dirs: BTreeSet::new(),
            selinux_modules: previous.selinux_modules.clone(),
        }
    }
}

impl Default for HostLinkState {
    fn default() -> Self {
        Self {
            version: HOST_LINK_STATE_VERSION,
            skipped: BTreeMap::new(),
            managed_dirs: BTreeSet::new(),
            selinux_modules: BTreeSet::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SkipKind {
    ExistingFile,
    ForeignSymlink,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct SkippedLink {
    pub(super) kind: SkipKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) target: Option<String>,
}

impl SkippedLink {
    pub(crate) fn existing_file() -> Self {
        Self {
            kind: SkipKind::ExistingFile,
            target: None,
        }
    }

    pub(crate) fn foreign_symlink(target: String) -> Self {
        Self {
            kind: SkipKind::ForeignSymlink,
            target: Some(target),
        }
    }

    pub(crate) fn matches_existing_file(&self) -> bool {
        self.kind == SkipKind::ExistingFile
    }

    pub(crate) fn matches_foreign_symlink(&self, target: &str) -> bool {
        self.kind == SkipKind::ForeignSymlink && self.target.as_deref() == Some(target)
    }
}

pub(crate) fn state_path(paths: &Paths, name: &str) -> PathBuf {
    profile_dir(paths, name).join("host-links.json")
}

pub(crate) fn read_state(paths: &Paths, name: &str) -> Result<HostLinkState> {
    let path = state_path(paths, name);
    Ok(super::super::state::read_state_file(&path)?.unwrap_or_default())
}

pub(crate) fn write_state(paths: &Paths, name: &str, state: &HostLinkState) -> Result<()> {
    let path = state_path(paths, name);
    if state.skipped.is_empty() && state.managed_dirs.is_empty() && state.selinux_modules.is_empty()
    {
        super::super::state::remove_state_file(&path)
    } else {
        let data = serde_json::to_vec_pretty(state).context("serializing host link state")?;
        super::super::state::write_state_file(&path, &data)
    }
}

pub(crate) fn save_state_if_changed(
    paths: &Paths,
    name: &str,
    state: &HostLinkState,
) -> Result<()> {
    let current = read_state(paths, name)?;
    if current != *state {
        write_state(paths, name, state)?;
    }
    Ok(())
}
