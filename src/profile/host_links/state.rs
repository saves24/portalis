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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct SkippedLink {
    pub(super) kind: String, // "existing_file" | "foreign_symlink"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) target: Option<String>,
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
