//! Persisted permission state shared by container layout and permission commands.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct PermissionSet {
    #[serde(default)]
    pub(super) states: BTreeMap<String, bool>,
    #[serde(default)]
    pub(super) paths: BTreeMap<String, PathAccess>,
    #[serde(default)]
    pub(super) host_paths: BTreeSet<String>,
    #[serde(default)]
    pub(super) device_nodes: BTreeMap<String, PathAccess>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct PathAccess {
    #[serde(default)]
    pub(super) read: bool,
    #[serde(default)]
    pub(super) write: bool,
}
