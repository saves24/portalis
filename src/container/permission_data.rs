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

impl PermissionSet {
    /// Container paths whose contents may change at runtime.
    pub(crate) fn writable_paths(&self) -> impl Iterator<Item = &str> {
        self.paths
            .iter()
            .filter(|(_, access)| access.write)
            .map(|(path, _)| path.as_str())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct PathAccess {
    #[serde(default)]
    pub(super) read: bool,
    #[serde(default)]
    pub(super) write: bool,
}
