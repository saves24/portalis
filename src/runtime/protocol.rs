//! Structured launcher configuration shared by Portalis and pwrap.
//!
//! This is intentionally not a bubblewrap command line. The launcher renders
//! one config document and pwrap is the only program that interprets it.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const PROTOCOL: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PwrapConfig {
    pub protocol: u32,
    pub root: String,
    pub target: String,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub mounts: Vec<Mount>,
    #[serde(default)]
    pub namespace: Namespace,
    #[serde(default)]
    pub process: Process,
    /// Size ceiling for the writable root tmpfs, in MiB. Zero is unlimited.
    #[serde(default)]
    pub root_tmpfs_mb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Mount {
    ReadOnlyBind { source: String, target: String },
    ReadWriteBind { source: String, target: String },
    DevBind { source: String, target: String },
    Tmpfs {
        target: String,
        #[serde(default)]
        size_mb: u64,
    },
    Symlink { target: String, link: String },
    Dev { target: String },
    Proc { target: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Namespace {
    pub user: bool,
    pub pid: bool,
    pub ipc: bool,
    pub uts: bool,
    pub cgroup: bool,
    /// True keeps the host network namespace.
    pub network: bool,
}

impl Default for Namespace {
    fn default() -> Self {
        Self {
            user: true,
            pid: true,
            ipc: true,
            uts: true,
            cgroup: true,
            network: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Process {
    pub new_session: bool,
    pub die_with_parent: bool,
    #[serde(default)]
    pub chdir: Option<String>,
}

impl Default for Process {
    fn default() -> Self {
        Self {
            new_session: true,
            die_with_parent: true,
            chdir: None,
        }
    }
}
