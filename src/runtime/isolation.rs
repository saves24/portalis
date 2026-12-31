//! Reusable native isolation entry for pstratum runtimes.
use crate::landlock;
use std::path::{Path, PathBuf};

#[path = "isolation/mounts.rs"]
mod mounts;
use mounts::*;

#[path = "isolation/namespaces.rs"]
mod namespaces;

#[derive(Clone)]
pub(crate) struct BindMount {
    pub(crate) source: PathBuf,
    pub(crate) target: String,
    pub(crate) readonly: bool,
}

#[derive(Clone)]
pub(crate) struct RootfsSpec {
    pub(crate) parent: PathBuf,
    pub(crate) binds: Vec<BindMount>,
    pub(crate) tmpfs: Vec<(String, String)>,
    pub(crate) dirs: Vec<String>,
    pub(crate) proc: Vec<String>,
    pub(crate) dev: bool,
    pub(crate) symlinks: Vec<(String, String)>,
}


pub(crate) enum Filesystem {
    Unrestricted,
}

pub(crate) struct IsolationConfig {
    pub(crate) filesystem: Filesystem,
    pub(crate) network: bool,
    pub(crate) private_tmp: bool,
    pub(crate) mount_namespace: bool,
    pub(crate) rootfs: Option<RootfsSpec>,
    pub(crate) namespaces: i32,
    pub(crate) pid_namespace: bool,
    pub(crate) user_namespace: bool,
    pub(crate) process_group: bool,
}

impl IsolationConfig {


    pub(crate) fn rootfs(spec: RootfsSpec, network: bool, user_namespace: bool) -> Self {
        Self {
            filesystem: Filesystem::Unrestricted,
            network,
            private_tmp: false,
            mount_namespace: true,
            rootfs: Some(spec),
            namespaces: libc::CLONE_NEWIPC
                | libc::CLONE_NEWUTS
                | if network { 0 } else { libc::CLONE_NEWNET },
            pid_namespace: true,
            user_namespace,
            process_group: true,
        }
    }
}

pub(crate) struct Isolation {
    pub(super) mount_namespace: bool,
    pub(super) namespaces: i32,
    pub(super) pid_namespace: bool,
    pub(super) user_namespace: bool,
    pub(super) process_group: bool,
    pub(super) rootfs: Option<RootfsSpec>,
    pub(super) rootfs_dir: Option<tempfile::TempDir>,
    pub(super) ruleset: Option<landlock::Ruleset>,
    pub(super) filter: Option<Vec<libc::sock_filter>>,
    pub(super) scratch: Option<tempfile::TempDir>,
}

pub(crate) fn rootfs_available() -> bool {
    (unsafe { libc::geteuid() == 0 }) && Path::new("/proc/self/ns/mnt").exists()
}

