//! Mirrors the active generation sw tree into host paths.

use std::path::PathBuf;

use crate::paths::Paths;

mod apply;
pub(super) use apply::{cleanup_for_empty_profile, sync};
mod desired;
use desired::*;
mod health;
pub(crate) use health::health_problems;
mod launcher;
use launcher::*;
mod selinux;
pub(super) use selinux::{recorded_selinux_modules, set_selinux_modules, sync_selinux_labels};
mod state;
use state::*;
mod systemd;
use systemd::*;
mod dirs;
use dirs::*;

pub(crate) struct Desired {
    host: PathBuf,
    target: PathBuf,
    launcher: Option<Vec<u8>>,
}

impl Desired {
    pub(crate) fn host_path(&self, paths: &Paths) -> PathBuf {
        paths.under_path(&self.host)
    }
}

pub(crate) struct DesiredTree {
    links: Vec<Desired>,
    dirs: Vec<PathBuf>,
}

#[derive(Default)]
pub(crate) struct HostLinkSnapshot {
    selinux_files: Vec<(PathBuf, String)>,
    selinux_dirs: Vec<(PathBuf, String)>,
}

