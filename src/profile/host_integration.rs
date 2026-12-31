//! Applies current-profile sysusers/tmpfiles integration.
mod etc;
mod links;
mod rules;
mod selinux;
mod var_dirs;
pub(crate) use etc::sync_etc;
pub(super) use links::owned_config_link;
pub(super) use rules::{
    sysusers_config_is_allowed, tmpfiles_config_dir_rules, tmpfiles_config_is_allowed,
};
pub(crate) use selinux::remove_recorded_selinux_modules;
pub(super) use var_dirs::tmpfiles_managed_var_dirs;

use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConfigKind {
    Sysusers,
    Tmpfiles,
    Selinux,
}

impl ConfigKind {
    fn prefix(self) -> &'static str {
        match self {
            ConfigKind::Sysusers => "/usr/lib/sysusers.d/",
            ConfigKind::Tmpfiles => "/usr/lib/tmpfiles.d/",
            ConfigKind::Selinux => "/usr/share/selinux/",
        }
    }

    fn tree_dir(self) -> &'static str {
        match self {
            ConfigKind::Sysusers => "lib/sysusers.d",
            ConfigKind::Tmpfiles => "lib/tmpfiles.d",
            ConfigKind::Selinux => "share/selinux",
        }
    }
}

mod apply;
pub(crate) use apply::apply;

#[derive(Clone, PartialEq, Eq)]
enum EtcKind {
    Directory,
    File { sha256: String },
    Symlink { target: String },
}

struct EtcCandidate {
    package: String,
    target: String,
    kind: EtcKind,
    mode: u32,
    uid: u32,
    gid: u32,
    source: PathBuf,
}

