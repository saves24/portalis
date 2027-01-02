//! Applies current-profile sysusers/tmpfiles integration.
mod etc;
mod links;
mod rules;
mod apply;
pub(crate) use apply::{apply, tmpfiles_managed_var_dirs};
pub(crate) use etc::sync_etc;

pub(super) use rules::{
    sysusers_config_is_allowed, tmpfiles_config_is_allowed,
};

use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConfigKind {
    Sysusers,
    Tmpfiles,
}

impl ConfigKind {
    fn prefix(self) -> &'static str {
        match self {
            ConfigKind::Sysusers => "/usr/lib/sysusers.d/",
            ConfigKind::Tmpfiles => "/usr/lib/tmpfiles.d/",
        }
    }

    fn tree_dir(self) -> &'static str {
        match self {
            ConfigKind::Sysusers => "lib/sysusers.d",
            ConfigKind::Tmpfiles => "lib/tmpfiles.d",
        }
    }
}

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

