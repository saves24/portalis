use std::fs;
use std::path::PathBuf;

use crate::util;

mod deps;
mod ownership;
mod prepare;
pub(crate) mod store;

pub use crate::build_types::BuildOutcome;

pub(crate) use deps::{dep_include_dirs, dep_lib_dirs, dep_pkgconfig_dirs, dep_prefix_dirs};
use ownership::normalize_owner;
pub(crate) use prepare::{identify, install_binary, seal, SealInputs};
pub(crate) struct Plan {
    pub(crate) source: fs::File,
    pub(crate) source_sha: String,
    pub(crate) recipe_sha: String,
    pub(crate) log: fs::File,
    pub(crate) log_path: PathBuf,
    pub(crate) store_path: PathBuf,
    pub(crate) rpath: Vec<String>,
}

pub(crate) enum Identified {
    Reuse(Box<BuildOutcome>),
    Fresh(Plan),
}

/// The account that unpacks archives and applies patches.
pub(crate) fn unpack_user() -> Option<(u32, u32)> {
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    Some((util::BUILD_UID, util::BUILD_GID))
}

pub(crate) fn build_user() -> Option<(u32, u32)> {
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    // root is the account inside the bubblewrap namespaces. Every other
    // confinement runs in the host namespaces with the lowered account.
    if util::sandbox_enabled() {
        Some((0, 0))
    } else {
        Some((util::BUILD_UID, util::BUILD_GID))
    }
}

