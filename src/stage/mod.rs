use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

use crate::paths::Paths;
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

pub(crate) fn expose_etc(store_path: &Path, name: &str, paths: &Paths) -> Result<()> {
    let Some(store_name) = store_path.file_name() else {
        bail!("the store path has no name: {}", store_path.display());
    };
    let link = paths.store_etc().join(name);
    if !store_path.join("etc").is_dir() {
        match std::fs::remove_file(&link) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("removing the previous /etc link"),
        }
        return Ok(());
    }
    match std::fs::remove_file(&link) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("removing the previous /etc link"),
    }
    let target = format!("../../store/{}/etc", store_name.to_string_lossy());
    std::os::unix::fs::symlink(&target, &link)
        .with_context(|| format!("linking {} to {}", link.display(), target))?;
    Ok(())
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

#[cfg(test)]
mod dependency_layout_tests;
#[cfg(test)]
mod marker_tests;
