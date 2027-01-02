use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::paths::Paths;

use super::{
    cleanup_stale_host_dirs, desired_tree, desired_tree_for_generation, link_dirs, reload_systemd,
    sync_host_dirs, sync_systemd_store_drop_ins, Desired, DesiredTree,
};
use crate::profile::model::{current_path, profile_dir, profile_name};

pub(crate) fn ensure_links(
    profile_root: &Path,
    paths: &Paths,
    desired: &[Desired],
) -> Result<bool> {
    let mut changed = false;
    let mut existing_files = 0usize;
    let mut foreign_symlinks = 0usize;
    for want in desired {
        let host = want.host_path(paths);
        match fs::symlink_metadata(&host) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let existing = fs::read_link(&host)
                        .with_context(|| format!("reading symlink {}", host.display()))?;
                    if existing == want.target {
                        continue;
                    }
                    if existing.starts_with(profile_root) {
                        // Replace only links owned by this profile.
                        crate::util::replace_symlink_atomic(want.target.as_os_str(), &host)?;
                        changed = true;
                    } else {
                        // Foreign paths are never replaced.
                        foreign_symlinks += 1;
                    }
                } else {
                    // Existing regular file or directory: never clobber.
                    if meta.file_type().is_file() {
                        existing_files += 1;
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = host.parent() {
                    fs::create_dir_all(parent)
                        .with_context(|| format!("creating {}", parent.display()))?;
                }
                symlink(&want.target, &host)
                    .with_context(|| format!("creating symlink {}", host.display()))?;
                changed = true;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", host.display()));
            }
        }
    }
    // Summarize skipped host paths once.
    let skipped = existing_files + foreign_symlinks;
    if skipped > 0 {
        crate::util::warn(format_args!(
            "skipped {} existing host path(s) during host link sync ({} file(s), {} symlink(s))",
            skipped, existing_files, foreign_symlinks
        ));
    }
    Ok(changed)
}

pub(super) fn remove_legacy_state_file(paths: &Paths, name: &str) {
    let path = profile_dir(paths, name).join("host-links.json");
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            crate::util::warn(format_args!(
                "failed to remove legacy host link state {}: {error}",
                path.display()
            ));
        }
    }
}

mod cleanup;
mod sync;
pub(crate) use cleanup::{cleanup_for_empty_profile, cleanup_previous_links, cleanup_stale};
pub(crate) use sync::sync;

