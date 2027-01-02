//! /var directory synchronization and rollback.

use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use super::plan::*;
use super::state::*;
use super::verify_one;
use crate::paths::Paths;

pub(crate) fn sync(paths: &Paths) -> Result<()> {
    let Some(plan) = build_plan(paths)? else {
        return Ok(());
    };
    let DirPlan {
        all_specs,
        missing,
        host_paths,
        declared,
    } = plan;

    let mut missing_sorted: Vec<&(String, DirSpec)> = missing.iter().collect();
    missing_sorted.sort_by_key(|(target, _)| Path::new(target).components().count());
    let mut created: Vec<(String, PathBuf)> = Vec::new();
    let create_result = (|| -> Result<()> {
        for (target, spec) in missing_sorted {
            let host = &host_paths[target];
            fs::create_dir(host)
                .with_context(|| format!("creating directory {}", host.display()))?;
            created.push((target.clone(), host.clone()));
            let file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(host)
                .with_context(|| format!("opening {}", host.display()))?;
            let meta = file.metadata()?;
            if !meta.is_dir() {
                bail!("{} is not a directory", host.display());
            }
            if meta.uid() != 0 {
                bail!("{} is not owned by root", host.display());
            }
            let fd = file.as_raw_fd();
            let rc = unsafe { libc::fchown(fd, spec.uid, spec.gid) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("fchown {}", host.display()));
            }
            let rc = unsafe { libc::fchmod(fd, spec.mode as libc::mode_t) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("fchmod {}", host.display()));
            }
            verify_one(host, *spec).with_context(|| format!("verifying {}", host.display()))?;
        }
        Ok(())
    })();
    if let Err(err) = create_result {
        rollback_created(&created);
        return Err(err);
    }

    if let Err(err) = (|| -> Result<()> {
        for (target, spec) in &all_specs {
            // Re-checks declared and newly created directories only.
            let is_new = missing.iter().any(|(t, _)| t == target);
            if !declared.contains(target) && !is_new {
                continue;
            }
            verify_one(&host_paths[target], *spec)
                .with_context(|| format!("final check {}", host_paths[target].display()))?;
        }
        Ok(())
    })() {
        rollback_created(&created);
        return Err(err);
    }

    let mut state = match load_state(paths) {
        Ok(state) => state,
        Err(err) => {
            rollback_created(&created);
            return Err(err);
        }
    };
    for (target, _) in &created {
        let spec = all_specs[target];
        state.created.insert(
            target.clone(),
            VarDirRecord {
                uid: spec.uid,
                gid: spec.gid,
                mode: spec.mode,
            },
        );
    }
    if let Err(err) = save_state(paths, &state) {
        rollback_created(&created);
        return Err(err);
    }
    Ok(())
}

// Remove newly created empty directories.
pub(crate) fn rollback_created(created: &[(String, PathBuf)]) {
    let mut rollback: Vec<&(String, PathBuf)> = created.iter().collect();
    rollback.sort_by_key(|(_, host)| std::cmp::Reverse(host.components().count()));
    for (_, host) in rollback {
        let _ = fs::remove_dir(host);
    }
}

// Remove only tracked real directories that are empty and unchanged.
pub(crate) fn prune_record(host: &Path, record: &VarDirRecord) -> bool {
    let meta = match fs::symlink_metadata(host) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return true,
        Err(error) => {
            crate::util::warn(format_args!(
                "var-dirs: inspecting {}: {error}; keeping record",
                host.display()
            ));
            return false;
        }
    };
    if !meta.is_dir() {
        crate::util::warn(format_args!(
            "var-dirs: {} is not a real directory ({:?}); keeping record",
            host.display(),
            meta.file_type()
        ));
        return false;
    }
    let actual = VarDirRecord {
        uid: meta.uid(),
        gid: meta.gid(),
        mode: meta.mode() & 0o7777,
    };
    if actual != *record {
        crate::util::warn(format_args!(
            "var-dirs: metadata mismatch for {}: expected {:?}, actual {:?}; keeping record",
            host.display(),
            record,
            actual
        ));
        return false;
    }
    match fs::read_dir(host) {
        Ok(mut entries) => {
            if entries.next().is_some() {
                crate::util::warn(format_args!(
                    "var-dirs: {} is not empty; keeping record",
                    host.display()
                ));
                return false;
            }
        }
        Err(error) => {
            crate::util::warn(format_args!(
                "var-dirs: reading {}: {error}; keeping record",
                host.display()
            ));
            return false;
        }
    }
    match fs::remove_dir(host) {
        Ok(()) => true,
        Err(error) => {
            crate::util::warn(format_args!(
                "var-dirs: removing {}: {error}; keeping record",
                host.display()
            ));
            false
        }
    }
}
