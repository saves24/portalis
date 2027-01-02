//! /etc candidate collection and directory setup.

use std::collections::BTreeMap;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{bail, Result};

use super::super::super::{EtcCandidate, EtcKind};
use super::super::paths::*;
use crate::paths::Paths;
use crate::store::plan::{is_host_identity_target, PlanEntryKind};

pub(crate) fn apply_etc_dir(candidate: &EtcCandidate, host: &Path) -> Result<()> {
    match fs::symlink_metadata(host) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => Ok(()),
        Ok(_) => bail!("target exists with another type"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(host)?;
            let dir = fs::OpenOptions::new()
                .read(true)
                .custom_flags(
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
                .open(host)?;
            if unsafe { libc::geteuid() } == 0 {
                // Safety: fchown only reads the descriptor and the given ids.
                if unsafe {
                    libc::fchown(
                        dir.as_raw_fd(),
                        candidate.uid as libc::uid_t,
                        candidate.gid as libc::gid_t,
                    )
                } != 0
                {
                    return Err(std::io::Error::last_os_error().into());
                }
            }
            // Safety: fchmod only reads the descriptor and the mode bits.
            if unsafe { libc::fchmod(dir.as_raw_fd(), candidate.mode & 0o7777) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            drop(dir);
            crate::util::sync_dir(host)?;
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn collect_etc_candidates(
    entries: &[crate::store::layout::StoreEntry],
    manifest: &crate::profile::model::ProfileManifest,
) -> (BTreeMap<String, EtcCandidate>, usize) {
    let mut members: Vec<&crate::profile::model::ProfileMember> = manifest
        .members
        .iter()
        .filter(|member| member.active)
        .collect();
    members.sort_by(|a, b| {
        (a.name.as_str(), a.store_id.as_str()).cmp(&(b.name.as_str(), b.store_id.as_str()))
    });

    let mut candidates: BTreeMap<String, EtcCandidate> = BTreeMap::new();
    let mut conflicts = 0usize;
    for member in members {
        let Some(store) = entries
            .iter()
            .find(|entry| entry.id == member.store_id.as_str())
        else {
            continue;
        };
        for entry in store.manifest.package_entries() {
            if !entry.target.starts_with("/etc/") || is_host_identity_target(&entry.target) {
                continue;
            }
            if validate_etc_target(&entry.target).is_err() {
                continue;
            }
            let kind = match &entry.kind {
                PlanEntryKind::Directory => EtcKind::Directory,
                PlanEntryKind::File { sha256 } => EtcKind::File {
                    sha256: sha256.clone(),
                },
                PlanEntryKind::Symlink { target } => EtcKind::Symlink {
                    target: target.clone(),
                },
            };
            let candidate = EtcCandidate {
                package: member.name.clone(),
                target: entry.target.clone(),
                kind,
                mode: entry.original_mode.unwrap_or(entry.mode) & 0o7777,
                uid: 0,
                gid: 0,
                source: store.path.join(entry.target.trim_start_matches('/')),
            };
            match candidates.get(&candidate.target) {
                Some(existing)
                    if existing.kind != candidate.kind
                        || existing.mode != candidate.mode
                        || existing.uid != candidate.uid
                        || existing.gid != candidate.gid =>
                {
                    conflicts += 1;
                }
                Some(_) => {}
                None => {
                    candidates.insert(candidate.target.clone(), candidate);
                }
            }
        }
    }
    (candidates, conflicts)
}

pub(crate) fn apply_etc_directories(
    paths: &Paths,
    candidates: &BTreeMap<String, EtcCandidate>,
    skipped: &mut usize,
    issues: &mut Vec<(String, String)>,
) {
    for candidate in candidates
        .values()
        .filter(|candidate| matches!(candidate.kind, EtcKind::Directory))
    {
        match ensure_etc_parent(paths, &candidate.target)
            .and_then(|host| apply_etc_dir(candidate, &host))
        {
            Ok(()) => {}
            Err(error) => {
                *skipped += 1;
                issues.push((
                    candidate.target.clone(),
                    format!("failed to apply directory: {error:#}"),
                ));
            }
        }
    }
}
