use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::lsm;

use crate::paths::Paths;

use super::{
    cleanup_stale_host_dirs, desired_tree, is_container_launcher, is_legacy_launcher, link_dirs,
    managed_dir_key, read_state, reload_systemd, save_state_if_changed, sync_host_dirs,
    sync_systemd_store_drop_ins, write_container_launcher, Desired, HostLinkSnapshot,
    HostLinkState, SkippedLink, HOST_LINK_STATE_VERSION,
};
use crate::profile::model::{current_path, profile_dir, profile_name};

pub(crate) fn ensure_links(
    profile_root: &Path,
    desired: &[Desired],
) -> Result<(bool, BTreeMap<String, SkippedLink>)> {
    let mut changed = false;
    let mut skipped = BTreeMap::new();
    for want in desired {
        if let Some(launcher) = &want.launcher {
            match fs::symlink_metadata(&want.host) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        let existing = fs::read_link(&want.host)
                            .with_context(|| format!("reading symlink {}", want.host.display()))?;
                        if existing.starts_with(profile_root) {
                            // Old-version owned link: replace with a real launcher file.
                            write_container_launcher(&want.host, launcher)?;
                            changed = true;
                        } else {
                            skipped.insert(
                                want.host.to_string_lossy().into_owned(),
                                SkippedLink {
                                    kind: "foreign_symlink".into(),
                                    target: Some(existing.to_string_lossy().into_owned()),
                                },
                            );
                        }
                        continue;
                    }
                    if meta.is_file() {
                        if is_container_launcher(&want.host) || is_legacy_launcher(&want.host) {
                            let existing = fs::read(&want.host)
                                .with_context(|| format!("reading {}", want.host.display()))?;
                            if existing == *launcher {
                                continue;
                            }
                            write_container_launcher(&want.host, launcher)?;
                            changed = true;
                        } else {
                            skipped.insert(
                                want.host.to_string_lossy().into_owned(),
                                SkippedLink {
                                    kind: "existing_file".into(),
                                    target: None,
                                },
                            );
                        }
                        continue;
                    }
                    // Directory or other non-file: never clobber.
                    continue;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    if let Some(parent) = want.host.parent() {
                        fs::create_dir_all(parent)
                            .with_context(|| format!("creating {}", parent.display()))?;
                    }
                    write_container_launcher(&want.host, launcher)?;
                    changed = true;
                }
                Err(error) => {
                    return Err(error).with_context(|| format!("reading {}", want.host.display()));
                }
            }
            continue;
        }
        match fs::symlink_metadata(&want.host) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let existing = fs::read_link(&want.host)
                        .with_context(|| format!("reading symlink {}", want.host.display()))?;
                    if existing == want.target {
                        continue;
                    }
                    if existing.starts_with(profile_root) {
                        // Replace only links owned by this profile.
                        crate::util::replace_symlink_atomic(want.target.as_os_str(), &want.host)?;
                        changed = true;
                    } else {
                        // Foreign paths are never replaced.
                        skipped.insert(
                            want.host.to_string_lossy().into_owned(),
                            SkippedLink {
                                kind: "foreign_symlink".into(),
                                target: Some(existing.to_string_lossy().into_owned()),
                            },
                        );
                        continue;
                    }
                } else if is_legacy_launcher(&want.host) {
                    skipped.insert(
                        want.host.to_string_lossy().into_owned(),
                        SkippedLink {
                            kind: "existing_file".into(),
                            target: None,
                        },
                    );
                    continue;
                } else {
                    // Foreign regular file: never clobber.
                    if meta.file_type().is_file() {
                        skipped.insert(
                            want.host.to_string_lossy().into_owned(),
                            SkippedLink {
                                kind: "existing_file".into(),
                                target: None,
                            },
                        );
                    }
                    continue;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = want.host.parent() {
                    fs::create_dir_all(parent)
                        .with_context(|| format!("creating {}", parent.display()))?;
                }
                symlink(&want.target, &want.host)
                    .with_context(|| format!("creating symlink {}", want.host.display()))?;
                changed = true;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", want.host.display()));
            }
        }
    }
    // Summarize skipped host paths once.
    if !skipped.is_empty() {
        let existing_files = skipped
            .values()
            .filter(|link| link.kind == "existing_file")
            .count();
        let foreign_symlinks = skipped.len() - existing_files;
        crate::util::warn(format_args!(
            "skipped {} existing host path(s) during host link sync ({} file(s), {} symlink(s)); see host-links.json",
            skipped.len(),
            existing_files,
            foreign_symlinks
        ));
    }
    Ok((changed, skipped))
}

pub(super) fn cleanup_dir(
    dir: &Path,
    base_dir: &Path,
    profile_root: &Path,
    desired_names: &std::collections::HashSet<String>,
    changed: &mut bool,
) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return,
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(_) => continue,
        };
        if meta.is_dir() && !meta.file_type().is_symlink() {
            cleanup_dir(&path, base_dir, profile_root, desired_names, changed);
            continue;
        }
        if !meta.file_type().is_symlink() {
            if meta.file_type().is_file() && is_container_launcher(&path) {
                let rel = match path.strip_prefix(base_dir) {
                    Ok(rel) => rel.to_string_lossy().into_owned(),
                    Err(_) => continue,
                };
                if !desired_names.contains(&rel) {
                    if let Err(error) = fs::remove_file(&path) {
                        crate::util::warn(format_args!(
                            "removing stale host link {}: {error}",
                            path.display()
                        ));
                    } else {
                        *changed = true;
                    }
                }
            }
            continue;
        }
        let rel = match path.strip_prefix(base_dir) {
            Ok(rel) => rel.to_string_lossy().into_owned(),
            Err(_) => continue,
        };
        if desired_names.contains(&rel) {
            continue;
        }
        let target = match fs::read_link(&path) {
            Ok(target) => target,
            Err(_) => continue,
        };
        if !target.starts_with(profile_root) {
            continue;
        }
        if let Err(error) = fs::remove_file(&path) {
            crate::util::warn(format_args!(
                "removing stale host link {}: {error}",
                path.display()
            ));
        } else {
            *changed = true;
        }
    }
}

pub(crate) fn cleanup_stale(
    links: &[&str],
    paths: &Paths,
    profile_root: &Path,
    desired: &[Desired],
) -> Result<bool> {
    let mut changed = false;
    for logical_dir in links {
        let host_dir = paths.under_path(Path::new(logical_dir));
        if fs::symlink_metadata(&host_dir)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false)
        {
            continue;
        }
        let mut desired_names: std::collections::HashSet<String> = desired
            .iter()
            .filter(|want| want.host.starts_with(&host_dir))
            .filter_map(|want| want.host.strip_prefix(&host_dir).ok())
            .map(|rel| rel.to_string_lossy().into_owned())
            .collect();
        // Also account for desired links reached through host directory
        // aliases/symlinks (e.g. /usr/sbin -> /usr/bin): canonicalize the
        // parent and treat the resulting physical path as desired too.
        for want in desired {
            let Some(parent) = want.host.parent() else {
                continue;
            };
            let Some(name) = want.host.file_name() else {
                continue;
            };
            let Ok(canonical_parent) = fs::canonicalize(parent) else {
                continue;
            };
            let actual = canonical_parent.join(name);
            if let Ok(rel) = actual.strip_prefix(&host_dir) {
                desired_names.insert(rel.to_string_lossy().into_owned());
            }
        }
        cleanup_dir(
            &host_dir,
            &host_dir,
            profile_root,
            &desired_names,
            &mut changed,
        );
    }
    Ok(changed)
}

pub(crate) fn cleanup_for_empty_profile(paths: &Paths) -> Result<()> {
    let name = profile_name(paths);
    let profile_root = profile_dir(paths, &name);
    let previous_state = read_state(paths, &name)?;
    let previous_managed_dirs: BTreeSet<String> = previous_state
        .managed_dirs
        .iter()
        .map(|key| managed_dir_key(paths, key))
        .collect();
    let logical_dirs: Vec<&str> = link_dirs(paths)
        .iter()
        .map(|(_, logical)| *logical)
        .collect();
    cleanup_stale(&logical_dirs, paths, &profile_root, &[])?;
    cleanup_stale_host_dirs(paths, &previous_managed_dirs, &[])?;
    save_state_if_changed(paths, &name, &HostLinkState::default())?;
    Ok(())
}

pub(crate) fn sync(paths: &Paths) -> Result<HostLinkSnapshot> {
    if paths.root != Path::new("/") && !paths.is_user() {
        return Ok(HostLinkSnapshot::default());
    }
    sync_in(paths)
}

pub(crate) fn sync_in(paths: &Paths) -> Result<HostLinkSnapshot> {
    let name = profile_name(paths);
    let profile_root = profile_dir(paths, &name);
    let previous_state = read_state(paths, &name)?;
    let previous_managed_dirs: BTreeSet<String> = previous_state
        .managed_dirs
        .iter()
        .map(|key| managed_dir_key(paths, key))
        .collect();
    let logical_dirs: Vec<&str> = link_dirs(paths)
        .iter()
        .map(|(_, logical)| *logical)
        .collect();
    let current_link = current_path(paths, &name);
    // Follow the `current` symlink only to verify the generation exists; the
    // host link targets stay on the stable logical `current/sw` path so a
    // generation switch does not require rewriting every host link.
    let current = match fs::metadata(&current_link) {
        Ok(current) => current,
        Err(_) => {
            cleanup_stale(&logical_dirs, paths, &profile_root, &[])?;
            cleanup_stale_host_dirs(paths, &previous_managed_dirs, &[])?;
            save_state_if_changed(
                paths,
                &name,
                &HostLinkState {
                    version: HOST_LINK_STATE_VERSION,
                    skipped: previous_state.skipped,
                    managed_dirs: BTreeSet::new(),
                    selinux_modules: previous_state.selinux_modules,
                },
            )?;
            return Ok(HostLinkSnapshot::default());
        }
    };
    if !current.is_dir() {
        cleanup_stale(&logical_dirs, paths, &profile_root, &[])?;
        cleanup_stale_host_dirs(paths, &previous_managed_dirs, &[])?;
        save_state_if_changed(
            paths,
            &name,
            &HostLinkState {
                version: HOST_LINK_STATE_VERSION,
                skipped: previous_state.skipped,
                managed_dirs: BTreeSet::new(),
                selinux_modules: previous_state.selinux_modules,
            },
        )?;
        return Ok(HostLinkSnapshot::default());
    }

    let tree_root = current_link.join("sw");
    if !tree_root.is_dir() {
        cleanup_stale(&logical_dirs, paths, &profile_root, &[])?;
        cleanup_stale_host_dirs(paths, &previous_managed_dirs, &[])?;
        save_state_if_changed(
            paths,
            &name,
            &HostLinkState {
                version: HOST_LINK_STATE_VERSION,
                skipped: previous_state.skipped,
                managed_dirs: BTreeSet::new(),
                selinux_modules: previous_state.selinux_modules,
            },
        )?;
        return Ok(HostLinkSnapshot::default());
    }
    let desired_tree = desired_tree(paths, &tree_root)?;

    let (_dirs_changed, managed_dirs) =
        sync_host_dirs(paths, &desired_tree.dirs, &previous_managed_dirs)?;

    let mut actual_desired: Vec<Desired> = Vec::with_capacity(desired_tree.links.len());
    for want in &desired_tree.links {
        actual_desired.push(Desired {
            host: paths.under_path(&want.host),
            host_name: want.host_name.clone(),
            target: want.target.clone(),
            launcher: want.launcher.clone(),
        });
    }

    // Detect multiple desired links resolving to the same actual host path
    // (e.g. sw/bin/foo and sw/sbin/foo both mapping to the same host file)
    // with different targets, which would make linking non-deterministic.
    {
        let mut seen: BTreeMap<PathBuf, &Desired> = BTreeMap::new();
        for want in &actual_desired {
            if let Some(previous) = seen.get(&want.host) {
                if previous.target != want.target {
                    bail!(
                        "multiple package paths map to the same host path {}: {} and {} have different targets; cannot link them deterministically",
                        want.host.display(),
                        previous.target.display(),
                        want.target.display()
                    );
                }
            } else {
                seen.insert(want.host.clone(), want);
            }
        }
    }

    let (links_changed, skipped) = ensure_links(&profile_root, &actual_desired)?;

    let cleaned = cleanup_stale(&logical_dirs, paths, &profile_root, &actual_desired)?;
    let dirs_cleaned = cleanup_stale_host_dirs(paths, &previous_managed_dirs, &desired_tree.dirs)?;

    let drop_in_changed = if paths.root == Path::new("/") && !paths.is_user() {
        sync_systemd_store_drop_ins(&profile_root, &actual_desired)?
    } else {
        false
    };
    let links_changed = links_changed || drop_in_changed;

    save_state_if_changed(
        paths,
        &name,
        &HostLinkState {
            version: HOST_LINK_STATE_VERSION,
            skipped,
            managed_dirs,
            selinux_modules: previous_state.selinux_modules,
        },
    )?;

    let systemd_dirs = [
        Path::new("/usr/lib/systemd/system"),
        Path::new("/usr/lib/systemd/user"),
    ];
    let systemd_units_linked = actual_desired
        .iter()
        .any(|want| systemd_dirs.iter().any(|dir| want.host.starts_with(dir)));
    // A generation switch may leave the host links unchanged (stable
    // `current/sw` targets) yet still change which units are active, so
    // reload whenever systemd unit links are involved.
    if (systemd_units_linked || drop_in_changed) && !reload_systemd() {
        crate::util::note(
            "note: systemd unit links changed; run 'sudo systemctl daemon-reload' to apply changes",
        );
    }

    let sysusers_dir = Path::new("/usr/lib/sysusers.d");
    if (links_changed || cleaned || dirs_cleaned)
        && actual_desired
            .iter()
            .any(|want| want.host.starts_with(sysusers_dir))
    {
        crate::util::note(
            "note: sysusers.d unit linked; systemd-sysusers is applied during activation when available",
        );
    }

    let mut snapshot = HostLinkSnapshot::default();
    if paths.root == Path::new("/")
        && !paths.is_user()
        && matches!(
            lsm::current().selinux,
            lsm::SelinuxState::Enforcing | lsm::SelinuxState::Permissive
        )
    {
        for want in &desired_tree.links {
            let Ok(target) = fs::canonicalize(&want.target) else {
                continue;
            };
            let Ok(meta) = fs::metadata(&target) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            snapshot
                .selinux_files
                .push((target, want.host.to_string_lossy().into_owned()));
        }
        for dir in &desired_tree.dirs {
            let host_dir = paths.under_path(dir);
            let Ok(meta) = fs::symlink_metadata(&host_dir) else {
                continue;
            };
            if meta.is_dir() && !meta.file_type().is_symlink() {
                snapshot
                    .selinux_dirs
                    .push((host_dir, dir.to_string_lossy().into_owned()));
            }
        }
    }

    Ok(snapshot)
}
