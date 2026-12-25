//! Host path symlinks for the active profile generation: mirrors the
//! generation's `sw/` tree into the host paths (or their `paths.root`-scoped
//! equivalents). Foreign host paths are never clobbered.

use std::fs;
use std::os::unix::fs::{symlink, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::paths::Paths;

use super::model::{current_path, profile_dir, profile_name};

/// (sw-relative directory, logical host directory) pairs mirrored into the host root.
const LINK_DIRS: &[(&str, &str)] = &[
    ("bin", "/usr/bin"),
    ("sbin", "/usr/sbin"),
    ("lib/systemd/system", "/usr/lib/systemd/system"),
    ("libexec", "/usr/libexec"),
    ("lib/sysusers.d", "/usr/lib/sysusers.d"),
    ("lib/tmpfiles.d", "/usr/lib/tmpfiles.d"),
    ("lib/udev/rules.d", "/usr/lib/udev/rules.d"),
    ("lib/dbus-1/system.d", "/usr/lib/dbus-1/system.d"),
    ("lib/polkit-1/actions", "/usr/lib/polkit-1/actions"),
    ("lib/systemd/user", "/usr/lib/systemd/user"),
    ("share/applications", "/usr/share/applications"),
    (
        "share/dbus-1/system-services",
        "/usr/share/dbus-1/system-services",
    ),
    ("share/polkit-1/actions", "/usr/share/polkit-1/actions"),
    ("share/udev", "/usr/share/udev"),
];

/// Mirrored directory pairs for the given scope: user scope uses only the
/// command directories; system scope uses [`LINK_DIRS`].
fn link_dirs(paths: &Paths) -> &'static [(&'static str, &'static str)] {
    if paths.is_user() {
        &[("bin", "/usr/bin"), ("sbin", "/usr/sbin")]
    } else {
        LINK_DIRS
    }
}

/// Atomically replaces `link` with a symlink to `target` via a temporary sibling and rename.
fn replace_symlink(target: &Path, link: &Path) -> Result<()> {
    let tmp = link.with_file_name(format!(
        ".{}.tmp-{}",
        link.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "link".to_string()),
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp);
    symlink(target, &tmp).with_context(|| format!("creating symlink {}", tmp.display()))?;
    fs::rename(&tmp, link)
        .with_context(|| format!("renaming {} to {}", tmp.display(), link.display()))?;
    Ok(())
}

const LEGACY_LAUNCHER_MAGIC: &[u8] = b"#!/bin/sh\n# moirse launcher for ";

/// True when `path` is a regular file starting with the legacy moirse launcher header.
fn is_legacy_launcher(path: &Path) -> bool {
    use std::io::Read;
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let Ok(mut file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
    else {
        return false;
    };
    let mut prefix = [0u8; LEGACY_LAUNCHER_MAGIC.len()];
    match file.read_exact(&mut prefix) {
        Ok(()) => prefix == LEGACY_LAUNCHER_MAGIC,
        Err(_) => false,
    }
}

/// A desired host symlink: `host` pointing at `target` inside the profile tree;
/// `host_name` is used for cleanup bookkeeping.
struct Desired {
    host: PathBuf,
    host_name: String,
    target: PathBuf,
}

/// Recursively collects every regular file and symlink under `root`, with paths
/// relative to `root`.
fn collect_files(root: &Path, rel: &Path, out: &mut Vec<(PathBuf, String)>) -> Result<()> {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", root.display()));
        }
    };
    for entry in entries {
        let entry = entry.with_context(|| format!("reading entry in {}", root.display()))?;
        let path = entry.path();
        let rel_path = rel.join(entry.file_name());
        // symlink_metadata: don't follow entries, so broken symlinks count as desired links.
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(_) => continue,
        };
        if meta.is_dir() {
            collect_files(&path, &rel_path, out)?;
            continue;
        }
        if !(meta.is_file() || meta.file_type().is_symlink()) {
            continue;
        }
        out.push((path, rel_path.to_string_lossy().into_owned()));
    }
    Ok(())
}

/// Collects desired host symlinks from the generation's `sw` tree; `host_name`
/// is the path relative to the logical host directory.
fn desired_links(paths: &Paths, tree_root: &Path) -> Result<Vec<Desired>> {
    let mut desired = Vec::new();
    for (rel_dir, logical_dir) in link_dirs(paths) {
        let scan_root = tree_root.join(rel_dir);
        let host_dir = Path::new(logical_dir);
        let mut files = Vec::new();
        collect_files(&scan_root, Path::new(""), &mut files)?;
        for (path, rel_name) in files {
            desired.push(Desired {
                host: host_dir.join(&rel_name),
                host_name: rel_name,
                target: path,
            });
        }
    }
    Ok(desired)
}

/// Creates the desired host symlinks, replacing only links this profile owns.
/// Returns whether any link was created or replaced.
fn ensure_links(profile_root: &Path, desired: &[Desired]) -> Result<bool> {
    let mut changed = false;
    for want in desired {
        match fs::symlink_metadata(&want.host) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let existing = fs::read_link(&want.host)
                        .with_context(|| format!("reading symlink {}", want.host.display()))?;
                    if existing == want.target {
                        continue;
                    }
                    if existing.starts_with(profile_root) {
                        // Owned by this profile: replace atomically.
                        replace_symlink(&want.target, &want.host)?;
                        changed = true;
                    } else {
                        // Foreign symlink: never clobber.
                        crate::util::warn(format_args!(
                            "skipping host link {}: symlink points at {} outside the profile tree; leaving it in place",
                            want.host.display(),
                            existing.display()
                        ));
                        continue;
                    }
                } else if is_legacy_launcher(&want.host) {
                    crate::util::warn(format_args!(
                        "skipping host link {}: {} is a legacy moirse launcher; leaving it in place",
                        want.host.display(),
                        want.host.display()
                    ));
                    continue;
                } else {
                    // Foreign regular file: never clobber.
                    crate::util::warn(format_args!(
                        "skipping host link {}: {} exists and is not a symlink; leaving it in place",
                        want.host.display(),
                        want.host.display()
                    ));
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
    Ok(changed)
}

/// Recursively removes stale symlinks under `dir` whose targets are inside
/// `profile_root` but are no longer in `desired_names` (paths relative to
/// `dir`). Regular files, directories and foreign symlinks are left
/// untouched; empty directories are kept as-is.
fn cleanup_dir(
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

/// Removes stale symlinks in the mirrored host directories whose targets are
/// inside this profile's directory but are no longer desired. Returns whether
/// any stale link was removed.
fn cleanup_stale(
    links: &[&str],
    paths: &Paths,
    profile_root: &Path,
    desired: &[Desired],
) -> Result<bool> {
    let mut changed = false;
    for logical_dir in links {
        let host_dir = paths.under_path(Path::new(logical_dir));
        let desired_names: std::collections::HashSet<String> = desired
            .iter()
            .filter(|want| want.host.starts_with(&host_dir))
            .filter_map(|want| want.host.strip_prefix(&host_dir).ok())
            .map(|rel| rel.to_string_lossy().into_owned())
            .collect();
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

/// Mirrors the active generation's `sw` tree into the host paths; no-op when
/// there is no active generation.
pub(super) fn sync(paths: &Paths) -> Result<()> {
    if paths.root != Path::new("/") && !paths.is_user() {
        return Ok(());
    }
    sync_in(paths)
}

/// Mirrors the active generation's `sw` tree into the host paths, honoring
/// `paths.root` scoping. Assumes the guards of [`sync`].
fn sync_in(paths: &Paths) -> Result<()> {
    let name = profile_name(paths);
    let profile_root = profile_dir(paths, &name);
    let logical_dirs: Vec<&str> = link_dirs(paths)
        .iter()
        .map(|(_, logical)| *logical)
        .collect();
    let current_link = current_path(paths, &name);
    let current = match fs::canonicalize(&current_link) {
        Ok(current) => current,
        Err(_) => {
            // No current generation: clean stale host links, create no new ones.
            cleanup_stale(&logical_dirs, paths, &profile_root, &[])?;
            return Ok(());
        }
    };
    if !current.is_dir() {
        cleanup_stale(&logical_dirs, paths, &profile_root, &[])?;
        return Ok(());
    }

    let tree_root = current.join("sw");
    if !tree_root.is_dir() {
        cleanup_stale(&logical_dirs, paths, &profile_root, &[])?;
        return Ok(());
    }
    let desired = desired_links(paths, &tree_root)?;

    let mut actual_desired: Vec<Desired> = Vec::with_capacity(desired.len());
    for want in &desired {
        actual_desired.push(Desired {
            host: paths.under_path(&want.host),
            host_name: want.host_name.clone(),
            target: want.target.clone(),
        });
    }

    let links_changed = ensure_links(&profile_root, &actual_desired)?;

    let cleaned = cleanup_stale(&logical_dirs, paths, &profile_root, &actual_desired)?;

    if links_changed || cleaned {
        let systemd_dirs = [
            Path::new("/usr/lib/systemd/system"),
            Path::new("/usr/lib/systemd/user"),
        ];
        if actual_desired
            .iter()
            .any(|want| systemd_dirs.iter().any(|dir| want.host.starts_with(dir)))
        {
            crate::util::note(
                "note: systemd unit links changed; run 'sudo systemctl daemon-reload' to apply changes",
            );
        }
    }

    let sysusers_dir = Path::new("/usr/lib/sysusers.d");
    if (links_changed || cleaned)
        && actual_desired
            .iter()
            .any(|want| want.host.starts_with(sysusers_dir))
    {
        crate::util::note(
            "note: sysusers.d unit linked; run 'sudo systemd-sysusers' to create accounts",
        );
    }

    Ok(())
}

/// Read-only health check of the active generation's host symlinks; one
/// problem string per missing, non-symlink or misdirected link. Empty Vec
/// when there is no active generation.
pub(crate) fn health_problems(paths: &Paths) -> Result<Vec<String>> {
    let name = profile_name(paths);
    let current_link = current_path(paths, &name);
    let current = match fs::canonicalize(&current_link) {
        Ok(current) => current,
        Err(_) => return Ok(Vec::new()),
    };
    if !current.is_dir() {
        return Ok(Vec::new());
    }
    let tree_root = current.join("sw");
    if !tree_root.is_dir() {
        return Ok(Vec::new());
    }
    let desired = desired_links(paths, &tree_root)?;

    let mut problems = Vec::new();
    for want in &desired {
        let host = paths.under_path(&want.host);
        let meta = match fs::symlink_metadata(&host) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                problems.push(format!("host link missing: {}", host.display()));
                continue;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", host.display()));
            }
        };
        if !meta.file_type().is_symlink() {
            problems.push(format!("host link is not a symlink: {}", host.display()));
            continue;
        }
        let actual =
            fs::read_link(&host).with_context(|| format!("reading symlink {}", host.display()))?;
        if actual != want.target {
            problems.push(format!(
                "host link points to {}, expected {}: {}",
                actual.display(),
                want.target.display(),
                host.display()
            ));
        }
    }
    Ok(problems)
}
