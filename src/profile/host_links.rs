//! Mirrors the active generation sw tree into host paths.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::paths::Paths;

use super::model::{current_path, profile_dir, profile_name};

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

fn link_dirs(paths: &Paths) -> &'static [(&'static str, &'static str)] {
    if paths.is_user() {
        &[("bin", "/usr/bin"), ("sbin", "/usr/sbin")]
    } else {
        LINK_DIRS
    }
}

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

struct Desired {
    host: PathBuf,
    host_name: String,
    target: PathBuf,
}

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
        // Include dangling symlinks in desired links.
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

fn desired_links(paths: &Paths, tree_root: &Path) -> Result<Vec<Desired>> {
    let mut desired = Vec::new();
    for (rel_dir, logical_dir) in link_dirs(paths) {
        let scan_root = tree_root.join(rel_dir);
        let host_dir = Path::new(logical_dir);
        let mut files = Vec::new();
        collect_files(&scan_root, Path::new(""), &mut files)?;
        for (path, rel_name) in files {
            if *rel_dir == "lib/tmpfiles.d" {
                let text = match fs::read_to_string(&path) {
                    Ok(text) => text,
                    Err(error) => {
                        crate::util::warn(format_args!(
                            "skipping unsafe tmpfiles config {}: cannot read ({error}); not linking into /usr/lib/tmpfiles.d",
                            path.display()
                        ));
                        continue;
                    }
                };
                if let Err(error) = super::host_integration::tmpfiles_config_is_allowed(&text) {
                    crate::util::warn(format_args!(
                        "skipping unsafe tmpfiles config {}: {error}; not linking into /usr/lib/tmpfiles.d",
                        path.display()
                    ));
                    continue;
                }
            }
            desired.push(Desired {
                host: host_dir.join(&rel_name),
                host_name: rel_name,
                target: path,
            });
        }
    }
    Ok(desired)
}

const HOST_LINK_STATE_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct HostLinkState {
    #[serde(default = "host_link_state_version")]
    version: u32,
    #[serde(default)]
    skipped: BTreeMap<String, SkippedLink>,
}

fn host_link_state_version() -> u32 {
    HOST_LINK_STATE_VERSION
}

impl Default for HostLinkState {
    fn default() -> Self {
        Self {
            version: HOST_LINK_STATE_VERSION,
            skipped: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct SkippedLink {
    kind: String, // "existing_file" | "foreign_symlink"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<String>,
}

fn state_path(paths: &Paths, name: &str) -> PathBuf {
    profile_dir(paths, name).join("host-links.json")
}

fn read_state(paths: &Paths, name: &str) -> Result<HostLinkState> {
    let path = state_path(paths, name);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(HostLinkState::default());
        }
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", path.display()));
        }
    };
    serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))
}

fn write_state(paths: &Paths, name: &str, state: &HostLinkState) -> Result<()> {
    let path = state_path(paths, name);
    if state.skipped.is_empty() {
        match fs::remove_file(&path) {
            Ok(()) => sync_profile_dir(paths, name),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
        }
    } else {
        let dir = profile_dir(paths, name);
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(".host-links-{}-{}.tmp", std::process::id(), unique));
        let data = serde_json::to_vec_pretty(state).context("serializing host link state")?;
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o644)
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        file.write_all(&data)
            .with_context(|| format!("writing {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("syncing {}", tmp.display()))?;
        drop(file);
        fs::rename(&tmp, &path)
            .with_context(|| format!("renaming {} to {}", tmp.display(), path.display()))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))
            .with_context(|| format!("setting permissions on {}", path.display()))?;
        sync_profile_dir(paths, name)
    }
}

fn sync_profile_dir(paths: &Paths, name: &str) -> Result<()> {
    let dir = profile_dir(paths, name);
    match fs::File::open(&dir) {
        Ok(file) => file
            .sync_all()
            .with_context(|| format!("syncing {}", dir.display())),
        Err(error) => Err(error).with_context(|| format!("opening {}", dir.display())),
    }
}

fn save_state_if_changed(paths: &Paths, name: &str, state: &HostLinkState) -> Result<()> {
    let current = read_state(paths, name)?;
    if current != *state {
        write_state(paths, name, state)?;
    }
    Ok(())
}

fn ensure_links(
    profile_root: &Path,
    desired: &[Desired],
) -> Result<(bool, BTreeMap<String, SkippedLink>)> {
    let mut changed = false;
    let mut skipped = BTreeMap::new();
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
                        // Replace only links owned by this profile.
                        replace_symlink(&want.target, &want.host)?;
                        changed = true;
                    } else {
                        // Foreign paths are never replaced.
                        crate::util::warn(format_args!(
                            "skipping host link {}: symlink points at {} outside the profile tree; leaving it in place",
                            want.host.display(),
                            existing.display()
                        ));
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
                    crate::util::warn(format_args!(
                        "skipping host link {}: {} is a legacy moirse launcher; leaving it in place",
                        want.host.display(),
                        want.host.display()
                    ));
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
                    crate::util::warn(format_args!(
                        "skipping host link {}: {} exists and is not a symlink; leaving it in place",
                        want.host.display(),
                        want.host.display()
                    ));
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
    Ok((changed, skipped))
}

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

pub(super) fn sync(paths: &Paths) -> Result<()> {
    if paths.root != Path::new("/") && !paths.is_user() {
        return Ok(());
    }
    sync_in(paths)
}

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

    let (links_changed, skipped) = ensure_links(&profile_root, &actual_desired)?;

    let cleaned = cleanup_stale(&logical_dirs, paths, &profile_root, &actual_desired)?;

    save_state_if_changed(
        paths,
        &name,
        &HostLinkState {
            version: HOST_LINK_STATE_VERSION,
            skipped,
        },
    )?;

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
            "note: sysusers.d unit linked; systemd-sysusers is applied during activation when available",
        );
    }

    Ok(())
}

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
    let state = read_state(paths, &name)?;

    let mut problems = Vec::new();
    for want in &desired {
        let host = paths.under_path(&want.host);
        let host_key = host.to_string_lossy().into_owned();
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
            if meta.file_type().is_file()
                && state
                    .skipped
                    .get(&host_key)
                    .map(|s| s.kind == "existing_file")
                    .unwrap_or(false)
            {
                continue;
            }
            problems.push(format!("host link is not a symlink: {}", host.display()));
            continue;
        }
        let actual =
            fs::read_link(&host).with_context(|| format!("reading symlink {}", host.display()))?;
        if actual != want.target {
            let actual_str = actual.to_string_lossy().into_owned();
            if state
                .skipped
                .get(&host_key)
                .map(|s| {
                    s.kind == "foreign_symlink" && s.target.as_deref() == Some(actual_str.as_str())
                })
                .unwrap_or(false)
            {
                continue;
            }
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
