//! Mirrors the active generation sw tree into host paths.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{symlink, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use serde::{Deserialize, Serialize};

use crate::lsm;

use crate::paths::Paths;

use super::model::{current_path, profile_dir, profile_name};

const LINK_DIRS: &[(&str, &str)] = &[
    crate::usrmerge::USRMERGE_DIRS[0],
    crate::usrmerge::USRMERGE_DIRS[1],
    // Mirror the whole lib tree into /usr/lib.
    ("lib", "/usr/lib"),
    crate::usrmerge::USRMERGE_DIRS[3],
    ("libexec", "/usr/libexec"),
    ("share", "/usr/share"),
];

fn link_dirs(paths: &Paths) -> &'static [(&'static str, &'static str)] {
    if paths.is_user() {
        &crate::usrmerge::USRMERGE_DIRS[0..2]
    } else {
        LINK_DIRS
    }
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

struct DesiredTree {
    links: Vec<Desired>,
    dirs: Vec<PathBuf>,
}

#[derive(Default)]
pub(super) struct HostLinkSnapshot {
    selinux_files: Vec<(PathBuf, String)>,
    selinux_dirs: Vec<(PathBuf, String)>,
}

fn collect_tree(
    root: &Path,
    rel: &Path,
    files: &mut Vec<(PathBuf, String)>,
    dirs: &mut Vec<PathBuf>,
) -> Result<()> {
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
            dirs.push(rel_path.clone());
            collect_tree(&path, &rel_path, files, dirs)?;
            continue;
        }
        if !(meta.is_file() || meta.file_type().is_symlink()) {
            continue;
        }
        files.push((path, rel_path.to_string_lossy().into_owned()));
    }
    Ok(())
}

fn desired_tree(paths: &Paths, tree_root: &Path) -> Result<DesiredTree> {
    let mut tree = DesiredTree {
        links: Vec::new(),
        dirs: Vec::new(),
    };
    for (rel_dir, logical_dir) in link_dirs(paths) {
        let scan_root = tree_root.join(rel_dir);
        let host_dir = Path::new(logical_dir);
        let mut files = Vec::new();
        let mut tree_dirs = Vec::new();
        collect_tree(&scan_root, Path::new(""), &mut files, &mut tree_dirs)?;
        for rel in tree_dirs {
            tree.dirs.push(host_dir.join(rel));
        }
        for (path, rel_name) in files {
            if rel_name.starts_with("tmpfiles.d/") {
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
            if rel_name.starts_with("sysusers.d/") {
                let text = match fs::read_to_string(&path) {
                    Ok(text) => text,
                    Err(error) => {
                        crate::util::warn(format_args!(
                            "skipping unsafe sysusers config {}: cannot read ({error}); not linking into /usr/lib/sysusers.d",
                            path.display()
                        ));
                        continue;
                    }
                };
                if let Err(error) = super::host_integration::sysusers_config_is_allowed(&text) {
                    crate::util::warn(format_args!(
                        "skipping unsafe sysusers config {}: {error}; not linking into /usr/lib/sysusers.d",
                        path.display()
                    ));
                    continue;
                }
            }
            tree.links.push(Desired {
                host: host_dir.join(&rel_name),
                host_name: rel_name,
                target: path,
            });
        }
    }
    Ok(tree)
}

const HOST_LINK_STATE_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct HostLinkState {
    #[serde(default = "host_link_state_version")]
    version: u32,
    #[serde(default)]
    skipped: BTreeMap<String, SkippedLink>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    managed_dirs: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    selinux_modules: BTreeSet<String>,
}

fn host_link_state_version() -> u32 {
    HOST_LINK_STATE_VERSION
}

impl Default for HostLinkState {
    fn default() -> Self {
        Self {
            version: HOST_LINK_STATE_VERSION,
            skipped: BTreeMap::new(),
            managed_dirs: BTreeSet::new(),
            selinux_modules: BTreeSet::new(),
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
    Ok(super::state::read_state_file(&path)?.unwrap_or_default())
}

fn write_state(paths: &Paths, name: &str, state: &HostLinkState) -> Result<()> {
    let path = state_path(paths, name);
    if state.skipped.is_empty() && state.managed_dirs.is_empty() && state.selinux_modules.is_empty()
    {
        super::state::remove_state_file(&path)
    } else {
        let data = serde_json::to_vec_pretty(state).context("serializing host link state")?;
        super::state::write_state_file(&path, &data)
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

const STORE_DROP_IN_NAME: &str = "10-portalis-exec-paths.conf";
const STORE_DROP_IN_MARKER: &str = "# Managed by Portalis.";

fn store_drop_in_content() -> String {
    format!(
        "{STORE_DROP_IN_MARKER}\n[Service]\nExecPaths={}\n",
        crate::paths::STORES_DIR
    )
}

fn unit_has_noexec_paths(path: &Path) -> bool {
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    text.lines().any(|line| {
        let line = line.trim();
        !line.starts_with('#')
            && line.split_once('=').is_some_and(|(key, value)| {
                key.trim().eq_ignore_ascii_case("NoExecPaths") && !value.trim().is_empty()
            })
    })
}

fn systemd_store_drop_ins(
    profile_root: &Path,
    actual_desired: &[Desired],
) -> BTreeMap<PathBuf, String> {
    let content = store_drop_in_content();
    let mut expected = BTreeMap::new();
    for want in actual_desired {
        let Ok(rel) = want.host.strip_prefix("/usr/lib/systemd/system") else {
            continue;
        };
        if rel.extension().is_none_or(|ext| ext != "service") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&want.host) else {
            continue;
        };
        if !meta.file_type().is_symlink() {
            continue;
        }
        let Ok(link) = fs::read_link(&want.host) else {
            continue;
        };
        if !link.starts_with(profile_root) || !unit_has_noexec_paths(&want.target) {
            continue;
        }
        let unit = rel.to_string_lossy();
        let path = Path::new("/etc/systemd/system")
            .join(format!("{unit}.d"))
            .join(STORE_DROP_IN_NAME);
        expected.insert(path, content.clone());
    }
    expected
}

fn sync_systemd_store_drop_ins(profile_root: &Path, actual_desired: &[Desired]) -> Result<bool> {
    use std::os::unix::fs::PermissionsExt;
    let expected = systemd_store_drop_ins(profile_root, actual_desired);
    let mut changed = false;
    for (path, content) in &expected {
        let Some(dir) = path.parent() else {
            continue;
        };
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        if fs::symlink_metadata(dir)
            .is_ok_and(|meta| meta.is_dir() && meta.permissions().mode() & 0o7777 != 0o755)
        {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755))
                .with_context(|| format!("setting the mode of {}", dir.display()))?;
        }
        if fs::read_to_string(path).ok().as_deref() == Some(content.as_str()) {
            continue;
        }
        fs::write(path, content).with_context(|| format!("writing {}", path.display()))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o644))
            .with_context(|| format!("setting the mode of {}", path.display()))?;
        changed = true;
    }
    if let Ok(entries) = fs::read_dir("/etc/systemd/system") {
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".d"))
                || dir.is_symlink()
            {
                continue;
            }
            let path = dir.join(STORE_DROP_IN_NAME);
            if expected.contains_key(&path) || !path.is_file() {
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            if text.contains(STORE_DROP_IN_MARKER) {
                fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
                let _ = fs::remove_dir(&dir);
                changed = true;
            }
        }
    }
    Ok(changed)
}

/// Creates `host` (and missing ancestors) under `paths.root` without ever
/// writing through a symlink. Returns `Ok(false)` when a symlink or non-directory
/// ancestor blocked creation.
fn create_host_dir_safe(paths: &Paths, host: &Path) -> Result<bool> {
    let rest = host.strip_prefix(&paths.root).unwrap_or(host);
    let mut current = paths.root.to_path_buf();
    for component in rest.components() {
        current = current.join(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                crate::util::warn(format_args!(
                    "not creating {}: ancestor {} is a symlink",
                    host.display(),
                    current.display()
                ));
                return Ok(false);
            }
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                crate::util::warn(format_args!(
                    "not creating {}: ancestor {} is not a directory",
                    host.display(),
                    current.display()
                ));
                return Ok(false);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if let Err(error) = fs::create_dir(&current) {
                    if fs::symlink_metadata(&current).is_ok_and(|meta| meta.is_dir()) {
                        continue;
                    }
                    crate::util::warn(format_args!(
                        "failed to create host directory {}: {}",
                        current.display(),
                        error
                    ));
                    return Ok(false);
                }
            }
            Err(error) => {
                crate::util::warn(format_args!(
                    "cannot inspect host directory {}: {}",
                    current.display(),
                    error
                ));
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn managed_dir_key(paths: &Paths, key: &str) -> String {
    let path = Path::new(key);
    if path.starts_with(&paths.root) {
        key.to_string()
    } else {
        paths.under_path(path).to_string_lossy().into_owned()
    }
}

fn managed_dir_host_path(paths: &Paths, key: &str) -> PathBuf {
    let path = Path::new(key);
    if path.starts_with(&paths.root) {
        path.to_path_buf()
    } else {
        paths.under_path(path)
    }
}

fn sync_host_dirs(
    paths: &Paths,
    desired: &[PathBuf],
    previous: &BTreeSet<String>,
) -> Result<(bool, BTreeSet<String>)> {
    let mut dirs: Vec<PathBuf> = desired.to_vec();
    dirs.sort();
    dirs.dedup();
    dirs.sort_by_key(|path| path.components().count());
    let mut changed = false;
    let mut managed = BTreeSet::new();
    for dir in &dirs {
        let host = paths.under_path(dir);
        let key = host.to_string_lossy().into_owned();
        match fs::symlink_metadata(&host) {
            Ok(meta) if meta.is_dir() => {
                // Only keep tracking directories Portalis created before.
                if previous.contains(&key) {
                    managed.insert(key);
                }
            }
            Ok(_) => {
                crate::util::warn(format_args!(
                    "host directory path exists but is not a real directory; skipping: {}",
                    host.display()
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if create_host_dir_safe(paths, &host)? {
                    managed.insert(key);
                    changed = true;
                }
            }
            Err(error) => {
                crate::util::warn(format_args!(
                    "cannot inspect host directory {}: {}",
                    host.display(),
                    error
                ));
            }
        }
    }

    Ok((changed, managed))
}

/// Removes host directories Portalis used to manage that are no longer in
/// `desired`. Runs after link creation/removal so stale links inside old
/// directories are gone first. Non-recursive: directories that cannot be
/// removed (e.g. non-empty) simply lose tracking.
fn cleanup_stale_host_dirs(
    paths: &Paths,
    previous: &BTreeSet<String>,
    desired: &[PathBuf],
) -> Result<bool> {
    let desired_keys: BTreeSet<String> = desired
        .iter()
        .map(|path| paths.under_path(path).to_string_lossy().into_owned())
        .collect();

    let mut stale: Vec<String> = previous
        .iter()
        .filter(|key| !desired_keys.contains(*key))
        .cloned()
        .collect();
    stale.sort_by_key(|key| std::cmp::Reverse(Path::new(key).components().count()));

    let mut changed = false;
    for key in stale {
        let host = managed_dir_host_path(paths, &key);
        let meta = match fs::symlink_metadata(&host) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                changed = true;
                continue;
            }
            Err(error) => {
                crate::util::warn(format_args!(
                    "cannot inspect managed host directory {}: {}; dropping tracking",
                    host.display(),
                    error
                ));
                changed = true;
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            crate::util::warn(format_args!(
                "managed host directory {} is now a symlink; dropping tracking",
                host.display()
            ));
            changed = true;
            continue;
        }
        if !meta.is_dir() {
            crate::util::warn(format_args!(
                "managed host directory {} is now not a directory; dropping tracking",
                host.display()
            ));
            changed = true;
            continue;
        }
        match fs::remove_dir(&host) {
            Ok(()) => {
                changed = true;
            }
            Err(error) if error.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
                crate::util::warn(format_args!(
                    "managed host directory {} is not empty; keeping its contents and dropping tracking",
                    host.display()
                ));
                changed = true;
            }
            Err(error) => {
                crate::util::warn(format_args!(
                    "failed to remove managed host directory {}: {}; dropping tracking",
                    host.display(),
                    error
                ));
                changed = true;
            }
        }
    }

    Ok(changed)
}

fn label_selinux_entries(
    matchpathcon: &Path,
    chcon: &Path,
    kind: &str,
    entries: &mut Vec<(PathBuf, String)>,
) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    entries.dedup_by(|left, right| left.0 == right.0 && left.1 == right.1);
    let mut contexts: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    for chunk in entries.chunks(128) {
        let mut command = std::process::Command::new(matchpathcon);
        command.arg("-n").arg("-m").arg(kind);
        for (_, logical) in chunk {
            command.arg(logical);
        }
        let output = command.output().map_err(|error| {
            anyhow::anyhow!(
                "running matchpathcon: {}",
                crate::lsm::explain_failure("running matchpathcon", &error)
            )
        })?;
        if !output.status.success() {
            bail!(
                "matchpathcon failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let lines: Vec<String> = String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty())
            .collect();
        if lines.len() != chunk.len() {
            bail!(
                "matchpathcon returned {} context(s) for {} path(s)",
                lines.len(),
                chunk.len()
            );
        }
        for ((target, _), context) in chunk.iter().zip(lines) {
            if !context.contains(':') {
                continue;
            }
            contexts.entry(context).or_default().push(target.clone());
        }
    }
    for (context, paths) in contexts {
        for chunk in paths.chunks(256) {
            let mut command = std::process::Command::new(chcon);
            command.arg(&context).args(chunk);
            let output = command.output().map_err(|error| {
                anyhow::anyhow!(
                    "running chcon: {}",
                    crate::lsm::explain_failure("running chcon", &error)
                )
            })?;
            if !output.status.success() {
                bail!(
                    "chcon failed for {} path(s) with context {}: {}",
                    chunk.len(),
                    context,
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }
        }
    }
    Ok(())
}

pub(super) fn sync_selinux_labels(paths: &Paths, snapshot: &HostLinkSnapshot) -> Result<()> {
    if paths.root != Path::new("/") || paths.is_user() {
        return Ok(());
    }
    let selinux_state = lsm::current().selinux;
    if !matches!(
        selinux_state,
        lsm::SelinuxState::Enforcing | lsm::SelinuxState::Permissive
    ) {
        if selinux_state != lsm::SelinuxState::Disabled {
            crate::util::warn(format_args!(
                "SELinux state is {}; skipping file label sync",
                selinux_state.as_str()
            ));
        }
        return Ok(());
    }
    if snapshot.selinux_files.is_empty() && snapshot.selinux_dirs.is_empty() {
        return Ok(());
    }
    let Some(matchpathcon) = crate::util::trusted_program("matchpathcon") else {
        crate::util::warn(format_args!(
            "cannot find a trusted matchpathcon; skipping SELinux label sync"
        ));
        return Ok(());
    };
    let Some(chcon) = crate::util::trusted_program("chcon") else {
        crate::util::warn(format_args!(
            "cannot find a trusted chcon; skipping SELinux label sync"
        ));
        return Ok(());
    };

    let mut files = snapshot.selinux_files.clone();
    let mut dirs = snapshot.selinux_dirs.clone();

    label_selinux_entries(&matchpathcon, &chcon, "file", &mut files)?;
    label_selinux_entries(&matchpathcon, &chcon, "dir", &mut dirs)?;
    Ok(())
}

/// Runs `systemctl daemon-reload` directly when running as root.
fn reload_systemd() -> bool {
    // Safety: geteuid reads the process credentials.
    if unsafe { libc::geteuid() } != 0 {
        return false;
    }
    let Some(systemctl) = crate::util::trusted_program("systemctl") else {
        crate::util::warn(format_args!(
            "cannot find a trusted systemctl; run 'sudo systemctl daemon-reload' manually"
        ));
        return false;
    };
    match std::process::Command::new(systemctl)
        .arg("daemon-reload")
        .status()
    {
        Ok(status) if status.success() => true,
        Ok(status) => {
            crate::util::warn(format_args!("systemctl daemon-reload exited with {status}"));
            false
        }
        Err(error) => {
            crate::util::warn(format_args!("systemctl daemon-reload failed: {error}"));
            false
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

pub(super) fn cleanup_for_empty_profile(paths: &Paths) -> Result<()> {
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

pub(super) fn sync(paths: &Paths) -> Result<HostLinkSnapshot> {
    if paths.root != Path::new("/") && !paths.is_user() {
        return Ok(HostLinkSnapshot::default());
    }
    sync_in(paths)
}

fn sync_in(paths: &Paths) -> Result<HostLinkSnapshot> {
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
    let current = match fs::canonicalize(&current_link) {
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

    let tree_root = current.join("sw");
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
        });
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

    if links_changed || cleaned || dirs_cleaned {
        let systemd_dirs = [
            Path::new("/usr/lib/systemd/system"),
            Path::new("/usr/lib/systemd/user"),
        ];
        let systemd_units_linked = actual_desired
            .iter()
            .any(|want| systemd_dirs.iter().any(|dir| want.host.starts_with(dir)));
        if (systemd_units_linked || drop_in_changed) && !reload_systemd() {
            crate::util::note(
                "note: systemd unit links changed; run 'sudo systemctl daemon-reload' to apply changes",
            );
        }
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

pub(super) fn recorded_selinux_modules(paths: &Paths) -> Result<BTreeSet<String>> {
    let state = read_state(paths, &profile_name(paths))?;
    Ok(state.selinux_modules)
}

pub(super) fn set_selinux_modules(paths: &Paths, modules: BTreeSet<String>) -> Result<()> {
    let name = profile_name(paths);
    let mut state = read_state(paths, &name)?;
    if state.selinux_modules == modules {
        return Ok(());
    }
    state.selinux_modules = modules;
    write_state(paths, &name, &state)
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
    let desired_tree = desired_tree(paths, &tree_root)?;
    let desired = desired_tree.links;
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
    for dir in &desired_tree.dirs {
        let host = paths.under_path(dir);
        match fs::symlink_metadata(&host) {
            Ok(meta) if meta.file_type().is_symlink() => {
                problems.push(format!("host directory is a symlink: {}", host.display()));
            }
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                problems.push(format!(
                    "host directory is not a directory: {}",
                    host.display()
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                problems.push(format!("host directory missing: {}", host.display()));
            }
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", host.display()));
            }
        }
    }
    Ok(problems)
}
