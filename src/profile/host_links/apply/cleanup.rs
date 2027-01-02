//! Host link cleanup helpers.

use super::*;

fn host_link_target_is_expected(
    target: &Path,
    current_sw: &Path,
    host_rel: &Path,
    allowed_rel_dirs: &[&str],
) -> bool {
    let Ok(rel_target) = target.strip_prefix(current_sw) else {
        return false;
    };
    allowed_rel_dirs
        .iter()
        .any(|rel_dir| rel_target == Path::new(*rel_dir).join(host_rel).as_path())
}

pub(crate) fn cleanup_dir(
    dir: &Path,
    base_dir: &Path,
    desired_names: &std::collections::HashSet<String>,
    current_sw: &Path,
    allowed_rel_dirs: &[&str],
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
            cleanup_dir(
                &path,
                base_dir,
                desired_names,
                current_sw,
                allowed_rel_dirs,
                changed,
            );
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
        let host_rel = match path.strip_prefix(base_dir) {
            Ok(rel) => rel.to_path_buf(),
            Err(_) => continue,
        };
        let target = match fs::read_link(&path) {
            Ok(target) => target,
            Err(_) => continue,
        };
        if !host_link_target_is_expected(&target, current_sw, &host_rel, allowed_rel_dirs) {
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
    let current_sw = profile_root.join("current").join("sw");
    for logical_dir in links {
        let host_dir = paths.under_path(Path::new(logical_dir));
        if fs::symlink_metadata(&host_dir)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false)
        {
            continue;
        }
        let mut desired_names: std::collections::HashSet<String> = std::collections::HashSet::new();
        for want in desired {
            let host = want.host_path(paths);
            if let Ok(rel) = host.strip_prefix(&host_dir) {
                desired_names.insert(rel.to_string_lossy().into_owned());
            }
        }
        // Also account for desired links reached through host directory
        // aliases/symlinks (e.g. /usr/sbin -> /usr/bin): canonicalize the
        // parent and treat the resulting physical path as desired too.
        for want in desired {
            let host = want.host_path(paths);
            let Some(parent) = host.parent() else {
                continue;
            };
            let Some(name) = host.file_name() else {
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
        let host_dir_canonical = fs::canonicalize(&host_dir).ok();
        let mut allowed_rel_dirs: Vec<&str> = Vec::new();
        for (rel_dir, logical_dir) in link_dirs(paths) {
            let logical_host_dir = paths.under_path(Path::new(logical_dir));
            let logical_host_canonical = fs::canonicalize(&logical_host_dir).ok();
            if logical_host_dir == host_dir
                || (host_dir_canonical.is_some()
                    && logical_host_canonical.as_deref() == host_dir_canonical.as_deref())
            {
                allowed_rel_dirs.push(*rel_dir);
            }
        }
        cleanup_dir(
            &host_dir,
            &host_dir,
            &desired_names,
            &current_sw,
            &allowed_rel_dirs,
            &mut changed,
        );
    }
    Ok(changed)
}

pub(crate) fn cleanup_previous_links(
    paths: &Paths,
    previous: &[Desired],
    desired: &[Desired],
) -> Result<bool> {
    let desired_hosts: BTreeSet<PathBuf> =
        desired.iter().map(|want| want.host_path(paths)).collect();
    let mut changed = false;
    for old in previous {
        let host = old.host_path(paths);
        if desired_hosts.contains(&host) {
            continue;
        }
        let meta = match fs::symlink_metadata(&host) {
            Ok(meta) => meta,
            Err(_) => continue,
        };
        if !meta.file_type().is_symlink() {
            continue;
        }
        let target = match fs::read_link(&host) {
            Ok(target) => target,
            Err(_) => continue,
        };
        if target != old.target {
            continue;
        }
        if let Err(error) = fs::remove_file(&host) {
            crate::util::warn(format_args!(
                "removing stale host link {}: {error}",
                host.display()
            ));
        } else {
            changed = true;
        }
    }
    Ok(changed)
}

pub(crate) fn cleanup_for_empty_profile(paths: &Paths) -> Result<()> {
    let name = profile_name(paths);
    let profile_root = profile_dir(paths, &name);
    let logical_dirs: Vec<&str> = link_dirs(paths)
        .iter()
        .map(|(_, logical)| *logical)
        .collect();
    let current_sw = profile_root.join("current").join("sw");
    let previous_dirs: Vec<PathBuf> = if current_sw.is_dir() {
        desired_tree(paths, &current_sw)?.dirs
    } else {
        Vec::new()
    };
    cleanup_stale(&logical_dirs, paths, &profile_root, &[])?;
    cleanup_stale_host_dirs(paths, &previous_dirs, &[])?;
    remove_legacy_state_file(paths, &name);
    Ok(())
}
