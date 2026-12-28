use std::fs;

use anyhow::{Context, Result};

use crate::paths::Paths;

use super::{desired_tree, read_container_launcher, read_state};
use crate::profile::model::{current_path, profile_name};

pub(crate) fn health_problems(paths: &Paths) -> Result<Vec<String>> {
    let name = profile_name(paths);
    let current_link = current_path(paths, &name);
    // Follow the `current` symlink only to verify the generation exists; the
    // desired targets use the stable logical `current/sw` path.
    let current = match fs::metadata(&current_link) {
        Ok(current) => current,
        Err(_) => return Ok(Vec::new()),
    };
    if !current.is_dir() {
        return Ok(Vec::new());
    }
    let tree_root = current_link.join("sw");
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
        if let Some(expected) = &want.launcher {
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
            if meta.file_type().is_symlink() {
                problems.push(format!("host launcher is a symlink: {}", host.display()));
                continue;
            }
            if meta.file_type().is_file() {
                if read_container_launcher(&host).as_deref() == Some(expected.as_slice()) {
                    continue;
                }
                if state
                    .skipped
                    .get(&host_key)
                    .map(|s| s.kind == "existing_file")
                    .unwrap_or(false)
                {
                    continue;
                }
                problems.push(format!(
                    "host launcher is not up to date: {}",
                    host.display()
                ));
                continue;
            }
            problems.push(format!(
                "host launcher is not a regular file: {}",
                host.display()
            ));
            continue;
        }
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
