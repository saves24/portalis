use std::fs;

use anyhow::{Context, Result};

use crate::paths::Paths;

use super::desired_tree;
use crate::profile::model::{current_path, current_sw_path, profile_dir, profile_name};

pub(crate) struct HealthReport {
    pub(crate) problems: Vec<String>,
    pub(crate) warnings: Vec<String>,
}

pub(crate) fn health_report(paths: &Paths) -> Result<HealthReport> {
    let name = profile_name(paths);
    let profile_root = profile_dir(paths, &name);
    let current_link = current_path(paths, &name);
    // Follow the `current` symlink only to verify the generation exists; the
    // desired targets use the stable logical `current/sw` path.
    let current = match fs::metadata(&current_link) {
        Ok(current) => current,
        Err(_) => return Ok(HealthReport::empty()),
    };
    if !current.is_dir() {
        return Ok(HealthReport::empty());
    }
    let tree_root = current_sw_path(paths);
    if !tree_root.is_dir() {
        return Ok(HealthReport::empty());
    }
    let desired_tree = desired_tree(paths, &tree_root)?;
    let desired = desired_tree.links;

    let mut problems = Vec::new();
    let mut warnings = Vec::new();
    for want in &desired {
        let host = want.host_path(paths);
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
            // Existing host paths are never replaced, so report the conflict
            // without failing profile health.
            warnings.push(format!("host link is not a symlink: {}", host.display()));
            continue;
        }
        let actual =
            fs::read_link(&host).with_context(|| format!("reading symlink {}", host.display()))?;
        if actual != want.target {
            let message = format!(
                "host link points to {}, expected {}: {}",
                actual.display(),
                want.target.display(),
                host.display()
            );
            if actual.starts_with(&profile_root) {
                problems.push(message);
            } else {
                // Foreign symlinks are never replaced; report the conflict as
                // a warning until the host path is handled manually.
                warnings.push(message);
            }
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
    Ok(HealthReport { problems, warnings })
}

impl HealthReport {
    fn empty() -> Self {
        Self {
            problems: Vec::new(),
            warnings: Vec::new(),
        }
    }
}

