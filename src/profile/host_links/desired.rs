use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::paths::Paths;
use crate::profile::host_integration;

use super::{Desired, DesiredTree};

pub(crate) const LINK_DIRS: &[(&str, &str)] = &[
    crate::usrmerge::USRMERGE_DIRS[0],
    crate::usrmerge::USRMERGE_DIRS[1],
    // Mirror the whole lib tree into /usr/lib.
    ("lib", "/usr/lib"),
    crate::usrmerge::USRMERGE_DIRS[3],
    ("libexec", "/usr/libexec"),
    ("share", "/usr/share"),
];

pub(crate) fn link_dirs(paths: &Paths) -> &'static [(&'static str, &'static str)] {
    if paths.is_user() {
        &crate::usrmerge::USRMERGE_DIRS[0..2]
    } else {
        LINK_DIRS
    }
}

pub(crate) fn collect_tree(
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

pub(crate) fn desired_tree(paths: &Paths, tree_root: &Path) -> Result<DesiredTree> {
    desired_tree_from(paths, tree_root, tree_root)
}

pub(crate) fn desired_tree_for_generation(
    paths: &Paths,
    name: &str,
    generation: u64,
    target_root: &Path,
) -> Result<DesiredTree> {
    let generation_dir = crate::profile::model::generation_dir(paths, name, generation);
    desired_tree_from(paths, &generation_dir.join("sw"), target_root)
}

pub(crate) fn desired_tree_from(
    paths: &Paths,
    scan_tree_root: &Path,
    target_root: &Path,
) -> Result<DesiredTree> {
    let mut tree = DesiredTree {
        links: Vec::new(),
        dirs: Vec::new(),
    };
    for (rel_dir, logical_dir) in link_dirs(paths) {
        let scan_root = scan_tree_root.join(rel_dir);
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
                if let Err(error) = host_integration::tmpfiles_config_is_allowed(&text) {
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
                if let Err(error) = host_integration::sysusers_config_is_allowed(&text) {
                    crate::util::warn(format_args!(
                        "skipping unsafe sysusers config {}: {error}; not linking into /usr/lib/sysusers.d",
                        path.display()
                    ));
                    continue;
                }
            }
            tree.links.push(Desired {
                host: host_dir.join(&rel_name),
                target: target_root.join(rel_dir).join(&rel_name),
            });
        }
    }
    Ok(tree)
}

