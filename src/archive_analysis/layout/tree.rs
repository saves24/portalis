//! Directory tree moving helpers for layout application.

use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::super::entries::{logical, relative};

pub(super) fn joined(root: &Path, rel: &str) -> PathBuf {
    if rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    }
}

pub(crate) fn move_tree(
    src_root: &Path,
    dst_root: &Path,
    rel: &str,
    mappings: &BTreeMap<String, String>,
) -> Result<()> {
    let src_dir = joined(src_root, rel);
    let dst_dir = joined(dst_root, rel);
    if !dst_dir.exists() {
        fs::create_dir_all(&dst_dir)?;
        let mode = fs::symlink_metadata(&src_dir)?.permissions().mode() & 0o7777;
        fs::set_permissions(&dst_dir, fs::Permissions::from_mode(mode))
            .with_context(|| format!("setting permissions on {}", dst_dir.display()))?;
    }
    let mut children: Vec<_> = fs::read_dir(&src_dir)
        .with_context(|| format!("reading {}", src_dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()?;
    children.sort_by_key(|child| child.file_name().to_string_lossy().into_owned());
    for child in children {
        let name = child.file_name().to_string_lossy().to_string();
        let child_rel = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        let source = child.path();
        let kind = child.file_type()?;
        let mapped = mappings.get(&logical(&child_rel));
        let destination = if let Some(target) = mapped {
            let destination = dst_root.join(relative(target));
            if destination.exists() {
                bail!("layout mapping target already exists: {target}");
            }
            destination
        } else if kind.is_dir() {
            move_tree(src_root, dst_root, &child_rel, mappings)?;
            continue;
        } else {
            let destination = dst_root.join(&child_rel);
            if destination.exists() {
                bail!("layout target already exists: {}", destination.display());
            }
            destination
        };
        let parent = destination.parent().ok_or_else(|| {
            anyhow::anyhow!("layout target has no parent: {}", destination.display())
        })?;
        fs::create_dir_all(parent)?;
        let action = if mapped.is_some() {
            "mapping"
        } else {
            "moving"
        };
        let context = format!("{action} {} to {}", source.display(), destination.display());
        fs::rename(&source, &destination).with_context(|| context)?;
    }
    fs::remove_dir(&src_dir).with_context(|| format!("removing {}", src_dir.display()))?;
    Ok(())
}
