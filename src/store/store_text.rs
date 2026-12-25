//! Safe reading of text files inside a store root.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

fn store_path_without_symlinks(store_root: &Path, target: &str) -> Result<PathBuf> {
    let normalized = if target.starts_with('/') {
        target.to_string()
    } else {
        format!("/{target}")
    };
    let target = normalized.as_str();
    if target.split('/').any(|part| part == "..") {
        bail!("invalid store file path: {target}");
    }
    let root_meta = fs::symlink_metadata(store_root)
        .with_context(|| format!("reading store root {}", store_root.display()))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        bail!(
            "store root is not a real directory: {}",
            store_root.display()
        );
    }
    let relative = target.trim_start_matches('/');
    if relative.is_empty() {
        bail!("invalid empty store file path");
    }
    let mut current = store_root.to_path_buf();
    let components: Vec<&str> = relative
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    for (index, part) in components.iter().enumerate() {
        if *part == "." || *part == ".." {
            bail!("invalid store file path component in {target}");
        }
        current.push(part);
        let metadata = fs::symlink_metadata(&current)
            .with_context(|| format!("reading store file {}", target))?;
        if metadata.file_type().is_symlink() {
            bail!("refusing symlinked store file path: {target}");
        }
        let last = index + 1 == components.len();
        if !last && !metadata.is_dir() {
            bail!("store file parent is not a directory: {target}");
        }
        if last && !metadata.file_type().is_file() {
            bail!("store file is not a regular file: {target}");
        }
    }
    Ok(current)
}

pub(crate) fn read_store_text(store_root: &Path, target: &str) -> Result<Option<String>> {
    let path = match store_path_without_symlinks(store_root, target) {
        Ok(path) => path,
        Err(_) => {
            let relative = target.trim_start_matches('/');
            if !store_root.join(relative).exists()
                && fs::symlink_metadata(store_root.join(relative)).is_err()
            {
                return Ok(None);
            }
            let _ = store_path_without_symlinks(store_root, target)?;
            return Ok(None);
        }
    };
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .with_context(|| format!("reading store file {target}"))?;
    let mut text = String::new();
    use std::io::Read;
    file.read_to_string(&mut text)
        .with_context(|| format!("reading store file {target}"))?;
    Ok(Some(text))
}
