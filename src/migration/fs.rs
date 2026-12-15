use anyhow::{bail, Context, Result};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use super::{LOCK, MARKER};
use crate::paths;

pub(super) fn optional_metadata(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!("refusing to migrate symlink {}", path.display())
        }
        Ok(meta) => Ok(Some(meta)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("inspecting {}", path.display())),
    }
}

pub(super) fn require_directory(path: &Path, meta: &fs::Metadata, label: &str) -> Result<()> {
    if !meta.is_dir() {
        bail!("{label} is not a directory: {}", path.display());
    }
    Ok(())
}

pub(super) fn reject_symlinked_files(path: &Path, label: &str) -> Result<()> {
    for entry in fs::read_dir(path).with_context(|| format!("reading {}", path.display()))? {
        let entry = entry?;
        let meta = fs::symlink_metadata(entry.path())?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            bail!(
                "{label} contains a non-file entry: {}",
                entry.path().display()
            );
        }
    }
    Ok(())
}

pub(super) fn new_layout_has_data(root: &Path) -> Result<bool> {
    match fs::symlink_metadata(root) {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!("refusing a symlinked new data root: {}", root.display())
        }
        Ok(meta) if meta.is_dir() => contains_data(root),
        Ok(_) => bail!("new data root is not a directory: {}", root.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("inspecting {}", root.display())),
    }
}

pub(super) fn has_digest_journal(dir: &Path) -> Result<bool> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).with_context(|| format!("reading {}", dir.display())),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        let journal = (name.starts_with(paths::ACTIVATION_JOURNAL_PREFIX)
            || name.starts_with(paths::OPERATION_JOURNAL_PREFIX))
            && name.ends_with(".jsonl");
        if !journal {
            continue;
        }
        let text = fs::read_to_string(entry.path())
            .with_context(|| format!("reading {}", entry.path().display()))?;
        if text.lines().any(|line| {
            line.trim_start().starts_with("# start ") || line.trim_start().starts_with("# target ")
        }) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn contains_data(dir: &Path) -> Result<bool> {
    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let name = entry.file_name();
        let state_lock = name == "lock"
            && dir.file_name().and_then(|name| name.to_str()) == Some("state");
        if name == MARKER
            || name == LOCK
            || name == ".initialized"
            || name == ".initializing"
            || name == "needs-reinstall"
            || state_lock
        {
            continue;
        }
        let meta = entry.metadata()?;
        if meta.is_dir() {
            if contains_data(&entry.path())? {
                return Ok(true);
            }
        } else {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn is_empty_dir(path: &Path) -> Result<bool> {
    Ok(fs::read_dir(path)
        .with_context(|| format!("reading {}", path.display()))?
        .next()
        .is_none())
}

pub(super) fn write_marker(path: &Path) -> Result<()> {
    let mut file = crate::util::open_private(path)?;
    file.write_all(b"1\n")?;
    file.sync_all()?;
    if let Some(parent) = path.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}

pub(super) fn remove_file_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {
            if let Some(parent) = path.parent() {
                sync_dir(parent)?;
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
    }
}

pub(super) fn remove_empty_or_absent(path: &Path) -> Result<()> {
    match fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| {
            format!(
                "removing the migrated legacy directory {} (it is not empty)",
                path.display()
            )
        }),
    }
}

pub(super) fn sync_dir(path: &Path) -> Result<()> {
    File::open(path)
        .with_context(|| format!("opening {}", path.display()))?
        .sync_all()
        .with_context(|| format!("syncing {}", path.display()))
}

pub(super) fn replace_private_file(path: &Path, body: &[u8], meta: &fs::Metadata) -> Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("{} has no file name", path.display()))?
        .to_string_lossy();
    let temporary = path.with_file_name(format!(".{name}.migration-{}", std::process::id()));
    let mut file = crate::util::open_private(&temporary)?;
    file.write_all(body)?;
    file.sync_all()?;
    drop(file);
    fs::set_permissions(&temporary, meta.permissions())?;
    fs::rename(&temporary, path).with_context(|| format!("replacing {}", path.display()))?;
    if let Some(parent) = path.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}
