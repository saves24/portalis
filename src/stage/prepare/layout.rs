//! Stage wrapper layout helpers.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use anyhow::{bail, Context, Result};

use super::super::store;

/// Unwrap a sole top-level directory from a staged archive, skipping filesystem root names.
pub(super) fn unwrap_single_directory(stage: &Path) -> Result<()> {
    let Some(name) = store::wrapper_directory(stage)? else {
        return Ok(());
    };
    let wrapper = stage.join(&name);
    for entry in fs::read_dir(&wrapper)
        .with_context(|| format!("reading archive wrapper {}", wrapper.display()))?
    {
        let entry = entry?;
        let destination = stage.join(entry.file_name());
        fs::rename(entry.path(), &destination).with_context(|| {
            format!(
                "moving {} out of archive wrapper {}",
                entry.path().display(),
                wrapper.display()
            )
        })?;
    }
    fs::remove_dir(&wrapper)
        .with_context(|| format!("removing archive wrapper {}", wrapper.display()))?;
    Ok(())
}

pub(super) fn place_bare_elf(source_path: &Path, stage: &Path, file_name: &str) -> Result<()> {
    let actual = source_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    if actual != file_name {
        bail!("the bare ELF is named {actual}, but the recipe names {file_name}");
    }
    crate::elf::runnable_elf(source_path)?
        .ok_or_else(|| anyhow::anyhow!("{} is not an ELF executable", source_path.display()))?;
    let destination = stage.join(file_name);
    fs::copy(source_path, &destination).with_context(|| {
        format!(
            "copying {} to {}",
            source_path.display(),
            destination.display()
        )
    })?;
    fs::set_permissions(&destination, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("setting the mode of {}", destination.display()))?;
    Ok(())
}
