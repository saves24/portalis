//! Archive stage entry collection and path helpers.

mod paths;
pub(super) use paths::{clean_target, logical, relative};
mod classify;
pub(super) use classify::{
    command_name_for, is_installer_name, is_script, is_unit_file, standard_unit_path,
};
mod mapping;
use anyhow::{bail, Context, Result};
pub(super) use mapping::{add_mapping, mapped_target};
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path};

use super::types::{EntryInfo, UNIT_SUFFIXES};

pub(super) fn collect_entries(root: &Path) -> Result<Vec<EntryInfo>> {
    let mut entries = Vec::new();
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .follow_root_links(false)
    {
        let entry = entry.with_context(|| format!("walking {}", root.display()))?;
        if entry.path() == root {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(root)
            .context("taking a relative archive path")?
            .to_string_lossy()
            .replace('\\', "/");
        let metadata = fs::symlink_metadata(entry.path())
            .with_context(|| format!("reading {}", entry.path().display()))?;
        entries.push(EntryInfo {
            rel,
            path: entry.path().to_path_buf(),
            is_dir: entry.file_type().is_dir(),
            is_symlink: entry.file_type().is_symlink(),
            mode: metadata.permissions().mode() & 0o7777,
        });
    }
    entries.sort_by(|left, right| left.rel.cmp(&right.rel));
    Ok(entries)
}

pub(super) fn top_level_dirs(entries: &[EntryInfo]) -> BTreeSet<String> {
    entries
        .iter()
        .filter(|entry| entry.is_dir && entry.is_top_level())
        .map(|entry| entry.rel.clone())
        .collect()
}

pub(super) fn executable_path_kind(path: &Path) -> Result<bool> {
    if !crate::elf::is_elf(path) {
        return is_script(path);
    }
    let Some(info) = crate::elf::elf_info(path) else {
        bail!("cannot read ELF header of {}", path.display());
    };
    if info.e_type == goblin::elf::header::ET_REL {
        bail!("{} is a relocatable ELF object", path.display());
    }
    if info.e_type == goblin::elf::header::ET_CORE {
        bail!("{} is an ELF core dump", path.display());
    }
    if info.e_type == goblin::elf::header::ET_DYN && info.entry == 0 && info.interpreter.is_none() {
        return Ok(false);
    }
    if info.bits != usize::BITS as u8 {
        bail!(
            "{} is a {}-bit ELF, but this host runs {}-bit programs",
            path.display(),
            info.bits,
            usize::BITS
        );
    }
    Ok(true)
}

pub(super) fn resolve_relative_link(target: &Path) -> Option<String> {
    if target.is_absolute() {
        return None;
    }
    let mut resolved = Vec::new();
    for component in target.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(name) => resolved.push(name.to_string_lossy().to_string()),
            Component::ParentDir => {
                resolved.pop()?;
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if resolved.is_empty() {
        return None;
    }
    Some(format!("/{}", resolved.join("/")))
}
