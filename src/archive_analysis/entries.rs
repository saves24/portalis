//! Archive stage entry collection and path helpers.

use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path};

use super::types::UNIT_SUFFIXES;
use super::types::{EntryInfo, MappingKind, PathMapping};

pub(super) fn logical(rel: &str) -> String {
    format!("/{}", rel.trim_start_matches('/'))
}

pub(super) fn relative(logical: &str) -> &str {
    logical.trim_start_matches('/')
}

pub(super) fn clean_target(value: &str) -> Result<String> {
    if !value.starts_with('/') {
        bail!("archive target path is not absolute: {value}");
    }
    let path = Path::new(value);
    let mut depth = 0usize;
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir | Component::Prefix(_) => {
                bail!("archive target path climbs or repeats its root: {value}");
            }
        }
    }
    if depth == 0 {
        bail!("archive target path has no filesystem entry: {value}");
    }
    Ok(value.to_string())
}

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
        .filter(|entry| entry.is_dir && !entry.rel.contains('/'))
        .map(|entry| entry.rel.clone())
        .collect()
}

pub(super) fn is_unit_suffix(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    UNIT_SUFFIXES.iter().any(|suffix| lower.ends_with(suffix))
}

pub(super) fn standard_unit_path(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.starts_with("usr/lib/systemd/system/")
        || lower.starts_with("lib/systemd/system/")
        || lower.starts_with("usr/local/lib/systemd/system/")
        || lower.starts_with("etc/systemd/system/")
}

pub(super) fn read_prefix(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let Ok(file) = fs::File::open(path) else {
        return Ok(Vec::new());
    };
    let mut bytes = Vec::new();
    file.take(limit)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    Ok(bytes)
}

pub(super) fn is_script(path: &Path) -> Result<bool> {
    let bytes = read_prefix(path, 512)?;
    let first = bytes.split(|byte| *byte == b'\n').next().unwrap_or(&[]);
    Ok(std::str::from_utf8(first)
        .ok()
        .map(str::trim)
        .is_some_and(|line| line.starts_with("#!")))
}

pub(super) fn is_unit_file(entry: &EntryInfo) -> Result<bool> {
    if entry.is_dir || entry.is_symlink || !is_unit_suffix(&entry.rel) {
        return Ok(false);
    }
    let bytes = read_prefix(&entry.path, 256 * 1024)?;
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Ok(false);
    };
    Ok(text.lines().any(|line| {
        let line = line.trim();
        line == "[Unit]" || line == "[Service]" || line == "[Socket]" || line == "[Timer]"
    }))
}

pub(super) fn command_name_for(file_name: &str) -> String {
    crate::derive::raw_binary_identity(file_name)
        .map(|(name, _)| name)
        .unwrap_or_else(|| file_name.to_string())
}

pub(super) fn is_installer_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "install.sh" | "install" | "setup.sh" | "uninstall.sh" | "update.sh"
    )
}

pub(super) fn executable_path_kind(path: &Path) -> Result<Option<bool>> {
    if !crate::elf::is_elf(path) {
        return Ok(Some(is_script(path)?).filter(|script| *script));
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
        return Ok(None);
    }
    if info.bits != usize::BITS as u8 {
        bail!(
            "{} is a {}-bit ELF, but this host runs {}-bit programs",
            path.display(),
            info.bits,
            usize::BITS
        );
    }
    Ok(Some(false))
}

pub(super) fn mapped_target(source: &str, mappings: &[PathMapping]) -> Option<String> {
    if let Some(mapping) = mappings.iter().find(|mapping| mapping.from == source) {
        return Some(mapping.to.clone());
    }
    mappings.iter().find_map(|mapping| {
        let prefix = format!("{}/", mapping.from);
        source
            .strip_prefix(&prefix)
            .map(|rest| format!("{}/{rest}", mapping.to))
    })
}

pub(super) fn add_mapping(
    mappings: &mut Vec<PathMapping>,
    used_targets: &mut BTreeSet<String>,
    from: String,
    to: String,
) -> Result<()> {
    let to = clean_target(&to)?;
    if !used_targets.insert(to.clone()) {
        bail!("two archive paths map to the same target: {to}");
    }
    mappings.push(PathMapping {
        from,
        to,
        kind: MappingKind::Move,
    });
    Ok(())
}

pub(super) fn add_link_mapping(
    mappings: &mut Vec<PathMapping>,
    used_targets: &mut BTreeSet<String>,
    from: String,
    to: String,
) -> Result<()> {
    let to = clean_target(&to)?;
    if !used_targets.insert(to.clone()) {
        bail!("two archive paths map to the same target: {to}");
    }
    mappings.push(PathMapping {
        from,
        to,
        kind: MappingKind::Link,
    });
    Ok(())
}
