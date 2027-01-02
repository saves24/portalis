//! Unit and command classification helpers.

use super::*;

pub(crate) fn is_unit_suffix(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    UNIT_SUFFIXES.iter().any(|suffix| lower.ends_with(suffix))
}

pub(crate) fn standard_unit_path(rel: &str) -> bool {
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

pub(crate) fn is_script(path: &Path) -> Result<bool> {
    let bytes = read_prefix(path, 512)?;
    let first = bytes.split(|byte| *byte == b'\n').next().unwrap_or(&[]);
    Ok(std::str::from_utf8(first)
        .ok()
        .map(str::trim)
        .is_some_and(|line| line.starts_with("#!")))
}

pub(crate) fn is_unit_file(entry: &EntryInfo) -> Result<bool> {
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

pub(crate) fn command_name_for(file_name: &str) -> String {
    crate::derive::raw_binary_identity(file_name)
        .map(|(name, _)| name)
        .unwrap_or_else(|| file_name.to_string())
}

pub(crate) fn is_installer_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "install.sh" | "install" | "setup.sh" | "uninstall.sh" | "update.sh"
    )
}
