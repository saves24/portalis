use anyhow::{bail, Context, Result};
use sha2::Digest;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::paths::Paths;

pub(crate) fn validate_user_pstratum_metadata(
    path: &Path,
    metadata: &std::fs::Metadata,
) -> Result<()> {
    validate_pstratum(path, metadata, false)?;
    if metadata.mode() & 0o6000 != 0 {
        bail!(
            "user-scope pstratum must not carry setuid/setgid bits: {}",
            path.display()
        );
    }
    let uid = unsafe { libc::geteuid() };
    if metadata.uid() != 0 && metadata.uid() != uid {
        bail!(
            "user-scope pstratum must be owned by the current user or root: {}",
            path.display()
        );
    }
    Ok(())
}

pub(crate) fn marker_version(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let version = text.lines().next()?.trim();
    (!version.is_empty()).then(|| version.to_string())
}

pub(crate) fn pstratum_version_for(paths: &Paths, candidate: &Path) -> Option<String> {
    if candidate == paths.pstratum() {
        if let Some(version) = marker_version(&paths.pstratum_version()) {
            return Some(version);
        }
    }
    if let Some(version) = candidate
        .parent()
        .and_then(|parent| marker_version(&parent.join("pstratum.version")))
    {
        return Some(version);
    }
    let output = std::process::Command::new(candidate)
        .arg("--version-probe")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .next_back()
        .map(str::to_string)
}

pub(crate) fn parse_pstratum_marker(text: &str) -> Option<(String, String)> {
    let mut lines = text.lines();
    let version = lines.next()?.trim();
    let digest = lines.next()?.trim();
    if version.is_empty()
        || digest.len() != 64
        || !digest
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        return None;
    }
    Some((version.to_string(), digest.to_string()))
}

pub(crate) fn read_pstratum_marker(paths: &Paths) -> Option<(String, String)> {
    let text = std::fs::read_to_string(paths.pstratum_version()).ok()?;
    parse_pstratum_marker(&text)
}

pub(crate) fn pstratum_marker_version(paths: &Paths) -> Option<String> {
    marker_version(&paths.pstratum_version())
}

pub(crate) fn validate_pstratum_integrity(path: &Path, expected: &str) -> Result<()> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let actual = format!("{:x}", sha2::Sha256::digest(&bytes));
    if !actual.eq_ignore_ascii_case(expected) {
        bail!("{} failed its integrity check", path.display());
    }
    Ok(())
}

pub(crate) fn validate_pstratum(
    path: &Path,
    metadata: &std::fs::Metadata,
    require_root: bool,
) -> Result<()> {
    if metadata.file_type().is_symlink() {
        bail!("{} must not be a symbolic link", path.display());
    }
    if !metadata.file_type().is_file() {
        bail!("{} is not a regular file", path.display());
    }
    if require_root && metadata.uid() != 0 {
        bail!("{} must be owned by root", path.display());
    }
    if metadata.mode() & 0o022 != 0 {
        bail!("{} must not be writable by group or other", path.display());
    }
    if metadata.mode() & 0o111 == 0 {
        bail!("{} is not executable", path.display());
    }
    if require_root && metadata.mode() & 0o4000 == 0 {
        bail!(
            "{} must be setuid root for privileged launchers",
            path.display()
        );
    }
    if metadata.mode() & 0o444 == 0 {
        bail!(
            "{} is not readable by the unprivileged launcher; the runtime must be at least 0755",
            path.display()
        );
    }
    if metadata.size() == 0 {
        bail!("{} is empty", path.display());
    }
    if !metadata.file_type().is_file() {
        bail!("{} is not a runtime binary", path.display());
    }
    Ok(())
}
