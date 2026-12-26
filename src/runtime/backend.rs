//! Internal runtime selection and integrity checks.

use anyhow::{bail, Context, Result};
use sha2::Digest;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::paths::Paths;

#[derive(Debug, Clone)]
pub(crate) struct RuntimeSelection {
    pub(crate) path: PathBuf,
    pub(crate) version: Option<String>,
}

impl RuntimeSelection {
    pub(crate) fn version_text(&self) -> String {
        self.version.clone().unwrap_or_else(|| "unknown".into())
    }
}

pub(crate) fn select() -> Result<Option<RuntimeSelection>> {
    select_for(&Paths::new())
}

pub(crate) fn select_for(paths: &Paths) -> Result<Option<RuntimeSelection>> {
    if paths.is_user() {
        let mut candidates = vec![paths.pstratum(), paths.pstratum_source()];
        candidates.dedup();
        for candidate in candidates {
            match std::fs::symlink_metadata(&candidate) {
                Ok(metadata) => {
                    validate_pstratum(&candidate, &metadata, false)?;
                    if metadata.mode() & 0o6000 != 0 {
                        bail!(
                            "user-scope pstratum must not carry setuid/setgid bits: {}",
                            candidate.display()
                        );
                    }
                    let uid = unsafe { libc::geteuid() };
                    if metadata.uid() != 0 && metadata.uid() != uid {
                        bail!(
                            "user-scope pstratum must be owned by the current user or root: {}",
                            candidate.display()
                        );
                    }
                    let version = pstratum_version_for(paths, &candidate);
                    return Ok(Some(RuntimeSelection {
                        path: candidate,
                        version,
                    }));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("inspecting {}", candidate.display()))
                }
            }
        }
        return Ok(None);
    }
    let pstratum = paths.pstratum();
    match std::fs::symlink_metadata(&pstratum) {
        Ok(metadata) => {
            validate_pstratum(&pstratum, &metadata, paths.root == Path::new("/"))?;
            let (version, digest) = read_pstratum_marker(paths)
                .ok_or_else(|| anyhow::anyhow!("pstratum version marker is missing"))?;
            validate_pstratum_integrity(&pstratum, &digest)?;
            return Ok(Some(RuntimeSelection {
                path: pstratum,
                version: Some(version),
            }));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("inspecting {}", pstratum.display()))
        }
    }

    Ok(None)
}

/// Whether any runtime file exists, including a damaged pstratum.
pub(crate) fn available_for(paths: &Paths) -> bool {
    if paths.is_user() {
        return std::fs::symlink_metadata(paths.pstratum()).is_ok()
            || std::fs::symlink_metadata(paths.pstratum_source()).is_ok();
    }
    std::fs::symlink_metadata(paths.pstratum()).is_ok()
}

pub(crate) fn status() -> Result<Option<RuntimeSelection>> {
    select()
}

pub(crate) fn status_for(paths: &Paths) -> Result<Option<RuntimeSelection>> {
    select_for(paths)
}

fn marker_version(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let version = text.lines().next()?.trim();
    (!version.is_empty()).then(|| version.to_string())
}

fn pstratum_version_for(paths: &Paths, candidate: &Path) -> Option<String> {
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
