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
    pub(crate) root_override: Option<PathBuf>,
}

impl RuntimeSelection {
    pub(crate) fn version_text(&self) -> String {
        self.version.clone().unwrap_or_else(|| "unknown".into())
    }
}

/// The immutable description of one launcher invocation.
pub(crate) struct LaunchSpec<'a> {
    pub(crate) store: &'a str,
    pub(crate) pkg: &'a str,
    pub(crate) root: &'a Path,
    pub(crate) target: &'a str,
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
                    return Ok(Some(RuntimeSelection {
                        path: candidate,
                        version: None,
                        root_override: paths.pstratum_root_override(),
                    }));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error).with_context(|| format!("inspecting {}", candidate.display()))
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
                root_override: None,
            }));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("inspecting {}", pstratum.display()))
        }
    }

    Ok(None)
}

/// Whether any runtime can be selected, including a damaged pstratum. A damaged
/// pstratum is reported independently and must not look like a normal no-runtime
/// file-install mode.
pub(crate) fn available() -> bool {
    available_for(&Paths::new())
}

pub(crate) fn available_for(paths: &Paths) -> bool {
    if paths.is_user() {
        return std::fs::symlink_metadata(paths.pstratum()).is_ok()
            || std::fs::symlink_metadata(paths.pstratum_source()).is_ok();
    }
    std::fs::symlink_metadata(paths.pstratum()).is_ok()
}

#[cfg(test)]
pub(crate) fn install_test_runtime(paths: &Paths) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let directory = paths.runtime_dir();
    std::fs::create_dir_all(&directory)?;
    let bytes = b"test pstratum runtime\n";
    let binary = paths.pstratum();
    std::fs::write(&binary, bytes)?;
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755))?;
    let digest = format!("{:x}", sha2::Sha256::digest(bytes));
    std::fs::write(paths.pstratum_version(), format!("test\n{digest}\n"))?;
    Ok(())
}

pub(crate) fn status() -> Result<Option<RuntimeSelection>> {
    select()
}

pub(crate) fn status_for(paths: &Paths) -> Result<Option<RuntimeSelection>> {
    select_for(paths)
}

fn read_pstratum_marker(paths: &Paths) -> Option<(String, String)> {
    let text = std::fs::read_to_string(paths.pstratum_version()).ok()?;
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

fn validate_pstratum_integrity(path: &Path, expected: &str) -> Result<()> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let actual = format!("{:x}", sha2::Sha256::digest(&bytes));
    if !actual.eq_ignore_ascii_case(expected) {
        bail!("{} failed its integrity check", path.display());
    }
    Ok(())
}

fn validate_pstratum(path: &Path, metadata: &std::fs::Metadata, require_root: bool) -> Result<()> {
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
