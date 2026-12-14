//! Internal runtime backend selection.
//!
//! pwrap is the product runtime. The system bubblewrap path is a fallback used
//! only while pwrap is absent, and a damaged pwrap is an integrity error rather
//! than a reason to silently downgrade.

use anyhow::{bail, Context, Result};
use sha2::Digest;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::paths::Paths;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuntimeName {
    Pwrap,
    Bwrap,
}

impl RuntimeName {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Pwrap => "pwrap",
            Self::Bwrap => "bwrap",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct RuntimeSelection {
    pub(crate) name: RuntimeName,
    pub(crate) path: PathBuf,
    pub(crate) version: Option<String>,
    pub(crate) fallback_reason: Option<String>,
}

impl RuntimeSelection {
    pub(crate) fn version_text(&self) -> String {
        self.version.clone().unwrap_or_else(|| "unknown".into())
    }
}

/// The immutable description of one launcher invocation.
pub(crate) struct LaunchSpec<'a> {
    pub(crate) container: &'a str,
    pub(crate) pkg: &'a str,
    pub(crate) root: &'a Path,
    pub(crate) target: &'a str,
    pub(crate) policy: &'a crate::container::policy::Policy,
}

/// A single backend interface used by the launcher renderer.
pub(crate) trait RuntimeBackend {
    fn selection(&self) -> &RuntimeSelection;
    fn launch(&self, spec: &LaunchSpec<'_>) -> Result<String>;
}

impl RuntimeBackend for RuntimeSelection {
    fn selection(&self) -> &RuntimeSelection {
        self
    }

    fn launch(&self, spec: &LaunchSpec<'_>) -> Result<String> {
        crate::container::launcher::render_selected(self, spec)
    }
}

pub(crate) fn select() -> Result<Option<RuntimeSelection>> {
    let paths = Paths::new();
    let pwrap = paths.pwrap();
    match std::fs::symlink_metadata(&pwrap) {
        Ok(metadata) => {
            validate_pwrap(&pwrap, &metadata)?;
            let (version, digest) = read_pwrap_marker(&paths)
                .ok_or_else(|| anyhow::anyhow!("pwrap version marker is missing"))?;
            validate_pwrap_integrity(&pwrap, &digest)?;
            return Ok(Some(RuntimeSelection {
                name: RuntimeName::Pwrap,
                path: pwrap,
                version: Some(version),
                fallback_reason: None,
            }));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("inspecting {}", pwrap.display()))
        }
    }

    let Some(bwrap) = crate::util::trusted_program("bwrap") else {
        return Ok(None);
    };
    Ok(Some(RuntimeSelection {
        name: RuntimeName::Bwrap,
        path: bwrap,
        version: None,
        fallback_reason: Some("pwrap is not installed".into()),
    }))
}

/// Whether any runtime can be selected, including a damaged pwrap. A damaged
/// pwrap is reported independently and must not look like a normal no-runtime
/// file-install mode.
pub(crate) fn available() -> bool {
    let pwrap = Paths::new().pwrap();
    std::fs::symlink_metadata(&pwrap).is_ok() || crate::util::trusted_program("bwrap").is_some()
}

pub(crate) fn status() -> Result<Option<RuntimeSelection>> {
    select()
}

fn read_pwrap_marker(paths: &Paths) -> Option<(String, String)> {
    let text = std::fs::read_to_string(paths.pwrap_version()).ok()?;
    let mut lines = text.lines();
    let version = lines.next()?.trim();
    let digest = lines.next()?.trim();
    if version.is_empty()
        || digest.len() != 64
        || !digest.chars().all(|character| character.is_ascii_hexdigit())
    {
        return None;
    }
    Some((version.to_string(), digest.to_string()))
}

fn validate_pwrap_integrity(path: &Path, expected: &str) -> Result<()> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let actual = format!("{:x}", sha2::Sha256::digest(&bytes));
    if !actual.eq_ignore_ascii_case(expected) {
        bail!("{} failed its integrity check", path.display());
    }
    Ok(())
}

fn validate_pwrap(path: &Path, metadata: &std::fs::Metadata) -> Result<()> {
    if metadata.file_type().is_symlink() {
        bail!("{} must not be a symbolic link", path.display());
    }
    if !metadata.file_type().is_file() {
        bail!("{} is not a regular file", path.display());
    }
    if metadata.uid() != 0 {
        bail!("{} must be owned by root", path.display());
    }
    if metadata.mode() & 0o022 != 0 {
        bail!("{} must not be writable by group or other", path.display());
    }
    if metadata.mode() & 0o111 == 0 {
        bail!("{} is not executable", path.display());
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
