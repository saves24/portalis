//! Archive integrity: optional external checksum sidecars.
//!
//! This is the single entry point for ordinary archives, prebuilt packages,
//! DEB payloads, source archives and store archives. An external sidecar
//! is verified when it exists. A missing sidecar is allowed without warning.

use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

/// The archive digest computed from the bytes that will be imported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ArchiveDigest {
    pub(crate) sha256: String,
}

/// The conventional sidecar path for an archive.
pub(crate) fn sidecar_path(archive: &Path) -> PathBuf {
    let mut sidecar = archive.as_os_str().to_os_string();
    sidecar.push(".sha256");
    PathBuf::from(sidecar)
}

/// Parses a SHA-256 from the common checksum formats:
/// `sha256sum`, BSD `SHA256 (file) = ...`, and a bare digest.
fn parse_digest(text: &str) -> Option<&str> {
    text.split_whitespace()
        .find(|word| word.len() == 64 && word.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// Verifies an optional external sidecar and returns the actual archive digest.
///
/// The returned digest is always computed from the archive.
#[cfg(test)]
pub(crate) fn inspect(archive: &Path) -> Result<ArchiveDigest> {
    inspect_impl(archive, archive)
}

/// The same check with a caller-facing archive name for error messages.
pub(crate) fn inspect_named(archive: &Path, display: &Path) -> Result<ArchiveDigest> {
    inspect_impl(archive, display)
}

fn inspect_impl(archive: &Path, display: &Path) -> Result<ArchiveDigest> {
    let digest = crate::util::sha256_file(archive)
        .with_context(|| format!("hashing {}", archive.display()))?;
    let sidecar = sidecar_path(archive);
    match std::fs::symlink_metadata(&sidecar) {
        Ok(meta) if !meta.file_type().is_file() => {
            bail!(
                "archive checksum sidecar is not a regular file: {}",
                sidecar.display()
            );
        }
        Ok(_) => {
            let text = std::fs::read_to_string(&sidecar)
                .with_context(|| format!("reading {}", sidecar.display()))?;
            let expected = parse_digest(&text).ok_or_else(|| {
                anyhow::anyhow!(
                    "archive checksum sidecar is not a SHA-256 digest: {}",
                    sidecar.display()
                )
            })?;
            if !expected.eq_ignore_ascii_case(&digest) {
                bail!(
                    "archive does not match its checksum sidecar\n  file   {}\n  pinned {}\n  actual {}",
                    display.display(),
                    expected,
                    digest
                );
            }
            Ok(ArchiveDigest { sha256: digest })
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(ArchiveDigest { sha256: digest })
        }
        Err(error) => Err(error).with_context(|| format!("reading {}", sidecar.display())),
    }
}

#[cfg(test)]
mod tests;
