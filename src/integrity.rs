//! Archive integrity: optional external checksum sidecars.
//!
//! This is the single entry point for ordinary archives, prebuilt packages,
//! DEB payloads, source archives and container archives. An external sidecar
//! is verified when it exists. A missing sidecar is reported, but is not a
//! reason to reject an upstream archive.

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
/// The returned digest is always computed from the archive. It is not a
/// publisher signature, even when an external sidecar was present.
#[cfg(test)]
pub(crate) fn inspect(archive: &Path) -> Result<ArchiveDigest> {
    inspect_impl(archive, true, archive)
}

/// The same check with a caller-facing archive name for warnings.
pub(crate) fn inspect_named(archive: &Path, display: &Path) -> Result<ArchiveDigest> {
    inspect_impl(archive, true, display)
}

/// The same check without the missing-sidecar warning, for a parallel
/// preflight whose result is reported by the caller.
pub(crate) fn inspect_quiet(archive: &Path) -> Result<ArchiveDigest> {
    inspect_impl(archive, false, archive)
}

fn inspect_impl(archive: &Path, warn_missing: bool, display: &Path) -> Result<ArchiveDigest> {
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
            if warn_missing {
                crate::util::warn(format_args!(
                    "installing {} without a checksum sidecar; computed sha256 {digest} (not a signature)",
                    display.display()
                ));
            }
            Ok(ArchiveDigest { sha256: digest })
        }
        Err(error) => Err(error).with_context(|| format!("reading {}", sidecar.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::{inspect, sidecar_path};
    use std::fs;

    fn fixture(contents: &[u8], pin: Option<String>) -> std::path::PathBuf {
        let dir = tempfile::tempdir().expect("tempdir");
        let archive = dir.keep().join("app.deb");
        fs::write(&archive, contents).expect("archive");
        if let Some(pin) = pin {
            fs::write(sidecar_path(&archive), format!("{pin}  app.deb\n")).expect("sidecar");
        }
        archive
    }

    #[test]
    fn a_matching_pin_is_accepted() {
        let archive = fixture(b"archive", None);
        let digest = crate::util::sha256_file(&archive).expect("digest");
        fs::write(sidecar_path(&archive), &digest).expect("sidecar");
        let found = inspect(&archive).expect("trusted");
        assert_eq!(found.sha256, digest);
    }

    #[test]
    fn a_missing_pin_is_allowed_and_reported() {
        let archive = fixture(b"archive", None);
        let found = inspect(&archive).expect("unpinned archive");
        assert_eq!(
            found.sha256,
            crate::util::sha256_file(&archive).expect("digest")
        );
    }

    #[test]
    fn a_mismatched_pin_is_refused() {
        let archive = fixture(b"archive", Some("0".repeat(64)));
        assert!(inspect(&archive).is_err());
    }

    #[test]
    fn a_malformed_pin_is_refused() {
        let archive = fixture(b"archive", Some("not-a-digest".into()));
        assert!(inspect(&archive).is_err());
    }

    #[test]
    fn a_bsd_style_pin_is_parsed() {
        let archive = fixture(b"archive", None);
        let digest = crate::util::sha256_file(&archive).expect("digest");
        fs::write(
            sidecar_path(&archive),
            format!("SHA256 (app.deb) = {digest}\n"),
        )
        .expect("sidecar");
        let found = inspect(&archive).expect("trusted");
        assert_eq!(found.sha256, digest);
    }
}
