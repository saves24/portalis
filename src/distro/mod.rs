//! Distribution-specific archive and host integration.
//!
//! `deb` is the archive front end used for Debian packages. The `pacman`,
//! `rpm`, and `apk` modules resolve native host packages; hosts without a
//! native package database use the library index in `container::host`.

pub(crate) mod apk;
pub(crate) mod arch;
pub(crate) mod deb;
pub(crate) mod dependency;
pub(crate) mod pacman;
pub(crate) mod rpm;

use crate::container::host::HostIndex;
use anyhow::Context;
use std::path::{Path, PathBuf};

/// A private copy of an archive used for signature checking and extraction.
///
/// The copy keeps a stable path between verification and decompression.
pub(crate) struct PackageCopy {
    _directory: tempfile::TempDir,
    pub(crate) archive: PathBuf,
}

fn copy_regular(source: &Path, destination: &Path) -> anyhow::Result<()> {
    let metadata = std::fs::symlink_metadata(source)
        .with_context(|| format!("reading {}", source.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        anyhow::bail!(
            "package archive is not a regular file: {}",
            source.display()
        );
    }
    let mut input =
        std::fs::File::open(source).with_context(|| format!("opening {}", source.display()))?;
    let mut output = crate::util::create_private(destination)?;
    std::io::copy(&mut input, &mut output)
        .with_context(|| format!("copying {}", source.display()))?;
    output
        .sync_all()
        .with_context(|| format!("flushing {}", destination.display()))?;
    Ok(())
}

/// Copies an auxiliary file only when its directory entry exists. A dangling
/// symlink is a real entry and must be rejected, not treated as absent.
fn copy_optional_regular(source: &Path, destination: &Path) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(source) {
        Ok(_) => copy_regular(source, destination),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("reading {}", source.display())),
    }
}

/// Copies an archive and, when requested, its detached `.sig` file into a
/// private directory with fixed names.  The returned copy is the only input
/// callers should verify, hash, parse or unpack.
pub(crate) fn copy_package(
    archive: &Path,
    name: &str,
    copy_signature: bool,
) -> anyhow::Result<PackageCopy> {
    let directory = tempfile::tempdir().with_context(|| "creating a private package copy")?;
    let copied = directory.path().join(name);
    // A caller may use a stable symlink such as latest.tar; resolve it once,
    // then copy the regular target. The sidecars still come from the path the
    // caller named.
    let source = std::fs::canonicalize(archive)
        .with_context(|| format!("resolving {}", archive.display()))?;
    copy_regular(&source, &copied)?;
    let mut sidecar = archive.as_os_str().to_os_string();
    sidecar.push(".sha256");
    let sidecar = PathBuf::from(sidecar);
    copy_optional_regular(&sidecar, &directory.path().join(format!("{name}.sha256")))?;
    if copy_signature {
        let mut source = archive.as_os_str().to_os_string();
        source.push(".sig");
        let source = PathBuf::from(source);
        copy_optional_regular(&source, &directory.path().join(format!("{name}.sig")))?;
    }
    Ok(PackageCopy {
        _directory: directory,
        archive: copied,
    })
}

/// Unpacks a distribution package archive into a private staging directory.
/// The caller verifies the package before invoking this helper.
pub(crate) fn unpack_package(archive: &Path, destination: &Path) -> anyhow::Result<()> {
    let mut source = std::fs::File::open(archive)
        .map_err(|error| anyhow::anyhow!("opening {}: {error}", archive.display()))?;
    let mut log = tempfile::tempfile()?;
    crate::archive::unpack_archive(&mut source, destination, None, &mut log)
}

/// Picks the native package database that belongs to this host.
///
/// OS release identifiers come first; the database directories are only a
/// fallback for minimal systems that do not ship `/etc/os-release`.
pub(crate) fn native_host() -> Option<Box<dyn HostIndex>> {
    let ids = std::fs::read_to_string("/etc/os-release")
        .ok()
        .map(|text| os_release_ids(&text))
        .unwrap_or_default();
    if let Some(kind) = native_kind(&ids) {
        return Some(kind.host());
    }
    if std::path::Path::new("/var/lib/pacman/local").is_dir()
        && crate::util::trusted_program("pacman").is_some()
    {
        return Some(Box::new(pacman::PacmanHost::new()));
    }
    if std::path::Path::new("/var/lib/rpm").is_dir()
        && crate::util::trusted_program("rpm").is_some()
    {
        return Some(Box::new(rpm::RpmHost::new()));
    }
    if std::path::Path::new("/lib/apk/db/installed").is_file()
        && crate::util::trusted_program("apk").is_some()
    {
        return Some(Box::new(apk::ApkHost::new()));
    }
    if crate::util::trusted_program("dpkg-query").is_some()
        && std::path::Path::new("/var/lib/dpkg/status").is_file()
    {
        return Some(Box::new(crate::container::host::DpkgHost::new()));
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NativeKind {
    Pacman,
    Rpm,
    Apk,
    Dpkg,
}

impl NativeKind {
    fn host(self) -> Box<dyn HostIndex> {
        match self {
            Self::Pacman => Box::new(pacman::PacmanHost::new()),
            Self::Rpm => Box::new(rpm::RpmHost::new()),
            Self::Apk => Box::new(apk::ApkHost::new()),
            Self::Dpkg => Box::new(crate::container::host::DpkgHost::new()),
        }
    }
}

fn native_kind(ids: &[String]) -> Option<NativeKind> {
    for id in ids {
        match id.as_str() {
            "arch" | "manjaro" | "endeavouros" | "artix" => return Some(NativeKind::Pacman),
            "fedora" | "rhel" | "centos" | "rocky" | "almalinux" | "ol" | "opensuse" | "suse"
            | "sles" => return Some(NativeKind::Rpm),
            "alpine" => return Some(NativeKind::Apk),
            "debian" | "ubuntu" | "linuxmint" | "pop" | "raspbian" => {
                return Some(NativeKind::Dpkg)
            }
            _ => {}
        }
    }
    None
}

fn os_release_ids(text: &str) -> Vec<String> {
    let mut ids = Vec::new();
    for line in text.lines() {
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        if name != "ID" && name != "ID_LIKE" {
            continue;
        }
        for id in value
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .split_whitespace()
        {
            ids.push(id.to_ascii_lowercase());
        }
    }
    ids
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_private_copy_keeps_the_checksum_sidecar() {
        let dir = tempfile::tempdir().expect("tempdir");
        let archive = dir.path().join("app.deb");
        std::fs::write(&archive, b"archive").expect("archive");
        let pin = "a".repeat(64);
        std::fs::write(archive.with_extension("deb.sha256"), &pin).expect("sidecar");
        let copy = copy_package(&archive, "package.deb", false).expect("copy");
        let sidecar = copy.archive.with_extension("deb.sha256");
        assert_eq!(
            std::fs::read_to_string(sidecar).expect("copied sidecar"),
            pin
        );
    }

    #[test]
    fn a_dangling_sidecar_symlink_is_not_ignored() {
        let dir = tempfile::tempdir().expect("tempdir");
        let archive = dir.path().join("app.deb");
        std::fs::write(&archive, b"archive").expect("archive");
        std::os::unix::fs::symlink("missing.sha256", archive.with_extension("deb.sha256"))
            .expect("sidecar symlink");
        assert!(copy_package(&archive, "package.deb", false).is_err());
    }

    #[test]
    fn reads_id_and_id_like() {
        let ids = os_release_ids(
            "NAME=\"Arch Linux\"\nID=arch\nID_LIKE=\"arch\"\nPRETTY_NAME=\"Arch Linux\"\n",
        );
        assert_eq!(ids, vec!["arch", "arch"]);
    }

    #[test]
    fn chooses_adapter_by_identifier() {
        assert_eq!(native_kind(&["debian".into()]), Some(NativeKind::Dpkg));
        assert_eq!(native_kind(&["arch".into()]), Some(NativeKind::Pacman));
        assert_eq!(native_kind(&["fedora".into()]), Some(NativeKind::Rpm));
        assert_eq!(native_kind(&["alpine".into()]), Some(NativeKind::Apk));
        assert_eq!(native_kind(&["unknown".into()]), None);
    }
}
