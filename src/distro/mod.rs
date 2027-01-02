//! Distribution-specific archive and host integration.

pub(crate) mod acquire;
pub(crate) mod arch;
pub(crate) mod deb;
pub(crate) mod dependency;
pub(crate) mod pacman;
pub(crate) mod rpm;

use crate::store::host::HostIndex;
use anyhow::Context;
use std::path::{Path, PathBuf};

/// A private copy of an archive used for extraction.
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

/// Copies an auxiliary file only when its directory entry exists.
fn copy_optional_regular(source: &Path, destination: &Path) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(source) {
        Ok(_) => copy_regular(source, destination),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("reading {}", source.display())),
    }
}

/// Copies an archive and its optional checksum sidecar into a private
/// directory with fixed names.
pub(crate) fn copy_package(archive: &Path, name: &str) -> anyhow::Result<PackageCopy> {
    let directory = tempfile::tempdir().with_context(|| "creating a private package copy")?;
    let copied = directory.path().join(name);
    // Resolve symlinks; sidecars come from the path the caller named.
    let source = std::fs::canonicalize(archive)
        .with_context(|| format!("resolving {}", archive.display()))?;
    copy_regular(&source, &copied)?;
    let mut sidecar = archive.as_os_str().to_os_string();
    sidecar.push(".sha256");
    let sidecar = PathBuf::from(sidecar);
    copy_optional_regular(&sidecar, &directory.path().join(format!("{name}.sha256")))?;
    Ok(PackageCopy {
        _directory: directory,
        archive: copied,
    })
}

/// Unpacks a distribution package archive into a private staging directory.
/// The caller must verify the package first.
pub(crate) fn unpack_package(archive: &Path, destination: &Path) -> anyhow::Result<()> {
    let mut source = std::fs::File::open(archive)
        .map_err(|error| anyhow::anyhow!("opening {}: {error}", archive.display()))?;
    let mut log = tempfile::tempfile()?;
    crate::archive::unpack_archive(&mut source, destination, None, &mut log)
}

/// Returns the native package database host for this system.
pub(crate) fn native_host() -> Option<Box<dyn HostIndex>> {
    detect_native_kind().map(|kind| kind.host())
}

/// Detects the native package manager from os-release, falling back to
/// well-known database directories and trusted programs.
fn detect_native_kind() -> Option<NativeKind> {
    let ids = std::fs::read_to_string("/etc/os-release")
        .ok()
        .map(|text| os_release_ids(&text))
        .unwrap_or_default();
    if let Some(kind) = native_kind(&ids) {
        return Some(kind);
    }
    if std::path::Path::new("/var/lib/pacman/local").is_dir()
        && crate::util::trusted_program("pacman").is_some()
    {
        return Some(NativeKind::Pacman);
    }
    if std::path::Path::new("/var/lib/rpm").is_dir()
        && crate::util::trusted_program("rpm").is_some()
    {
        return Some(NativeKind::Rpm);
    }
    if crate::util::trusted_program("dpkg-query").is_some()
        && std::path::Path::new("/var/lib/dpkg/status").is_file()
    {
        return Some(NativeKind::Dpkg);
    }
    None
}

/// Returns the package format of the native package database, when known.
pub(crate) fn native_package_format() -> Option<crate::store::PackageFormat> {
    detect_native_kind().map(|kind| match kind {
        NativeKind::Pacman => crate::store::PackageFormat::Arch,
        NativeKind::Rpm => crate::store::PackageFormat::Rpm,
        NativeKind::Dpkg => crate::store::PackageFormat::Deb,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NativeKind {
    Pacman,
    Rpm,
    Dpkg,
}

impl NativeKind {
    fn host(self) -> Box<dyn HostIndex> {
        match self {
            Self::Pacman => Box::new(pacman::PacmanHost::new()),
            Self::Rpm => Box::new(rpm::RpmHost::new()),
            Self::Dpkg => Box::new(crate::store::host::DpkgHost::new()),
        }
    }
}

fn native_kind(ids: &[String]) -> Option<NativeKind> {
    for id in ids {
        match id.as_str() {
            "arch" | "manjaro" | "endeavouros" | "artix" => return Some(NativeKind::Pacman),
            "fedora" | "rhel" | "centos" | "rocky" | "almalinux" | "ol" | "opensuse" | "suse"
            | "sles" => return Some(NativeKind::Rpm),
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

