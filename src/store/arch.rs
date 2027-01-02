//! Store installation from an Arch package.

use anyhow::{Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::host::HostIndex;
use super::install::Installed;
use super::plan::PackageMetadata;
use super::plan::{PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan};
use crate::paths::Paths;

const METADATA_FILES: [&str; 6] = [
    ".PKGINFO",
    ".MTREE",
    ".BUILDINFO",
    ".INSTALL",
    ".SIGN",
    ".CHANGELOG",
];

pub(crate) fn is_arch(archive: &Path) -> bool {
    crate::distro::arch::is_package(archive)
}

pub(crate) fn install(
    paths: &Paths,
    archive: &Path,
    archive_sha256: &str,
    host: &dyn HostIndex,
    mode: &super::lifecycle::LifecycleMode,
    _lock: &crate::util::WriteLock,
) -> Result<Installed> {
    let package = read_package(archive)?;
    let metadata = package.0.clone();
    if let Some(installed) = super::install::reuse_same_version_store(
        paths,
        &metadata.name,
        &metadata.version,
        archive_sha256,
        _lock,
    )? {
        return Ok(installed);
    }
    super::install::preflight_native_dependencies(&metadata, super::PackageFormat::Arch, host)?;
    let lifecycle =
        super::lifecycle::inspect_arch(package.1.path(), &metadata.name, &metadata.version)?;
    for name in METADATA_FILES {
        let path = package.1.path().join(name);
        if path.exists() {
            fs::remove_file(&path)
                .with_context(|| format!("removing package metadata {}", path.display()))?;
        }
    }
    let declared = super::payload::declared_metadata_from_archive(archive)?;
    super::install::finish_plan(
        paths,
        &metadata,
        archive_sha256.to_string(),
        host,
        package.1.path(),
        declared,
        |plan| {
            plan.package_lifecycle = vec![lifecycle];
            add_host_link(plan, "/lib")?;
            add_host_link(plan, "/lib64")?;
            Ok(())
        },
        mode,
        _lock,
    )
}

pub(crate) fn read_metadata(archive: &Path) -> Result<PackageMetadata> {
    let package = read_package(archive)?;
    Ok(package.0)
}

/// Inspects the lifecycle hooks of an Arch package without installing it.
pub(crate) fn read_lifecycle(
    archive: &Path,
    metadata: &PackageMetadata,
) -> Result<super::lifecycle::PackageLifecycle> {
    let (package_metadata, package) = read_package(archive)?;
    let _ = package_metadata;
    super::lifecycle::inspect_arch(package.path(), &metadata.name, &metadata.version)
}

fn read_package(archive: &Path) -> Result<(PackageMetadata, tempfile::TempDir)> {
    let input = crate::distro::copy_package(archive, "package.pkg.tar")?;
    let archive = input.archive.as_path();
    crate::util::set_limits(crate::util::default_limits(&std::env::temp_dir()));
    let package = tempfile::TempDir::new().with_context(|| "creating a package directory")?;
    crate::distro::unpack_package(archive, package.path())?;
    let metadata = metadata_from_package(package.path(), archive)?;
    Ok((metadata, package))
}

fn metadata_from_package(package: &Path, archive: &Path) -> Result<PackageMetadata> {
    let text = crate::util::read_regular_nofollow(&package.join(".PKGINFO"))
        .with_context(|| format!("reading .PKGINFO from {}", archive.display()))?;
    let text = String::from_utf8(text)
        .with_context(|| format!(".PKGINFO in {} is not UTF-8", archive.display()))?;
    crate::distro::arch::parse_pkginfo(&text)
}

/// Arch keeps `/lib` and `/lib64` as symlinks to `usr/lib`; the package
/// dependency graph does not always pull those filesystem links in.
fn add_host_link(plan: &mut StorePlan, target: &str) -> Result<()> {
    if plan.entries.iter().any(|entry| entry.target == target) {
        return Ok(());
    }
    let source = Path::new(target);
    let Ok(metadata) = fs::symlink_metadata(source) else {
        return Ok(());
    };
    if !metadata.file_type().is_symlink() {
        return Ok(());
    }
    let link = fs::read_link(source)
        .with_context(|| format!("reading the compatibility link {}", source.display()))?;
    plan.insert_entry(PlanEntry {
        source: source.to_path_buf(),
        target: target.to_string(),
        host_path: None,
        package: None,
        original_mode: None,
        original_capability: None,
        mode: metadata.permissions().mode() & 0o7777,
        kind: PlanEntryKind::Symlink {
            target: link.to_string_lossy().to_string(),
        },
        origin: PlanEntryOrigin::Host,
    })?;
    Ok(())
}

pub(crate) fn extract_payload(archive: &Path, destination: &Path) -> Result<PackageMetadata> {
    let input = crate::distro::copy_package(archive, "package.pkg.tar")?;
    let copied = input.archive.as_path();
    crate::util::set_limits(crate::util::default_limits(&std::env::temp_dir()));
    crate::distro::unpack_package(copied, destination)?;
    let metadata = metadata_from_package(destination, copied)?;
    for name in METADATA_FILES {
        let path = destination.join(name);
        if path.exists() {
            fs::remove_file(&path)
                .with_context(|| format!("removing package metadata {}", path.display()))?;
        }
    }
    Ok(metadata)
}

pub(crate) fn provides(archive: &Path) -> Result<Vec<super::depends::Dependency>> {
    let (_, package) = read_package(archive)?;
    let text = crate::util::read_regular_nofollow(&package.path().join(".PKGINFO"))
        .with_context(|| format!("reading .PKGINFO from {}", archive.display()))?;
    let text = String::from_utf8(text)
        .with_context(|| format!(".PKGINFO in {} is not UTF-8", archive.display()))?;
    let mut provides = Vec::new();
    for line in text.lines() {
        let Some((field, value)) = line.split_once('=') else {
            continue;
        };
        if field.trim() != "provides" {
            continue;
        }
        if let Some(dependency) = crate::distro::pacman::parse_dependency(value.trim()) {
            provides.push(dependency);
        }
    }
    Ok(provides)
}
