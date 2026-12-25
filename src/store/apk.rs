//! Store installation from an Alpine package.

use anyhow::{Context, Result};
use std::fs;
use std::path::Path;

use super::host::HostIndex;
use super::install::Installed;
use super::plan::PackageMetadata;
use crate::paths::Paths;

pub(crate) fn is_apk(archive: &Path) -> bool {
    crate::distro::apk::is_package(archive)
}

pub(crate) fn install(
    paths: &Paths,
    archive: &Path,
    archive_sha256: &str,
    host: &dyn HostIndex,
    mode: &super::lifecycle::LifecycleMode,
    _lock: &crate::util::WriteLock,
) -> Result<Installed> {
    let input = crate::distro::copy_package(archive, "package.apk")?;
    let archive = input.archive.as_path();
    crate::util::set_limits(crate::util::default_limits(&paths.state_dir()));
    let declared = super::payload::declared_metadata_from_archive(archive)?;
    let package = tempfile::TempDir::new().with_context(|| "creating a package directory")?;
    crate::distro::unpack_package(archive, package.path())?;
    let metadata = metadata_from_package(package.path(), archive)?;
    let pkginfo = crate::util::read_regular_nofollow(&package.path().join(".PKGINFO"))
        .with_context(|| format!("reading .PKGINFO from {}", archive.display()))?;
    let pkginfo = String::from_utf8(pkginfo)
        .with_context(|| format!(".PKGINFO in {} is not UTF-8", archive.display()))?;
    let lifecycle = super::lifecycle::inspect_alpine(
        package.path(),
        &metadata.name,
        &metadata.version,
        &pkginfo,
    )?;
    for entry in fs::read_dir(package.path())
        .with_context(|| format!("reading {}", package.path().display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name == ".PKGINFO"
            || name.starts_with(".SIGN")
            || name.starts_with(".pre-")
            || name.starts_with(".post-")
            || name == ".trigger"
        {
            fs::remove_file(entry.path())
                .with_context(|| format!("removing package metadata {}", entry.path().display()))?;
        }
    }
    super::install::finish_plan(
        paths,
        &metadata,
        archive_sha256.to_string(),
        host,
        package.path(),
        declared,
        |plan| {
            plan.package_lifecycle = vec![lifecycle];
            Ok(())
        },
        mode,
        _lock,
    )
}

pub(crate) fn read_metadata(archive: &Path) -> Result<PackageMetadata> {
    let work = tempfile::tempdir().with_context(|| "creating a package metadata directory")?;
    let input = crate::distro::copy_package(archive, "package.apk")?;
    let archive = input.archive.as_path();
    crate::util::set_limits(crate::util::default_limits(work.path()));
    let package = tempfile::TempDir::new().with_context(|| "creating a package directory")?;
    crate::distro::unpack_package(archive, package.path())?;
    metadata_from_package(package.path(), archive)
}

pub(crate) fn extract_payload(archive: &Path, destination: &Path) -> Result<PackageMetadata> {
    let input = crate::distro::copy_package(archive, "package.apk")?;
    let copied = input.archive.as_path();
    crate::util::set_limits(crate::util::default_limits(&std::env::temp_dir()));
    crate::distro::unpack_package(copied, destination)?;
    let metadata = metadata_from_package(destination, copied)?;
    for entry in fs::read_dir(destination)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name == ".PKGINFO"
            || name.starts_with(".SIGN")
            || name.starts_with(".pre-")
            || name.starts_with(".post-")
            || name == ".trigger"
        {
            fs::remove_file(entry.path())
                .with_context(|| format!("removing package metadata {}", entry.path().display()))?;
        }
    }
    Ok(metadata)
}

fn metadata_from_package(package: &Path, archive: &Path) -> Result<PackageMetadata> {
    let text = crate::util::read_regular_nofollow(&package.join(".PKGINFO"))
        .with_context(|| format!("reading .PKGINFO from {}", archive.display()))?;
    let text = String::from_utf8(text)
        .with_context(|| format!(".PKGINFO in {} is not UTF-8", archive.display()))?;
    crate::distro::apk::parse_pkginfo(&text)
}

pub(crate) fn provides(archive: &Path) -> Result<Vec<super::depends::Dependency>> {
    let input = crate::distro::copy_package(archive, "package.apk")?;
    let copied = input.archive.as_path();
    let package = tempfile::TempDir::new().with_context(|| "creating a package directory")?;
    crate::distro::unpack_package(copied, package.path())?;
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
        if let Some(dependency) = crate::distro::apk::parse_dependency_result(value.trim())? {
            provides.push(dependency);
        }
    }
    Ok(provides)
}
