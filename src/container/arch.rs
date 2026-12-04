//! Container installation from an Arch package.

use anyhow::{Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::host::HostIndex;
use super::install::Installed;
use super::plan::{ContainerPlan, PlanEntry, PlanEntryKind, PlanEntryOrigin};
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

pub(crate) fn install(paths: &Paths, archive: &Path, host: &dyn HostIndex) -> Result<Installed> {
    let input = crate::distro::copy_package(archive, "package.pkg.tar", true)?;
    let archive = input.archive.as_path();
    let archive_sha256 = crate::util::sha256_file(archive)
        .with_context(|| format!("hashing {}", archive.display()))?;
    crate::util::set_limits(crate::util::default_limits(&paths.state_dir()));
    crate::distro::arch::verify_signature(archive)?;
    let package = tempfile::TempDir::new().with_context(|| "creating a package directory")?;
    crate::distro::unpack_package(archive, package.path())?;
    let text = crate::util::read_regular_nofollow(&package.path().join(".PKGINFO"))
        .with_context(|| format!("reading .PKGINFO from {}", archive.display()))?;
    let text = String::from_utf8(text)
        .with_context(|| format!(".PKGINFO in {} is not UTF-8", archive.display()))?;
    let metadata = crate::distro::arch::parse_pkginfo(&text)?;
    for name in METADATA_FILES {
        let path = package.path().join(name);
        if path.exists() {
            fs::remove_file(&path)
                .with_context(|| format!("removing package metadata {}", path.display()))?;
        }
    }
    super::install::finish_plan(
        paths,
        &metadata,
        archive_sha256,
        host,
        package.path(),
        |plan| {
            add_host_link(plan, "/lib")?;
            add_host_link(plan, "/lib64")?;
            Ok(())
        },
    )
}

/// Arch keeps `/lib` and `/lib64` as symlinks to `usr/lib`; the package
/// dependency graph does not always pull those filesystem links in.
fn add_host_link(plan: &mut ContainerPlan, target: &str) -> Result<()> {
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
        mode: metadata.permissions().mode(),
        kind: PlanEntryKind::Symlink {
            target: link.to_string_lossy().to_string(),
        },
        origin: PlanEntryOrigin::Host,
    })?;
    Ok(())
}
