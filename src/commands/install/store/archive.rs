//! Prebuilt store archive install and upgrade flows.

use super::super::report;
use super::super::*;
use super::deps::*;
use crate::progress::{self};
use crate::store::depends::VersionConstraint;
use crate::store::host::{HostIndex, HostPackage};

/// Minimal cross-format host index: host package names are not resolved;
/// only the host ELF library closure is consulted.
struct CrossFormatHost;

impl HostIndex for CrossFormatHost {
    fn package(
        &self,
        _name: &str,
        _constraint: Option<&VersionConstraint>,
    ) -> Result<Option<HostPackage>> {
        Ok(None)
    }

    fn uses_packages(&self) -> bool {
        false
    }

    fn keeps_host_entries(&self) -> bool {
        true
    }

    fn libraries(&self) -> Result<Vec<std::path::PathBuf>> {
        crate::store::host::host_libraries()
    }
}

/// True when the archive is a package format a store can be built from
/// without the host package database.
pub(crate) fn is_store_archive(archive: &std::path::Path) -> bool {
    crate::store::PackageFormat::detect(archive).is_some()
}

/// Takes the private copy that is inspected, hashed and then passed to the
/// format installer. The caller's path is never used after this point.
pub(crate) fn private_store_copy(archive: &std::path::Path) -> Result<crate::distro::PackageCopy> {
    let name = match crate::store::PackageFormat::detect(archive) {
        Some(format) => format.copy_name(),
        None => "package.deb",
    };
    crate::distro::copy_package(archive, name)
}

fn install_store_archive_with_digest(
    paths: &Paths,
    archive: &std::path::Path,
    archive_sha256: &str,
    mode: &crate::store::lifecycle::LifecycleMode,
    batch: &[(String, String)],
    _lock: &WriteLock,
) -> Result<crate::store::install::Installed> {
    match crate::store::PackageFormat::detect(archive) {
        Some(format) => {
            // Cross-format (or unknown host format) installs plan against the
            // native host database through a cross-format dependency mapping
            // that only relies on the host ELF library closure.
            let native: Option<crate::store::PackageFormat> =
                crate::distro::native_package_format();
            let host: Box<dyn crate::store::host::HostIndex> = if native == Some(format) {
                match format {
                    crate::store::PackageFormat::Deb => deb_store_host_with_batch(paths, batch),
                    crate::store::PackageFormat::Arch | crate::store::PackageFormat::Rpm => {
                        source_store_host(paths)
                    }
                }
            } else {
                Box::new(CrossFormatHost)
            };
            match format {
                crate::store::PackageFormat::Deb => crate::store::deb::install(
                    paths,
                    archive,
                    archive_sha256,
                    host.as_ref(),
                    mode,
                    _lock,
                ),
                crate::store::PackageFormat::Arch => crate::store::arch::install(
                    paths,
                    archive,
                    archive_sha256,
                    host.as_ref(),
                    mode,
                    _lock,
                ),
                crate::store::PackageFormat::Rpm => crate::store::rpm::install(
                    paths,
                    archive,
                    archive_sha256,
                    host.as_ref(),
                    mode,
                    _lock,
                ),
            }
        }
        None => bail!("not a recognized store archive: {}", archive.display()),
    }
}

/// Installs a prebuilt store archive. The caller has already checked
/// `is_store_archive`, taken the state lock and recovered pending work.
fn run_archive_store_flow(
    paths: &Paths,
    target: &str,
    _lock: &WriteLock,
    action: impl FnOnce(
        &std::path::Path,
        &str,
        &WriteLock,
    ) -> Result<(crate::store::install::Installed, Option<bool>)>,
) -> Result<()> {
    let guard = if progress::active() {
        None
    } else {
        let (name, version) = progress::identity_from_path(target);
        Some(progress::start(&name, &version, paths.is_user()))
    };
    let original = std::path::Path::new(target);
    let input = private_store_copy(original)?;
    let archive = input.archive.as_path();
    let digest = crate::integrity::inspect_named(archive, original)?.sha256;
    if guard.is_some() {
        progress::enter_phase(1);
        progress::set_store_flow(true);
    }
    let (installed, same_version) = action(archive, &digest, _lock)?;
    if guard.is_some() {
        progress::set_store_flow(false);
    }
    if let Some(guard) = &guard {
        guard.finish();
    }
    report::report_store(paths, &installed);
    if let Some(same_version) = same_version {
        report::report_same_version_new_store(&installed, same_version);
    }
    if let Some(guard) = &guard {
        guard.success(
            &installed.plan.metadata.name,
            &installed.plan.metadata.version,
        );
    }
    Ok(())
}

pub(crate) fn install_store_archive(paths: &Paths, target: &str, _lock: &WriteLock) -> Result<()> {
    install_store_archive_with_batch(paths, target, _lock, &[])
}

fn install_store_archive_with_batch(
    paths: &Paths,
    target: &str,
    _lock: &WriteLock,
    batch: &[(String, String)],
) -> Result<()> {
    run_archive_store_flow(paths, target, _lock, |archive, digest, _lock| {
        let mode = crate::store::lifecycle::LifecycleMode::Install;
        let installed =
            install_store_archive_with_digest(paths, archive, digest, &mode, batch, _lock)?;
        Ok((installed, None))
    })
}

pub(crate) fn dependency_order(metadata: &[crate::store::plan::PackageMetadata]) -> Vec<usize> {
    let mut by_name = std::collections::BTreeMap::new();
    for (index, item) in metadata.iter().enumerate() {
        by_name.entry(item.name.clone()).or_insert(index);
    }
    let mut prerequisites: Vec<std::collections::BTreeSet<usize>> =
        vec![Default::default(); metadata.len()];
    for (index, item) in metadata.iter().enumerate() {
        for dependency in &item.depends {
            for alternative in &dependency.alternatives {
                let name = crate::store::depends::base_package_name(&alternative.package);
                if let Some(&other) = by_name.get(name) {
                    if other != index {
                        prerequisites[index].insert(other);
                    }
                }
            }
        }
    }
    let mut remaining: Vec<usize> = (0..metadata.len()).collect();
    let mut order = Vec::with_capacity(metadata.len());
    while !remaining.is_empty() {
        let position = remaining
            .iter()
            .position(|index| {
                prerequisites[*index]
                    .iter()
                    .all(|other| order.contains(other))
            })
            .unwrap_or_else(|| {
                // Cycle fallback: pick the node depended on by the most
                // remaining nodes so shared libraries sort before their
                // dependents (e.g. libruby3.2 before ruby3.2).
                remaining
                    .iter()
                    .enumerate()
                    .max_by_key(|(position, index)| {
                        let dependents = remaining
                            .iter()
                            .filter(|other| prerequisites[**other].contains(index))
                            .count();
                        (dependents, std::cmp::Reverse(*position))
                    })
                    .map(|(position, _)| position)
                    .unwrap_or(0)
            });
        let index = remaining.remove(position);
        order.push(index);
    }
    order
}

/// Downloads missing native host dependencies as store archives and appends
/// them to the batch, repeating until the dependency closure is complete.
fn expand_missing_native_dependencies(
    paths: &Paths,
    targets: &mut Vec<String>,
) -> Result<Option<tempfile::TempDir>> {
    if crate::distro::native_package_format() != Some(crate::store::PackageFormat::Deb) {
        return Ok(None);
    }
    let download_dir = tempfile::tempdir_in(paths.state_dir())
        .context("creating a dependency download directory")?;
    let mut known: std::collections::BTreeSet<String> = targets
        .iter()
        .filter_map(|target| {
            crate::store::install::archive_metadata(std::path::Path::new(target))
                .ok()
                .map(|metadata| metadata.name)
        })
        .collect();
    let mut used = false;
    for _ in 0..64 {
        let batch: Vec<(String, String)> = targets
            .iter()
            .filter_map(|target| {
                crate::store::install::archive_metadata(std::path::Path::new(target))
                    .ok()
                    .map(|metadata| (metadata.name, metadata.version))
            })
            .collect();
        let host = deb_store_host_with_batch(paths, &batch);
        let mut missing: Vec<String> = Vec::new();
        for target in targets.iter() {
            let path = std::path::Path::new(target);
            if crate::store::PackageFormat::detect(path) != Some(crate::store::PackageFormat::Deb) {
                continue;
            }
            let Ok(metadata) = crate::store::install::archive_metadata(path) else {
                continue;
            };
            let resolution = crate::store::plan::resolve(
                &metadata,
                &crate::store::install::NoDownloadHost(host.as_ref()),
            )?;
            for item in resolution.missing {
                if !known.contains(&item.package) && !missing.contains(&item.package) {
                    missing.push(item.package);
                }
            }
        }
        if missing.is_empty() {
            break;
        }
        let mut added = false;
        for name in missing {
            known.insert(name.clone());
            if host.package(&name, None)?.is_none() {
                continue;
            }
            let Some(archive) = host.downloaded_archive_file(&name, None) else {
                continue;
            };
            let Some(file_name) = archive.file_name().map(|name| name.to_owned()) else {
                continue;
            };
            let destination = download_dir.path().join(file_name);
            std::fs::copy(&archive, &destination)
                .with_context(|| format!("copying downloaded dependency {}", archive.display()))?;
            targets.push(destination.to_string_lossy().into_owned());
            added = true;
            used = true;
        }
        if !added {
            break;
        }
    }
    Ok(used.then_some(download_dir))
}

fn order_store_targets(targets: Vec<String>) -> Vec<String> {
    let metadata: Vec<_> = targets
        .iter()
        .map(|target| crate::store::install::archive_metadata(std::path::Path::new(target)).ok())
        .collect();
    if metadata.iter().any(Option::is_none) {
        return targets;
    }
    let metadata: Vec<_> = metadata.into_iter().flatten().collect();
    let order = dependency_order(&metadata);
    let mut ordered = Vec::with_capacity(targets.len());
    let mut remaining: Vec<Option<String>> = targets.into_iter().map(Some).collect();
    for index in order {
        if let Some(target) = remaining[index].take() {
            ordered.push(target);
        }
    }
    for target in remaining.into_iter().flatten() {
        ordered.push(target);
    }
    ordered
}

/// Installs one ordered batch of store archives (the existing behavior).
pub(crate) fn install_store_archives(
    paths: &Paths,
    targets: Vec<String>,
    _lock: &WriteLock,
) -> Result<()> {
    let mut targets = targets;
    let _dependency_downloads = expand_missing_native_dependencies(paths, &mut targets)?;
    let targets = order_store_targets(targets);
    // Archives in the same batch can satisfy each other's dependencies even
    // before any of them is installed (e.g. Ruby's libruby3.2 <-> ruby-sdbm
    // cycle).
    let batch: Vec<(String, String)> = targets
        .iter()
        .filter_map(|target| {
            crate::store::install::archive_metadata(std::path::Path::new(target))
                .ok()
                .map(|metadata| (metadata.name, metadata.version))
        })
        .collect();
    let preflight = preflight_failures(&targets);
    run_batch(targets, preflight, |target| {
        install_store_archive_with_batch(paths, target, _lock, &batch)
    })
}

fn choose_store_for_upgrade(paths: &Paths, name: &str) -> Result<crate::store::layout::StoreEntry> {
    let mut entries = crate::store::layout::named_entries(paths, name)?;
    if entries.is_empty() {
        bail!("{name} is not installed; install it first");
    }
    if let Some(active) = crate::store::layout::active_id(paths, name)? {
        if let Some(entry) = entries.iter().find(|entry| entry.id == active) {
            return Ok(entry.clone());
        }
    }
    if entries.len() == 1 {
        return Ok(entries.remove(0));
    }
    let selectors: Vec<String> = entries
        .iter()
        .map(|entry| crate::store::layout::selector(name, &entry.id))
        .collect();
    bail!(
        "several stores for {name} and no active instance; choose one explicitly: {}",
        selectors.join(", ")
    )
}

// Same-version installs are allowed through; the caller falls back to the reinstall path.
pub(crate) fn ensure_store_upgrade(
    paths: &Paths,
    name: &str,
    next_version: &str,
) -> Result<crate::store::layout::StoreEntry> {
    let current = choose_store_for_upgrade(paths, name)?;
    let users = crate::proc::processes_using_scoped(&current.path, paths.is_user())?;
    if !users.is_empty() {
        let who: Vec<String> = users
            .iter()
            .take(5)
            .map(|(pid, command)| format!("{command}({pid})"))
            .collect();
        bail!(
            "{name} is in use by {}; close the running processes before upgrading",
            who.join(", ")
        );
    }
    let current_version = &current.manifest.plan.metadata.version;
    let format = current
        .manifest
        .plan
        .package_lifecycle
        .first()
        .map(|lifecycle| lifecycle.format)
        .unwrap_or(crate::store::PackageFormat::Deb);
    if matches!(
        crate::store::depends::version_order(format, next_version, current_version),
        Ok(std::cmp::Ordering::Less)
    ) {
        bail!(
            "{name} {next_version} would be a downgrade from {current_version}; use `moirse rollback {name} {next_version}` instead"
        );
    }
    Ok(current)
}

pub(crate) fn upgrade_store_archive(paths: &Paths, target: &str, _lock: &WriteLock) -> Result<()> {
    upgrade_store_archive_with_batch(paths, target, _lock, &[])
}

fn upgrade_store_archive_with_batch(
    paths: &Paths,
    target: &str,
    _lock: &WriteLock,
    batch: &[(String, String)],
) -> Result<()> {
    run_archive_store_flow(paths, target, _lock, |archive, digest, _lock| {
        let metadata = crate::store::install::archive_metadata(archive)?;
        let cross_format = crate::store::PackageFormat::detect(archive)
            .is_some_and(|format| crate::distro::native_package_format() != Some(format));
        let current = ensure_store_upgrade(paths, &metadata.name, &metadata.version)?;
        let format = current
            .manifest
            .plan
            .package_lifecycle
            .first()
            .map(|lifecycle| lifecycle.format)
            .unwrap_or(crate::store::PackageFormat::Deb);
        let same_version = matches!(
            crate::store::depends::version_order(
                format,
                &metadata.version,
                &current.manifest.plan.metadata.version,
            ),
            Ok(std::cmp::Ordering::Equal)
        );
        if !same_version {
            if cross_format {
                let lifecycle = crate::store::install::archive_lifecycle(archive, &metadata)?;
                crate::store::lifecycle::validate_cross_format_lifecycle_entry(paths, &lifecycle)?;
            }
            if let Some(lifecycle) = current.manifest.plan.package_lifecycle.first() {
                if !lifecycle.scripts.is_empty() || !lifecycle.triggers.is_empty() {
                    let work = tempfile::tempdir_in(paths.state_dir())
                        .context("creating an upgrade script directory")?;
                    let old_root = work.path().join("old-root");
                    crate::store::lifecycle::copy_store_root(&current.path, &old_root)?;
                    crate::store::lifecycle::run_old_upgrade_lifecycle(
                        paths,
                        lifecycle,
                        &old_root,
                        &metadata.version,
                    )?;
                }
            }
        }
        let mode = if same_version {
            crate::store::lifecycle::LifecycleMode::Install
        } else {
            crate::store::lifecycle::LifecycleMode::Upgrade {
                old_version: current.manifest.plan.metadata.version.clone(),
            }
        };
        let installed =
            install_store_archive_with_digest(paths, archive, digest, &mode, batch, _lock)?;
        Ok((installed, Some(same_version)))
    })
}

pub(crate) fn upgrade_store_archives(
    paths: &Paths,
    targets: Vec<String>,
    _lock: &WriteLock,
) -> Result<()> {
    let mut targets = targets;
    let _dependency_downloads = expand_missing_native_dependencies(paths, &mut targets)?;
    let targets = order_store_targets(targets);
    // Archives in the same batch can satisfy each other's dependencies even
    // before any of them is installed (e.g. Ruby's libruby3.2 <-> ruby-sdbm
    // cycle).
    let batch: Vec<(String, String)> = targets
        .iter()
        .filter_map(|target| {
            crate::store::install::archive_metadata(std::path::Path::new(target))
                .ok()
                .map(|metadata| (metadata.name, metadata.version))
        })
        .collect();
    let preflight = preflight_failures(&targets);
    run_batch(targets, preflight, |target| {
        upgrade_store_archive_with_batch(paths, target, _lock, &batch)
    })
}
