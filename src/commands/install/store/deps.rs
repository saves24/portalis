//! Host dependency resolution for store installs.

use super::super::*;
use super::install_store_archive;
use std::path::{Path, PathBuf};

/// Picks the host package index for a prebuilt Debian archive.
pub(crate) fn deb_store_host(paths: &Paths) -> Box<dyn crate::store::host::HostIndex + '_> {
    Box::new(crate::store::host::StoreDebHost::new(paths))
}

/// Like [`deb_store_host`], but also treats the (name, version) pairs of the
/// archives being installed in the same batch as satisfiable dependencies.
pub(crate) fn deb_store_host_with_batch<'a>(
    paths: &'a Paths,
    batch: &[(String, String)],
) -> Box<dyn crate::store::host::HostIndex + 'a> {
    if batch.is_empty() {
        deb_store_host(paths)
    } else {
        Box::new(crate::store::host::StoreDebHost::new(paths).with_batch(batch.to_vec()))
    }
}

/// Picks the package index for a source build, including installed stores.
pub(crate) fn source_store_host(paths: &Paths) -> Box<dyn crate::store::host::HostIndex + '_> {
    let base = crate::distro::native_host()
        .unwrap_or_else(|| Box::new(crate::store::host::HostLibraryIndex));
    Box::new(crate::store::host::StoreDebHost::with_base(paths, base))
}

pub(crate) fn find_installed_dependency(
    paths: &Paths,
    name: &str,
) -> Result<Option<crate::store::layout::StoreEntry>> {
    let entries = crate::store::layout::named_entries(paths, name)?;
    let Some(entry) = entries.into_iter().next() else {
        return Ok(None);
    };
    Ok(Some(entry))
}

pub(crate) fn dependency_row_for_entry(
    db: &db::Db,
    name: &str,
    entry: &crate::store::layout::StoreEntry,
) -> Result<db::BuildDependencyRow> {
    let mut depends: Vec<String> = entry
        .manifest
        .plan
        .metadata
        .depends
        .iter()
        .filter_map(|dependency| dependency.alternatives.first())
        .map(|alternative| alternative.package.clone())
        .collect();
    depends.sort();
    depends.dedup();
    db.record_build_dependency(
        name,
        &entry.manifest.plan.metadata.version,
        &entry.path.to_string_lossy(),
        &depends,
    )?;
    Ok(db::BuildDependencyRow {
        name: name.to_string(),
        version: entry.manifest.plan.metadata.version.clone(),
        store_path: entry.path.to_string_lossy().to_string(),
        depends,
    })
}

pub(crate) fn detect_runtime_dependencies(
    paths: &Paths,
    outcome: &crate::build::BuildOutcome,
) -> Result<Vec<String>> {
    let host = source_store_host(paths);
    let candidates = crate::elf::ldconfig_library_candidates();
    let mut interpreters = std::collections::BTreeSet::new();
    for entry in walkdir::WalkDir::new(&outcome.store_path)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let Some(info) = crate::elf::elf_info(entry.path()) else {
            if crate::elf::is_elf(entry.path()) {
                bail!(
                    "cannot inspect ELF file {} while detecting runtime dependencies",
                    entry.path().display()
                );
            }
            continue;
        };
        for name in &info.needed {
            let base = Path::new(name)
                .file_name()
                .and_then(|part| part.to_str())
                .unwrap_or(name);
            if let Some(path) =
                crate::elf::find_ldconfig_library(&candidates, name, base, info.bits, info.machine)
            {
                interpreters.insert(path);
            }
        }
        if let Some(interpreter) = info.interpreter {
            interpreters.insert(PathBuf::from(interpreter));
        }
    }
    let mut packages = std::collections::BTreeSet::new();
    for path in interpreters {
        let candidates = [path.clone(), std::fs::canonicalize(&path).unwrap_or(path)];
        for candidate in candidates {
            if let Some(owner) = host.file_owner(&candidate)? {
                packages.insert(owner);
                break;
            }
        }
    }
    Ok(packages.into_iter().collect())
}

pub(crate) fn materialize_host_dependency(
    paths: &Paths,
    db: &db::Db,
    name: &str,
    package: crate::store::host::HostPackage,
    _lock: &WriteLock,
) -> Result<Option<db::BuildDependencyRow>> {
    if package.files.is_empty() {
        return Ok(None);
    }
    let host = source_store_host(paths);
    let metadata = crate::store::plan::PackageMetadata {
        name: format!("host-deps-{name}"),
        version: package.version.clone(),
        depends: vec![crate::store::depends::Dependency {
            alternatives: vec![crate::store::depends::Alternative {
                package: name.to_string(),
                constraint: None,
                architectures: Vec::new(),
                profiles: Vec::new(),
            }],
        }],
        provides: Vec::new(),
    };
    let plan = crate::store::plan::build_plan(&metadata, host.as_ref())?;
    if !plan.is_complete() {
        let missing = plan
            .missing
            .iter()
            .map(|item| format!("{} (required by {})", item.package, item.required_by))
            .collect::<Vec<_>>()
            .join(", ");
        bail!("missing host library from the host package index: {missing}");
    }
    let base = paths.state_dir().join("host-build-deps");
    std::fs::create_dir_all(&base)?;
    let directory = tempfile::Builder::new()
        .prefix(&format!("{name}-"))
        .tempdir_in(&base)?;
    let root = directory.keep();
    crate::store::root::assemble_scope(&plan, &root, paths.is_user())?;
    let mut depends: Vec<String> = package
        .depends
        .iter()
        .filter_map(|dependency| dependency.alternatives.first())
        .map(|alternative| alternative.package.clone())
        .collect();
    depends.sort();
    depends.dedup();
    db.record_build_dependency(name, &package.version, &root.to_string_lossy(), &depends)?;
    Ok(Some(db::BuildDependencyRow {
        name: name.to_string(),
        version: package.version,
        store_path: root.to_string_lossy().to_string(),
        depends,
    }))
}

pub(crate) fn runtime_dependency_available(paths: &Paths, db: &db::Db, name: &str) -> Result<bool> {
    if let Some(row) = db.build_dependency(name)? {
        if std::path::Path::new(&row.store_path).is_dir() {
            return Ok(true);
        }
    }
    if find_installed_dependency(paths, name)?.is_some() {
        return Ok(true);
    }
    let host = source_store_host(paths);
    Ok(host
        .package(name, None)?
        .is_some_and(|package| !package.files.is_empty()))
}

/// Resolves a source build dependency from the store database, already
/// installed stores, or the existing distribution download path. Downloaded
/// packages are installed as ordinary stores; the host package database is
/// not modified.
pub(crate) fn ensure_build_dependency(
    paths: &Paths,
    db: &db::Db,
    name: &str,
    _lock: &WriteLock,
) -> Result<db::BuildDependencyRow> {
    if let Some(row) = db.build_dependency(name)? {
        if std::path::Path::new(&row.store_path).is_dir() {
            return Ok(row);
        }
    }
    if let Some(entry) = find_installed_dependency(paths, name)? {
        return dependency_row_for_entry(db, name, &entry);
    }
    let host = source_store_host(paths);
    if let Some(package) = host.package(name, None)? {
        if let Some(row) = materialize_host_dependency(paths, db, name, package, _lock)? {
            return Ok(row);
        }
    }
    let staging = tempfile::tempdir_in(paths.state_dir())
        .with_context(|| format!("creating a build dependency download directory for {name}"))?;
    let downloaded = crate::distro::acquire::download(name, None, staging.path())
        .with_context(|| format!("downloading build dependency {name}"))?;
    let mut matches = Vec::new();
    for archive in downloaded {
        if !crate::commands::install::is_store_archive(&archive) {
            continue;
        }
        let Ok(metadata) = crate::store::install::archive_metadata(&archive) else {
            continue;
        };
        if metadata.name == name {
            matches.push((metadata.version, archive));
        }
    }
    let Some((_version, archive)) = matches.into_iter().max_by(|left, right| {
        crate::store::depends::version_order(
            crate::distro::native_package_format().unwrap_or(crate::store::PackageFormat::Deb),
            &left.0,
            &right.0,
        )
        .unwrap_or(std::cmp::Ordering::Equal)
    }) else {
        bail!("missing build dependency: {name}; no downloaded archive matches the package name");
    };
    let target = archive.to_string_lossy().to_string();
    install_store_archive(paths, &target, _lock)
        .with_context(|| format!("installing downloaded build dependency {name}"))?;
    let Some(entry) = find_installed_dependency(paths, name)? else {
        bail!("missing build dependency: {name}; downloaded package was not installed as a store");
    };
    dependency_row_for_entry(db, name, &entry)
}
