use super::report;
use super::*;
use crate::progress::{self, Kind};
use crate::util::WriteLock;
use std::path::{Path, PathBuf};

/// Picks the host package index for a prebuilt Debian archive.
fn deb_store_host(paths: &Paths) -> Box<dyn crate::store::host::HostIndex + '_> {
    Box::new(crate::store::host::StoreDebHost::new(paths))
}

/// Picks the package index for a source build, including installed stores.
fn source_store_host(paths: &Paths) -> Box<dyn crate::store::host::HostIndex + '_> {
    let base = crate::distro::native_host()
        .unwrap_or_else(|| Box::new(crate::store::host::HostLibraryIndex));
    Box::new(crate::store::host::StoreDebHost::with_base(paths, base))
}

fn find_installed_dependency(
    paths: &Paths,
    name: &str,
) -> Result<Option<crate::store::layout::StoreEntry>> {
    let mut entries: Vec<_> = crate::store::layout::list_entries(paths)?
        .into_iter()
        .filter(|entry| entry.manifest.plan.metadata.name == name)
        .collect();
    if entries.is_empty() {
        return Ok(None);
    }
    if let Some(active) = crate::store::layout::active_id(paths, name)? {
        if let Some(entry) = entries.iter().find(|entry| entry.id == active) {
            return Ok(Some(entry.clone()));
        }
    }
    entries.sort_by(|left, right| {
        crate::resolve::compare_versions(
            &left.manifest.plan.metadata.version,
            &right.manifest.plan.metadata.version,
        )
        .unwrap_or(std::cmp::Ordering::Equal)
    });
    Ok(entries.pop())
}

fn dependency_row_for_entry(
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

fn detect_runtime_dependencies(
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

fn materialize_host_dependency(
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
    };
    let cas = crate::store::cas::CasStore::new(crate::store::layout::cas(paths));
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
    crate::store::root::assemble_scope(&plan, &cas, &root, paths.is_user(), false)?;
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

fn runtime_dependency_available(paths: &Paths, db: &db::Db, name: &str) -> Result<bool> {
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
pub(super) fn ensure_build_dependency(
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
        crate::resolve::compare_versions(&left.0, &right.0).unwrap_or(std::cmp::Ordering::Equal)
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

/// Builds a source archive in the build sandbox and turns the result into a store.
pub(crate) fn install_source_store(
    paths: &Paths,
    db: &mut db::Db,
    target: String,
    _lock: &WriteLock,
) -> Result<()> {
    install_source_store_mode(paths, db, target, false, _lock)
}

pub(crate) fn upgrade_source_store(
    paths: &Paths,
    db: &mut db::Db,
    target: String,
    _lock: &WriteLock,
) -> Result<()> {
    install_source_store_mode(paths, db, target, true, _lock)
}

fn install_source_store_mode(
    paths: &Paths,
    db: &mut db::Db,
    target: String,
    upgrade: bool,
    _lock: &WriteLock,
) -> Result<()> {
    let guard = if progress::active() {
        None
    } else {
        let (name, version) = progress::identity_from_path(&target);
        Some(progress::start(&name, &version, paths.is_user()))
    };
    let ResolvedInstall {
        name: _name,
        mut recipe,
        recipe_path,
        source_path,
        payload: _payload,
        archive_sha256,
        archive_copy: _archive_copy,
    } = resolve_install(paths, &target)?;
    if let Some(guard) = &guard {
        let kind = if recipe.source.kind == "binary" {
            Kind::Prebuilt
        } else {
            Kind::Source
        };
        guard.set_identity(&recipe.package.name, &recipe.package.version, kind);
    }
    let upgrade_current = if upgrade {
        Some(ensure_store_upgrade(
            paths,
            &recipe.package.name,
            &recipe.package.version,
        )?)
    } else {
        None
    };
    let same_version = upgrade_current.as_ref().is_some_and(|current| {
        crate::resolve::compare_versions(
            &recipe.package.version,
            &current.manifest.plan.metadata.version,
        ) == Some(std::cmp::Ordering::Equal)
    });
    let dep_stores = dependency_stores(paths, &recipe, db, _lock)?;
    json::phase("build", &recipe.package.name, &recipe.package.version);
    let outcome = build::build(build::BuildRequest {
        recipe: &recipe,
        recipe_path: &recipe_path,
        paths,
        source_path: &source_path,
        archive_sha256: &archive_sha256,
        dep_stores: &dep_stores,
        db,
    })?;
    if guard.is_some() {
        progress::enter_phase(4);
    }
    if recipe.source.kind == "source" && recipe.package.depends.is_empty() {
        match detect_runtime_dependencies(paths, &outcome) {
            Ok(detected) => {
                let mut accepted = Vec::new();
                for dependency in detected {
                    if dependency == recipe.package.name {
                        continue;
                    }
                    let resolved = match runtime_dependency_available(paths, db, &dependency) {
                        Ok(true) => Ok(()),
                        Ok(false) => store::ensure_build_dependency(paths, db, &dependency, _lock)
                            .map(|_| ()),
                        Err(error) => Err(error),
                    };
                    match resolved {
                        Ok(()) => accepted.push(dependency),
                        Err(error) => crate::util::warn(format_args!(
                            "automatic runtime dependency {dependency} was not resolved: {error:#}"
                        )),
                    }
                }
                if !accepted.is_empty() {
                    recipe.package.depends = accepted;
                }
            }
            Err(error) => crate::util::warn(format_args!(
                "automatic runtime dependency detection failed: {error:#}"
            )),
        }
    }
    crate::policy::validate_at(&recipe, &outcome, &paths.root)?;
    let host = source_store_host(paths);
    let installed = crate::store::source::install(paths, &recipe, &outcome, host.as_ref(), _lock)?;
    let published_directory = crate::store::layout::directory_name(
        &installed.plan.metadata.name,
        &installed.plan.metadata.version,
        &installed.id,
    );
    let published_path = crate::store::layout::active_store_path(
        paths,
        &installed.plan.metadata.name,
        &published_directory,
    );
    if let Err(error) = db.record_build_dependency(
        &recipe.package.name,
        &recipe.package.version,
        &published_path.to_string_lossy(),
        &recipe.package.depends,
    ) {
        crate::util::warn(format_args!("build dependency was not recorded: {error:#}"));
    }
    if let Some(guard) = &guard {
        guard.finish();
    }
    report::report_store(paths, &installed);
    report::report_same_version_new_store(&installed, same_version);
    if let Some(guard) = &guard {
        guard.success(
            &installed.plan.metadata.name,
            &installed.plan.metadata.version,
        );
    }
    json::done(serde_json::json!({
        "kind": "store",
        "store": crate::store::layout::selector(&installed.plan.metadata.name, &installed.id),
    }));
    Ok(())
}

/// True when the archive is a package format a store can be built from
/// without the host package database.
pub(crate) fn is_store_archive(archive: &std::path::Path) -> bool {
    crate::store::PackageFormat::detect(archive).is_some()
}

/// Takes the private copy that is inspected, hashed and then passed to the
/// format installer. The caller's path is never used after this point.
fn private_store_copy(archive: &std::path::Path) -> Result<crate::distro::PackageCopy> {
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
    _lock: &WriteLock,
) -> Result<crate::store::install::Installed> {
    match crate::store::PackageFormat::detect(archive) {
        Some(crate::store::PackageFormat::Deb) => {
            let host = deb_store_host(paths);
            crate::store::deb::install(paths, archive, archive_sha256, host.as_ref(), mode, _lock)
        }
        Some(crate::store::PackageFormat::Arch) => {
            let host = source_store_host(paths);
            crate::store::arch::install(paths, archive, archive_sha256, host.as_ref(), mode, _lock)
        }
        Some(crate::store::PackageFormat::Apk) => {
            let host = source_store_host(paths);
            crate::store::apk::install(paths, archive, archive_sha256, host.as_ref(), mode, _lock)
        }
        Some(crate::store::PackageFormat::Rpm) => {
            let host = source_store_host(paths);
            crate::store::rpm::install(paths, archive, archive_sha256, host.as_ref(), mode, _lock)
        }
        None => bail!("not a recognized store archive: {}", archive.display()),
    }
}

/// Installs a prebuilt store archive. The caller has already checked
/// `is_store_archive`, taken the state lock and recovered pending work.
pub(crate) fn install_store_archive(paths: &Paths, target: &str, _lock: &WriteLock) -> Result<()> {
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
    let mode = crate::store::lifecycle::LifecycleMode::Install;
    let installed = install_store_archive_with_digest(paths, archive, &digest, &mode, _lock)?;
    if guard.is_some() {
        progress::set_store_flow(false);
    }
    if let Some(guard) = &guard {
        guard.finish();
    }
    report::report_store(paths, &installed);
    if let Some(guard) = &guard {
        guard.success(
            &installed.plan.metadata.name,
            &installed.plan.metadata.version,
        );
    }
    Ok(())
}

fn dependency_order(metadata: &[crate::store::plan::PackageMetadata]) -> Vec<usize> {
    let mut by_name = std::collections::BTreeMap::new();
    for (index, item) in metadata.iter().enumerate() {
        by_name.entry(item.name.clone()).or_insert(index);
    }
    let mut prerequisites: Vec<std::collections::BTreeSet<usize>> =
        vec![Default::default(); metadata.len()];
    for (index, item) in metadata.iter().enumerate() {
        for dependency in &item.depends {
            for alternative in &dependency.alternatives {
                let name = alternative
                    .package
                    .split(':')
                    .next()
                    .unwrap_or(&alternative.package);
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
            .unwrap_or(0);
        let index = remaining.remove(position);
        order.push(index);
    }
    order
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

pub(crate) fn install_store_archives(
    paths: &Paths,
    targets: Vec<String>,
    _lock: &WriteLock,
) -> Result<()> {
    install_store_batch(paths, targets, _lock)
}

/// Installs one ordered batch of store archives (the existing behavior).
fn install_store_batch(paths: &Paths, targets: Vec<String>, _lock: &WriteLock) -> Result<()> {
    let targets = order_store_targets(targets);
    let preflight = preflight_failures(&targets);
    run_batch(targets, preflight, |target| {
        install_store_archive(paths, target, _lock)
    })
}

fn choose_store_for_upgrade(paths: &Paths, name: &str) -> Result<crate::store::layout::StoreEntry> {
    let mut entries: Vec<_> = crate::store::layout::list_entries(paths)?
        .into_iter()
        .filter(|entry| entry.manifest.plan.metadata.name == name)
        .collect();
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
fn ensure_store_upgrade(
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
    if matches!(
        crate::resolve::compare_versions(next_version, current_version),
        Some(std::cmp::Ordering::Less)
    ) {
        bail!(
            "{name} {next_version} would be a downgrade from {current_version}; use `moirse rollback {name} {next_version}` instead"
        );
    }
    Ok(current)
}

pub(crate) fn upgrade_store_archive(paths: &Paths, target: &str, _lock: &WriteLock) -> Result<()> {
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
    let metadata = crate::store::install::archive_metadata(archive)?;
    let current = ensure_store_upgrade(paths, &metadata.name, &metadata.version)?;
    let same_version = crate::resolve::compare_versions(
        &metadata.version,
        &current.manifest.plan.metadata.version,
    ) == Some(std::cmp::Ordering::Equal);
    if !same_version {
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
    let installed = install_store_archive_with_digest(paths, archive, &digest, &mode, _lock)?;
    if guard.is_some() {
        progress::set_store_flow(false);
    }
    if let Some(guard) = &guard {
        guard.finish();
    }
    report::report_store(paths, &installed);
    report::report_same_version_new_store(&installed, same_version);
    if let Some(guard) = &guard {
        guard.success(
            &installed.plan.metadata.name,
            &installed.plan.metadata.version,
        );
    }
    Ok(())
}

pub(crate) fn upgrade_store_archives(
    paths: &Paths,
    targets: Vec<String>,
    _lock: &WriteLock,
) -> Result<()> {
    let targets = order_store_targets(targets);
    let preflight = preflight_failures(&targets);
    run_batch(targets, preflight, |target| {
        upgrade_store_archive(paths, target, _lock)
    })
}
