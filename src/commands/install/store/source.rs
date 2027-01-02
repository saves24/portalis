//! Source-store installation and upgrade flows.

use super::super::report;
use super::super::*;
use super::*;
use crate::progress::{self, Kind};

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
        let format = current
            .manifest
            .plan
            .package_lifecycle
            .first()
            .map(|lifecycle| lifecycle.format)
            .or_else(crate::distro::native_package_format)
            .unwrap_or(crate::store::PackageFormat::Deb);
        matches!(
            crate::store::depends::version_order(
                format,
                &recipe.package.version,
                &current.manifest.plan.metadata.version,
            ),
            Ok(std::cmp::Ordering::Equal)
        )
    });
    if let Some(installed) = crate::store::install::reuse_same_version_store(
        paths,
        &recipe.package.name,
        &recipe.package.version,
        &archive_sha256,
        _lock,
    )? {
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
        return Ok(());
    }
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
