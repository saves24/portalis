//! The install command: resolving the target, building it and applying it.

use crate::build;
use crate::db;
use crate::json;
use crate::paths::Paths;
use crate::resolve::resolve_target;
use crate::util::WriteLock;
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;

mod remove;
mod report;
mod store;

pub(crate) use remove::store_remove;
pub(crate) use store::{
    install_source_store, install_store_archive, install_store_archives, is_store_archive,
    upgrade_source_store, upgrade_store_archive, upgrade_store_archives,
};

struct ResolvedInstall {
    name: String,
    recipe: crate::recipe::Recipe,
    recipe_path: std::path::PathBuf,
    source_path: std::path::PathBuf,
    payload: TempPayload,
    archive_sha256: String,
    archive_copy: Option<crate::distro::PackageCopy>,
}

fn resolve_install(paths: &Paths, target: &str) -> Result<ResolvedInstall> {
    let archive_input = std::path::Path::new(target);
    let (archive_sha256, archive_copy) = if archive_input.is_file() {
        if crate::elf::is_elf(archive_input) {
            crate::file_capability::ensure_absent(archive_input, "bare ELF input")?;
        }
        let file_name = archive_input
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("{} has no file name", archive_input.display()))?
            .to_string_lossy()
            .to_string();
        let copy = crate::distro::copy_package(archive_input, &file_name)?;
        let digest = crate::integrity::inspect_named(copy.archive.as_path(), archive_input)?;
        (Some(digest), Some(copy))
    } else {
        (None, None)
    };
    let content = archive_copy
        .as_ref()
        .map(|copy| copy.archive.as_path())
        .unwrap_or(archive_input);
    let (name, derived, automatic) = if archive_copy.is_some() {
        crate::resolve::resolve_target_from(paths, target, content)?
    } else {
        resolve_target(paths, target)?
    };
    let archive_path = std::fs::canonicalize(content)
        .with_context(|| format!("resolving {}", content.display()))?;
    let is_deb = archive_path.extension().and_then(|ext| ext.to_str()) == Some("deb");
    let mut payload = TempPayload::default();
    if let Some(derived) = &derived {
        payload.path = derived.temporary.then(|| derived.payload.clone());
        payload.work = Some(derived.work.clone());
        report::warn_deb_compatibility(derived);
    }
    let (recipe, recipe_path, source_path) = match (derived, automatic) {
        (Some(derived), Some((recipe, recipe_path))) if is_deb => {
            let path =
                std::fs::canonicalize(&derived.payload).unwrap_or_else(|_| derived.payload.clone());
            (recipe, recipe_path, path)
        }
        (Some(derived), _) => {
            let path =
                std::fs::canonicalize(&derived.payload).unwrap_or_else(|_| derived.payload.clone());
            (derived.recipe, archive_path.clone(), path)
        }
        (None, Some((recipe, recipe_path))) => (recipe, recipe_path, archive_path.clone()),
        (None, None) => {
            bail!("install requires a package or source archive");
        }
    };
    Ok(ResolvedInstall {
        name,
        recipe,
        recipe_path,
        source_path,
        payload,
        archive_sha256: archive_sha256
            .map(|digest| digest.sha256)
            .unwrap_or_default(),
        archive_copy,
    })
}

fn dependency_stores(
    paths: &Paths,
    recipe: &crate::recipe::Recipe,
    db: &db::Db,
    _lock: &crate::util::WriteLock,
) -> Result<Vec<std::path::PathBuf>> {
    let mut dep_stores = Vec::new();
    for dep in &recipe.package.depends {
        let row = store::ensure_build_dependency(paths, db, dep, _lock)?;
        dep_stores.push(std::path::PathBuf::from(row.store_path));
    }
    Ok(dep_stores)
}

/// Removes an extracted payload when the command returns, however it returns.
#[derive(Default)]
struct TempPayload {
    path: Option<std::path::PathBuf>,
    work: Option<std::path::PathBuf>,
}

impl Drop for TempPayload {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
        if let Some(work) = self.work.take() {
            let _ = std::fs::remove_dir_all(work);
        }
    }
}

fn preflight_failures(targets: &[String]) -> BTreeMap<String, String> {
    let mut failures = BTreeMap::new();
    for target in targets {
        let path = std::path::Path::new(target);
        if !path.is_file() {
            continue;
        }
        if crate::bundle::is_bundle_archive(path) {
            continue;
        }
        if let Err(error) = crate::integrity::inspect_named(path, path) {
            failures.insert(target.clone(), format!("{error:#}"));
        }
    }
    failures
}

fn finish_batch(results: Vec<(String, Result<()>)>) -> Result<()> {
    let total = results.len();
    let mut failures = Vec::new();
    for (target, result) in results {
        match result {
            Ok(()) => {
                if total > 1 {
                    say!("batch    ok {target}");
                }
            }
            Err(error) => failures.push((target, error)),
        }
    }
    if failures.is_empty() {
        return Ok(());
    }
    if failures.len() == 1 && total == 1 {
        return Err(failures.remove(0).1);
    }
    for (target, error) in &failures {
        say!("batch    failed {target}: {error:#}");
    }
    let code = failures
        .iter()
        .map(|(_, error)| crate::error::code_of(error))
        .find(|code| *code != crate::error::Code::Internal)
        .unwrap_or(crate::error::Code::Internal);
    let details = failures
        .iter()
        .map(|(target, error)| format!("{target}: {error:#}"))
        .collect::<Vec<_>>()
        .join("\n");
    Err(crate::error::Coded::new(
        code,
        format!("{} of {total} target(s) failed:\n{details}", failures.len()),
    )
    .into())
}

fn run_batch(
    targets: Vec<String>,
    preflight: BTreeMap<String, String>,
    mut action: impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    let mut results = Vec::new();
    for target in targets {
        let result = match preflight.get(&target) {
            Some(error) => Err(anyhow::anyhow!(error.clone())),
            None => action(&target),
        };
        results.push((target, result));
    }
    finish_batch(results)
}

/// Routes an install between a source build and a prebuilt store archive.
pub(crate) fn install_dispatch(
    targets: Vec<String>,
    paths: &Paths,
    db: &mut db::Db,
    _lock: &WriteLock,
) -> Result<()> {
    // bundle feature is unfinished: the commands stay hidden and disabled for
    // now, but the internal bundle implementation is kept for later reuse
    if targets.iter().any(|target| {
        target.ends_with(".portalis-bundle")
            || crate::bundle::is_bundle_archive(std::path::Path::new(target))
    }) {
        bail!("bundle import is disabled: the bundle feature is not complete")
    }
    let preflight = preflight_failures(&targets);
    run_batch(targets, preflight, |target| {
        let path = std::path::Path::new(target);
        if crate::bundle::is_bundle_archive(path) {
            // bundle import stays disabled until the feature matures; internal
            // bundle implementation is kept for later reuse
            return Err(anyhow::anyhow!(
                "bundle import is disabled: the bundle feature is not complete"
            ));
        }
        if is_store_archive(path) {
            install_store_archive(paths, target, _lock)
        } else {
            install_source_store(paths, db, target.to_string(), _lock)
        }
    })
}

pub(crate) fn upgrade_dispatch(
    targets: Vec<String>,
    paths: &Paths,
    db: &mut db::Db,
    _lock: &WriteLock,
) -> Result<()> {
    let preflight = preflight_failures(&targets);
    run_batch(targets, preflight, |target| {
        if is_store_archive(std::path::Path::new(target)) {
            upgrade_store_archive(paths, target, _lock)
        } else {
            upgrade_source_store(paths, db, target.to_string(), _lock)
        }
    })
}
