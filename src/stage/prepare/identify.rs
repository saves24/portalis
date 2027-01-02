use anyhow::Result;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::archive::{collect_dirs, collect_files};
use crate::build_types::{recipe_hash, BuildOutcome};
use crate::paths::Paths;
use crate::recipe::BuildManifest;
use crate::recipe::Recipe;

use super::super::store;
use super::super::{dep_lib_dirs, Identified, Plan};
use super::log::{open_log, LogRequest};
use super::source::source_handle;

fn planned_rpath(recipe: &Recipe, planned_store: &Path, dep_stores: &[PathBuf]) -> Vec<String> {
    let mut entries: Vec<String> = Vec::new();
    if !dep_stores.is_empty() {
        let prefix = recipe.install.prefix.trim_matches('/');
        let libdir = if prefix.is_empty() {
            "lib".to_string()
        } else {
            format!("{prefix}/lib")
        };
        entries.push(planned_store.join(&libdir).to_string_lossy().to_string());
        for dep in dep_stores {
            for lib in dep_lib_dirs(dep) {
                entries.push(lib.to_string_lossy().to_string());
            }
        }
    }
    entries
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn identify(
    recipe: &Recipe,
    recipe_path: &Path,
    paths: &Paths,
    source_path: &Path,
    archive_sha256: &str,
    dep_stores: &[PathBuf],
    db: &crate::db::Db,
) -> Result<Identified> {
    let (source, source_sha) = source_handle(recipe, source_path, &paths.state_dir())?;
    let recipe_sha = recipe_hash(recipe, dep_stores, crate::scrub::scrub_paths_enabled(paths))?;
    let (mut log, log_path) = open_log(LogRequest {
        recipe,
        recipe_path,
        paths,
        source_path,
        source_sha: &source_sha,
        recipe_sha: &recipe_sha,
    })?;
    let planned_store =
        paths.package_store_path(&recipe.package.name, &recipe.package.version, &recipe_sha);
    let rpath_entries = planned_rpath(recipe, &planned_store, dep_stores);
    let recorded = store::inspect_store(&planned_store, &recipe_sha, &mut log, db)?;
    let reuse = planned_store.exists()
        && recorded.is_some()
        && std::fs::read_dir(&planned_store)
            .map(|mut it| it.next().is_some())
            .unwrap_or(false);
    if reuse {
        let files = collect_files(&planned_store)?;
        let dirs = collect_dirs(&planned_store)?;
        if !files.is_empty() || !dirs.is_empty() {
            let manifest = BuildManifest::from_recipe(recipe, &recipe_sha, &source_sha, files)
                .with_dirs(dirs)
                .with_rpath(rpath_entries.clone())
                .with_archive_sha256(archive_sha256);
            writeln!(
                log,
                "\nreused existing store {}\nfiles {}\nmanifest {}\n",
                planned_store.display(),
                manifest.files.len(),
                manifest.digest()?
            )?;
            return Ok(Identified::Reuse(Box::new(BuildOutcome {
                store_path: planned_store,
                manifest,
            })));
        }
    }
    Ok(Identified::Fresh(Plan {
        source,
        source_sha,
        recipe_sha,
        log,
        log_path,
        store_path: planned_store,
        rpath: rpath_entries,
    }))
}
