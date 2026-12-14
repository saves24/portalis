//! The install plan: preflight, staging and the ledger rows.

use crate::db::Db;
use crate::elf::{is_elf, ldconfig_libraries, store_path_for};
use crate::paths::Paths;
use crate::proc::{is_critical_path, live_paths_in_use};
use crate::recipe::Recipe;
use crate::verify::{dependencies_resolve, is_preserved, report_dependency_health};
use anyhow::{bail, Result};

use super::generations::{prune_after_write, write_anchor};

pub struct InstallOptions {
    pub force: bool,
}

fn in_use_paths(
    paths: &Paths,
    outcome: &crate::build::BuildOutcome,
    opts: &InstallOptions,
) -> Result<std::collections::HashSet<String>> {
    match live_paths_in_use(paths) {
        Ok(set) => Ok(set),
        // Without a readable /proc every replaced file is treated as held.
        Err(error) if opts.force => {
            crate::util::warn(format_args!("{error:#}"));
            eprintln!("         every replaced file is staged for shutdown instead");
            Ok(outcome
                .manifest
                .files
                .iter()
                .map(|file| file.path.clone())
                .collect())
        }
        Err(error) => bail!(
            "{error:#}\n  \
             set PORTALIS_FORCE=1 to stage the transaction for shutdown instead"
        ),
    }
}

fn check_runtime_deps(
    outcome: &crate::build::BuildOutcome,
    in_use: &std::collections::HashSet<String>,
    ld_cache: &std::collections::HashMap<String, String>,
    force: bool,
) -> Result<()> {
    for file in &outcome.manifest.files {
        if !is_critical_path(&file.path, in_use) {
            continue;
        }
        let target = store_path_for(&outcome.store_path, &file.path);
        if is_elf(&target)
            && !dependencies_resolve(
                &target,
                &outcome.manifest.files,
                &outcome.store_path,
                ld_cache,
            )?
            && !force
        {
            bail!(
                "preflight failed for {}: shared libraries missing (set PORTALIS_FORCE=1 to override)",
                file.path
            );
        }
    }
    Ok(())
}

fn stage_manifest(
    recipe: &Recipe,
    outcome: &crate::build::BuildOutcome,
    db: &Db,
    store_only: bool,
) -> Result<(usize, usize)> {
    let mut links = 0usize;
    let mut configs = 0usize;
    for file in &outcome.manifest.files {
        if let Some((owner, _)) = db.pending_owner(&file.path)? {
            if owner != recipe.package.name {
                bail!(
                    "{} is already staged by {owner}; activate or remove that package first",
                    file.path
                );
            }
        }
        let target = store_path_for(&outcome.store_path, &file.path);
        if store_only {
            db.stage_file(
                &recipe.package.name,
                file,
                &target.to_string_lossy(),
                super::KIND_STORE,
            )?;
            links += 1;
        } else if is_preserved(&recipe.files.preserve, &file.path) {
            db.stage_file(
                &recipe.package.name,
                file,
                &target.to_string_lossy(),
                super::KIND_CONFIG,
            )?;
            configs += 1;
        } else if let Some(rel) = &file.link {
            db.stage_file(&recipe.package.name, file, rel, super::KIND_SYMLINK)?;
            links += 1;
        } else {
            db.stage_file(
                &recipe.package.name,
                file,
                &target.to_string_lossy(),
                "link",
            )?;
            links += 1;
        }
    }
    Ok((links, configs))
}

pub fn install(
    recipe: &Recipe,
    outcome: &crate::build::BuildOutcome,
    db: &Db,
    paths: &Paths,
    opts: &InstallOptions,
    signature: Option<&str>,
) -> Result<()> {
    crate::install::preflight::check(recipe, outcome, db, paths, opts)?;
    let in_use = in_use_paths(paths, outcome, opts)?;
    let ld_cache = ldconfig_libraries();
    check_runtime_deps(outcome, &in_use, &ld_cache, opts.force)?;
    let pre_id = db.snapshot(&format!(
        "stage {} {}",
        recipe.package.name, recipe.package.version
    ))?;
    write_anchor(paths, pre_id)?;
    db.begin()?;
    let staged = (|| -> Result<(usize, usize)> {
        db.stage_package(
            &outcome.manifest,
            &outcome.store_path.to_string_lossy(),
            &outcome.log_path.to_string_lossy(),
            signature,
            &recipe.hooks,
            opts.force,
        )?;
        db.clear_pending(&recipe.package.name)?;
        let store_only = crate::stage::store::store_only(&outcome.store_path);
        stage_manifest(recipe, outcome, db, store_only)
    })();
    let (links, configs) = match staged {
        Ok(staged) => staged,
        Err(error) => {
            db.abort();
            prune_generations(db, paths);
            return Err(error);
        }
    };
    db.commit()?;
    prune_generations(db, paths);
    let store_only = crate::stage::store::store_only(&outcome.store_path);
    if store_only {
        say!(
            "staged   {} {} ({} file(s) in the store)",
            recipe.package.name,
            recipe.package.version,
            links
        );
    } else {
        say!(
            "staged   {} {} ({} links, {} configs)",
            recipe.package.name,
            recipe.package.version,
            links,
            configs
        );
    }
    say!("store    {}", outcome.store_path.display());
    report_dependency_health(
        &outcome.store_path,
        &outcome.manifest.files,
        &recipe.install.deps_ignore,
        db,
    );
    Ok(())
}

/// Trims the generation history and reports what was dropped.
fn prune_generations(db: &Db, paths: &Paths) {
    prune_after_write(db, paths);
}
