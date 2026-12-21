#[cfg(test)]
use crate::archive::collect_files;
use crate::build_types::BinaryJob;
pub use crate::build_types::BuildOutcome;
use crate::paths::Paths;
use crate::recipe::Recipe;
use crate::stage::{
    build_user, identify, install_binary, seal, unpack_user, Identified, Plan, SealInputs,
};
use crate::steps::run_build_steps;
use crate::util;

mod env;
mod housekeeping;
mod source;

#[cfg(test)]
pub(crate) use crate::build_types::{prune_logs, recipe_hash};
use anyhow::{bail, Context, Result};
use env::{
    base_envs, check_scrubbed, compiler_envs, dependency_mounts, log_limits, prepare_stage,
    refresh_makeflags, sandbox_policy, scrub_logger,
};
use source::unpack_source;
use std::fs;
use std::path::{Path, PathBuf};

/// Stops what a build left running when the build returns.
///
/// The normal paths also stop descendants explicitly. This fallback covers
/// early returns and unwinding; a panic abort skips it, so the next write
/// command kills builders found in stale `build-*` workspaces.
struct BuildDescendants;

impl Drop for BuildDescendants {
    fn drop(&mut self) {
        let Some((uid, _gid)) = build_user() else {
            return;
        };
        if let Err(error) = util::stop_build_descendants(uid) {
            crate::util::warn(format_args!(
                "a process the build left behind was not stopped: {error:#}"
            ));
        }
    }
}

/// A build tree prepared for its steps, before the steps run.
struct PreparedBuild {
    srcdir: PathBuf,
    stage: PathBuf,
    deps: Vec<(String, PathBuf)>,
    sandbox_policy: util::SandboxPolicy,
    creds: Option<(u32, u32)>,
}

fn prepare_build(
    recipe: &Recipe,
    dep_stores: &[PathBuf],
    work: &Path,
    source: &mut fs::File,
    log: &mut fs::File,
    paths: &Paths,
) -> Result<PreparedBuild> {
    let _paths = paths;
    let deps = dependency_mounts(recipe, dep_stores)?;
    let sandbox_policy = sandbox_policy(work, &deps);
    let creds = build_user();
    // Unpacking and patching write the source tree with the lower privileges.
    let fs_creds = unpack_user();
    let srcdir = unpack_source(recipe, source, work, fs_creds, log)?;
    let stage = prepare_stage(work, creds)?;
    Ok(PreparedBuild {
        srcdir,
        stage,
        deps,
        sandbox_policy,
        creds,
    })
}

fn execute_build(
    recipe: &Recipe,
    prepared: &PreparedBuild,
    envs: &[(&str, String)],
    rpath: &[String],
    log: &mut fs::File,
) -> Result<()> {
    let built = run_build_steps(crate::steps::BuildStep {
        recipe,
        srcdir: &prepared.srcdir,
        stage_s: prepared.stage.to_string_lossy().to_string(),
        prefix_s: recipe.install.prefix.clone(),
        envs,
        rpath_entries: rpath,
        creds: prepared.creds,
        policy: &prepared.sandbox_policy,
        log,
    });
    // Stop descendants even when the step failed or replaced the stage with a
    // symlink; do not leave the safety-critical stop to `BuildDescendants` drop.
    let stopped = build_user().map(|(uid, _gid)| util::stop_build_descendants(uid));
    if let Err(error) = built {
        if let Some(Err(stop_error)) = &stopped {
            crate::util::warn(format_args!(
                "a process the build left behind was not stopped: {stop_error:#}"
            ));
        }
        return Err(error);
    }
    if let Some(stopped) = stopped {
        stopped?;
    }
    if fs::symlink_metadata(&prepared.stage)?
        .file_type()
        .is_symlink()
    {
        bail!("build stage was replaced by a symlink; refusing to package it");
    }
    if build_user().is_some() {
        // Hand the workspace root back to root before packaging; the build
        // account must not replace the stage directory.
        if let Some(work) = prepared.stage.parent() {
            util::chown_dir(work, 0, 0)?;
        }
    }
    if fs::symlink_metadata(&prepared.stage)?
        .file_type()
        .is_symlink()
    {
        bail!("build stage became a symlink; refusing to package it");
    }
    Ok(())
}

/// The workspace a fresh build runs in, with the guards that clean it up.
struct Workspace {
    _descendants: BuildDescendants,
    _scrub: crate::scrub::LogScrub,
    dir: tempfile::TempDir,
    scrub_paths: bool,
    scrub_map: Vec<(String, String)>,
}

fn open_workspace(paths: &Paths, log_path: &Path, log: &mut std::fs::File) -> Result<Workspace> {
    let parent = paths.state_dir();
    let dir = tempfile::Builder::new()
        .prefix("build-")
        .tempdir_in(parent)
        .context("creating build directory")?;
    let (scrub_paths, scrub_map, scrub) = scrub_logger(paths, dir.path(), log_path);
    let descendants = BuildDescendants;
    log_limits(paths, dir.path(), log)?;
    Ok(Workspace {
        _descendants: descendants,
        _scrub: scrub,
        dir,
        scrub_paths,
        scrub_map,
    })
}

/// Builds a prebuilt package from the shared import inputs.
fn build_binary(job: BinaryJob<'_>) -> Result<BuildOutcome> {
    install_binary(job)
}

pub(crate) struct BuildRequest<'a> {
    pub(crate) recipe: &'a Recipe,
    pub(crate) recipe_path: &'a Path,
    pub(crate) paths: &'a Paths,
    pub(crate) source_path: &'a Path,
    pub(crate) archive_sha256: &'a str,
    pub(crate) dep_stores: &'a [PathBuf],
    pub(crate) db: &'a crate::db::Db,
}

pub(crate) fn build(request: BuildRequest<'_>) -> Result<BuildOutcome> {
    let BuildRequest {
        recipe,
        recipe_path,
        paths,
        source_path,
        archive_sha256,
        dep_stores,
        db,
    } = request;
    // build descendants are stopped before the workspace is removed
    util::check_setgid_groups(paths, &recipe.install.setgid)?;
    let plan = match identify(
        recipe,
        recipe_path,
        paths,
        source_path,
        archive_sha256,
        dep_stores,
        db,
    )? {
        Identified::Reuse(outcome) => return Ok(*outcome),
        Identified::Fresh(plan) => plan,
    };
    let Plan {
        mut source,
        source_sha,
        recipe_sha,
        mut log,
        log_path,
        store_path: planned_store,
        rpath: rpath_entries,
    } = plan;
    let workspace = open_workspace(paths, &log_path, &mut log)?;
    let scrub_paths = workspace.scrub_paths;
    let scrub_map = &workspace.scrub_map;
    if recipe.source.kind == "binary" {
        return build_binary(BinaryJob {
            recipe,
            source: &mut source,
            source_sha: &source_sha,
            recipe_sha: &recipe_sha,
            source_path,
            archive_sha256,
            paths,
            log_path: &log_path,
            work: workspace.dir.path(),
            scrub_paths,
            scrub_map,
            log: &mut log,
        });
    }
    let prepared = prepare_build(
        recipe,
        dep_stores,
        workspace.dir.path(),
        &mut source,
        &mut log,
        paths,
    )?;
    let mut envs = base_envs(
        recipe,
        &prepared.stage,
        &prepared.srcdir,
        &rpath_entries,
        &planned_store,
        dep_stores,
        &prepared.deps,
    );
    compiler_envs(&mut envs, scrub_paths, workspace.dir.path());
    refresh_makeflags(&mut envs);
    execute_build(recipe, &prepared, &envs, &rpath_entries, &mut log)?;
    let mut allowed = vec![planned_store.clone()];
    allowed.extend(dep_stores.iter().cloned());
    check_scrubbed(&prepared.stage, scrub_paths, scrub_map, &allowed)?;
    seal(
        SealInputs {
            recipe,
            stage: &prepared.stage,
            store_path: &planned_store,
            source_sha: &source_sha,
            archive_sha256,
            recipe_sha: &recipe_sha,
            rpath: &rpath_entries,
            log_path: &log_path,
            paths,
        },
        &mut log,
    )
}

#[cfg(test)]
mod tests;
