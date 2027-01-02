use anyhow::{bail, Result};
use std::fs;
use std::io::Write;
use std::path::Path;

use crate::archive::{close_absolute_links_at, collect_dirs, collect_files, validate_tree_links};
use crate::build_types::BuildOutcome;
use crate::paths::Paths;
use crate::recipe::BuildManifest;
use crate::recipe::Recipe;
use crate::util;

use super::super::{build_user, store};

/// Everything the staging area needs to become a store entry.
pub(crate) struct SealInputs<'a> {
    pub(crate) recipe: &'a Recipe,
    pub(crate) stage: &'a Path,
    pub(crate) store_path: &'a Path,
    pub(crate) source_sha: &'a str,
    pub(crate) archive_sha256: &'a str,
    pub(crate) recipe_sha: &'a str,
    pub(crate) rpath: &'a [String],
    pub(crate) paths: &'a Paths,
}

pub(crate) fn seal(inputs: SealInputs<'_>, log: &mut fs::File) -> Result<BuildOutcome> {
    // nothing the build started may still be running while the stage is handled
    // as root, and a step that left a daemon behind is stopped here
    if let Some((uid, _gid)) = build_user() {
        util::stop_build_descendants(uid)?;
    }
    if fs::symlink_metadata(inputs.stage)?.file_type().is_symlink() {
        bail!("build stage became a symlink; refusing to package it");
    }
    close_absolute_links_at(inputs.stage, &inputs.paths.target_root())?;
    validate_tree_links(inputs.stage, true)?;
    if collect_files(inputs.stage)?.is_empty() && collect_dirs(inputs.stage)?.is_empty() {
        bail!("build produced no files or directories in stage");
    }
    let (setuid, setgid): (&[String], &[String]) =
        (&inputs.recipe.install.setuid, &inputs.recipe.install.setgid);
    let files = store::place_store(
        inputs.stage,
        inputs.store_path,
        inputs.recipe_sha,
        setuid,
        setgid,
        inputs.paths,
    )?;

    let manifest =
        BuildManifest::from_recipe(inputs.recipe, inputs.recipe_sha, inputs.source_sha, files)
            .with_dirs(collect_dirs(inputs.store_path)?)
            .with_rpath(inputs.rpath.to_vec())
            .with_archive_sha256(inputs.archive_sha256);

    writeln!(
        log,
        "store {}\nfiles {}\nmanifest {}\n",
        inputs.store_path.display(),
        manifest.files.len(),
        manifest.digest()?
    )?;

    Ok(BuildOutcome {
        store_path: inputs.store_path.to_path_buf(),
        manifest,
    })
}
