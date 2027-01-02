use anyhow::{bail, Result};
use std::fs;
use std::io::Write;

use crate::archive::{
    close_absolute_links_at, collect_dirs, collect_files, unpack_archive, validate_tree_links,
};
use crate::build_types::{BinaryJob, BuildOutcome};
use crate::recipe::BuildManifest;
use crate::scrub::scrub_stage;

use super::super::{store, unpack_user};
use super::layout::{place_bare_elf, unwrap_single_directory};

pub(crate) fn install_binary(job: BinaryJob<'_>) -> Result<BuildOutcome> {
    let BinaryJob {
        recipe,
        source_path,
        source,
        source_sha,
        recipe_sha,
        archive_sha256,
        paths,
        work,
        scrub_paths,
        scrub_map,
        log,
    } = job;
    let stage = work.join("stage");
    fs::create_dir_all(&stage)?;
    let source_size = fs::metadata(source_path)?.len();
    let headroom = source_size.saturating_add(32 * 1024 * 1024);
    crate::util::ensure_free_space_for(&stage, headroom)?;
    if fs::symlink_metadata(&stage)?.file_type().is_symlink() {
        bail!("binary stage is a symlink; refusing to unpack into it");
    }
    // the unpack runs as the unprivileged account that owns the workspace
    let creds = unpack_user();
    if let Some((uid, gid)) = creds {
        crate::util::chown_tree(work, uid, gid)?;
    }
    let bare_elf = crate::elf::is_elf(source_path);
    if bare_elf {
        place_bare_elf(source_path, &stage, &recipe.source.file)?;
    } else {
        unpack_archive(source, &stage, creds, log)?;
    }
    if let Some((uid, _)) = creds {
        crate::util::stop_build_descendants(uid)?;
        // The unpack account owns the workspace root; do not let it replace
        // the stage while the manager is sealing the store entry.
        crate::util::chown_dir(work, 0, 0)?;
    }
    if fs::symlink_metadata(&stage)?.file_type().is_symlink() {
        bail!("binary stage became a symlink; refusing to package it");
    }
    unwrap_single_directory(&stage)?;
    crate::elf::ensure_compatible_tree(&stage)?;
    crate::progress::enter_phase(2);
    let analysis = match crate::archive_analysis::analyze_stage(&stage, &recipe.package.name) {
        Ok(analysis) => Some(analysis),
        Err(error) => {
            let warning = format!(
                "layout analysis failed ({error:#}); installing the archive as-is; the software may be incompatible or may not run"
            );
            writeln!(log, "analysis warning: {warning}")?;
            crate::util::warn(format_args!("{warning}"));
            None
        }
    };
    if let Some(analysis) = &analysis {
        for warning in &analysis.warnings {
            writeln!(log, "analysis warning: {warning}")?;
            crate::util::warn(format_args!("{warning}"));
        }
        writeln!(
            log,
            "layout {:?}\ncommands {}\nprimary {}\nunits {}\nconfig {}\ndata {}\n",
            analysis.layout,
            analysis.commands.len(),
            analysis.primary.as_deref().unwrap_or("none"),
            analysis.units.len(),
            analysis.config_paths.len(),
            analysis.data_paths.len()
        )?;
        crate::archive_analysis::apply_layout(&stage, analysis)?;
    }
    crate::progress::enter_phase(3);
    crate::progress::set_steps(4);
    // rewrite absolute link targets into the tree, keep the rest
    close_absolute_links_at(&stage, &paths.target_root())?;
    validate_tree_links(&stage, true)?;
    crate::progress::advance_step();
    if let Some(name) = store::wrapper_directory(&stage)? {
        let warning = format!(
            "the archive is wrapped in a single directory ({name}); the command entry may be missing and the software may not run"
        );
        writeln!(log, "analysis warning: {warning}")?;
        crate::util::warn(format_args!("{warning}"));
    }
    if scrub_paths {
        let report = scrub_stage(&stage, scrub_map)?;
        crate::scrub::check_leaks(&report)?;
    }
    if collect_files(&stage)?.is_empty() && collect_dirs(&stage)?.is_empty() {
        bail!("binary package contains no files or directories");
    }
    crate::progress::advance_step();
    let store_path =
        paths.package_store_path(&recipe.package.name, &recipe.package.version, recipe_sha);
    let (setuid, setgid): (&[String], &[String]) = (&recipe.install.setuid, &recipe.install.setgid);
    let files = store::place_store(&stage, &store_path, recipe_sha, setuid, setgid, paths)?;
    crate::progress::advance_step();
    if bare_elf {
        store::mark_store_only(&store_path)?;
    }
    let dirs = collect_dirs(&store_path)?;
    let manifest = BuildManifest::prebuilt(recipe, recipe_sha, source_sha, files)
        .with_dirs(dirs)
        .with_archive_sha256(archive_sha256);
    crate::progress::advance_step();
    writeln!(
        log,
        "binary {}\nstore {}\nfiles {}\nmanifest {}\n",
        source_path.display(),
        store_path.display(),
        manifest.files.len(),
        manifest.digest()?
    )?;
    Ok(BuildOutcome {
        store_path,
        manifest,
    })
}
