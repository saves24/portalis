use anyhow::{bail, Context, Result};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::archive::{
    close_absolute_links_at, collect_dirs, collect_files, unpack_archive, validate_tree_links,
};
use crate::build_types::{prune_logs, recipe_hash, BinaryJob, BuildOutcome};
use crate::paths::Paths;
use crate::recipe::{BuildManifest, Recipe};
use crate::scrub::scrub_stage;
use crate::util;

use super::store;
use super::{build_user, dep_lib_dirs, unpack_user, Identified, Plan};

fn source_handle(recipe: &Recipe, source_path: &Path) -> Result<(fs::File, String)> {
    use sha2::{Digest, Sha256};
    use std::io::{Read, Seek, SeekFrom, Write};
    let mut input = std::fs::File::open(source_path)
        .with_context(|| format!("opening {}", source_path.display()))?;
    let temp_dir = std::env::temp_dir();
    let source_size = std::fs::metadata(source_path)
        .map(|meta| meta.len())
        .unwrap_or(0);
    crate::util::ensure_free_space_for(
        &temp_dir,
        source_size
            .saturating_add(16 * 1024 * 1024)
            .max(8 * 1024 * 1024),
    )?;
    // Copy and hash the private source copy in one pass.
    let mut source = tempfile::tempfile().with_context(|| "creating a private source copy")?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = input
            .read(&mut buffer)
            .with_context(|| format!("reading {}", source_path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        source
            .write_all(&buffer[..read])
            .with_context(|| format!("copying {}", source_path.display()))?;
    }
    let source_sha = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    source.seek(SeekFrom::Start(0))?;
    if source_sha != recipe.source.sha256 {
        bail!(
            "source hash mismatch for {}\n  expected {}\n  actual   {}",
            recipe.source.file,
            recipe.source.sha256,
            source_sha
        );
    }
    source.seek(SeekFrom::Start(0))?;
    Ok((source, source_sha))
}

struct LogRequest<'a> {
    recipe: &'a Recipe,
    recipe_path: &'a Path,
    paths: &'a Paths,
    source_path: &'a Path,
    source_sha: &'a str,
    recipe_sha: &'a str,
}

fn open_log(request: LogRequest<'_>) -> Result<(fs::File, PathBuf)> {
    let LogRequest {
        recipe,
        recipe_path,
        paths,
        source_path,
        source_sha,
        recipe_sha,
    } = request;
    let stamp = crate::clock::compact();
    let log_path = paths.logs().join(format!(
        "{}-{}-{}.log",
        recipe.package.name, recipe.package.version, stamp
    ));
    let log_dir = log_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("log path has no parent: {}", log_path.display()))?;
    if let Ok(meta) = fs::symlink_metadata(paths.logs()) {
        if !meta.file_type().is_dir() {
            bail!(
                "build log directory is not a directory: {}",
                paths.logs().display()
            );
        }
    }
    fs::create_dir_all(log_dir)?;
    if !fs::symlink_metadata(log_dir)
        .with_context(|| format!("reading {}", log_dir.display()))?
        .file_type()
        .is_dir()
    {
        bail!(
            "build log directory is not a directory: {}",
            log_dir.display()
        );
    }
    let mut log = crate::util::open_private(&log_path)?;
    prune_logs(
        paths,
        &recipe.package.name,
        &recipe.package.version,
        util::BUILD_LOGS_PER_PACKAGE,
    );
    writeln!(
        log,
        "portalis build {} {}\nrecipe {} ({})\nsource {} ({})",
        recipe.package.name,
        recipe.package.version,
        recipe_path.display(),
        recipe_sha,
        source_path.display(),
        source_sha
    )?;
    for tool in ["tar", "patch", "ldconfig"] {
        let version = crate::util::trusted_program(tool)
            .and_then(|program| {
                Command::new(program)
                    .env_clear()
                    .arg("--version")
                    .output()
                    .ok()
                    .and_then(|out| String::from_utf8(out.stdout).ok())
                    .and_then(|text| text.lines().next().map(|line| line.trim().to_string()))
            })
            .unwrap_or_else(|| "not available".to_string());
        writeln!(log, "tool     {tool}: {version}")?;
    }
    Ok((log, log_path))
}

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
    let (source, source_sha) = source_handle(recipe, source_path)?;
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

/// Unwrap a sole top-level directory from a staged archive, skipping filesystem root names.
fn unwrap_single_directory(stage: &Path) -> Result<()> {
    let Some(name) = store::wrapper_directory(stage)? else {
        return Ok(());
    };
    let wrapper = stage.join(&name);
    for entry in fs::read_dir(&wrapper)
        .with_context(|| format!("reading archive wrapper {}", wrapper.display()))?
    {
        let entry = entry?;
        let destination = stage.join(entry.file_name());
        fs::rename(entry.path(), &destination).with_context(|| {
            format!(
                "moving {} out of archive wrapper {}",
                entry.path().display(),
                wrapper.display()
            )
        })?;
    }
    fs::remove_dir(&wrapper)
        .with_context(|| format!("removing archive wrapper {}", wrapper.display()))?;
    Ok(())
}

fn place_bare_elf(source_path: &Path, stage: &Path, file_name: &str) -> Result<()> {
    let actual = source_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    if actual != file_name {
        bail!("the bare ELF is named {actual}, but the recipe names {file_name}");
    }
    crate::elf::runnable_elf(source_path)?
        .ok_or_else(|| anyhow::anyhow!("{} is not an ELF executable", source_path.display()))?;
    let destination = stage.join(file_name);
    fs::copy(source_path, &destination).with_context(|| {
        format!(
            "copying {} to {}",
            source_path.display(),
            destination.display()
        )
    })?;
    fs::set_permissions(&destination, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("setting the mode of {}", destination.display()))?;
    Ok(())
}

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
