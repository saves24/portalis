use anyhow::{bail, Context, Result};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::build_types::prune_logs;
use crate::paths::Paths;
use crate::recipe::Recipe;
use crate::util;

pub(super) struct LogRequest<'a> {
    pub(super) recipe: &'a Recipe,
    pub(super) recipe_path: &'a Path,
    pub(super) paths: &'a Paths,
    pub(super) source_path: &'a Path,
    pub(super) source_sha: &'a str,
    pub(super) recipe_sha: &'a str,
}

pub(super) fn open_log(request: LogRequest<'_>) -> Result<(fs::File, PathBuf)> {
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
