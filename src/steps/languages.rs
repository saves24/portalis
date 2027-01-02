//! Language package-manager build steps: python and go.

use crate::util;
use anyhow::Result;
use std::fs;

use super::dispatch::BuildStep;

pub(super) fn run_python(step: BuildStep<'_>) -> Result<()> {
    let BuildStep {
        recipe,
        srcdir,
        stage_s,
        prefix_s,
        envs,
        creds,
        policy,
        log,
        ..
    } = step;
    let mut args = vec![
        "-m".to_string(),
        "pip".to_string(),
        "install".to_string(),
        "--no-deps".to_string(),
        "--no-build-isolation".to_string(),
        "--root".to_string(),
        stage_s,
        "--prefix".to_string(),
        prefix_s.clone(),
    ];
    args.extend(recipe.build.args.iter().cloned());
    args.push(".".to_string());
    util::run_logged_as("python3", &args, srcdir, log, envs, creds, Some(policy))
}

pub(super) fn run_go(step: BuildStep<'_>) -> Result<()> {
    let BuildStep {
        recipe,
        srcdir,
        stage_s,
        prefix_s,
        envs,
        creds,
        policy,
        log,
        ..
    } = step;
    let bin_dir = format!("{stage_s}{prefix_s}/bin");
    fs::create_dir_all(&bin_dir)?;
    if let Some((uid, gid)) = creds {
        crate::util::chown_dir(std::path::Path::new(&bin_dir), uid, gid)?;
    }
    let mut go_env = envs.to_vec();
    go_env.push(("GOBIN", bin_dir));
    let mut args = vec!["install".to_string()];
    args.extend(recipe.build.args.iter().cloned());
    args.push("./...".to_string());
    util::run_logged_as("go", &args, srcdir, log, &go_env, creds, Some(policy))
}
