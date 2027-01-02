//! Configure-based build systems: autotools, meson and cmake.

use crate::util;
use anyhow::Result;

use super::dispatch::{parallel_jobs, BuildStep};

pub(super) fn run_autotools(step: BuildStep<'_>) -> Result<()> {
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
    if !srcdir.join("configure").is_file() && srcdir.join("configure.ac").is_file() {
        util::run_logged_as(
            "autoreconf",
            &["-fi".to_string()],
            srcdir,
            log,
            envs,
            creds,
            Some(policy),
        )?;
    }
    let mut args = vec![format!("--prefix={prefix_s}")];
    args.extend(recipe.build.args.iter().cloned());
    util::run_logged_as("./configure", &args, srcdir, log, envs, creds, Some(policy))?;
    util::run_logged_as(
        "make",
        &[format!("-j{}", parallel_jobs())],
        srcdir,
        log,
        envs,
        creds,
        Some(policy),
    )?;
    util::run_logged_as(
        "make",
        &["install".to_string(), format!("DESTDIR={stage_s}")],
        srcdir,
        log,
        envs,
        creds,
        Some(policy),
    )
}

pub(super) fn run_meson(step: BuildStep<'_>) -> Result<()> {
    let BuildStep {
        recipe,
        srcdir,
        stage_s,
        prefix_s,
        envs,
        rpath_entries,
        creds,
        policy,
        log,
    } = step;
    let build_dir = srcdir.join("build-portalis");
    let mut setup = vec![
        "setup".to_string(),
        build_dir.to_string_lossy().to_string(),
        format!("--prefix={prefix_s}"),
        "--buildtype=release".to_string(),
    ];
    if !rpath_entries.is_empty() {
        let flags = rpath_entries
            .iter()
            .map(|p| format!("-Wl,-rpath,{p}"))
            .collect::<Vec<_>>()
            .join(" ")
            + " -Wl,--enable-new-dtags";
        setup.push(format!("-Dc_link_args={flags}"));
        setup.push(format!("-Dcpp_link_args={flags}"));
    }
    setup.extend(recipe.build.args.iter().cloned());
    util::run_logged_as("meson", &setup, srcdir, log, envs, creds, Some(policy))?;
    let jobs = format!("-j{}", parallel_jobs());
    util::run_logged_as(
        "ninja",
        &[
            "-C".to_string(),
            build_dir.to_string_lossy().to_string(),
            jobs.clone(),
        ],
        srcdir,
        log,
        envs,
        creds,
        Some(policy),
    )?;
    util::run_logged_as(
        "env",
        &[
            format!("DESTDIR={stage_s}"),
            "ninja".to_string(),
            "-C".to_string(),
            build_dir.to_string_lossy().to_string(),
            jobs,
            "install".to_string(),
        ],
        srcdir,
        log,
        envs,
        creds,
        Some(policy),
    )
}

pub(super) fn run_cmake(step: BuildStep<'_>) -> Result<()> {
    let BuildStep {
        recipe,
        srcdir,
        prefix_s,
        envs,
        creds,
        policy,
        log,
        ..
    } = step;
    let build_dir = srcdir.join("build-portalis");
    let build_dir_text = build_dir.to_string_lossy().to_string();
    let mut configure = vec![
        "-S".to_string(),
        ".".to_string(),
        "-B".to_string(),
        build_dir_text.clone(),
        format!("-DCMAKE_INSTALL_PREFIX={prefix_s}"),
    ];
    configure.extend(recipe.build.args.iter().cloned());
    util::run_logged_as("cmake", &configure, srcdir, log, envs, creds, Some(policy))?;
    let jobs = format!("-j{}", parallel_jobs());
    util::run_logged_as(
        "cmake",
        &["--build".to_string(), build_dir_text.clone(), jobs],
        srcdir,
        log,
        envs,
        creds,
        Some(policy),
    )?;
    util::run_logged_as(
        "cmake",
        &[
            "--install".to_string(),
            build_dir_text,
            "--prefix".to_string(),
            prefix_s,
        ],
        srcdir,
        log,
        envs,
        creds,
        Some(policy),
    )
}
