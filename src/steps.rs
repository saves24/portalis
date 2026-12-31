//! Dispatching a recipe's build steps for the supported build systems.

use crate::recipe::Recipe;
use crate::util;
use anyhow::{anyhow, Result};
use std::fs;
use std::io::Write;
use std::path::Path;

/// Returns the configured build parallelism.
fn parallel_jobs() -> usize {
    util::jobs()
}

/// One build-step dispatch: recipe, source, staging and sandbox inputs.
pub(crate) struct BuildStep<'a> {
    pub(crate) recipe: &'a Recipe,
    pub(crate) srcdir: &'a Path,
    pub(crate) stage_s: String,
    pub(crate) prefix_s: String,
    pub(crate) envs: &'a [(&'a str, String)],
    pub(crate) rpath_entries: &'a [String],
    pub(crate) creds: Option<(u32, u32)>,
    pub(crate) policy: &'a util::SandboxPolicy,
    pub(crate) log: &'a mut fs::File,
}

fn run_autotools(step: BuildStep<'_>) -> Result<()> {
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

fn run_meson(step: BuildStep<'_>) -> Result<()> {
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

fn run_cmake(step: BuildStep<'_>) -> Result<()> {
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

fn run_python(step: BuildStep<'_>) -> Result<()> {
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

fn run_go(step: BuildStep<'_>) -> Result<()> {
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

fn run_cargo(step: BuildStep<'_>) -> Result<()> {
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
    // checked before the build step runs
    if !cargo_declares_a_binary(srcdir) {
        anyhow::bail!(
            "build.system = cargo needs a binary crate: no src/main.rs and no [[bin]] in Cargo.toml; use system = custom with an explicit install step"
        );
    }
    let mut args = vec!["build".to_string(), "--release".to_string()];
    args.extend(recipe.build.args.iter().cloned());
    let mut cargo_env = envs.to_vec();
    cargo_env.push(("CARGO_BUILD_JOBS", parallel_jobs().to_string()));
    util::run_logged_as("cargo", &args, srcdir, log, &cargo_env, creds, Some(policy))?;
    let root = format!("{stage_s}{prefix_s}");
    let (install_args, skipped) = install_arguments(&root, &recipe.build.args);
    for argument in skipped {
        writeln!(log, "note     {argument} is not passed to cargo install")?;
    }
    util::run_logged_as(
        "cargo",
        &install_args,
        srcdir,
        log,
        &cargo_env,
        creds,
        Some(policy),
    )?;
    writeln!(log, "cargo install finished into {stage_s}")?;
    Ok(())
}

pub(crate) fn run_build_steps(step: BuildStep<'_>) -> Result<()> {
    util::set_jobs(parallel_jobs());
    let system = step.recipe.build.system.clone();
    let total = match system.as_str() {
        "autotools" => {
            let needs_autoreconf = !step.srcdir.join("configure").is_file()
                && step.srcdir.join("configure.ac").is_file();
            if needs_autoreconf {
                4
            } else {
                3
            }
        }
        "meson" | "cmake" => 3,
        "cargo" => 2,
        "python" | "go" => 1,
        "custom" => step.recipe.build.args.len(),
        _ => 0,
    };
    crate::progress::set_steps(total);
    match system.as_str() {
        "autotools" => run_autotools(step),
        "meson" => run_meson(step),
        "cargo" => run_cargo(step),
        "cmake" => run_cmake(step),
        "python" => run_python(step),
        "go" => run_go(step),
        "custom" => {
            let BuildStep {
                recipe,
                srcdir,
                envs,
                creds,
                policy,
                log,
                ..
            } = step;
            for command in &recipe.build.args {
                util::run_logged_as(
                    "sh",
                    &["-c".to_string(), command.clone()],
                    srcdir,
                    log,
                    envs,
                    creds,
                    Some(policy),
                )?;
            }
            Ok(())
        }
        other => Err(anyhow!("unsupported build system {other}")),
    }
}

/// The flag an argument carries, without its value.
fn flag_of(argument: &str) -> &str {
    argument.split('=').next().unwrap_or(argument)
}

/// True when the argument is a flag that takes a value, repeatable per cargo.
fn takes_value(argument: &str) -> bool {
    const TAKES_VALUE: [&str; 7] = [
        "--features",
        "-F",
        "--target",
        "--config",
        "--profile",
        "--package",
        "-p",
    ];
    TAKES_VALUE.contains(&flag_of(argument))
}

/// True when `cargo install` accepts the argument.
fn install_accepts(argument: &str) -> bool {
    const FLAGS: [&str; 3] = ["--no-default-features", "--all-features", "--offline"];
    takes_value(argument) || FLAGS.contains(&flag_of(argument))
}

/// `cargo install` arguments: the baseline plus the recipe flags it accepts and
/// does not already carry. The second value lists what was dropped.
fn install_arguments(root: &str, recipe_args: &[String]) -> (Vec<String>, Vec<String>) {
    let mut kept: Vec<String> = vec![
        "install".to_string(),
        "--path".to_string(),
        ".".to_string(),
        "--root".to_string(),
        root.to_string(),
        "--locked".to_string(),
        "--force".to_string(),
        "--no-track".to_string(),
    ];
    let mut skipped = Vec::new();
    for argument in recipe_args {
        // Cargo merges repeated value flags (--features=a --features=b); only a
        // boolean that is already present counts as a duplicate.
        let duplicate =
            !takes_value(argument) && kept.iter().any(|kept| flag_of(kept) == flag_of(argument));
        if !install_accepts(argument) || duplicate {
            skipped.push(argument.clone());
            continue;
        }
        kept.push(argument.clone());
    }
    (kept, skipped)
}

/// True when the crate ships a binary: `src/main.rs`, a file in `src/bin`, or a
/// `[[bin]]` section.
fn cargo_declares_a_binary(srcdir: &std::path::Path) -> bool {
    if srcdir.join("src/main.rs").exists() {
        return true;
    }
    if let Ok(entries) = std::fs::read_dir(srcdir.join("src/bin")) {
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if path.is_file() && name.ends_with(".rs") {
                return true;
            }
            if path.is_dir() && path.join("main.rs").exists() {
                return true;
            }
        }
    }
    std::fs::read_to_string(srcdir.join("Cargo.toml"))
        .map(|text| text.lines().any(|line| line.trim() == "[[bin]]"))
        .unwrap_or(false)
}

