//! Cargo build steps and install-argument filtering.

use crate::util;
use anyhow::Result;
use std::io::Write;

use super::dispatch::{parallel_jobs, BuildStep};

pub(super) fn run_cargo(step: BuildStep<'_>) -> Result<()> {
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
pub(super) fn install_accepts(argument: &str) -> bool {
    const FLAGS: [&str; 3] = ["--no-default-features", "--all-features", "--offline"];
    takes_value(argument) || FLAGS.contains(&flag_of(argument))
}

/// `cargo install` arguments: the baseline plus the recipe flags it accepts and
/// does not already carry. The second value lists what was dropped.
pub(super) fn install_arguments(root: &str, recipe_args: &[String]) -> (Vec<String>, Vec<String>) {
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
pub(super) fn cargo_declares_a_binary(srcdir: &std::path::Path) -> bool {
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
