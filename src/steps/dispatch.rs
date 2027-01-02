//! Build-step dispatch and shared step context.

use crate::recipe::Recipe;
use crate::util;
use anyhow::{anyhow, Result};
use std::fs;
use std::path::Path;

use super::cargo::run_cargo;
use super::configure::{run_autotools, run_cmake, run_meson};
use super::gn::run_gn;
use super::languages::{run_go, run_python};

/// Returns the configured build parallelism.
pub(super) fn parallel_jobs() -> usize {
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
        "gn" => 3,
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
        "gn" => run_gn(step),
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
