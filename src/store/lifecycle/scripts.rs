//! Lifecycle execution, hooks and format-specific scripts.

mod copy;
mod install;
mod prepare;
use prepare::prepare_lifecycle;
mod upgrade;
pub(crate) use install::execute_install;
pub(crate) use upgrade::run_old_upgrade_lifecycle;
mod remove;
use anyhow::Result;
pub(crate) use copy::copy_store_root;
pub(crate) use remove::run_remove_lifecycle;
use std::path::Path;
use std::time::Instant;

use super::format::{format_name, run_format_lifecycle};
use super::reconcile::{align_stage_var_dirs, command_compat_links, reconcile_plan};
use super::sandbox::Sandbox;
use super::types::*;

#[derive(Clone, Copy, Debug)]
pub(super) enum Operation {
    Install,
    Upgrade,
    Remove,
}

#[derive(Debug, Clone)]
pub(crate) enum LifecycleMode {
    Install,
    Upgrade { old_version: String },
}

pub(crate) fn runtime_available() -> bool {
    crate::util::trusted_program("bwrap").is_some()
}

pub(super) fn require_lifecycle_runtime(
    operation: &str,
    lifecycle: &PackageLifecycle,
) -> Result<bool> {
    if runtime_available() {
        return Ok(true);
    }
    crate::util::warn(format_args!(
        "no isolation runtime available; skipping lifecycle scripts for package {operation} {} {}",
        lifecycle.name, lifecycle.version
    ));
    Ok(false)
}
