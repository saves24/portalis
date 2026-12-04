//! Chores around a build: the ceilings a step runs under.
use anyhow::{Context, Result};
use std::path::Path;

use crate::paths::Paths;
use crate::util;

/// Applies the build ceilings: half of this machine by default, a configured
/// value, or no ceiling when that value is zero.
pub(super) fn apply_resource_limits(paths: &Paths, work: &Path) -> Result<util::Limits> {
    let mut limits = util::default_limits(work);
    let conf = util::load_conf(&paths.config_file())?;
    // A value that cannot be read stops the build.
    let number = |key: &str| -> Result<Option<u64>> {
        match conf.get(key) {
            None => Ok(None),
            Some(raw) => raw
                .trim()
                .parse::<u64>()
                .map(Some)
                .with_context(|| format!("{key} must be a number, found {raw}")),
        }
    };
    if let Some(mb) = number("build.limit_memory_mb")? {
        limits.address_space = mb
            .checked_mul(1024 * 1024)
            .ok_or_else(|| anyhow::anyhow!("build.limit_memory_mb is too large"))?;
    }
    if let Some(mb) = number("build.limit_file_mb")? {
        limits.file_size = mb
            .checked_mul(1024 * 1024)
            .ok_or_else(|| anyhow::anyhow!("build.limit_file_mb is too large"))?;
    }
    if let Some(seconds) = number("build.limit_cpu_seconds")? {
        limits.cpu_seconds = seconds;
    }
    if let Some(count) = number("build.limit_open_files")? {
        limits.open_files = count;
    }
    if let Some(count) = number("build.limit_processes")? {
        limits.processes = count;
    }
    if let Some(jobs) = number("build.jobs")? {
        util::set_jobs(jobs as usize);
    }
    util::set_limits(limits);
    Ok(limits)
}
