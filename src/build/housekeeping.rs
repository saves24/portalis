//! Chores around a build: the ceilings a step runs under.
use anyhow::Result;
use std::path::Path;

use crate::paths::Paths;
use crate::util;

/// Applies the default build ceilings.
pub(super) fn apply_resource_limits(_paths: &Paths, work: &Path) -> Result<util::Limits> {
    let limits = util::default_limits(work);
    util::set_limits(limits);
    Ok(limits)
}
