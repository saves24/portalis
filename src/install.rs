//! Internal helpers shared by store installation and recovery.

pub(crate) mod journal;
mod links;
pub(crate) mod operations;

use crate::paths::Paths;
use crate::util::WriteLock;
use anyhow::Result;

/// Reconciles store state after interrupted removal/install operations.
pub(crate) fn recover_after_remove(paths: &Paths, lock: &WriteLock) -> Result<()> {
    crate::store::install::reconcile_pending_profile(paths, lock)?;
    crate::profile::reconcile(paths, lock)
}

/// The single recovery sequence every CLI write command runs before mutating.
pub(crate) fn recover_before_write(paths: &Paths, lock: &WriteLock) -> Result<()> {
    crate::store::remove::recover_pending(paths)?;
    recover_after_remove(paths, lock)
}
