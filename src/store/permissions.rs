//! Store-internal path ownership and mode policy (minimal compatibility layer).

use anyhow::Result;
use std::path::Path;

use super::plan::StorePlan;

pub(crate) fn validate_plan_permissions_scope(_plan: &StorePlan, _user_scope: bool) -> Result<()> {
    Ok(())
}

pub(crate) fn validate_assembled_permissions_scope(
    _plan: &StorePlan,
    _root: &Path,
    _user_scope: bool,
) -> Result<()> {
    Ok(())
}

