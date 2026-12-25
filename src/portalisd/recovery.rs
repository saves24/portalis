//! Recovery entry points for portalisd.

use anyhow::Result;

use crate::paths::Paths;

/// Replays interrupted store mutation records under the caller's lock.
pub fn recover_under_init_lock(paths: &Paths) -> Result<usize> {
    crate::store::remove::recover_pending(paths)?;
    let cleaned = crate::profile::recover(paths)?;
    Ok(cleaned)
}

/// Takes the same write lock as CLI writers, then replays interrupted records.
pub fn recover(paths: &Paths) -> Result<usize> {
    if !paths.data_root().join(".initialized").is_file() {
        return Ok(0);
    }
    let _lock = crate::util::lock_state(paths)?;
    let cleaned = recover_under_init_lock(paths)?;
    crate::store::install::reconcile_pending_profile(paths, &_lock)?;
    crate::profile::reconcile(paths, &_lock)?;
    Ok(cleaned)
}
