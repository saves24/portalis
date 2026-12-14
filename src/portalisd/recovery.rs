//! Internal journal replay entry points for portalisd.
//!
//! The CLI and portalisd share the same recovery implementation from
//! `install::recovery`; portalisd only supplies the root-only lock boundary.

use anyhow::{Context, Result};

use crate::db::{Access, Db};
use crate::paths::Paths;

/// Replays interrupted activation/operation records. The caller must already
/// hold `/etc/portalis/write.lock` exclusively (InitLock or lock_state); this
/// is the same external lock used by `util::lock_state` and CLI writers.
pub fn recover_under_init_lock(paths: &Paths) -> Result<usize> {
    let db = Db::open(paths, Access::Write)
        .with_context(|| format!("opening {}", paths.db_file().display()))?;
    crate::install::recovery::recover_before_write(paths, &db, false)
}

/// Takes the same write lock as CLI writers, then replays interrupted records.
pub fn recover(paths: &Paths) -> Result<usize> {
    // Maintenance must not recreate a missing data root or state directory;
    // initialization is the only path allowed to create the skeleton.
    if !paths.data_root().join(".initialized").is_file() {
        return Ok(0);
    }
    let _lock = crate::util::lock_state(paths)?;
    recover_under_init_lock(paths)
}
