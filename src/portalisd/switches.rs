//! Applies deferred container switches once their previous active container is
//! no longer held open by a process. This is an internal portalisd action and
//! is never exposed as a user command.

use anyhow::Result;

use crate::container::{pending_switch, switch};
use crate::paths::Paths;

/// Returns the number of deferred switches still waiting after one pass.
pub fn apply_pending(paths: &Paths) -> Result<usize> {
    if pending_switch::list(paths)?.is_empty() {
        return Ok(0);
    }
    let _lock = crate::util::lock_state(paths)?;
    let records = pending_switch::list(paths)?;
    for record in &records {
        match switch::switch(paths, &record.selector) {
            Ok(_) => {
                // switch() removes the entry after a successful activation and
                // leaves it in place when the previous container is still busy.
                if pending_switch::list(paths)?
                    .iter()
                    .any(|item| item.selector == record.selector)
                {
                    pending_switch::mark_failed(
                        paths,
                        &record.selector,
                        "previous active container is still in use",
                    )?;
                }
            }
            Err(error) => {
                pending_switch::mark_failed(
                    paths,
                    &record.selector,
                    &format!("{error:#}"),
                )?;
            }
        }
    }
    pending_switch::count(paths)
}
