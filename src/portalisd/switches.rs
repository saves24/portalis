//! Applies deferred store switches once their previous active store is
//! no longer held open by a process. This is an internal portalisd action and
//! is never exposed as a user command.

use anyhow::Result;

use crate::paths::Paths;
use crate::store::{pending_switch, switch};

/// Returns the number of deferred switches still waiting after one pass.
pub fn apply_pending(paths: &Paths) -> Result<usize> {
    if pending_switch::list(paths)?.is_empty() {
        return Ok(0);
    }
    let _lock = crate::util::lock_state(paths)?;
    let records = pending_switch::list(paths)?;
    for record in &records {
        match switch::switch(paths, &record.selector) {
            Ok(_) => {}
            Err(error) => {
                pending_switch::mark_failed(paths, &record.selector, &format!("{error:#}"))?;
                let attempts = pending_switch::list(paths)?
                    .iter()
                    .find(|item| item.selector == record.selector)
                    .map(|item| item.attempts)
                    .unwrap_or(0);
                if attempts >= 3 {
                    pending_switch::remove(paths, &record.selector)?;
                }
            }
        }
    }
    pending_switch::count(paths)
}
