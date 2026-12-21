//! Live-tree links: creating them safely and repairing the ones a transaction missed.

#[cfg(test)]
thread_local! {
    pub(crate) static FAIL_NEXT_LINK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(crate) static CRASH_AFTER_STAGING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

mod live;
mod safe;

#[cfg(test)]
mod tests;

pub(crate) use live::{copy_into_live, ensure_live_dir, live_path, remove_in_live, try_live_path};
#[cfg(test)]
pub(crate) use live::{resolved_live_target, writable_parents};
pub(crate) use safe::{remove_stale_staging_links, restore_backup, safe_symlink};
