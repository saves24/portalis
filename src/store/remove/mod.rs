//! Removes persisted application stores selected by selector or `all`.

mod entries;
mod model;
mod recovery;
mod transaction;


pub(crate) use entries::remove_entries;
pub(crate) use model::{remove_all, validate_active_entry};
pub(crate) use recovery::recover_pending;

