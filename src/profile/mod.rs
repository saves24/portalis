//! Portalis Profile / Generation model.
mod gc;
mod generation;
mod host_integration;
mod host_links;
mod inspect;
mod model;
mod state;
mod tree;
mod var_dirs;

pub(crate) use gc::protected_store_ids;
pub(crate) use generation::{
    active_store_id, active_store_ids, generation_rows, has_current_generation, reconcile,
    repair_current, rollback_generation, switch_generation, sync_after_store_change,
    sync_after_store_change_with, wipe_generations,
};
pub(crate) use inspect::{inspect, integrity_problems, recover};
pub(crate) use model::{profile_name, read_current_manifest};
pub(crate) use var_dirs::{cleanup_empty_profile, cleanup_unused, read_skipped};
