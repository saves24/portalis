//! Application Groups: logical composition of stores sharing one runtime view.
//!
//! Metadata lives below `/portalis/app_groups`; generation snapshots are
//! maintained after store lifecycle changes. Group state is always derived
//! from the current snapshot, store manifests and integrity checks.

mod declaration;
mod fetch;
mod inspect;
mod model;
mod resolver;
mod snapshot;
mod units;

pub(crate) use fetch::{download_members, missing_required};
pub(crate) use inspect::{inspect, integrity_problems, recover};
pub(crate) use snapshot::sync_after_store_change;
pub(crate) use units::store_unit_takeover;
