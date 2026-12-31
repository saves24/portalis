//! Store tree and CAS verification.
//!
//! Checks every published and archived store against its manifest and verifies
//! CAS references while reporting a structured list of problems.

mod cas;
mod entry;
mod extra;
mod hash_cache;
mod inspect;
mod metadata;

pub(crate) use inspect::{inspect, inspect_cached};


