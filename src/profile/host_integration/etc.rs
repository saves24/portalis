//! /etc synchronization, target validation and source verification.

mod paths;
mod state;
mod sync;

pub(crate) use sync::sync_etc;
