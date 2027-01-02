//! File-kind reconciliation, compatibility links and rootfs mapping.

mod links;
mod plan;
pub(crate) use links::*;
pub(crate) use plan::*;
