//! Static analysis of prebuilt archive layouts and command candidates.
//!
//! The analysis never executes archive content and only produces an in-memory
//! layout plan used by the normal install transaction.

mod analyze;
mod entries;
mod layout;
mod types;
mod units;

pub(crate) use analyze::analyze_stage;
pub(crate) use layout::apply_layout;

pub(crate) use units::unit_exec_paths;

