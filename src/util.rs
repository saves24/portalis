//! Shared utility helpers.

pub(crate) mod bwrap;
mod config;
mod fs;
mod hash;
pub(crate) mod host_fs;
mod limits;
mod lock;
pub(crate) mod process;
pub(crate) mod sandbox;
mod users;

pub use config::Conf;
pub(crate) use fs::*;
pub(crate) use hash::*;
pub(crate) use limits::apply_limits;
pub(crate) use limits::ensure_free_space;
pub(crate) use limits::ensure_free_space_for;
pub use limits::{build_timeout_seconds, default_limits, set_limits, Limits};
pub(crate) use lock::*;
pub(crate) use process::{become_subreaper, stop_build_descendants, trusted_program};
pub use process::{jobs, run_logged_as, set_jobs};
pub use sandbox::{build_confinement, sandbox_enabled, SandboxPolicy};
pub(crate) use users::*;

/// Build logs kept per package.
pub const BUILD_LOGS_PER_PACKAGE: usize = 50;

pub const BUILD_UID: u32 = 65534;
pub const BUILD_GID: u32 = 65534;

