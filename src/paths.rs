//! Filesystem locations used by Portalis.
//!
//! Implementation is split into responsibility-focused submodules; this module
//! keeps the public surface and re-exports.

mod accessors;
mod constants;
mod detect;
mod layout;
mod mapping;
mod model;

pub use constants::{
    ARCHIVE_CONFIGS_DIR, ARCHIVE_DIR, ARCHIVE_STORES_DIR, BUILDS_DIR, CONFIG_NAME, DB_DIR,
    DEFAULT_BUILD_SYSTEM, DEFAULT_PREFIX, ETC_DIR, HOST_DEPS_DIR, OPERATION_JOURNAL_PREFIX,
    RECOVERY_DIR, STATE_DIR, STORES_DIR, STORE_PATH, VAR_ROOT,
};

pub use model::{Paths, Scope};

