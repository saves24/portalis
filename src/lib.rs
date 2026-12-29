//! Shared modules for the CLI, the management daemon and pstratum.

#[macro_use]
mod json;
pub(crate) mod archive;
// Bundle feature is unfinished: CLI is hidden/disabled, internal code kept for later.
// The allow below is only needed while the CLI is disabled; remove it once the feature is complete.
mod archive_analysis;
pub(crate) mod build;
pub(crate) mod build_types;
#[allow(dead_code)]
pub(crate) mod bundle;
pub(crate) mod cli;
pub mod cli_main;
pub(crate) mod clock;
pub(crate) mod commands;
pub(crate) mod db;
pub mod db_schema;
pub(crate) mod derive;
pub(crate) mod distro;
pub(crate) mod elf;
pub(crate) mod error;
pub(crate) mod file_capability;
pub(crate) mod host_abi;
pub(crate) mod install;
pub(crate) mod integrity;
pub(crate) mod landlock;
pub(crate) mod links;
pub(crate) mod lsm;
pub mod paths;
pub mod pax;
pub(crate) mod policy;
pub mod portalisd;
pub(crate) mod proc;
pub(crate) mod profile;
pub(crate) mod progress;
pub(crate) mod recipe;
pub(crate) mod resolve;
pub(crate) mod runtime;
pub(crate) mod scrub;
pub(crate) mod stage;
pub(crate) mod steps;
pub(crate) mod store;
pub(crate) mod tar;
pub(crate) mod usrmerge;
pub(crate) mod usrmerge_core;
pub(crate) mod util;

pub use paths::Paths;
pub(crate) use resolve::ARCH_SEGMENTS;

pub fn now() -> String {
    clock::date_time()
}

/// The command-line program name.
pub const COMMAND_NAME: &str = "moirse";
