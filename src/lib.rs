//! Shared modules for portalisd, tests and shared helpers.
#![allow(dead_code)]
#![allow(unused_imports)]

#[macro_use]
mod json;
pub(crate) mod archive;
mod archive_analysis;
pub(crate) mod build;
pub(crate) mod build_types;
pub(crate) mod cli;
pub(crate) mod clock;
pub(crate) mod commands;
pub(crate) mod db;
pub mod db_schema;
pub(crate) mod derive;
pub(crate) mod distro;
pub(crate) mod elf;
pub(crate) mod error;
pub(crate) mod file_capability;
mod group;
pub(crate) mod host_abi;
pub(crate) mod install;
pub(crate) mod integrity;
pub(crate) mod landlock;
pub(crate) mod links;
pub(crate) mod lsm;
pub mod paths;
pub(crate) mod policy;
pub mod portalisd;
pub(crate) mod proc;
pub(crate) mod recipe;
pub(crate) mod resolve;
pub(crate) mod runtime;
pub(crate) mod scrub;
pub(crate) mod software_profile;
pub(crate) mod stage;
pub(crate) mod steps;
pub(crate) mod store;
pub(crate) mod tar;
pub(crate) mod util;

pub use paths::Paths;
pub(crate) use resolve::ARCH_SEGMENTS;

const BACKUP_RETENTION_DAYS: u64 = 30;

pub fn now() -> String {
    clock::date_time()
}

/// The command-line program name.
pub const COMMAND_NAME: &str = "moirse";
