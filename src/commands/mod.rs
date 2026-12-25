//! Shared maintenance commands.

pub(crate) mod install;

mod config;
mod doctor;
pub(crate) mod profile;

pub(crate) use config::run as config;
pub(crate) use doctor::doctor;
