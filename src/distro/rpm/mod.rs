//! RPM package database adapter.

mod capabilities;
mod dependency;
mod host;
mod package;
mod providers;


pub(crate) use package::{is_package, read_package, RpmHost, RpmPackage};
pub(crate) use providers::{dnf_program, resolve_provider, resolve_providers};

