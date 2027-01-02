

mod constants;

mod files;
mod header;
mod metadata;
mod read;
mod scripts;
mod types;

pub(crate) use read::{is_package, read_package};
pub(crate) use types::{RpmHost, RpmPackage};
