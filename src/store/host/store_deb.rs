//! Store and download-backed Debian host package lookup.

use anyhow::{bail, Context, Result};
use std::cell::RefCell;
use std::path::{Path, PathBuf};

use super::dpkg::DpkgHost;
use super::types::{HostIndex, HostPackage};
use super::HostLibraryIndex;
use crate::paths::Paths;
use crate::store::depends::{Alternative, Dependency, VersionConstraint};

mod helpers;
pub(crate) use helpers::cached_archive;
pub(crate) use helpers::installed_store_package;
use helpers::{looks_like_package, missing_package_error};

pub(crate) struct StoreDebHost<'a> {
    paths: &'a Paths,
    base: Box<dyn HostIndex>,
    downloads: RefCell<DownloadCache>,
    providers: RefCell<std::collections::BTreeMap<String, String>>,
    batch: Vec<(String, String)>,
}

#[derive(Default)]
pub(super) struct DownloadCache {
    pub(super) directory: Option<tempfile::TempDir>,
    pub(super) archives: Vec<DownloadedArchive>,
    pub(super) extracted: Vec<tempfile::TempDir>,
    pub(super) closure: std::collections::BTreeSet<String>,
}

pub(super) struct DownloadedArchive {
    pub(super) name: String,
    pub(super) version: String,
    pub(super) provides: Vec<Dependency>,
    pub(super) path: PathBuf,
    pub(super) format: crate::store::PackageFormat,
}

mod query;
