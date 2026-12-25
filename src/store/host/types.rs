//! Host package lookup traits and package records.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::store::depends::{Dependency, VersionConstraint};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HostPackage {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) depends: Vec<Dependency>,
    #[serde(skip)]
    pub(crate) files: Vec<PathBuf>,
    #[serde(skip)]
    pub(crate) root: Option<PathBuf>,
}

pub(crate) trait HostIndex {
    fn package(
        &self,
        name: &str,
        constraint: Option<&VersionConstraint>,
    ) -> Result<Option<HostPackage>>;

    fn prefetch(&self, _requirements: &[String]) {}

    fn architecture(&self) -> Result<String> {
        Ok(match std::env::consts::ARCH {
            "x86_64" => "amd64".to_string(),
            "aarch64" => "arm64".to_string(),
            "x86" => "i386".to_string(),
            architecture => architecture.to_string(),
        })
    }

    fn build_profiles(&self) -> Result<std::collections::BTreeSet<String>> {
        Ok(std::env::var("DEB_BUILD_PROFILES")
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_string)
            .collect())
    }

    /// True when `package` can resolve package names through a native database.
    fn uses_packages(&self) -> bool {
        true
    }

    /// Host library files used when the native package database is unavailable.
    fn libraries(&self) -> Result<Vec<PathBuf>> {
        Ok(Vec::new())
    }

    /// Finds the host package that owns a file, when the host can answer it.
    fn file_owner(&self, _path: &Path) -> Result<Option<String>> {
        Ok(None)
    }
}
