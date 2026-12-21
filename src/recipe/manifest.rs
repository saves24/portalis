//! The manifest that records what a finished build produced.
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

use super::*;

/// Canonical digest input: everything that determines the output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildManifest {
    pub name: String,
    pub version: String,
    pub recipe_sha256: String,
    pub source_sha256: String,
    /// Digest of the original archive, before a DEB payload is unpacked.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub archive_sha256: String,
    #[serde(default)]
    pub rpath: Vec<String>,
    /// The confinement the build steps ran under: bubblewrap, landlock or none.
    #[serde(default)]
    pub confinement: String,
    pub files: Vec<ManifestFile>,
    #[serde(default)]
    pub dirs: Vec<ManifestDir>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestFile {
    pub path: String,
    pub sha256: String,
    /// File mode bits (07777) recorded at build time.
    #[serde(default)]
    pub mode: u32,
    /// Relative target when the package ships a symbolic link.
    #[serde(default)]
    pub link: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestDir {
    pub path: String,
    /// Directory mode bits (0777) recorded before activation.
    #[serde(default)]
    pub mode: u32,
}

/// Bounds for a manifest.
const MAX_MANIFEST_FILES: usize = 200_000;
const MAX_MANIFEST_BYTES: usize = 64 * 1024 * 1024;

impl BuildManifest {
    /// The manifest of a build that ran from this recipe.
    pub(crate) fn from_recipe(
        recipe: &Recipe,
        recipe_sha: &str,
        source_sha: &str,
        files: Vec<ManifestFile>,
    ) -> Self {
        Self {
            name: recipe.package.name.clone(),
            version: recipe.package.version.clone(),
            recipe_sha256: recipe_sha.to_string(),
            source_sha256: source_sha.to_string(),
            archive_sha256: String::new(),
            rpath: Vec::new(),
            confinement: crate::util::build_confinement().to_string(),
            files,
            dirs: Vec::new(),
        }
    }

    /// The manifest of a package that arrived already built.
    pub(crate) fn prebuilt(
        recipe: &Recipe,
        recipe_sha: &str,
        source_sha: &str,
        files: Vec<ManifestFile>,
    ) -> Self {
        Self {
            name: recipe.package.name.clone(),
            version: recipe.package.version.clone(),
            recipe_sha256: recipe_sha.to_string(),
            source_sha256: source_sha.to_string(),
            archive_sha256: String::new(),
            rpath: Vec::new(),
            confinement: "none".to_string(),
            files,
            dirs: Vec::new(),
        }
    }

    pub(crate) fn with_rpath(mut self, rpath: Vec<String>) -> Self {
        self.rpath = rpath;
        self
    }

    pub(crate) fn with_archive_sha256(mut self, archive_sha256: &str) -> Self {
        self.archive_sha256 = archive_sha256.to_string();
        self
    }

    pub(crate) fn with_dirs(mut self, dirs: Vec<ManifestDir>) -> Self {
        self.dirs = dirs;
        self
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        let mut sorted = self.clone();
        sorted.files.sort_by(|a, b| a.path.cmp(&b.path));
        sorted.dirs.sort_by(|a, b| a.path.cmp(&b.path));
        if sorted.files.len() + sorted.dirs.len() > MAX_MANIFEST_FILES {
            bail!(
                "manifest has {} entries, limit is {}",
                sorted.files.len() + sorted.dirs.len(),
                MAX_MANIFEST_FILES
            );
        }
        let bytes = serde_json::to_vec(&sorted)?;
        if bytes.len() > MAX_MANIFEST_BYTES {
            bail!(
                "manifest is {} bytes, limit is {}",
                bytes.len(),
                MAX_MANIFEST_BYTES
            );
        }
        Ok(bytes)
    }

    pub fn digest(&self) -> Result<String> {
        Ok(crate::util::sha256_bytes(&self.canonical_bytes()?))
    }
}
