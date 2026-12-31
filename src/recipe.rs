mod manifest;
mod parse;
mod types;

pub use manifest::{BuildManifest, ManifestDir, ManifestFile};
pub(crate) use types::{known_key, usable_group_name};
pub use types::{Build, Install, PackageInfo, Recipe, Source};

use serde::{Deserialize, Serialize};
use std::fmt;

/// A validated package name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub(crate) struct PackageName(String);

impl PackageName {
    pub(crate) fn parse(name: &str) -> anyhow::Result<Self> {
        if valid_package_name(name) {
            Ok(Self(name.to_string()))
        } else {
            anyhow::bail!("invalid package name: {name:?}")
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PackageName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for PackageName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl PartialEq<str> for PackageName {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl TryFrom<String> for PackageName {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value).map_err(|error| error.to_string())
    }
}

/// Characters a package name may carry through the filesystem and launcher.
fn valid_package_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '.'))
}

