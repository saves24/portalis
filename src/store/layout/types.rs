//! Store layout records, manifest type and selector parsing.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::store::plan::StorePlan;

pub use crate::runtime::protocol::RuntimePolicy;

/// True for a manifest store id: 1..=64 ASCII alphanumerics or `.` `-` `_`.
pub(crate) fn is_valid_manifest_store_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// True when `id` is a safe removal-journal store identifier.
pub(crate) fn is_valid_removal_id(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && !id.starts_with('.')
        && id.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
        })
}

/// An identifier for a published store or publication journal field.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub(crate) struct StoreId(String);

impl StoreId {
    pub(crate) fn parse(id: &str) -> Result<Self> {
        if id.is_empty() || id == "." || id == ".." || id.contains('/') || id.contains('\0') {
            anyhow::bail!("invalid store id: {id:?}");
        }
        Ok(Self(id.to_string()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for StoreId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for StoreId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl PartialEq<str> for StoreId {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for StoreId {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<StoreId> for &str {
    fn eq(&self, other: &StoreId) -> bool {
        *self == other.0
    }
}

impl TryFrom<String> for StoreId {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value).map_err(|error| error.to_string())
    }
}

impl PartialEq<String> for StoreId {
    fn eq(&self, other: &String) -> bool {
        &self.0 == other
    }
}

impl PartialEq<StoreId> for String {
    fn eq(&self, other: &StoreId) -> bool {
        self == &other.0
    }
}

impl From<&str> for StoreId {
    fn from(value: &str) -> Self {
        Self::parse(value).expect("valid store id")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Manifest {
    pub(crate) id: String,
    pub(crate) archive_sha256: String,
    pub(crate) entry: Option<String>,
    #[serde(default)]
    pub(crate) commands: Vec<String>,
    #[serde(default)]
    pub(crate) host_entry: Option<String>,
    pub(crate) plan: StorePlan,
    #[serde(default)]
    pub(crate) runtime_capability: Option<crate::store::detect::RuntimeCapability>,
    #[serde(default = "default_payload_cas")]
    pub(crate) payload_cas: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) plan_fingerprint: Option<String>,
    #[serde(default)]
    pub(crate) runtime: RuntimePolicy,
}

fn default_payload_cas() -> bool {
    true
}

impl Manifest {
    /// Plan entries belonging to this store's package: entries without a
    /// package attribution, plus entries owned by the manifest's package.
    /// Dependency-layer entries from other packages are filtered out.
    pub(crate) fn package_entries(&self) -> impl Iterator<Item = &crate::store::plan::PlanEntry> {
        let name = self.plan.metadata.name.as_str();
        self.plan.entries.iter().filter(move |entry| {
            entry
                .package
                .as_deref()
                .is_none_or(|package| package == name)
        })
    }

    /// CAS blob references of file entries, when the payload lives in CAS.
    pub(crate) fn cas_references(&self) -> impl Iterator<Item = &str> {
        let payload_cas = self.payload_cas;
        self.plan.entries.iter().filter_map(move |entry| {
            if !payload_cas {
                return None;
            }
            match &entry.kind {
                crate::store::plan::PlanEntryKind::File { sha256 } => Some(sha256.as_str()),
                _ => None,
            }
        })
    }
}

#[derive(Debug, Clone)]
pub(crate) struct StoreEntry {
    pub(crate) id: String,
    pub(crate) manifest: Manifest,
    pub(crate) path: PathBuf,
}

impl StoreEntry {
    /// The manifest's package name.
    pub(crate) fn name(&self) -> &str {
        &self.manifest.plan.metadata.name
    }

    /// The manifest's package version.
    pub(crate) fn version(&self) -> &str {
        &self.manifest.plan.metadata.version
    }
}

/// The user-facing selector for a store: `<name>@<short-id>`.
pub(crate) fn selector(name: &str, id: &str) -> String {
    format!("{}@{}", printable(name), short_id(id))
}

/// Strips terminal control characters from package-controlled display text.
pub(crate) fn printable(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_control() {
                '?'
            } else {
                character
            }
        })
        .collect()
}

/// The 12-character hash suffix of a store directory name.
pub(crate) fn short_id(id: &str) -> &str {
    let Some((_, tail)) = id.rsplit_once('-') else {
        return id;
    };
    if tail.len() == 12 && tail.chars().all(|character| character.is_ascii_hexdigit()) {
        tail
    } else {
        id
    }
}

/// Parses `<software>@<short-id>`.
pub(crate) fn parse_selector(value: &str) -> Result<(String, String)> {
    let Some((name, short)) = value.split_once('@') else {
        anyhow::bail!("selector must be <software>@<id>: {value}");
    };
    if name.is_empty() || short.is_empty() || short.contains('@') {
        anyhow::bail!("selector must be <software>@<id>: {value}");
    }
    if crate::recipe::PackageName::parse(name).is_err() {
        anyhow::bail!("invalid software name in selector: {name}");
    }
    if short.len() != 12 || !short.chars().all(|character| character.is_ascii_hexdigit()) {
        anyhow::bail!("store id must be 12 lowercase hexadecimal characters: {short}");
    }
    if short
        .chars()
        .any(|character| character.is_ascii_uppercase())
    {
        anyhow::bail!("store id must be lowercase: {short}");
    }
    Ok((name.to_string(), short.to_string()))
}
