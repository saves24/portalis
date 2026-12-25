//! Store layout records, manifest type and selector parsing.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::store::plan::StorePlan;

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
}

fn default_payload_cas() -> bool {
    true
}

#[derive(Debug, Clone)]
pub(crate) struct StoreEntry {
    pub(crate) id: String,
    pub(crate) manifest: Manifest,
    pub(crate) path: PathBuf,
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
    if !crate::recipe::valid_package_name(name) {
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
