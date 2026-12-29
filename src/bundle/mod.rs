//! Bundle archives: a portable tar carrying store payloads plus a `bundle.json`
//! manifest at the root.

pub(crate) mod import;
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

pub(crate) mod closure;
pub(crate) mod export;

pub(crate) const BUNDLE_FORMAT: &str = "portalis-bundle";
pub(crate) const BUNDLE_SCHEMA: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct BundleMeta {
    pub(crate) format: String,
    pub(crate) schema: u32,
    pub(crate) root: String,
    pub(crate) stores: Vec<String>,
}

impl BundleMeta {
    pub(crate) fn validate(&self) -> Result<()> {
        if self.format != BUNDLE_FORMAT {
            bail!(
                "bundle format is {:?}, expected {BUNDLE_FORMAT:?}",
                self.format
            );
        }
        if self.schema != BUNDLE_SCHEMA {
            bail!(
                "bundle schema is {}, expected {}",
                self.schema,
                BUNDLE_SCHEMA
            );
        }
        if self.root.is_empty() {
            bail!("bundle root package name is empty");
        }
        if !crate::recipe::valid_package_name(&self.root) {
            bail!("bundle root {:?} is not a valid package name", self.root);
        }
        if self.stores.is_empty() {
            bail!("bundle lists no stores");
        }
        for rel in &self.stores {
            validate_store_rel_path(rel)?;
        }
        let mut seen = std::collections::HashSet::new();
        for rel in &self.stores {
            if !seen.insert(rel.as_str()) {
                bail!("bundle lists store path {rel:?} more than once");
            }
        }
        Ok(())
    }
}

/// Checks a store member path: relative, no `..`, and exactly
/// `stores/<name>/<dir>` after normalization.
fn validate_store_rel_path(rel: &str) -> Result<()> {
    let path = Path::new(rel);
    if path.is_absolute() {
        bail!("bundle store path {rel:?} must be relative");
    }
    let mut components = path.components();
    let mut parts = Vec::new();
    for component in &mut components {
        match component {
            Component::Normal(part) => parts.push(part),
            Component::CurDir => {}
            _ => bail!("bundle store path {rel:?} contains an invalid component"),
        }
    }
    if parts.is_empty() {
        bail!("bundle store path {rel:?} is empty");
    }
    if parts.len() != 3 {
        bail!("bundle store path {rel:?} must be of the form stores/<name>/<dir>");
    }
    if parts[0] != "stores" {
        bail!("bundle store path {rel:?} must be under stores/");
    }
    Ok(())
}

/// Parses and validates a `bundle.json` payload.
pub(crate) fn parse_bundle_meta(bytes: &[u8]) -> Result<BundleMeta> {
    let text = std::str::from_utf8(bytes)
        .map_err(|err| anyhow::anyhow!("bundle.json is not valid UTF-8: {err}"))?;
    let meta: BundleMeta =
        serde_json::from_str(text).map_err(|err| anyhow::anyhow!("invalid bundle.json: {err}"))?;
    meta.validate()?;
    Ok(meta)
}

/// Reads and validates `bundle.json` from a bundle archive, if present.
pub(crate) fn read_bundle_meta(path: &Path) -> Result<Option<BundleMeta>> {
    let Some(bytes) = crate::distro::deb::read_member(path, "bundle.json")? else {
        return Ok(None);
    };
    parse_bundle_meta(&bytes)
        .with_context(|| format!("invalid bundle metadata in {}", path.display()))
        .map(Some)
}

/// Cheap check for a bundle archive: reads the `bundle.json` member only.
pub(crate) fn is_bundle_archive(path: &Path) -> bool {
    matches!(
        crate::distro::deb::read_member(path, "bundle.json"),
        Ok(Some(_))
    )
}

/// Joins a safe store-relative path to the bundle base, keeping the result
/// inside the base directory.
pub(crate) fn resolve_bundle_rel_path(base: &Path, rel: &str) -> Result<PathBuf> {
    let relative = Path::new(rel);
    if relative.is_absolute() {
        bail!("bundle path {rel:?} must be relative");
    }
    for component in relative.components() {
        match component {
            Component::ParentDir => bail!("bundle path {rel:?} escapes the bundle"),
            Component::Normal(_) | Component::CurDir => {}
            _ => bail!("bundle path {rel:?} contains an invalid component"),
        }
    }
    let joined = base.join(relative);
    // Every non-punct component of the relative path reappears, verbatim, at
    // the end of the joined path.
    let relative_parts: Vec<_> = relative
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .collect();
    let joined_parts: Vec<_> = joined
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .collect();
    let offset = joined_parts.len().saturating_sub(relative_parts.len());
    for (index, part) in relative_parts.iter().enumerate() {
        if joined_parts.get(offset + index) != Some(part) {
            bail!("bundle path {rel:?} resolves outside the bundle root");
        }
    }
    Ok(joined)
}
