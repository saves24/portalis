//! Archive path mapping helpers.

use std::collections::BTreeSet;

use anyhow::{bail, Result};

use super::super::types::{MappingKind, PathMapping};
use super::clean_target;

pub(crate) fn mapped_target(source: &str, mappings: &[PathMapping]) -> Option<String> {
    if let Some(mapping) = mappings.iter().find(|mapping| mapping.from == source) {
        return Some(mapping.to.clone());
    }
    mappings.iter().find_map(|mapping| {
        let prefix = format!("{}/", mapping.from);
        source
            .strip_prefix(&prefix)
            .map(|rest| format!("{}/{rest}", mapping.to))
    })
}

pub(crate) fn add_mapping(
    mappings: &mut Vec<PathMapping>,
    used_targets: &mut BTreeSet<String>,
    from: String,
    to: String,
    kind: MappingKind,
) -> Result<()> {
    let to = clean_target(&to)?;
    if !used_targets.insert(to.clone()) {
        bail!("two archive paths map to the same target: {to}");
    }
    mappings.push(PathMapping { from, to, kind });
    Ok(())
}
