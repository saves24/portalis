//! Removal journal records and selector-level removal entry points.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::atomic::AtomicU64;

use super::entries::remove_entries;
use crate::paths::Paths;
use crate::store::layout::{self, StoreEntry};
use crate::util::WriteLock;

pub(super) const TRANSACTION_PREFIX: &str = ".remove-tx-";
pub(super) const STAGING_PREFIX: &str = ".portalis-staging-";
pub(super) const JOURNAL_NAME: &str = "journal.json";
pub(super) const JOURNAL_TEMP: &str = "journal.json.tmp";
pub(super) static TRANSACTION_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct RemovalJournal {
    pub(super) committed: bool,
    pub(super) entries: Vec<RemovalRecord>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct RemovalRecord {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) path: String,
}


/// Removes every published store as one recoverable transaction.
pub(crate) fn remove_all(paths: &Paths, _lock: &WriteLock) -> Result<Vec<String>> {
    let entries = layout::list_entries_strict(paths)?;
    let names: BTreeSet<_> = entries
        .iter()
        .map(|entry| entry.manifest.plan.metadata.name.clone())
        .collect();
    for name in names {
        validate_active_entry(paths, &name, &entries)?;
    }
    let selectors = entries
        .iter()
        .map(|entry| layout::selector(&entry.manifest.plan.metadata.name, &entry.id))
        .collect();
    remove_entries(paths, &entries, _lock)?;
    Ok(selectors)
}

pub(crate) fn validate_active_entry(
    paths: &Paths,
    name: &str,
    entries: &[StoreEntry],
) -> Result<Option<String>> {
    let active_id = layout::active_id(paths, name)?;
    if active_id.as_ref().is_some_and(|id| {
        !entries
            .iter()
            .any(|entry| entry.manifest.plan.metadata.name == name && &entry.id == id)
    }) {
        bail!(
            "the active launcher for {name} refers to a store that is not present; refusing removal"
        );
    }
    Ok(active_id)
}

pub(super) fn diagnose_file_capabilities(entries: &[StoreEntry]) {
    for entry in entries {
        let name = &entry.manifest.plan.metadata.name;
        let version = &entry.manifest.plan.metadata.version;
        let label = format!("{name} {version} (store {})", entry.id);
        let expected = match entry.manifest.plan.expected_capabilities() {
            Ok(caps) => caps,
            Err(error) => {
                crate::util::warn(format_args!(
                    "file capability metadata invalid for {label}: {error:#}; removal will continue"
                ));
                std::collections::BTreeMap::new()
            }
        };
        match crate::file_capability::scan_tree(&entry.path) {
            Ok(findings) => {
                for (path, state) in findings {
                    let relative = path.strip_prefix(&entry.path).unwrap_or(&path);
                    let expected_match = matches!(expected.get(relative), Some(raw)
                        if matches!(&state, crate::file_capability::FileCapabilityState::Present { raw: actual }
                            if actual.as_slice() == raw.as_slice()));
                    if expected_match {
                        continue;
                    }
                    crate::util::warn(format_args!(
                        "file capability diagnostic for {label}: /{}: {}",
                        relative.display(),
                        state.description()
                    ));
                }
            }
            Err(error) => crate::util::warn(format_args!(
                "file capability check failed for {label}: {error:#}; removal will continue"
            )),
        }
    }
}
