//! ELF dependency closure retention for store plans.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::Result;

use super::super::symlink::resolve_plan_symlink_target;
use super::super::{PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan};

impl StorePlan {


    // Drops entries outside the ELF closure; keep_host_entries controls whether
    // host-origin entries survive.
    pub(crate) fn retain_elf_closure_with_host(
        &mut self,
        roots: &[PathBuf],
        keep_host_entries: bool,
    ) -> Result<Vec<String>> {
        let package_entries: Vec<PlanEntry> = self
            .entries
            .iter()
            .filter(|entry| entry.origin == PlanEntryOrigin::Package)
            .cloned()
            .collect();
        let host_entries: Vec<PlanEntry> = self
            .entries
            .iter()
            .filter(|entry| entry.origin == PlanEntryOrigin::Host)
            .cloned()
            .collect();
        if roots.is_empty() {
            // No roots: drop host entries, or keep them but fill empty hashes.
            if !keep_host_entries {
                self.entries
                    .retain(|entry| entry.origin == PlanEntryOrigin::Package);
            } else {
                for entry in &mut self.entries {
                    if let PlanEntryKind::File { sha256 } = &mut entry.kind {
                        if sha256.is_empty() {
                            *sha256 = if entry.original_capability.is_some() {
                                crate::store::hash::hash_verified_source_allow_capability(
                                    &entry.source,
                                )?
                            } else {
                                crate::store::hash::hash_verified_source(&entry.source)?
                            };
                        }
                    }
                }
            }
            return Ok(Vec::new());
        }
        let symlink_lookup: BTreeMap<String, PlanEntry> = host_entries
            .iter()
            .cloned()
            .chain(package_entries.iter().cloned())
            .map(|entry| (entry.target.clone(), entry))
            .collect();
        let mut closure_input = host_entries;
        closure_input.extend(package_entries.iter().cloned());
        let required = crate::store::elf::close(closure_input, roots)?;
        if !required.missing.is_empty() {
            return Ok(required.missing);
        }
        let mut merged: BTreeMap<String, PlanEntry> = package_entries
            .iter()
            .filter(|entry| !roots.iter().any(|root| root == Path::new(&entry.target)))
            .map(|entry| (entry.target.clone(), entry.clone()))
            .collect();
        for entry in required.entries {
            merged.insert(entry.target.clone(), entry);
        }
        let mut added = true;
        while added {
            added = false;
            let pending: Vec<PlanEntry> = merged
                .values()
                .filter_map(|entry| {
                    let PlanEntryKind::Symlink { target } = &entry.kind else {
                        return None;
                    };
                    let resolved = resolve_plan_symlink_target(&entry.target, target)?;
                    if merged.contains_key(&resolved) {
                        return None;
                    }
                    symlink_lookup.get(&resolved).cloned()
                })
                .collect();
            for entry in pending {
                if merged.insert(entry.target.clone(), entry).is_none() {
                    added = true;
                }
            }
        }
        self.entries = merged.into_values().collect();
        // Drop host-origin entries after the closure merge when requested.
        if !keep_host_entries {
            self.entries
                .retain(|entry| entry.origin == PlanEntryOrigin::Package);
        }
        // Fill any remaining empty file hashes.
        for entry in &mut self.entries {
            if let PlanEntryKind::File { sha256 } = &mut entry.kind {
                if sha256.is_empty() {
                    *sha256 = if entry.original_capability.is_some() {
                        crate::store::hash::hash_verified_source_allow_capability(&entry.source)?
                    } else {
                        crate::store::hash::hash_verified_source(&entry.source)?
                    };
                }
            }
        }
        Ok(Vec::new())
    }
}
