//! CAS reference integrity checks.

use crate::paths::Paths;
use crate::store::layout;
use crate::store::plan::{PlanEntryKind, PlanEntryOrigin};

pub(super) fn cas_integrity_problems(paths: &Paths, stores: &[layout::StoreEntry]) -> Vec<String> {
    use std::collections::BTreeMap;
    let root = layout::cas(paths);
    let mut references: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for store in stores {
        for entry in &store.manifest.plan.entries {
            if !store.manifest.payload_cas && entry.origin != PlanEntryOrigin::Host {
                continue;
            }
            if !crate::store::cas::manifest_path_tracks_cas(&entry.target) {
                continue;
            }
            if let PlanEntryKind::File { sha256 } = &entry.kind {
                references
                    .entry(sha256.clone())
                    .or_default()
                    .entry(store.id.clone())
                    .or_insert_with(|| entry.target.clone());
            }
        }
    }
    let mut problems = Vec::new();
    let root_issue = match std::fs::symlink_metadata(&root) {
        Ok(metadata) if metadata.file_type().is_dir() && !metadata.file_type().is_symlink() => None,
        Ok(metadata) if metadata.file_type().is_symlink() => Some("is a symbolic link".to_string()),
        Ok(_) => Some("is not a directory".to_string()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Some("is missing".to_string())
        }
        Err(error) => Some(format!("could not be inspected: {error}")),
    };
    if let Some(issue) = root_issue {
        for store in stores {
            if references
                .values()
                .any(|items| items.contains_key(&store.id))
            {
                problems.push(format!(
                    "STORE {} CAS root {} {issue}",
                    store.id,
                    layout::printable(&root.display().to_string())
                ));
            }
        }
        return problems;
    }
    for (hash, owners) in references {
        if hash.len() != 64
            || !hash
                .chars()
                .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase())
        {
            for (id, target) in owners {
                problems.push(format!(
                    "STORE {id} has invalid CAS content hash {:?} for {}",
                    layout::printable(&hash),
                    layout::printable(&target)
                ));
            }
            continue;
        }
        let object = root.join(&hash);
        let issue = match std::fs::symlink_metadata(&object) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Some("is missing".to_string())
            }
            Err(error) => Some(format!("could not be inspected: {error}")),
            Ok(_) => match crate::store::cas::inspect_object(&object, &hash) {
                Ok(()) => None,
                Err(error) => Some(format!("is invalid: {error:#}")),
            },
        };
        if let Some(issue) = issue {
            for (id, target) in owners {
                problems.push(format!(
                    "STORE {id} CAS object {} for {} {issue}",
                    layout::printable(&object.display().to_string()),
                    layout::printable(&target)
                ));
            }
        }
    }
    problems
}
