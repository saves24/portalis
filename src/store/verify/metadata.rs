//! Store metadata and archive integration checks.

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::store::layout;
use crate::store::plan::StorePlan;

use super::entry::*;

pub(super) fn check_metadata(
    root: &Path,
    plan: &StorePlan,
    store_id: &str,
    problems: &mut Vec<String>,
    user_scope: bool,
) {
    for (target, (uid, gid, mtime)) in &plan.owners {
        if is_root_target(target) {
            continue;
        }
        let Some(relative) = relative_target_str(target) else {
            problems.push(format!(
                "STORE {store_id}: {} has an invalid owner target",
                layout::printable(target)
            ));
            continue;
        };
        let metadata = match crate::file_capability::metadata_in_root(root, &relative) {
            Ok(metadata) => metadata,
            Err(state) => {
                problems.push(format!(
                    "STORE {store_id}: {} could not be inspected securely: {}",
                    layout::printable(target),
                    state.description()
                ));
                continue;
            }
        };
        let owner_matches = if user_scope {
            metadata.uid() == unsafe { libc::geteuid() }
                && metadata.gid() == unsafe { libc::getegid() }
        } else {
            metadata.uid() == *uid && metadata.gid() == *gid
        };
        if !owner_matches {
            problems.push(format!(
                "STORE {store_id}: {} has owner {}:{}, manifest requires {}:{}",
                layout::printable(target),
                metadata.uid(),
                metadata.gid(),
                uid,
                gid
            ));
        }
        let mutable_mtime = target.starts_with("/etc/") || target.starts_with("/var/");
        if !mutable_mtime && metadata.mtime() != *mtime as i64 {
            problems.push(format!(
                "STORE {store_id}: {} has mtime {}, manifest requires {}",
                layout::printable(target),
                metadata.mtime(),
                mtime
            ));
        }
    }
    let expected_caps = match plan.expected_capabilities() {
        Ok(caps) => caps,
        Err(error) => {
            problems.push(format!(
                "STORE {store_id}: invalid file capability metadata: {error:#}"
            ));
            BTreeMap::new()
        }
    };
    for (relative, raw) in &expected_caps {
        let state = match crate::file_capability::open_regular_in_root(root, relative) {
            Ok(file) => crate::file_capability::inspect_open_file(&file),
            Err(state) => state,
        };
        match state {
            crate::file_capability::FileCapabilityState::Present { raw: actual }
                if actual.as_slice() == raw.as_slice() => {}
            state => problems.push(format!(
                "STORE {store_id}: /{} has an unexpected file capability: {}",
                relative.display(),
                state.description()
            )),
        }
    }
    match crate::file_capability::scan_tree(root) {
        Ok(findings) => {
            for (path, state) in findings {
                let relative = path.strip_prefix(root).unwrap_or(&path);
                let expected_match = matches!(expected_caps.get(relative), Some(raw)
                    if matches!(&state, crate::file_capability::FileCapabilityState::Present { raw: actual }
                        if actual.as_slice() == raw.as_slice()));
                if expected_match {
                    continue;
                }
                problems.push(format!(
                    "STORE {store_id}: /{} has an undeclared or mismatched file capability: {}",
                    relative.display(),
                    state.description()
                ));
            }
        }
        Err(error) => problems.push(format!(
            "STORE {store_id}: file capability scan failed: {error:#}"
        )),
    }
    let mut groups: BTreeMap<(u64, u64), BTreeMap<String, Vec<String>>> = BTreeMap::new();
    for entry in &plan.entries {
        let Some(entry_target) = normalized_target(&entry.target) else {
            continue;
        };
        if entry_target == "/" {
            continue;
        }
        let group = plan
            .hardlinks
            .get(&entry_target)
            .cloned()
            .unwrap_or_else(|| entry_target.clone());
        let Some(relative) = relative_target(entry) else {
            continue;
        };
        let metadata = match crate::file_capability::metadata_in_root(root, &relative) {
            Ok(metadata) => metadata,
            Err(state) => {
                problems.push(format!(
                    "STORE {store_id}: {} hardlink metadata could not be inspected securely: {}",
                    layout::printable(&entry_target),
                    state.description()
                ));
                continue;
            }
        };
        if metadata.file_type().is_file() {
            groups
                .entry((metadata.dev(), metadata.ino()))
                .or_default()
                .entry(group)
                .or_default()
                .push(entry_target);
        }
    }
    for (alias, representative) in &plan.hardlinks {
        if is_root_target(alias) || is_root_target(representative) {
            continue;
        }
        let Some(alias_relative) = relative_target_str(alias) else {
            problems.push(format!(
                "STORE {store_id}: invalid hardlink alias {}",
                layout::printable(alias)
            ));
            continue;
        };
        let Some(representative_relative) = relative_target_str(representative) else {
            problems.push(format!(
                "STORE {store_id}: invalid hardlink representative {}",
                layout::printable(representative)
            ));
            continue;
        };
        let alias_meta = match crate::file_capability::metadata_in_root(root, &alias_relative) {
            Ok(metadata) => metadata,
            Err(state) => {
                problems.push(format!(
                    "STORE {store_id}: hardlink {} could not be inspected securely: {}",
                    layout::printable(alias),
                    state.description()
                ));
                continue;
            }
        };
        let representative_meta =
            match crate::file_capability::metadata_in_root(root, &representative_relative) {
                Ok(metadata) => metadata,
                Err(state) => {
                    problems.push(format!(
                        "STORE {store_id}: hardlink {} could not be inspected securely: {}",
                        layout::printable(representative),
                        state.description()
                    ));
                    continue;
                }
            };
        if alias_meta.dev() != representative_meta.dev()
            || alias_meta.ino() != representative_meta.ino()
        {
            problems.push(format!(
                "STORE {store_id}: hardlink {} does not share an inode with {}",
                layout::printable(alias),
                layout::printable(representative)
            ));
        }
    }
    for inode_group in groups.values() {
        if inode_group.len() > 1 {
            let names: Vec<String> = inode_group.values().flatten().cloned().collect();
            problems.push(format!(
                "STORE {store_id}: unexpected hardlink between {}",
                names
                    .iter()
                    .map(|name| layout::printable(name))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
}
