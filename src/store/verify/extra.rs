//! Extra file and capability checks outside the manifest.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use crate::store::layout;
use crate::store::plan::StorePlan;

use super::entry::*;

pub(super) fn expected_targets(plan: &StorePlan) -> BTreeSet<String> {
    let mut expected = BTreeSet::new();
    for entry in &plan.entries {
        let Some(target) = normalized_target(&entry.target) else {
            continue;
        };
        let mut current = PathBuf::from("/");
        for component in Path::new(&target).components() {
            if let Component::Normal(name) = component {
                current.push(name);
                expected.insert(current.to_string_lossy().into_owned());
            }
        }
    }
    expected
}

pub(super) fn extra_files(
    root: &Path,
    plan: &StorePlan,
    store_id: &str,
    problems: &mut Vec<String>,
) {
    let mut expected = expected_targets(plan);
    if root.join("etc").exists() {
        expected.insert("/etc".into());
    }
    let walker = walkdir::WalkDir::new(root)
        .follow_links(false)
        .follow_root_links(false)
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            let relative = entry.path().strip_prefix(root).unwrap_or(Path::new(""));
            if relative == Path::new("manifest.json")
                || relative == Path::new("etc/os-release")
                || crate::store::plan::is_runtime_path(relative)
            {
                return false;
            }
            true
        });
    for entry in walker {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                problems.push(format!(
                    "STORE {store_id}: could not inspect {}: {error}",
                    root.display()
                ));
                continue;
            }
        };
        if entry.depth() == 0 {
            continue;
        }
        let relative = entry.path().strip_prefix(root).unwrap_or(Path::new(""));
        let Some(target) = normalized_target(&format!("/{}", relative.to_string_lossy())) else {
            continue;
        };
        if expected.contains(&target) {
            continue;
        }
        let kind = if entry.file_type().is_dir() {
            "unrecorded directory"
        } else {
            "unrecorded file"
        };
        problems.push(format!(
            "STORE {store_id} has an {kind}: {}",
            layout::printable(&target)
        ));
    }
}

pub(super) fn extra_capability_problems(
    root: &Path,
    plan: &StorePlan,
    store_label: &str,
) -> Vec<String> {
    let mut expected = expected_targets(plan);
    expected.insert("/manifest.json".into());
    let mut problems = Vec::new();
    let walker = walkdir::WalkDir::new(root)
        .follow_links(false)
        .follow_root_links(false)
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            let relative = entry.path().strip_prefix(root).unwrap_or(Path::new(""));
            let first = relative
                .components()
                .next()
                .and_then(|component| component.as_os_str().to_str());
            !matches!(first, Some("proc" | "sys" | "dev"))
        });
    for entry in walker {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                problems.push(format!(
                    "{store_label} could not inspect for file capabilities: {error}"
                ));
                continue;
            }
        };
        if entry.depth() == 0 || !entry.file_type().is_file() {
            continue;
        }
        let relative = entry.path().strip_prefix(root).unwrap_or(Path::new(""));
        let Some(target) = normalized_target(&format!("/{}", relative.to_string_lossy())) else {
            continue;
        };
        if expected.contains(&target) {
            continue;
        }
        let state = crate::file_capability::inspect_regular_path(entry.path());
        if let Some(problem) = file_capability_state_problem(Path::new(&target), state) {
            problems.push(format!("{store_label} {problem}"));
        }
    }
    problems
}
