//! Export closure: the set of installed stores a piece of software needs.

use std::cmp::Ordering;
use std::collections::HashMap;

use anyhow::{bail, Result};

use crate::paths::Paths;
use crate::store::depends::{VersionConstraint, VersionOp};
use crate::store::layout::StoreEntry;

/// Resolves the installed stores satisfying `software`'s recursive
/// dependencies. Output is dependency-first (post-order), root last, each
/// store at most once.
pub(crate) fn resolve_export_closure(paths: &Paths, software: &str) -> Result<Vec<StoreEntry>> {
    let manifest =
        crate::profile::read_current_manifest(paths, &crate::profile::profile_name(paths))?
            .ok_or_else(|| {
                anyhow::anyhow!("no active profile generation for software {software:?}")
            })?;

    // Package name -> store id pinned active in the current profile.
    let active: HashMap<&str, &str> = manifest
        .members
        .iter()
        .filter(|member| member.active)
        .map(|member| (member.name.as_str(), member.store_id.as_str()))
        .collect();
    if !active.contains_key(software) {
        bail!("software {software:?} is not an active member of the current profile");
    }

    let entries = crate::store::layout::list_entries(paths)?;
    let by_name: HashMap<&str, Vec<&StoreEntry>> =
        entries.iter().fold(HashMap::new(), |mut map, entry| {
            map.entry(entry.name()).or_default().push(entry);
            map
        });
    let by_id: HashMap<&str, &StoreEntry> = entries
        .iter()
        .map(|entry| (entry.id.as_str(), entry))
        .collect();

    let mut visited: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut visiting: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut output = Vec::new();
    visit(
        &active,
        &by_name,
        &by_id,
        software,
        &mut visited,
        &mut visiting,
        &mut output,
    )?;
    Ok(output)
}

fn visit(
    active: &HashMap<&str, &str>,
    by_name: &HashMap<&str, Vec<&StoreEntry>>,
    by_id: &HashMap<&str, &StoreEntry>,
    name: &str,
    visited: &mut std::collections::HashSet<String>,
    visiting: &mut std::collections::HashSet<String>,
    output: &mut Vec<StoreEntry>,
) -> Result<()> {
    if !visiting.insert(name.to_string()) {
        bail!("dependency cycle at package {name:?}");
    }

    let entry = pick_entry(name, active, by_name, by_id)?;
    for dependency in &entry.manifest.plan.metadata.depends {
        // Architectures and profiles qualifiers on alternatives are
        // intentionally ignored: installed stores already matched the host at
        // install time, so only the package name and version constraint are
        // checked here (minimal implementation).
        let candidate = dependency.alternatives.iter().find_map(|alternative| {
            let installed = by_name
                .get(alternative.package.as_str())
                .and_then(|installed| {
                    installed.iter().find(|entry| {
                        active
                            .get(alternative.package.as_str())
                            .is_some_and(|store_id| entry.id == *store_id)
                            || installed.len() == 1
                    })
                })?;
            let satisfied = match alternative.constraint.as_ref() {
                None => true,
                Some(constraint) => {
                    constraint_satisfied(constraint, installed.version()) == Some(true)
                }
            };
            satisfied.then_some(installed)
        });
        let Some(_candidate) = candidate else {
            bail!(
                "package {:?} requires a dependency group ({:?}) that no installed store satisfies",
                entry.name(),
                dependency
                    .alternatives
                    .iter()
                    .map(|a| a.package.as_str())
                    .collect::<Vec<_>>()
            );
        };
        if !visited.contains(_candidate.name()) {
            visit(
                active,
                by_name,
                by_id,
                _candidate.name(),
                visited,
                visiting,
                output,
            )?;
        }
    }
    visiting.remove(name);
    visited.insert(name.to_string());
    output.push(entry.clone());
    Ok(())
}

/// Picks the installed store for `name`: the profile-active one if present,
/// otherwise the sole install, otherwise an error.
fn pick_entry(
    name: &str,
    active: &HashMap<&str, &str>,
    by_name: &HashMap<&str, Vec<&StoreEntry>>,
    by_id: &HashMap<&str, &StoreEntry>,
) -> Result<StoreEntry> {
    let installed = by_name
        .get(name)
        .ok_or_else(|| anyhow::anyhow!("missing dependency {name:?}"))?;
    if let Some(store_id) = active.get(name) {
        if let Some(entry) = by_id.get(store_id) {
            return Ok((**entry).clone());
        }
    }
    if installed.len() == 1 {
        return Ok((*installed[0]).clone());
    }
    bail!(
        "ambiguous dependency {name:?}: {} installs match and none is active",
        installed.len()
    )
}

/// True when installed `version` satisfies the constraint.
fn constraint_satisfied(constraint: &VersionConstraint, version: &str) -> Option<bool> {
    let order = crate::resolve::compare_versions(version, &constraint.version)?;
    Some(matches!(
        (constraint.op, order),
        (VersionOp::StrictlyBefore, Ordering::Less)
            | (VersionOp::BeforeOrEqual, Ordering::Less | Ordering::Equal)
            | (VersionOp::Exactly, Ordering::Equal)
            | (VersionOp::AfterOrEqual, Ordering::Greater | Ordering::Equal)
            | (VersionOp::StrictlyAfter, Ordering::Greater)
    ))
}
