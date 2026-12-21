//! Group view resolver: layered path lookup, symlink resolution and conflict checks.

use std::collections::BTreeMap;

use crate::store::plan::{PlanEntryKind, StorePlan};

pub(crate) const MAX_DEPTH: usize = 40;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Conflict {
    pub(crate) path: String,
    pub(crate) reason: String,
}

pub(crate) struct MemberPlan<'a> {
    pub(crate) software: &'a str,
    pub(crate) plan: &'a StorePlan,
}

/// Lexically normalises an absolute path; `..` above `/` is rejected.
pub(crate) fn normalize(target: &str) -> Result<String, String> {
    if !target.starts_with('/') {
        return Err(format!("path is not absolute: {target}"));
    }
    let mut parts: Vec<&str> = Vec::new();
    for component in target.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(format!("path climbs above the group root: {target}"));
                }
            }
            other => parts.push(other),
        }
    }
    Ok(format!("/{}", parts.join("/")))
}

#[derive(Default)]
pub(crate) struct EntrySet {
    /// first provider wins; all providers were already checked for equivalence
    pub(crate) entries: BTreeMap<String, (PlanEntryKind, u32)>,
}

fn kinds_equivalent(
    left: &PlanEntryKind,
    left_mode: u32,
    right: &PlanEntryKind,
    right_mode: u32,
) -> Result<(), String> {
    match (left, right) {
        (PlanEntryKind::File { sha256: a }, PlanEntryKind::File { sha256: b }) => {
            if a == b && left_mode == right_mode {
                Ok(())
            } else if a != b {
                Err("file content differs".into())
            } else {
                Err(format!(
                    "file mode differs ({left_mode:o} vs {right_mode:o})"
                ))
            }
        }
        (PlanEntryKind::Directory, PlanEntryKind::Directory) => {
            if left_mode == right_mode {
                Ok(())
            } else {
                Err(format!(
                    "directory mode differs ({left_mode:o} vs {right_mode:o})"
                ))
            }
        }
        (PlanEntryKind::Symlink { target: a }, PlanEntryKind::Symlink { target: b }) => {
            if a == b {
                Ok(())
            } else {
                Err(format!("symlink targets differ ({a} vs {b})"))
            }
        }
        _ => Err("file type differs".into()),
    }
}

pub(crate) fn collect_entries(members: &[MemberPlan<'_>]) -> Result<EntrySet, Vec<Conflict>> {
    let mut conflicts = Vec::new();
    let mut per_path: BTreeMap<String, Vec<(&str, &PlanEntryKind, u32)>> = BTreeMap::new();
    for member in members {
        for entry in &member.plan.entries {
            // The package-provided group declaration is per-store metadata;
            // members are expected to ship different declarations at this path.
            if normalize(&entry.target).ok().as_deref()
                == Some(super::declaration::DECLARATION_PATH)
            {
                continue;
            }
            let path = match normalize(&entry.target) {
                Ok(path) => path,
                Err(reason) => {
                    conflicts.push(Conflict {
                        path: entry.target.clone(),
                        reason: format!("{}: {reason}", member.software),
                    });
                    continue;
                }
            };
            per_path
                .entry(path)
                .or_default()
                .push((member.software, &entry.kind, entry.mode));
        }
    }
    let mut set = EntrySet::default();
    for (path, providers) in &per_path {
        let (first_software, first_kind, first_mode) = &providers[0];
        for (software, kind, mode) in providers.iter().skip(1) {
            if let Err(reason) = kinds_equivalent(first_kind, *first_mode, kind, *mode) {
                conflicts.push(Conflict {
                    path: path.clone(),
                    reason: format!("{first_software} vs {software}: {reason}"),
                });
            }
        }
        set.entries
            .insert(path.clone(), ((*first_kind).clone(), *first_mode));
    }
    for path in set.entries.keys() {
        let mut rest = path.as_str();
        while let Some(index) = rest.rfind('/') {
            if index == 0 {
                break;
            }
            let parent = &path[..index];
            if let Some((kind, _)) = set.entries.get(parent) {
                if !matches!(kind, PlanEntryKind::Directory) {
                    conflicts.push(Conflict {
                        path: path.clone(),
                        reason: format!("parent {parent} is not a directory"),
                    });
                    break;
                }
            }
            rest = parent;
        }
    }
    if conflicts.is_empty() {
        Ok(set)
    } else {
        conflicts.sort_by(|a, b| a.path.cmp(&b.path).then(a.reason.cmp(&b.reason)));
        Err(conflicts)
    }
}

impl EntrySet {
    fn lookup(&self, path: &str) -> Option<&PlanEntryKind> {
        self.entries.get(path).map(|(kind, _)| kind)
    }

    /// Resolves a virtual path following absolute (root-relative) and relative
    /// symlinks, detecting loops and escapes.
    pub(crate) fn resolve(&self, path: &str) -> Result<String, String> {
        let start = normalize(path)?;
        self.resolve_inner(&start, 0, &mut Vec::new())
    }

    fn resolve_inner(
        &self,
        path: &str,
        depth: usize,
        stack: &mut Vec<String>,
    ) -> Result<String, String> {
        if depth > MAX_DEPTH {
            return Err(format!(
                "symlink expansion exceeded {MAX_DEPTH} steps at {path}"
            ));
        }
        let components: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
        let mut current = String::new();
        let mut index = 0;
        while index < components.len() {
            let next = format!("{current}/{}", components[index]);
            if let Some(PlanEntryKind::Symlink { target }) = self.lookup(&next) {
                if stack.iter().any(|seen| seen == &next) {
                    return Err(format!("symlink loop at {next}"));
                }
                let resolved = if target.starts_with('/') {
                    normalize(target)?
                } else {
                    let parent = match next.rfind('/') {
                        Some(0) | None => "",
                        Some(pos) => &next[..pos],
                    };
                    normalize(&format!("{parent}/{target}"))?
                };
                let mut combined = resolved.clone();
                for rest in &components[index + 1..] {
                    combined.push('/');
                    combined.push_str(rest);
                }
                stack.push(next);
                let result = self.resolve_inner(&combined, depth + 1, stack);
                stack.pop();
                return result;
            }
            current = next;
            index += 1;
        }
        Ok(if current.is_empty() {
            "/".into()
        } else {
            current
        })
    }
}

/// Returns all cross-member conflicts for the given member plans.
pub(crate) fn conflicts(members: &[MemberPlan<'_>]) -> Vec<Conflict> {
    match collect_entries(members) {
        Ok(set) => {
            // validate each symlink resolves without loops or escapes
            let mut problems = Vec::new();
            for (path, (kind, _)) in &set.entries {
                if matches!(kind, PlanEntryKind::Symlink { .. }) {
                    if let Err(reason) = set.resolve(path) {
                        problems.push(Conflict {
                            path: path.clone(),
                            reason,
                        });
                    }
                }
            }
            problems.sort_by(|a, b| a.path.cmp(&b.path));
            problems
        }
        Err(conflicts) => conflicts,
    }
}

#[cfg(test)]
mod declaration_path_tests;
#[cfg(test)]
mod tests;
