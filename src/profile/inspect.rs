//! Profile health inspection and staging recovery.

use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};

use crate::paths::Paths;
use crate::store::layout;

use super::model::{
    current_path, generation_dir, list_generations, manifest_path_in_generation, profile_name,
    profiles_root, read_manifest,
};

/// Health of one profile: name, current generation (if linked), and problems/warnings/infos.
#[derive(Debug, Clone)]
pub(crate) struct ProfileHealth {
    pub(crate) profile: String,
    pub(crate) generation: Option<u64>,
    pub(crate) problems: Vec<String>,
    pub(crate) warnings: Vec<String>,
    pub(crate) infos: Vec<String>,
}

/// Returns true when `candidate` is inside (or equal to) `root`.
fn is_within(candidate: &Path, root: &Path) -> bool {
    candidate.starts_with(root)
}

/// Walks `dir` and checks every symlink resolves inside the generation directory or a store root.
fn check_sw_links(
    dir: &Path,
    generation_root: &Path,
    store_roots: &[PathBuf],
    problems: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let entries = match fs::read_dir(&current) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(err).with_context(|| format!("reading {}", current.display()));
            }
        };
        for entry in entries {
            let entry = entry.with_context(|| format!("reading entry in {}", current.display()))?;
            let path = entry.path();
            let file_type = entry
                .file_type()
                .with_context(|| format!("reading type of {}", path.display()))?;
            if file_type.is_symlink() {
                let target = fs::read_link(&path)
                    .with_context(|| format!("reading symlink {}", path.display()))?;
                // Resolve relative targets against the link's directory.
                let resolved = if target.is_absolute() {
                    target.clone()
                } else {
                    path.parent().unwrap_or(dir).join(&target)
                };
                // Reject `..` escapes beyond the generation directory.
                let mut normalized = PathBuf::new();
                for component in resolved.components() {
                    match component {
                        Component::ParentDir => {
                            if !normalized.pop() {
                                problems.push(format!(
                                    "sw symlink {} escapes via parent directory: {}",
                                    path.display(),
                                    target.display()
                                ));
                                continue;
                            }
                        }
                        component => normalized.push(component),
                    }
                }
                if !is_within(&normalized, generation_root)
                    && !store_roots
                        .iter()
                        .any(|root| root.exists() && is_within(&normalized, root))
                {
                    problems.push(format!(
                        "sw symlink {} points outside generation or store roots: {}",
                        path.display(),
                        target.display()
                    ));
                }
                for root in store_roots
                    .iter()
                    .filter(|root| root.exists() && is_within(&normalized, root))
                {
                    if let Err(error) =
                        crate::store::root::validate_store_path_parents(root, &normalized)
                    {
                        problems.push(format!(
                            "sw symlink {} resolves through an unsafe store path: {error:#}",
                            path.display()
                        ));
                    }
                }
                if fs::metadata(&normalized).is_err() {
                    warnings.push(format!(
                        "sw symlink {} has a missing target {} (the target may be missing from the package or its dependency files)",
                        path.display(),
                        target.display()
                    ));
                }
            } else if file_type.is_dir() {
                stack.push(path);
            }
        }
    }
    Ok(())
}

/// Inspects every profile directory under the profiles root.
pub(crate) fn inspect(paths: &Paths) -> Result<Vec<ProfileHealth>> {
    let root = profiles_root(paths);
    let store_entries = layout::list_entries(paths)?;
    let store_roots: Vec<PathBuf> = store_entries
        .iter()
        .map(|entry| entry.path.clone())
        .collect();
    let mut health = Vec::new();

    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(health),
        Err(err) => return Err(err).with_context(|| format!("reading {}", root.display())),
    };

    let mut names: Vec<String> = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("reading entry in {}", root.display()))?;
        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();

    for name in names {
        let mut problems: Vec<String> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();
        let mut generation: Option<u64> = None;

        // `current` symlink must resolve to a generation.
        let link = current_path(paths, &name);
        let target = match fs::read_link(&link) {
            Ok(target) => Some(target),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                problems.push(format!("current symlink missing: {}", link.display()));
                None
            }
            Err(err) => {
                problems.push(format!("reading current symlink {}: {err}", link.display()));
                None
            }
        };

        if let Some(target) = target {
            match target
                .file_name()
                .and_then(|c| c.to_str())
                .map(str::parse::<u64>)
            {
                Some(Ok(n)) => generation = Some(n),
                _ => problems.push(format!(
                    "current symlink {} does not resolve to a generation: {}",
                    link.display(),
                    target.display()
                )),
            }
        }

        if let Some(n) = generation {
            let gen_dir = generation_dir(paths, &name, n);
            if !gen_dir.is_dir() {
                problems.push(format!(
                    "generation directory missing: {}",
                    gen_dir.display()
                ));
            }

            // Manifest must exist and parse; invalid manifests are fatal.
            let manifest_path = manifest_path_in_generation(&gen_dir);
            let manifest = match read_manifest(&manifest_path) {
                Ok(manifest) => Some(manifest),
                Err(err) if manifest_path.exists() => {
                    let context = format!("invalid manifest for profile {name}: {err}");
                    return Err(err).with_context(|| context);
                }
                Err(err) => {
                    problems.push(format!("manifest unreadable for generation {n}: {err}"));
                    None
                }
            };

            if let Some(manifest) = manifest {
                if manifest.profile != name {
                    problems.push(format!(
                        "manifest profile {} does not match profile directory {name}",
                        manifest.profile
                    ));
                }

                // Every member store_id must exist in the store.
                for member in &manifest.members {
                    if !store_entries
                        .iter()
                        .any(|entry| entry.id == member.store_id)
                    {
                        problems.push(format!(
                            "member {} store_id {} is missing from the store",
                            member.name, member.store_id
                        ));
                    }
                }
            }

            // The sw/ tree must exist and its symlinks must be sound.
            let sw = gen_dir.join("sw");
            if !sw.is_dir() {
                problems.push(format!("generation sw/ tree missing: {}", sw.display()));
            } else {
                check_sw_links(&sw, &gen_dir, &store_roots, &mut problems, &mut warnings)?;
            }
        }

        if name == profile_name(paths)
            && (paths.root == std::path::Path::new("/") || paths.is_user())
        {
            problems.extend(crate::profile::host_links::health_problems(paths)?);
        }

        // Non-current generations that reference removed stores are informational:
        // they can be discarded with `profile wipe` and are not a problem.
        let mut infos: Vec<String> = Vec::new();
        for generation_number in list_generations(paths, &name)? {
            if Some(generation_number) == generation {
                continue;
            }
            let manifest = read_manifest(&manifest_path_in_generation(&generation_dir(
                paths,
                &name,
                generation_number,
            )))?;
            for member in &manifest.members {
                if !store_entries
                    .iter()
                    .any(|entry| entry.id == member.store_id)
                {
                    infos.push(format!(
                        "generation {generation_number} references removed store {}",
                        member.store_id
                    ));
                }
            }
        }

        health.push(ProfileHealth {
            profile: name,
            generation,
            problems,
            warnings,
            infos,
        });
    }

    Ok(health)
}

/// Flattened inspection problems prefixed with the profile name.
pub(crate) fn integrity_problems(paths: &Paths) -> Vec<String> {
    match inspect(paths) {
        Ok(health) => health
            .into_iter()
            .flat_map(|health| {
                let ProfileHealth {
                    profile, problems, ..
                } = health;
                problems
                    .into_iter()
                    .map(move |problem| format!("profile {profile}: {problem}"))
                    .collect::<Vec<_>>()
            })
            .collect(),
        Err(err) => vec![format!("profile inspection failed: {err}")],
    }
}

/// Removes stale `.staging-*` directories under each profile directory.
/// Returns the number removed.
pub(crate) fn recover(paths: &Paths) -> Result<usize> {
    let root = profiles_root(paths);
    let mut removed = 0;
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err).with_context(|| format!("reading {}", root.display())),
    };
    for entry in entries {
        let entry = entry.with_context(|| format!("reading entry in {}", root.display()))?;
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let dir = entry.path();
        let children = match fs::read_dir(&dir) {
            Ok(children) => children,
            Err(_) => continue,
        };
        for child in children {
            let child = child.with_context(|| format!("reading entry in {}", dir.display()))?;
            let name = child.file_name();
            let name_text = name.to_string_lossy();
            if !name_text.starts_with(".staging-") {
                continue;
            }
            let path = child.path();
            if !path.is_dir() {
                continue;
            }
            fs::remove_dir_all(&path)
                .with_context(|| format!("removing stale staging {}", path.display()))?;
            removed += 1;
        }
    }
    Ok(removed)
}
