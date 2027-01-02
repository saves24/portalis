//! Profile health inspection and staging recovery.

use std::fs;
use std::path::PathBuf;

mod checks;
mod recover;
use checks::check_sw_links;
pub(crate) use recover::recover;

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
                if let Err(err) = manifest.validate_identity(&manifest_path, &name, n) {
                    problems.push(err.to_string());
                }

                // Every member store_id must exist in the store.
                for member in &manifest.members {
                    if !store_entries
                        .iter()
                        .any(|entry| entry.id == member.store_id.as_str())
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
            let host_health = crate::profile::host_links::health_report(paths)?;
            problems.extend(host_health.problems);
            warnings.extend(host_health.warnings);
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
                    .any(|entry| entry.id == member.store_id.as_str())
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

