//! Generation lifecycle for the default profile.

use std::fs;

use anyhow::{bail, Context, Result};

use crate::paths::Paths;
use crate::util::WriteLock;

use super::model::{
    current_generation, generation_dir, list_generations, manifest_path_in_generation, profile_dir,
    profile_name, read_current_manifest, read_manifest,
};

mod activation;
pub(crate) use activation::{reconcile, sync_after_store_change, sync_after_store_change_with};

pub(crate) fn active_store_id(paths: &Paths, name: &str) -> Result<Option<String>> {
    let current = read_current_manifest(paths, &profile_name(paths))?;
    let mut active = current
        .into_iter()
        .flat_map(|manifest| manifest.members)
        .filter(|member| member.name == name && member.active);
    let first = active.next();
    if active.next().is_some() {
        bail!("multiple active profile members for {name}");
    }
    Ok(first.map(|member| member.store_id))
}

pub(crate) fn active_store_ids(paths: &Paths) -> Result<std::collections::BTreeSet<String>> {
    let current = read_current_manifest(paths, &profile_name(paths))?;
    let ids = current
        .into_iter()
        .flat_map(|manifest| manifest.members)
        .filter(|member| member.active)
        .map(|member| member.store_id)
        .collect();
    Ok(ids)
}

pub(super) fn generation_target(generation: u64) -> String {
    format!("generations/{generation}")
}

pub(crate) fn has_current_generation(paths: &Paths) -> bool {
    current_generation(paths, &profile_name(paths)).is_some()
}

fn previous_generation_number(
    paths: &Paths,
    name: &str,
    current: Option<u64>,
) -> Result<Option<u64>> {
    let Some(current) = current else {
        return Ok(None);
    };
    let generations = list_generations(paths, name)?;
    Ok(generations.iter().rev().find(|n| **n < current).copied())
}

#[derive(Debug, Clone)]
pub(crate) struct GenerationRow {
    pub(crate) number: u64,
    pub(crate) current: bool,
    pub(crate) previous: bool,
    pub(crate) created_at: Option<u64>,
}

pub(crate) fn switch_generation(paths: &Paths, generation: u64, _lock: &WriteLock) -> Result<()> {
    let name = profile_name(paths);
    let dir = generation_dir(paths, &name, generation);
    if !dir.is_dir() {
        bail!("generation directory {} does not exist", dir.display());
    }
    let manifest = read_manifest(&manifest_path_in_generation(&dir))?;
    if manifest.profile != name {
        bail!(
            "manifest {} belongs to profile {}, not {}",
            dir.display(),
            manifest.profile,
            name
        );
    }
    if manifest.generation != generation {
        bail!(
            "manifest {} records generation {}, not {}",
            dir.display(),
            manifest.generation,
            generation
        );
    }

    // Reject a generation whose member stores were removed.
    let entries = crate::store::layout::list_entries_strict(paths)?;
    for member in &manifest.members {
        if !entries.iter().any(|entry| entry.id == member.store_id) {
            bail!(
                "generation {generation} references removed store {}; run `profile wipe` to discard it",
                member.store_id
            );
        }
    }

    let sw = dir.join("sw");
    match fs::symlink_metadata(&sw) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => bail!(
            "{} is not a directory; run profile repair to rebuild the sw tree",
            sw.display()
        ),
        Err(_) => bail!(
            "{} is missing; run profile repair to rebuild the sw tree",
            sw.display()
        ),
    }

    let old_current = current_generation(paths, &name);
    activation::activate_and_sync(paths, &name, generation, old_current, None)?;
    Ok(())
}

pub(crate) fn repair_current(paths: &Paths, _lock: &WriteLock) -> Result<u64> {
    let name = profile_name(paths);
    let current =
        current_generation(paths, &name).context("no current profile generation exists")?;
    let dir = generation_dir(paths, &name, current);
    let manifest = read_manifest(&manifest_path_in_generation(&dir))?;
    if manifest.profile != name {
        bail!(
            "manifest {} belongs to profile {}, not {}",
            dir.display(),
            manifest.profile,
            name
        );
    }
    if manifest.generation != current {
        bail!(
            "manifest {} records generation {}, not {}",
            dir.display(),
            manifest.generation,
            current
        );
    }
    activation::rebuild_generation_tree(paths, &name, current, &manifest)?;
    activation::reconcile_host_state(paths)?;
    let health = super::inspect::inspect(paths)?;
    let entry = health
        .iter()
        .find(|entry| entry.profile == name && entry.generation == Some(current));
    let Some(entry) = entry else {
        bail!("profile repair incomplete: current profile health missing");
    };
    if !entry.problems.is_empty() {
        bail!("profile repair incomplete: {}", entry.problems.join("; "));
    }
    Ok(current)
}

pub(crate) fn rollback_generation(paths: &Paths, _lock: &WriteLock) -> Result<u64> {
    let name = profile_name(paths);
    let current = current_generation(paths, &name);
    let target =
        previous_generation_number(paths, &name, current)?.context("no previous generation")?;
    switch_generation(paths, target, _lock)?;
    Ok(target)
}

pub(crate) fn generation_rows(paths: &Paths) -> Result<Vec<GenerationRow>> {
    let name = profile_name(paths);
    let current = current_generation(paths, &name);
    let previous = previous_generation_number(paths, &name, current)?;
    let mut rows = Vec::new();
    for number in list_generations(paths, &name)? {
        let created_at = read_manifest(&manifest_path_in_generation(&generation_dir(
            paths, &name, number,
        )))
        .ok()
        .map(|manifest| manifest.created_at);
        rows.push(GenerationRow {
            number,
            current: current == Some(number),
            previous: previous == Some(number),
            created_at,
        });
    }
    Ok(rows)
}

pub(crate) fn wipe_generations(
    paths: &Paths,
    keep_old: usize,
    _lock: &WriteLock,
) -> Result<Vec<u64>> {
    let name = profile_name(paths);
    let generations = list_generations(paths, &name)?;
    let current = current_generation(paths, &name);

    let mut keep_set: Vec<u64> = Vec::new();
    if let Some(number) = current {
        keep_set.push(number);
    }
    for number in generations
        .iter()
        .rev()
        .filter(|n| Some(**n) != current)
        .take(keep_old)
    {
        keep_set.push(*number);
    }

    let mut removed = Vec::new();
    for number in generations {
        if keep_set.contains(&number) {
            continue;
        }
        let dir = generation_dir(paths, &name, number);
        fs::remove_dir_all(&dir)
            .with_context(|| format!("removing generation directory {}", dir.display()))?;
        removed.push(number);
    }
    removed.sort_unstable();
    // Remove a `previous` symlink whose target generation was wiped or no
    // longer exists, so no dangling link is left behind.
    let previous_link = profile_dir(paths, &name).join("previous");
    if let Ok(target) = fs::read_link(&previous_link) {
        let dangling = match target.file_name().and_then(|c| c.to_str()) {
            Some(component) => match component.parse::<u64>() {
                Ok(number) => {
                    removed.contains(&number) || !generation_dir(paths, &name, number).exists()
                }
                Err(_) => true,
            },
            None => true,
        };
        if dangling {
            let _ = fs::remove_file(&previous_link);
        }
    }
    Ok(removed)
}
