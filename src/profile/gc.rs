//! Profile GC roots: which store objects profile manifests reference.

use std::collections::BTreeSet;
use std::fs;

use anyhow::{Context, Result};

use crate::paths::Paths;

use super::model::{
    generation_dir, generations_dir, list_generations, manifest_path_in_generation, profiles_root,
    read_manifest,
};

/// All store ids referenced by any generation manifest of any profile.
pub(crate) fn referenced_store_ids(paths: &Paths) -> Result<BTreeSet<String>> {
    let mut ids = BTreeSet::new();
    for name in profile_names(paths)? {
        for generation in list_generations(paths, &name)? {
            let manifest_path =
                manifest_path_in_generation(&generation_dir(paths, &name, generation));
            let manifest = read_manifest(&manifest_path).with_context(|| {
                format!("reading manifest of profile {name} generation {generation}")
            })?;
            for member in manifest.members {
                ids.insert(member.store_id.as_str().to_string());
            }
        }
    }
    Ok(ids)
}

/// Stores referenced by profile generations, plus published stores whose exact
/// path is recorded by build_dependencies.
pub(crate) fn protected_store_ids(paths: &Paths) -> Result<BTreeSet<String>> {
    let entries = crate::store::layout::list_entries(paths)?;
    let mut protected = referenced_store_ids(paths)?;
    if paths.db_file().exists() {
        let db = crate::db::Db::open(paths, crate::db::Access::Read)?;
        for row in db.build_dependencies()? {
            let recorded = std::path::PathBuf::from(&row.store_path);
            if let Some(entry) = entries.iter().find(|entry| entry.path == recorded) {
                protected.insert(entry.id.clone());
            }
        }
    }
    Ok(protected)
}

fn profile_names(paths: &Paths) -> Result<Vec<String>> {
    let root = profiles_root(paths);
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err).with_context(|| format!("reading {}", root.display())),
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("reading entry in {}", root.display()))?;
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if generations_dir(paths, &name).is_dir() {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}
