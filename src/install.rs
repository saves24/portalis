//! Installing staged packages: the entry, recovery, the index and the ledger.

use crate::db::Db;
use crate::elf::{record_needs, record_sonames};
use crate::paths::Paths;
use crate::proc::live_paths_in_use;
use anyhow::{bail, Result};
use std::path::{Path, PathBuf};

/// Store names referenced by symlinks anywhere below the live root.
pub(crate) fn linked_store_names(paths: &Paths) -> Result<std::collections::HashSet<String>> {
    fn lexical(path: &Path) -> PathBuf {
        let mut out = PathBuf::new();
        for component in path.components() {
            match component {
                std::path::Component::RootDir => out.push("/"),
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    out.pop();
                }
                std::path::Component::Normal(name) => out.push(name),
                std::path::Component::Prefix(_) => {}
            }
        }
        out
    }

    fn skip_tree(entry: &walkdir::DirEntry) -> bool {
        if entry.depth() != 1 {
            return true;
        }
        !matches!(
            entry.file_name().to_str(),
            Some("proc") | Some("sys") | Some("dev")
        )
    }

    let root = paths.target_root();
    let store = paths.store();
    let store = std::fs::canonicalize(&store).unwrap_or(store);
    let mut names = std::collections::HashSet::new();
    for entry in walkdir::WalkDir::new(&root)
        .follow_links(false)
        .into_iter()
        .filter_entry(skip_tree)
    {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                let denied = error
                    .io_error()
                    .map(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
                    .unwrap_or(false);
                if denied {
                    continue;
                }
                return Err(error.into());
            }
        };
        if !entry.file_type().is_symlink() {
            continue;
        }
        let Ok(target) = std::fs::read_link(entry.path()) else {
            continue;
        };
        let target = if target.is_absolute() {
            target
        } else {
            entry.path().parent().unwrap_or(Path::new("")).join(target)
        };
        let target = std::fs::canonicalize(&target).unwrap_or_else(|_| lexical(&target));
        let Ok(rest) = target.strip_prefix(&store) else {
            continue;
        };
        let Some(name) = rest.components().next() else {
            continue;
        };
        let name = name.as_os_str();
        if !name.is_empty() {
            names.insert(name.to_string_lossy().to_string());
        }
    }
    Ok(names)
}

pub(crate) fn store_name_under(store_root: &Path, entry: &str) -> Option<String> {
    let rest = Path::new(entry).strip_prefix(store_root).ok()?;
    rest.components()
        .next()
        .map(|component| component.as_os_str().to_string_lossy().to_string())
}

fn push_store_name(used: &mut std::collections::HashSet<String>, store_path: &str) {
    if let Some(name) = Path::new(store_path).file_name() {
        used.insert(name.to_string_lossy().to_string());
    }
}

fn push_runpath_stores(
    used: &mut std::collections::HashSet<String>,
    store_root: &Path,
    rpath: &[String],
) {
    for entry in rpath {
        if let Some(name) = store_name_under(store_root, entry) {
            used.insert(name);
        }
    }
}

/// Store directories that something still refers to, plus unreadable manifests.
pub(crate) fn referenced_stores(
    paths: &Paths,
    db: &Db,
) -> Result<(std::collections::HashSet<String>, usize)> {
    let mut used = std::collections::HashSet::new();
    let store_root = paths.store();
    for package in db.packages()?.into_iter().chain(db.pending_packages()?) {
        push_store_name(&mut used, &package.store_path);
        push_runpath_stores(&mut used, &store_root, &package.rpath);
    }
    used.extend(linked_store_names(paths)?);
    let (generations, unreadable) = db.generation_entries()?;
    for (store_path, rpath) in generations {
        push_store_name(&mut used, &store_path);
        push_runpath_stores(&mut used, &store_root, &rpath);
    }
    Ok((used, unreadable))
}

mod activate;
mod generations;
mod hooks;
mod journal;
mod links;
mod marker;
mod operations;
mod plan;
mod preflight;
mod recovery;
mod remove;
mod rollback;

#[cfg(test)]
mod tests;

pub use activate::{activate_pending, activate_pending_named};
pub(crate) use marker::ActivationMarker;
pub use plan::{install, InstallOptions};
pub(crate) use recovery::recover_before_write;

/// Ledger kinds a staged entry may carry.
pub(crate) const KIND_CONFIG: &str = "config";
pub(crate) const KIND_SYMLINK: &str = "symlink";
pub use remove::remove;
pub use rollback::rollback;
pub use rollback::rollback_version;

use generations::prune_after_write;
use links::{relink_after_failed_remove, warn_missing_backup};

/// What stood at a live path before this attempt replaced it.
pub(crate) use journal::Previous;

/// Rebuilds the derived edge tables that the query views read.
pub fn reindex(db: &Db, paths: &Paths) -> Result<()> {
    db.in_transaction(|db| {
        sync_depends_locked(db, paths)?;
        let packages = db.packages()?;
        for pkg in &packages {
            record_sonames(db, &pkg.name)?;
        }
        for pkg in &packages {
            record_needs(db, &pkg.name)?;
        }
        db.mark_indexed()?;
        Ok(())
    })
}

/// Rebuilds the derived edge tables when they are missing.
pub fn ensure_index(db: &Db, paths: &Paths) -> Result<()> {
    if db.edges_indexed() {
        return Ok(());
    }
    reindex(db, paths)
}

/// Rewrites the declared edges of every installed package from its recipe.
pub fn sync_depends(db: &Db, paths: &Paths) -> Result<()> {
    db.in_transaction(|db| sync_depends_locked(db, paths))
}

fn sync_depends_locked(db: &Db, paths: &Paths) -> Result<()> {
    let packages = db.packages()?;
    let stale = db.package_names_with_edges()?;
    let mut kept = Vec::new();
    for pkg in &packages {
        let path = paths.recipe_file(&pkg.name);
        let recipe = if path.exists() {
            crate::recipe::Recipe::load(&path).ok()
        } else {
            None
        };
        match recipe {
            Some(recipe) => db.set_depends(&pkg.name, &recipe.package.depends)?,
            // Keeps recorded edges when the recipe is unreadable but present.
            None if path.exists() || stale.contains(&pkg.name) => kept.push(pkg.name.clone()),
            None => {}
        }
    }
    let installed: std::collections::HashSet<String> =
        packages.iter().map(|pkg| pkg.name.clone()).collect();
    for pkg in stale.iter().filter(|name| !installed.contains(*name)) {
        db.clear_depends(pkg)?;
    }
    if !kept.is_empty() {
        crate::util::warn(format_args!(
            "kept declared edges for {} package(s) without a readable recipe: {}",
            kept.len(),
            kept.join(", ")
        ));
    }
    Ok(())
}

/// Drops the staged copy of a package and leaves the installed version alone.
pub fn drop_staged(name: &str, db: &Db) -> Result<()> {
    if !db.pending_packages()?.iter().any(|pkg| pkg.name == name) {
        bail!("nothing is staged for {name}");
    }
    db.drop_pending(name)?;
    match db.package(name)? {
        Some(_) => say!("dropped  {name} (staged copy; the installed version stays)"),
        None => say!("dropped  {name} (was staged, never activated)"),
    }
    Ok(())
}

/// True when activation must be deferred.
pub fn activation_blocked(paths: &Paths, files: &[crate::recipe::ManifestFile]) -> Result<bool> {
    if files
        .iter()
        .any(|file| crate::proc::is_boot_path(&file.path))
    {
        return Ok(true);
    }
    let in_use = match live_paths_in_use(paths) {
        Ok(set) => set,
        // a failed scan counts as "in use"
        Err(error) => {
            crate::util::warn(format_args!("{error:#}"));
            eprintln!("         the transaction is staged for shutdown");
            return Ok(true);
        }
    };
    Ok(files.iter().any(|file| in_use.contains(&file.path)))
}
