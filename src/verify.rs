//! Verification: comparing the live tree with the manifest and reporting overlaps.

use crate::db::Db;
use crate::elf::host_library_dirs;
use crate::paths::Paths;
use crate::recipe::Recipe;
use anyhow::Result;
use std::path::{Path, PathBuf};

mod files;
mod manifest;
mod overlap;

#[cfg(test)]
mod tests;

use files::{directory_problems, file_problems, runpath_problems};
use manifest::{legacy_manifests, manifest_problems, signed_from_db, store_content_problems};
use overlap::leftover_problems;

pub(crate) use files::util_sha;
pub(crate) use overlap::{dependencies_resolve, overlap_report, report_dependency_health};

fn package_problems(
    db: &Db,
    paths: &Paths,
    pkg: &crate::db::PackageRow,
    target_root: &Path,
) -> Result<usize> {
    let preserve = preserved_paths(paths, pkg);
    let mut problems = store_content_problems(pkg)?;
    problems += manifest_problems(db, paths, pkg)?;
    let signed = signed_from_db(db, pkg)?;
    problems += file_problems(db, pkg, target_root, signed.as_ref(), &preserve)?;
    problems += directory_problems(db, pkg, target_root)?;
    Ok(problems)
}

fn preserved_paths(paths: &Paths, pkg: &crate::db::PackageRow) -> Vec<String> {
    let recipe = paths.recipe_file(&pkg.name);
    if !recipe.is_file() {
        return Vec::new();
    }
    match Recipe::load(&recipe) {
        Ok(recipe) => recipe.files.preserve,
        Err(error) => {
            crate::util::warn(format_args!(
                "preserved paths for {} were not read: {error:#}",
                pkg.name
            ));
            Vec::new()
        }
    }
}

pub(crate) fn verify(db: &Db, paths: &Paths) -> Result<()> {
    let target_root = paths.target_root();
    let store = paths.store();
    let host_dirs = host_library_dirs();
    let mut problems = 0usize;
    for line in leftover_problems(db, paths)? {
        say!("{line}");
        problems += 1;
    }
    for path in db.duplicate_paths()? {
        say!("DUPLICATE {path} is recorded by more than one package");
        problems += 1;
    }
    // a database written before manifests were stored has no rows for anything:
    // that is missing history, not tampering, and it is reported once
    let packages = db.packages()?;
    let legacy = legacy_manifests(db, &packages)?;
    if legacy {
        say!(
            "note     no package has a recorded manifest yet; packages that carry a signature are reported as unverified"
        );
    }
    for pkg in &packages {
        problems += package_problems(db, paths, pkg, &target_root)?;
        for (path, backup) in db.adopted_of(&pkg.name)? {
            if !Path::new(&backup).exists() {
                say!("ADOPTED  {} has no backup at {backup}", path);
                problems += 1;
            }
        }
    }
    for pending in db.pending_packages()? {
        if !Path::new(&pending.store_path).exists() {
            say!(
                "STAGED   {} has no store at {}",
                pending.name,
                pending.store_path
            );
            problems += 1;
            continue;
        }
        for entry in db.pending_of(&pending.name)? {
            if entry.kind == "symlink" {
                continue;
            }
            let target = Path::new(&entry.link_target);
            if !target.exists() {
                say!(
                    "STAGED   {} records {}, but {} is missing",
                    pending.name,
                    entry.path,
                    target.display()
                );
                problems += 1;
                continue;
            }
            match util_sha(target, &entry.sha256) {
                Ok(true) => {}
                Ok(false) => {
                    say!(
                        "STAGED   {} records a changed file for {}",
                        pending.name,
                        entry.path
                    );
                    problems += 1;
                }
                Err(error) => {
                    say!(
                        "STAGED   {} could not read {}: {error}",
                        pending.name,
                        entry.path
                    );
                    problems += 1;
                }
            }
        }
    }
    problems += runpath_problems(db, &store, &host_dirs)?;
    problems += unrecorded_links(db, paths, &target_root)?;
    problems += crate::container::verify::verify(paths)?;
    if problems == 0 {
        if crate::util::env_flag("PORTALIS_ALLOW_UNVERIFIED") {
            say!(
                "verified {} packages: clean (unverified checks skipped)",
                db.packages()?.len()
            );
        } else {
            say!("verified {} packages: clean", db.packages()?.len());
        }
        return Ok(());
    }
    anyhow::bail!("{problems} problems found")
}

pub(crate) fn is_preserved(list: &[String], path: &str) -> bool {
    list.iter().any(|p| path == p)
}

/// Live symlinks that point into the store but hold no ledger row.
fn unrecorded_links(db: &Db, paths: &Paths, target_root: &Path) -> Result<usize> {
    use std::collections::HashSet;
    let store = std::fs::canonicalize(paths.store()).unwrap_or_else(|_| paths.store());
    let mut recorded = HashSet::new();
    let mut recorded_paths: HashSet<PathBuf> = HashSet::new();
    for (_, path, target) in db.all_files()? {
        if target.is_empty() {
            continue;
        }
        let path = paths.under_path(Path::new(&path));
        if let Some(id) = crate::paths::location_id(&path) {
            recorded.insert(id);
        }
        recorded_paths.insert(path);
    }
    let mut problems = 0usize;
    let store_etc = paths.store_etc();
    for entry in walkdir::WalkDir::new(target_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            if entry.path().starts_with(paths.data_root())
                || entry.path().starts_with(&store)
                || entry.path().starts_with(&store_etc)
            {
                return false;
            }
            entry.depth() != 1
                || !matches!(
                    entry.file_name().to_str(),
                    Some("proc") | Some("sys") | Some("dev")
                )
        })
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
        let resolved = if target.is_absolute() {
            target
        } else {
            entry.path().parent().unwrap_or(Path::new("/")).join(target)
        };
        let resolved = std::fs::canonicalize(&resolved).unwrap_or(resolved);
        let recorded_entry = crate::paths::location_id(entry.path())
            .map(|id| recorded.contains(&id))
            .unwrap_or(false)
            || recorded_paths.contains(entry.path());
        if !resolved.starts_with(&store) || recorded_entry {
            continue;
        }
        say!(
            "EXTRA    {} points into the store but holds no ledger row",
            entry.path().display()
        );
        problems += 1;
    }
    Ok(problems)
}
