//! Installing staged packages: the entry, recovery, the index and the ledger.

use crate::db::Db;
use crate::elf::{record_needs, record_sonames};
use crate::paths::Paths;
use crate::proc::live_paths_in_use;
use anyhow::{bail, Context, Result};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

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

fn store_component(target: &Path, store: &Path) -> Option<String> {
    let rest = target.strip_prefix(store).ok()?;
    let name = rest.components().next()?.as_os_str();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string_lossy().to_string())
    }
}

/// Resolves the store root once so the physical scan and recorded references
/// classify against exactly the same path.
///
/// `None` means the store does not exist. A dangling symlink, a non-directory,
/// a permission error, and every other path failure are returned as errors so
/// no caller reclaims stores on a tree it could not verify.
fn resolve_store_root(store: &Path) -> Result<Option<PathBuf>> {
    match std::fs::canonicalize(store) {
        Ok(root) => {
            let metadata = std::fs::metadata(&root)
                .with_context(|| format!("inspecting the store root {}", store.display()))?;
            if !metadata.is_dir() {
                bail!("store root is not a directory: {}", store.display());
            }
            Ok(Some(root))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::symlink_metadata(store) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    bail!(
                        "store root is a dangling symbolic link: {}",
                        store.display()
                    )
                }
                Ok(_) => Err(error)
                    .with_context(|| format!("resolving the store root {}", store.display())),
                Err(inspect) if inspect.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(inspect) => Err(inspect)
                    .with_context(|| format!("inspecting the store root {}", store.display())),
            }
        }
        Err(error) => {
            Err(error).with_context(|| format!("resolving the store root {}", store.display()))
        }
    }
}

/// Classifies one target path. `Ok(Some(name))` names a store, `Ok(None)`
/// proves the target is outside the store, and `Err(())` means the target
/// could not be resolved confidently and the caller must treat it as unknown.
///
/// `trust_lexical` is used for regular-file ledger rows: their target is the
/// store path itself, so a lexical match is already authoritative and avoids a
/// canonicalize per installed file. Dangling targets still fall back to the
/// lexical path, as in the physical scan.
fn classify_target(
    link: &Path,
    target: PathBuf,
    store: &Path,
    trust_lexical: bool,
) -> std::result::Result<Option<String>, ()> {
    let target = if target.is_absolute() {
        target
    } else {
        link.parent().unwrap_or(Path::new("")).join(target)
    };
    let lexical_target = lexical(&target);
    if trust_lexical {
        if let Some(name) = store_component(&lexical_target, store) {
            return Ok(Some(name));
        }
    }
    match std::fs::canonicalize(&target) {
        Ok(resolved) => Ok(store_component(&resolved, store)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(store_component(&lexical_target, store))
        }
        Err(_) => Err(()),
    }
}

/// Classifies one symlink target. `Ok(Some(name))` names a store, `Ok(None)`
/// proves the target resolves outside the store, and `Err(())` means the link
/// could not be read, so the scan is inconclusive.
fn classify_link(
    link: &Path,
    target: std::io::Result<PathBuf>,
    store: &Path,
) -> std::result::Result<Option<String>, ()> {
    classify_target(link, target.map_err(|_| ())?, store, false)
}

/// Store names referenced by symlinks in the host live tree. Kernel
/// filesystems and container roots are skipped.
#[cfg(test)]
pub(crate) fn linked_store_names(paths: &Paths) -> Result<HashSet<String>> {
    Ok(linked_store_names_with_denied(paths)?.0)
}

/// Store names referenced by symlinks below the live root, plus a count of
/// links and directories the scan could not read. A caller that deletes stores
/// has to treat a non-zero count as "an unknown reference may exist".
#[cfg(test)]
pub(crate) fn linked_store_names_with_denied(paths: &Paths) -> Result<(HashSet<String>, usize)> {
    let store = match resolve_store_root(&paths.store())? {
        Some(store) => store,
        None => paths.store(),
    };
    linked_store_names_in(paths, &store)
}

fn linked_store_names_in(paths: &Paths, store: &Path) -> Result<(HashSet<String>, usize)> {
    let root = paths.target_root();
    // Container roots are chrooted trees: absolute links inside them resolve
    // inside the container at runtime, so they do not reference the host store.
    // Skipping the tree keeps the scan bounded without losing a host reference.
    let containers = crate::container::layout::containers(paths);
    let skip_tree = |entry: &walkdir::DirEntry| -> bool {
        if entry.depth() == 1 {
            return !matches!(
                entry.file_name().to_str(),
                Some("proc") | Some("sys") | Some("dev")
            );
        }
        !(entry.file_type().is_dir() && entry.path() == containers.as_path())
    };
    let mut names = HashSet::new();
    let mut denied = 0usize;
    for entry in walkdir::WalkDir::new(&root)
        .follow_links(false)
        .into_iter()
        .filter_entry(skip_tree)
    {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                let denied_entry = error
                    .io_error()
                    .map(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
                    .unwrap_or(false);
                if denied_entry {
                    denied += 1;
                    continue;
                }
                return Err(error.into());
            }
        };
        if !entry.file_type().is_symlink() {
            continue;
        }
        let target = match classify_link(entry.path(), std::fs::read_link(entry.path()), store) {
            Ok(target) => target,
            Err(()) => {
                // An unreadable link may name a store; treat the scan as
                // incomplete so no caller deletes a store on a guess.
                denied += 1;
                continue;
            }
        };
        if let Some(name) = target {
            names.insert(name);
        }
    }
    Ok((names, denied))
}

pub(crate) fn store_name_under(store_root: &Path, entry: &str) -> Option<String> {
    let entry = lexical(Path::new(entry));
    let rest = entry.strip_prefix(store_root).ok()?;
    rest.components()
        .next()
        .map(|component| component.as_os_str().to_string_lossy().to_string())
}

fn push_store_name(used: &mut HashSet<String>, store_path: &str) {
    if let Some(name) = Path::new(store_path).file_name() {
        used.insert(name.to_string_lossy().to_string());
    }
}

fn push_runpath_stores(used: &mut HashSet<String>, store_root: &Path, rpath: &[String]) {
    for entry in rpath {
        if let Some(name) = store_name_under(store_root, entry) {
            used.insert(name);
        }
    }
}

/// Records the store a ledger target points into. The ledger is authoritative
/// even when the physical link is missing or unreadable, so a store named only
/// by it is not reclaimed on a guess.
///
/// Returns `Err(())` when the target cannot be classified safely; the caller
/// has to count that as an unknown reference.
fn push_recorded_target(
    used: &mut HashSet<String>,
    paths: &Paths,
    store_root: &Path,
    live_path: &str,
    link_target: &str,
    is_symlink: bool,
) -> std::result::Result<(), ()> {
    if link_target.is_empty() {
        return Ok(());
    }
    let live = Path::new(live_path);
    if !live.is_absolute() {
        // A recorded live path is always absolute; anything else cannot be
        // resolved without guessing which directory a relative link meant.
        return Err(());
    }
    let link = paths.under_path(live);
    match classify_target(&link, PathBuf::from(link_target), store_root, !is_symlink) {
        Ok(Some(name)) => {
            used.insert(name);
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(()) => Err(()),
    }
}

/// True when a recorded target names a file inside a store that keeps its files
/// out of the live tree.
fn target_in_store_only_store(paths: &Paths, target: &str) -> bool {
    let Ok(relative) = Path::new(target).strip_prefix(paths.store()) else {
        return false;
    };
    let Some(store_name) = relative.components().next() else {
        return false;
    };
    let store = paths.store().join(store_name.as_os_str());
    crate::stage::store::store_only(&store)
}

/// Store directories that something still refers to, plus the number of
/// unreadable generation manifests and live or recorded references that could
/// not be inspected. Callers must treat a non-zero count as "unknown".
pub(crate) fn referenced_stores(paths: &Paths, db: &Db) -> Result<(HashSet<String>, usize)> {
    // A missing store has nothing to reclaim, but recorded references still
    // have to be classified against the same lexical root so callers that also
    // audit missing packages do not lose them. A dangling link, a non-directory,
    // and a permission error still fail closed above.
    let store_root = match resolve_store_root(&paths.store())? {
        Some(store) => store,
        None => paths.store(),
    };
    let mut used = HashSet::new();
    for package in db.packages()?.into_iter().chain(db.pending_packages()?) {
        push_store_name(&mut used, &package.store_path);
        push_runpath_stores(&mut used, &store_root, &package.rpath);
    }
    // The live ledger and every retained generation repeat the same targets.
    // Deduplicate before classification so a repeated link is canonicalized
    // once, without dropping any reference.
    let mut recorded = HashSet::new();
    for (path, link_target, is_symlink) in db
        .link_files()?
        .into_iter()
        .chain(db.generation_link_targets()?)
    {
        recorded.insert((path, link_target, is_symlink));
    }
    let mut unknown = 0usize;
    for (path, link_target, is_symlink) in recorded {
        if target_in_store_only_store(paths, &link_target) {
            continue;
        }
        if push_recorded_target(
            &mut used,
            paths,
            &store_root,
            &path,
            &link_target,
            is_symlink,
        )
        .is_err()
        {
            unknown += 1;
        }
    }
    let (linked, denied) = linked_store_names_in(paths, &store_root)?;
    used.extend(linked);
    let (generations, unreadable) = db.generation_entries()?;
    for (store_path, rpath) in generations {
        push_store_name(&mut used, &store_path);
        push_runpath_stores(&mut used, &store_root, &rpath);
    }
    Ok((used, unreadable + denied + unknown))
}

mod activate;
mod generations;
mod hooks;
pub(crate) use hooks::run_profile_hooks;
pub(crate) mod journal;
mod links;
mod marker;
pub(crate) mod operations;
mod plan;
mod preflight;
pub(crate) mod protection;
pub(crate) mod recovery;
mod remove;
mod rollback;

#[cfg(test)]
mod tests;

pub(crate) use activate::files::ensure_private_dir;
pub use activate::{activate_pending, activate_pending_named};
pub(crate) use marker::ActivationMarker;
pub use plan::{install, InstallOptions};
pub(crate) use recovery::recover_before_write;

/// Ledger kinds a staged entry may carry.
pub(crate) const KIND_CONFIG: &str = "config";
pub(crate) const KIND_SYMLINK: &str = "symlink";
/// A file that stays in the store and gets no live link.
pub(crate) const KIND_STORE: &str = "store";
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
    if let Err(error) = db.set_protected_scope(name, false) {
        crate::util::warn(format_args!(
            "the protected-path scope for {name} was not cleared: {error:#}"
        ));
    }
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
