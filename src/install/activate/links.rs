use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

use crate::db::Db;
use crate::paths::Paths;

use super::files::ensure_private_dir;
use super::Previous;
use crate::install::links::move_file;

pub(crate) fn restore_created(target_root: &Path, created: &[(String, Previous)]) -> usize {
    let mut failures = 0usize;
    for (path, previous) in created {
        let step = (|| -> Result<()> {
            match previous {
                Previous::Missing | Previous::MissingFile => {
                    crate::links::remove_in_live(target_root, path)?
                }
                Previous::Symlink { target } => {
                    crate::links::remove_in_live(target_root, path)?;
                    crate::links::safe_symlink(target_root, path, target)?;
                }
                Previous::Restored { backup } => {
                    let backup = Path::new(backup);
                    let live = crate::links::live_path(target_root, path);
                    if fs::symlink_metadata(&live)
                        .map(|m| m.is_file())
                        .unwrap_or(false)
                    {
                        if let Some(parent) = backup.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        move_file(&live, backup)?;
                    }
                }
                Previous::Displaced { backup } => {
                    let backup = Path::new(backup);
                    if backup.exists() {
                        crate::links::remove_in_live(target_root, path)?;
                        crate::links::restore_backup(target_root, path, backup)?;
                    }
                }
            }
            Ok(())
        })();
        if let Err(error) = step {
            failures += 1;
            crate::util::warn(format_args!("{path} was not put back: {error:#}"));
        }
    }
    failures
}

pub(super) fn verify_staged_signature(
    db: &Db,
    paths: &Paths,
    pkg: &crate::db::PackageRow,
) -> Result<()> {
    if !crate::resolve::require_signature(paths)?
        && !crate::sign::has_trusted_keys(&paths.trusted_keys())?
    {
        if pkg.signature.as_deref().is_some_and(|sig| !sig.is_empty()) {
            crate::util::warn(format_args!(
                "{} carries a signature but no trusted keys are configured; the signature was not verified",
                pkg.name
            ));
        }
        return Ok(());
    }
    let Some(manifest) = db.pending_manifest(&pkg.name)? else {
        bail!("refusing to activate {}: no manifest is staged", pkg.name);
    };
    let Some(signature) = pkg.signature.as_deref().filter(|sig| !sig.is_empty()) else {
        bail!(
            "refusing to activate {}: the staged package is unsigned",
            pkg.name
        );
    };
    if !crate::sign::verify_bytes(
        &manifest.canonical_bytes()?,
        signature,
        &paths.trusted_keys(),
    )? {
        bail!(
            "refusing to activate {}: the staged signature does not verify",
            pkg.name
        );
    }
    Ok(())
}

pub(super) fn check_protected_links(
    db: &Db,
    pkg: &crate::db::PackageRow,
    target_root: &Path,
) -> Result<()> {
    let root = fs::canonicalize(target_root)
        .with_context(|| format!("resolving {}", target_root.display()))?;
    let persisted_scope = db.protected_scope(&pkg.name)?;
    for entry in db.pending_of(&pkg.name)? {
        if entry.kind != crate::install::KIND_SYMLINK
            || crate::policy::allow_protected_paths()
            || persisted_scope
        {
            continue;
        }
        let live = crate::links::live_path(target_root, &entry.path);
        let Ok(resolved) = fs::canonicalize(&live) else {
            continue;
        };
        let Ok(relative) = resolved.strip_prefix(&root) else {
            continue;
        };
        let text = format!("/{}", relative.display());
        let inside_own_store = resolved.starts_with(Path::new(&pkg.store_path));
        if !inside_own_store && crate::policy::is_protected_path(&text) {
            bail!(
                "refusing to activate {}: it resolves to protected path {}",
                entry.path,
                resolved.display()
            );
        }
    }
    Ok(())
}

pub(super) fn check_existing_link(db: &Db, pkg: &crate::db::PackageRow, path: &str) -> Result<()> {
    if let Some((owner, _)) = db.pending_owner(path)? {
        if owner != pkg.name {
            bail!("refusing to replace {path}: it is staged by another package ({owner})");
        }
    }
    match db.owner(path)? {
        Some((owner, _)) if owner == pkg.name => Ok(()),
        Some((owner, _)) => {
            bail!("refusing to replace {path}: it is linked by another package ({owner})")
        }
        None if pkg.state == crate::db::PackageState::StagedForced => Ok(()),
        None => bail!("refusing to replace {path}: the existing link is unowned"),
    }
}

pub(super) enum Backup {
    Kept,
    Moved(PathBuf),
}

/// Keeps the file that stood at a live path before this package replaced it.
pub(super) fn backup_existing(
    db: &Db,
    paths: &Paths,
    pkg: &crate::db::PackageRow,
    path: &str,
    live: &Path,
    kept: &mut usize,
) -> Result<Backup> {
    let backup_root = paths.backup_root();
    let backup = backup_root.join(path.trim_start_matches('/'));
    if let Some(parent) = backup.parent() {
        ensure_private_dir(&backup_root, parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    if backup.exists() {
        // an earlier adoption already kept the original; leave the current file
        // in place
        say!("keep     {path} (earlier backup stays the original)");
        *kept += 1;
        return Ok(Backup::Kept);
    }
    move_file(live, &backup)?;
    if let Err(error) = db.set_adopted(&pkg.name, path, &backup.to_string_lossy()) {
        // put the file back when the ledger did not record the adoption
        if let Err(restore) = move_file(&backup, live) {
            crate::util::warn(format_args!(
                "could not put {path} back: {restore}; the original stays at {}",
                backup.display()
            ));
        }
        return Err(error);
    }
    Ok(Backup::Moved(backup))
}

pub(super) fn record_applied(
    db: &Db,
    pkg: &crate::db::PackageRow,
    path: &str,
    sha: String,
    mode: u32,
    link_target: &str,
) -> Result<()> {
    let manifest_file = crate::recipe::ManifestFile {
        path: path.to_string(),
        sha256: sha,
        mode,
        link: None,
    };
    db.insert_file(&pkg.name, &manifest_file, link_target)
}

/// Undoes what this row already changed when a later step failed.
pub(super) fn rollback_created(
    db: &Db,
    pkg: &str,
    target_root: &Path,
    path: &str,
    live: &Path,
    backup: Option<&Path>,
    remove_link: bool,
) {
    if remove_link {
        let _ = crate::links::remove_in_live(target_root, path);
    }
    if let Some(backup) = backup {
        if let Err(restore) = move_file(backup, live) {
            crate::util::warn(format_args!(
                "could not put {path} back: {restore}; the original stays at {}",
                backup.display()
            ));
        }
        if remove_link {
            let _ = db.clear_adopted_path(pkg, path);
        }
    }
}
