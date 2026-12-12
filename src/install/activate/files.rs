use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

use crate::db::Db;
use crate::links::{ensure_live_directory, live_path, remove_live_directory, safe_symlink};
use crate::paths::Paths;

use super::links::{
    backup_existing, check_existing_link, record_applied, rollback_created, Backup,
};
use super::Previous;
use crate::install::journal::Entry;
use crate::install::operations::OperationJournal;

pub(super) fn apply_entries(
    db: &Db,
    pkg: &crate::db::PackageRow,
    paths: &Paths,
    target_root: &Path,
    entries: &[crate::db::PendingFile],
    plan: &[crate::install::journal::Entry],
    created: &mut Vec<(String, Previous)>,
) -> Result<usize> {
    let planned: std::collections::BTreeMap<&str, &crate::install::journal::Entry> = plan
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect();
    let mut kept = 0usize;
    for entry in entries {
        let path = entry.path.clone();
        let config = entry.kind == crate::install::KIND_CONFIG;
        let kept_before = kept;
        apply_pending_file(db, pkg, paths, target_root, entry.clone(), &mut kept)?;
        // a path the step left alone (an unmanaged file it skipped) is not
        // something a rollback may touch
        if !config && kept == kept_before {
            let planned = planned
                .get(path.as_str())
                .ok_or_else(|| anyhow::anyhow!("missing activation plan for {path}"))?;
            created.push((path, planned.previous.clone()));
        }
    }
    Ok(kept)
}

pub(super) fn apply_directories(
    db: &Db,
    pkg: &crate::db::PackageRow,
    target_root: &Path,
) -> Result<Vec<String>> {
    let Some(manifest) = db.pending_manifest(&pkg.name)? else {
        return Ok(Vec::new());
    };
    let mut created = Vec::new();
    let persisted_scope = db.protected_scope(&pkg.name)?;
    for dir in &manifest.dirs {
        crate::policy::validate_directory_path(&dir.path)?;
        let (protected, resolved) = resolved_activation_path(target_root, &dir.path)?;
        if !crate::policy::allow_protected_paths()
            && !persisted_scope
            && crate::policy::is_protected_path(&protected)
        {
            remove_directories(target_root, &created);
            bail!(
                "refusing to create {}: it resolves to protected path {}",
                dir.path,
                resolved.display()
            );
        }
        if (crate::policy::allow_protected_for_prebuilt_active() || persisted_scope)
            && crate::policy::prebuilt_forbidden_path(&protected)
        {
            remove_directories(target_root, &created);
            bail!(
                "refusing to create {}: prebuilt packages may not replace manager path {}",
                dir.path,
                resolved.display()
            );
        }
        match ensure_live_directory(target_root, &dir.path, dir.mode) {
            Ok(true) => created.push(dir.path.clone()),
            Ok(false) => {}
            Err(error) => {
                remove_directories(target_root, &created);
                return Err(error).with_context(|| format!("creating {}", dir.path));
            }
        }
    }
    Ok(created)
}

pub(super) fn remove_directories(target_root: &Path, directories: &[String]) {
    for directory in directories.iter().rev() {
        if let Err(error) = remove_live_directory(target_root, directory) {
            let not_empty = error
                .downcast_ref::<std::io::Error>()
                .map(|io| io.kind() == std::io::ErrorKind::DirectoryNotEmpty)
                .unwrap_or(false);
            if !not_empty {
                crate::util::warn(format_args!("{directory} was not removed: {error:#}"));
            }
        }
    }
}

pub(crate) fn ensure_private_dir(root: &Path, path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    match fs::symlink_metadata(root) {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!("refusing to use symlinked backup root {}", root.display())
        }
        Ok(meta) if !meta.is_dir() => bail!("{} is not a directory", root.display()),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(root)?;
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", root.display())),
    }
    fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
    let relative = path.strip_prefix(root)?;
    let mut current = root.to_path_buf();
    for component in relative.components() {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                bail!("refusing to traverse backup symlink {}", current.display())
            }
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => bail!("{} is not a directory", current.display()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current)
                    .with_context(|| format!("creating {}", current.display()))?;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", current.display()));
            }
        }
        fs::set_permissions(&current, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("closing {}", current.display()))?;
    }
    Ok(())
}

/// Removes the records and the live links of files that an earlier version of
/// this package shipped and the new one does not.
///
/// A link is dropped only when it still points where the record says; a file the
/// user replaced is left in place, and only its record goes away.
pub(super) fn drop_unshipped_files(
    db: &crate::db::Db,
    target_root: &Path,
    pkg: &str,
    shipped: &std::collections::BTreeSet<String>,
    record: &mut OperationJournal,
) -> Result<usize> {
    let mut dropped = 0usize;
    let adopted: std::collections::HashMap<String, String> =
        db.adopted_of(pkg)?.into_iter().collect();
    let persisted_scope = db.protected_scope(pkg)?;
    for (path, _sha, link_target, _mode) in db.files_of(pkg)? {
        if shipped.contains(&path) {
            continue;
        }
        let (protected, resolved) = resolved_activation_path(target_root, &path)?;
        if !crate::policy::allow_protected_paths()
            && !persisted_scope
            && crate::policy::is_protected_path(&protected)
        {
            crate::util::warn(format_args!(
                "leaving {path} in place: it resolves to protected path {}",
                resolved.display()
            ));
            continue;
        }
        if (crate::policy::allow_protected_for_prebuilt_active() || persisted_scope)
            && crate::policy::prebuilt_forbidden_path(&protected)
        {
            crate::util::warn(format_args!(
                "leaving {path} in place: prebuilt packages may not remove manager path {}",
                resolved.display()
            ));
            continue;
        }
        // Removes the live entry, then its ownership row.
        let live = crate::links::live_path(target_root, &path);
        let mut removed_link = false;
        if let Ok(meta) = fs::symlink_metadata(&live) {
            if meta.file_type().is_symlink() {
                if let Ok(current) = fs::read_link(&live) {
                    if current.as_os_str() == std::ffi::OsStr::new(&link_target) {
                        record.record(&Entry {
                            path: path.clone(),
                            previous: Previous::Symlink {
                                target: link_target.clone(),
                            },
                        })?;
                        crate::links::remove_in_live(target_root, &path)?;
                        removed_link = true;
                        dropped += 1;
                    }
                }
            }
        }
        db.delete_file(pkg, &path)?;
        if removed_link {
            if let Some(backup) = adopted.get(&path) {
                let backup = Path::new(backup);
                if backup.exists() {
                    let meta = fs::symlink_metadata(backup)
                        .with_context(|| format!("reading backup {}", backup.display()))?;
                    let previous = if meta.file_type().is_symlink() {
                        Previous::Symlink {
                            target: fs::read_link(backup)
                                .with_context(|| format!("reading backup {}", backup.display()))?
                                .to_string_lossy()
                                .to_string(),
                        }
                    } else {
                        Previous::Restored {
                            backup: backup.to_string_lossy().to_string(),
                        }
                    };
                    record.record(&Entry {
                        path: path.clone(),
                        previous,
                    })?;
                    crate::links::restore_backup(target_root, &path, backup)?;
                    say!("restored {path} (this package had taken it over)");
                } else {
                    super::super::warn_missing_backup(&path, backup);
                }
                db.clear_adopted_path(pkg, &path)?;
            }
        }
    }
    Ok(dropped)
}

pub(crate) fn apply_pending_file(
    db: &Db,
    pkg: &crate::db::PackageRow,
    paths: &Paths,
    target_root: &Path,
    entry: crate::db::PendingFile,
    kept: &mut usize,
) -> Result<()> {
    let path = entry.path;
    let sha = entry.sha256;
    let link_target = entry.link_target;
    let mode = entry.mode;
    let kind = entry.kind;
    let live = live_path(target_root, &path);
    let persisted_scope = db.protected_scope(&pkg.name)?;
    let (protected, resolved) = resolved_activation_path(target_root, &path)?;
    if !crate::policy::allow_protected_paths()
        && !persisted_scope
        && crate::policy::is_protected_path(&protected)
    {
        bail!(
            "refusing to activate {path}: it resolves to protected path {}",
            resolved.display()
        );
    }
    if (crate::policy::allow_protected_for_prebuilt_active() || persisted_scope)
        && crate::policy::prebuilt_forbidden_path(&protected)
    {
        bail!(
            "refusing to activate {path}: prebuilt packages may not replace manager path {}",
            resolved.display()
        );
    }
    if kind == crate::install::KIND_SYMLINK {
        crate::policy::validate_link_target(
            target_root,
            &path,
            &link_target,
            Some(Path::new(&pkg.store_path)),
        )?;
    }
    if kind == crate::install::KIND_CONFIG {
        return apply_config_file(pkg, target_root, &path, &link_target, &live);
    }

    // the store has to still hold the file before anything under the live root
    // changes: a missing one means the package was purged or cleaned
    if kind != crate::install::KIND_SYMLINK && !Path::new(&link_target).exists() {
        bail!("staged file is missing from the store: {link_target}");
    }
    if mode != 0 {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&link_target, fs::Permissions::from_mode(mode))
            .with_context(|| format!("setting the mode of {}", link_target))?;
    }
    let mut backup: Option<PathBuf> = None;
    let live_exists = fs::symlink_metadata(&live).is_ok();
    if !live_exists {
        if let Some((owner, _)) = db.pending_owner(&path)? {
            if owner != pkg.name {
                bail!("refusing to create {path}: it is staged by another package ({owner})");
            }
        }
        if let Some((owner, _)) = db.owner(&path)? {
            if owner != pkg.name {
                bail!("refusing to create {path}: it is linked by another package ({owner})");
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(&live) {
        if meta.file_type().is_symlink() {
            check_existing_link(db, pkg, &path)?;
        } else if pkg.state == crate::db::PackageState::StagedForced {
            if !meta.file_type().is_file() {
                bail!(
                    "refusing to replace {}: it is not a regular file",
                    live.display()
                );
            }
            match backup_existing(db, paths, pkg, &path, &live, kept)? {
                Backup::Kept => bail!(
                    "refusing to replace {path}: an earlier adoption backup already exists; \
                     remove the stale backup before forcing this file"
                ),
                Backup::Moved(moved) => backup = Some(moved),
            }
        } else {
            say!("skip     {path} (unmanaged file appeared, not replacing)");
            *kept += 1;
            return Ok(());
        }
    }
    if let Err(error) = safe_symlink(target_root, &path, &link_target) {
        rollback_created(
            db,
            &pkg.name,
            target_root,
            &path,
            &live,
            backup.as_deref(),
            false,
        );
        return Err(error);
    }
    if let Err(error) = record_applied(db, pkg, &path, sha, mode, &link_target) {
        rollback_created(
            db,
            &pkg.name,
            target_root,
            &path,
            &live,
            backup.as_deref(),
            true,
        );
        return Err(error);
    }
    Ok(())
}

/// The live path of a record with its parent resolved, as it will be activated.
fn resolved_activation_path(target_root: &Path, path: &str) -> Result<(String, PathBuf)> {
    let resolved = crate::links::resolved_live_target(target_root, path)
        .with_context(|| format!("resolving the parent of {path}"))?;
    let root_canonical = std::fs::canonicalize(target_root)
        .with_context(|| format!("resolving {}", target_root.display()))?;
    let relative = resolved.strip_prefix(&root_canonical).unwrap_or(&resolved);
    Ok((
        format!("/{}", relative.display()).replace("//", "/"),
        resolved,
    ))
}

/// Writes a config default, or a `.pacnew` when the live file differs.
fn apply_config_file(
    pkg: &crate::db::PackageRow,
    target_root: &Path,
    path: &str,
    link_target: &str,
    live: &Path,
) -> Result<()> {
    let store_file = PathBuf::from(link_target);
    crate::links::ensure_live_dir(target_root, path)?;
    if fs::symlink_metadata(live).is_ok() && fs::metadata(live).is_err() {
        bail!(
            "{path} is a symlink whose target does not exist; refusing to write the \
             packaged default through it"
        );
    }
    let default_is_link = fs::symlink_metadata(&store_file)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    if default_is_link {
        if !live.exists() && fs::symlink_metadata(live).is_err() {
            let target = fs::read_link(&store_file)?;
            crate::policy::validate_link_target(
                target_root,
                path,
                &target.to_string_lossy(),
                Some(Path::new(&pkg.store_path)),
            )?;
            safe_symlink(target_root, path, &target.to_string_lossy())?;
            say!("config   {path} (symlink created)");
        }
        return Ok(());
    }
    if fs::symlink_metadata(live).is_err() {
        let written = crate::links::copy_into_live(target_root, path, &store_file, None)?;
        say!("config   {written} (copied once)");
    } else {
        let live_sha = crate::util::sha256_file(live)?;
        let default_sha = crate::util::sha256_file(&store_file)?;
        if live_sha != default_sha {
            let written =
                crate::links::copy_into_live(target_root, path, &store_file, Some("pacnew"))?;
            say!("config   {path} differs, default written to {written}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::ensure_private_dir;

    #[test]
    fn a_symlinked_backup_root_is_refused() {
        use std::os::unix::fs::symlink;

        let work = tempfile::tempdir().expect("tempdir");
        let outside = work.path().join("outside");
        std::fs::create_dir(&outside).expect("outside");
        let root = work.path().join("backup");
        symlink(&outside, &root).expect("symlink");
        assert!(ensure_private_dir(&root, &root.join("usr/bin")).is_err());
    }
}
