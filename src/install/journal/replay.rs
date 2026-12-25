//! Replaying and undoing operation records.
use super::{drop_journal, Entry, Previous, COMMIT, STORE};
use crate::links::{live_path, remove_in_live, try_live_path};
use anyhow::{bail, Context, Result};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

/// Undoes one record a command wrote before it rewrote the tree; answers how
/// many paths it put back and keeps the record when one cannot be.
pub(crate) fn replay_record(path: &Path, target_root: &Path, backup_root: &Path) -> Result<usize> {
    replay_file(path, target_root, backup_root, true)
}

/// Rejects a journal that is not a root-owned regular file.
fn checked_journal(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path).with_context(|| format!("reading {}", path.display()))?;
    if !meta.file_type().is_file()
        || (meta.uid() != 0 && !crate::util::trusted_owner(meta.uid()))
        || meta.mode() & 0o022 != 0
    {
        anyhow::bail!(
            "journal is not owned by root or the current account, or is writable by another account: {}",
            path.display()
        );
    }
    Ok(())
}

/// Removes staging links a crash left in the live directories named by a
/// journal. The journal plan is written before any link is created, so every
/// interrupted activation has the directories recorded here.
fn clean_stale_staging_links(text: &str, target_root: &Path) -> Result<()> {
    let mut dirs = HashSet::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Ok(plan) = serde_json::from_str::<Entry>(line) else {
            continue;
        };
        let live = live_path(target_root, &plan.path);
        if let Some(parent) = live.parent() {
            dirs.insert(parent.to_path_buf());
        }
    }
    for dir in dirs {
        crate::links::remove_stale_staging_links(&dir)
            .with_context(|| format!("cleaning stale staging links in {}", dir.display()))?;
    }
    Ok(())
}

/// Undoes one journal, and answers how many paths it put back.
pub(super) fn replay_file(
    journal: &Path,
    target_root: &Path,
    backup_root: &Path,
    reverse: bool,
) -> Result<usize> {
    checked_journal(journal)?;
    let mut restored = 0usize;
    {
        let text = fs::read_to_string(journal)
            .with_context(|| format!("reading {}", journal.display()))?;
        clean_stale_staging_links(&text, target_root)
            .with_context(|| format!("cleaning staging links for {}", journal.display()))?;
        if text.lines().any(|line| line.trim() == COMMIT) {
            drop_journal(journal);
            return Ok(0);
        }
        let stores: Vec<String> = text
            .lines()
            .filter_map(|line| line.trim().strip_prefix(STORE))
            .map(str::trim)
            .filter(|store| !store.is_empty())
            .map(str::to_string)
            .collect();
        let mut failed = false;
        let mut damaged = false;
        let torn_tail = !text.ends_with('\n');
        let mut lines: Vec<&str> = text
            .lines()
            .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
            .collect();
        // the last record was cut by the crash: it never reached the tree
        if torn_tail {
            let last_is_complete = lines
                .last()
                .is_some_and(|line| serde_json::from_str::<Entry>(line).is_ok());
            if !last_is_complete {
                lines.pop();
            }
        }
        if reverse {
            lines.reverse();
        }
        for line in lines {
            let plan = match serde_json::from_str::<Entry>(line) {
                Ok(plan) => plan,
                Err(error) => {
                    // the record names a path this replay cannot identify
                    damaged = true;
                    crate::util::warn(format_args!(
                        "{} holds a record that cannot be read ({error})",
                        journal.display()
                    ));
                    continue;
                }
            };
            match undo(&plan, target_root, backup_root, reverse, &stores) {
                Ok(count) => restored += count,
                Err(error) => {
                    failed = true;
                    crate::util::warn(format_args!("{} was not put back: {error:#}", plan.path));
                }
            }
        }
        // a record with an entry that could not be undone, or one that cannot be
        // read, stays for the next try
        if failed || damaged {
            crate::util::warn(format_args!(
                "{} was kept so the next write command can try again",
                journal.display()
            ));
        } else {
            drop_journal(journal);
        }
        if damaged {
            return Err(crate::error::Coded::new(
                crate::error::Code::RecoveryBlocked,
                format!(
                    "{} holds a record that cannot be read; the paths it names were left as they are.\n\
                     inspect or remove that record before running a write command",
                    journal.display()
                ),
            )
            .into());
        }
        if failed {
            return Err(crate::error::Coded::new(
                crate::error::Code::RecoveryBlocked,
                format!(
                    "{} holds a record whose path was not put back; the record is kept for the next try",
                    journal.display()
                ),
            )
            .into());
        }
    }
    Ok(restored)
}

fn undo(
    plan: &Entry,
    target_root: &Path,
    backup_root: &Path,
    recreate: bool,
    stores: &[String],
) -> Result<usize> {
    let live = try_live_path(target_root, &plan.path)?;
    let installed = matches!(
        fs::symlink_metadata(&live).map(|meta| meta.file_type().is_symlink()),
        Ok(true)
    );
    match &plan.previous {
        Previous::Displaced { backup } => {
            undo_displaced(target_root, backup_root, plan, backup, &live, stores)
        }
        Previous::Restored { backup } => {
            undo_restored(target_root, backup_root, plan, backup, &live, recreate)
        }
        Previous::Symlink { target } => {
            undo_symlink(target_root, plan, target, &live, installed, stores)
        }
        Previous::Missing => undo_missing(target_root, plan, installed, stores),
        Previous::MissingFile => undo_missing_file(target_root, plan),
    }
}

/// True when `live` is missing or still points into a recorded store.
fn still_ours(target_root: &Path, live: &Path, stores: &[String]) -> bool {
    if stores.is_empty() {
        return false;
    }
    match fs::symlink_metadata(live) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Ok(meta) if meta.file_type().is_symlink() => match fs::read_link(live) {
            Ok(target) => target_under_stores(target_root, live, &target, stores),
            Err(_) => false,
        },
        Ok(_) => false,
        Err(_) => false,
    }
}

/// True when a link target names a recorded store, resolving relative targets
/// against the link itself.
fn target_under_stores(target_root: &Path, live: &Path, target: &Path, stores: &[String]) -> bool {
    if target.is_relative() {
        let Some(parent) = live.parent() else {
            return false;
        };
        let Some(resolved) = resolve_link_target(parent, target) else {
            return false;
        };
        return stores
            .iter()
            .any(|store| resolved.starts_with(Path::new(store)));
    }
    let text = target.to_string_lossy().to_string();
    let relative = target
        .strip_prefix(target_root)
        .map(|rest| format!("/{}", rest.display()))
        .unwrap_or(text.clone());
    stores.iter().any(|store| {
        target.starts_with(Path::new(store))
            || Path::new(&relative).starts_with(Path::new(store))
            || Path::new(&text).starts_with(Path::new(store))
    })
}

/// Resolves `.` and `..` in a relative link target without following links.
fn resolve_link_target(base: &Path, target: &Path) -> Option<std::path::PathBuf> {
    let mut resolved = base.to_path_buf();
    for component in target.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(name) => resolved.push(name),
            std::path::Component::ParentDir => {
                if !resolved.pop() {
                    return None;
                }
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => return None,
        }
    }
    Some(resolved)
}

/// Resolves a backup path a journal records, refusing one outside the backup area.
fn checked_backup(backup_root: &Path, backup: &str) -> Result<std::path::PathBuf> {
    let root = backup_root;
    let candidate = std::path::PathBuf::from(backup);
    if !candidate.is_absolute()
        || candidate
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        bail!("journal backup path is not a plain absolute path: {backup}");
    }
    if !candidate.starts_with(root) {
        bail!("journal backup path leaves the backup area: {backup}");
    }
    Ok(candidate)
}

/// Puts back what a displaced live path held.
fn undo_displaced(
    target_root: &Path,
    backup_root: &Path,
    plan: &Entry,
    backup: &str,
    live: &Path,
    stores: &[String],
) -> Result<usize> {
    let backup = checked_backup(backup_root, backup)?;
    let backup = backup.as_path();
    if !backup.exists() {
        // a regular file at the live path is the restored one; anything
        // else cannot be confirmed
        let restored = fs::symlink_metadata(live)
            .map(|meta| meta.file_type().is_file())
            .unwrap_or(false);
        return if restored {
            Ok(0)
        } else {
            Err(crate::error::Coded::new(
                crate::error::Code::RecoveryBlocked,
                format!(
                    "{} has neither its backup nor the file it held; the record is kept",
                    plan.path
                ),
            )
            .into())
        };
    }
    if !still_ours(target_root, live, stores) {
        crate::util::warn(format_args!(
            "{} no longer points into the recorded store; it was left in place",
            plan.path
        ));
        return Ok(0);
    }
    remove_in_live(target_root, &plan.path).with_context(|| format!("clearing {}", plan.path))?;
    if backup.is_dir() {
        crate::links::restore_backup(target_root, &plan.path, backup)
            .with_context(|| format!("restoring {} back", plan.path))?;
    } else {
        crate::links::copy_into_live(target_root, &plan.path, backup, None)
            .with_context(|| format!("copying {} back", plan.path))?;
        if let Err(error) = fs::remove_file(backup) {
            crate::util::warn(format_args!(
                "{} is back but its backup {} was kept: {error}",
                plan.path,
                backup.display()
            ));
        }
    }
    Ok(1)
}

/// Puts a restored original back into the backup area.
fn undo_restored(
    target_root: &Path,
    backup_root: &Path,
    plan: &Entry,
    backup: &str,
    live: &Path,
    recreate: bool,
) -> Result<usize> {
    let backup = checked_backup(backup_root, backup)?;
    let backup = backup.as_path();
    let meta = match fs::symlink_metadata(live) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", live.display()));
        }
    };
    if meta.file_type().is_symlink() {
        // The restore did not replace the package link; the preceding record
        // still describes the link to put back.
        return Ok(0);
    }
    if meta.is_file() {
        if !backup.exists() {
            if let Some(parent) = backup.parent() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
            crate::install::links::move_file(live, backup)
                .with_context(|| format!("putting {} back to {}", plan.path, backup.display()))?;
            if let Some(parent) = live.parent() {
                let _ = crate::util::sync_dir(parent);
            }
            if let Some(parent) = backup.parent() {
                let _ = crate::util::sync_dir(parent);
            }
            return Ok(1);
        }
        // A byte-identical copy is removed when a later record can recreate the link.
        let backup_meta = fs::symlink_metadata(backup)
            .with_context(|| format!("reading backup {}", backup.display()))?;
        if backup_meta.file_type().is_file()
            && crate::util::sha256_file(live)? == crate::util::sha256_file(backup)?
            && recreate
        {
            remove_in_live(target_root, &plan.path)
                .with_context(|| format!("removing {}", live.display()))?;
            return Ok(1);
        }
        return Ok(0);
    }
    if meta.is_dir() {
        if !backup.exists() {
            if let Some(parent) = backup.parent() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
            crate::install::links::move_file(live, backup)
                .with_context(|| format!("putting {} back to {}", plan.path, backup.display()))?;
            if let Some(parent) = live.parent() {
                let _ = crate::util::sync_dir(parent);
            }
            if let Some(parent) = backup.parent() {
                let _ = crate::util::sync_dir(parent);
            }
            return Ok(1);
        }
        return Ok(0);
    }
    if backup.exists() {
        // The restored entry is still in the backup area; the live entry is left alone.
        return Ok(0);
    }
    Err(crate::error::Coded::new(
        crate::error::Code::RecoveryBlocked,
        format!(
            "{} is not the file this record restored; the record is kept",
            plan.path
        ),
    )
    .into())
}

/// Points the path back at the link target the record names.
fn undo_symlink(
    target_root: &Path,
    plan: &Entry,
    target: &str,
    live: &Path,
    installed: bool,
    stores: &[String],
) -> Result<usize> {
    // the path held a link before, and it goes back pointing where it did
    if !installed {
        if fs::symlink_metadata(live).is_err() {
            crate::links::safe_symlink(target_root, &plan.path, target)?;
            return Ok(1);
        }
        return Ok(0);
    }
    if !still_ours(target_root, live, stores) {
        crate::util::warn(format_args!(
            "{} was changed after the interruption; it was left in place",
            plan.path
        ));
        return Ok(0);
    }
    remove_in_live(target_root, &plan.path).with_context(|| format!("clearing {}", plan.path))?;
    crate::links::safe_symlink(target_root, &plan.path, target)
        .with_context(|| format!("pointing {} at {target}", plan.path))?;
    Ok(1)
}

/// Clears a path the record says was absent before.
fn undo_missing(
    target_root: &Path,
    plan: &Entry,
    installed: bool,
    stores: &[String],
) -> Result<usize> {
    if !installed {
        return Ok(0);
    }
    let live = try_live_path(target_root, &plan.path)?;
    if !still_ours(target_root, &live, stores) {
        crate::util::warn(format_args!(
            "{} was created after the interruption; it was left in place",
            plan.path
        ));
        return Ok(0);
    }
    remove_in_live(target_root, &plan.path).with_context(|| format!("clearing {}", plan.path))?;
    Ok(1)
}

/// Clears a regular launcher the interrupted mutation created.
fn undo_missing_file(target_root: &Path, plan: &Entry) -> Result<usize> {
    let live = try_live_path(target_root, &plan.path)?;
    match fs::symlink_metadata(&live) {
        Ok(meta) if meta.file_type().is_file() => {
            let body = match crate::util::read_regular_nofollow(&live) {
                Ok(body) => body,
                Err(error) => {
                    crate::util::warn(format_args!(
                        "{} was left in place: it could not be read for recovery ({error:#})",
                        plan.path
                    ));
                    return Ok(0);
                }
            };
            if !crate::store::install::is_portalis_launcher(&body) {
                crate::util::warn(format_args!(
                    "{} was left in place: it is no longer a Portalis launcher",
                    plan.path
                ));
                return Ok(0);
            }
            remove_in_live(target_root, &plan.path)
                .with_context(|| format!("clearing {}", plan.path))?;
            Ok(1)
        }
        Ok(_) => Ok(0),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error).with_context(|| format!("reading {}", live.display())),
    }
}
