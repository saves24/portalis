//! Replaying and undoing activation and operation records.
use super::{
    drop_journal, Entry, Previous, ALLOW_PROTECTED, COMMIT, JOURNAL, OPERATION, PREFIX, START,
    STORE, TARGET,
};
use crate::links::{live_path, remove_in_live, try_live_path};
use crate::paths::Paths;
use anyhow::{bail, Context, Result};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

/// Undoes one record a command wrote before it rewrote the tree; answers how
/// many paths it put back and keeps the record when one cannot be.
pub(crate) fn replay_record(
    path: &Path,
    target_root: &Path,
    backup_root: &Path,
    db: Option<&crate::db::Db>,
) -> Result<usize> {
    replay_file(path, target_root, backup_root, db, true)
}

/// Undoes every activation a crash left half-applied, and answers how many
/// paths it put back.
pub(crate) fn replay(
    paths: &Paths,
    target_root: &Path,
    db: Option<&crate::db::Db>,
) -> Result<usize> {
    let dir = paths.journals_dir();
    let backup_root = paths.backup_root();
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", dir.display()));
        }
    };
    let mut restored = 0usize;
    for entry in entries {
        let entry = entry.with_context(|| format!("reading {}", dir.display()))?;
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with(PREFIX) || !name.ends_with(".jsonl") {
            continue;
        }
        restored += replay_file(&entry.path(), target_root, &backup_root, db, false)?;
    }
    Ok(restored)
}

/// Rejects a journal that is not a root-owned regular file.
fn checked_journal(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path).with_context(|| format!("reading {}", path.display()))?;
    if !meta.file_type().is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        anyhow::bail!(
            "journal is not a root-owned regular file: {}",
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
    db: Option<&crate::db::Db>,
    reverse: bool,
) -> Result<usize> {
    checked_journal(journal)?;
    let mut restored = 0usize;
    {
        let text = fs::read_to_string(journal)
            .with_context(|| format!("reading {}", journal.display()))?;
        let allow_protected = text.lines().any(|line| line.trim() == ALLOW_PROTECTED);
        clean_stale_staging_links(&text, target_root)
            .with_context(|| format!("cleaning staging links for {}", journal.display()))?;
        // A record whose store the database holds is only committed when the
        // database state actually moved past the digest written before the
        // first live-tree change.  Reinstalling into the same store leaves the
        // old package row visible after a partial activation.
        let installed = landed(db, &text)?;
        let start = start_digest(&text);
        let database_changed = match (db, start) {
            (Some(db), Some(start)) => db.state_digest()? != start,
            _ => false,
        };
        let reached_database = installed && (start.is_none() || database_changed);
        if committed(&text, reached_database) {
            drop_journal(journal);
            return Ok(0);
        }
        if let (Some(db), Some(target)) = (db, target_digest(&text)) {
            if db.state_digest()? == target {
                drop_journal(journal);
                return Ok(0);
            }
        }
        let stores = if db.is_some() {
            header_store(&text)
        } else {
            Vec::new()
        };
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
            if !allow_protected
                && !crate::policy::allow_protected_paths()
                && crate::policy::is_protected_path(&plan.path)
            {
                damaged = true;
                crate::util::warn(format_args!(
                    "{} names a protected path; the record is kept",
                    journal.display()
                ));
                continue;
            }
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

/// Answers whether the record belongs to an activation that reached the
/// database.
pub(super) fn committed(text: &str, installed: bool) -> bool {
    installed || text.lines().any(|line| line.trim() == COMMIT)
}

/// The package and the store a journal header names.
pub(super) struct Header<'a> {
    pub(super) package: &'a str,
    pub(super) store: &'a str,
}

/// The database digest an operation journal records, if it has one.
fn target_digest(text: &str) -> Option<&str> {
    text.lines()
        .find_map(|line| line.trim().strip_prefix(TARGET))
}

/// The database digest written before an activation made its first move.
fn start_digest(text: &str) -> Option<&str> {
    text.lines()
        .find_map(|line| line.trim().strip_prefix(START))
}

/// Answers whether the package and the store a journal header names.
pub(super) fn header_of(text: &str) -> Option<Header<'_>> {
    let line = text
        .lines()
        .find(|line| line.trim_start().starts_with('#'))?
        .trim_start();
    if let Some(rest) = line.strip_prefix(JOURNAL) {
        if let Some(rest) = rest.strip_prefix("activation ") {
            let mut parts = rest.splitn(3, ' ');
            let package = parts.next()?;
            parts.next()?;
            let store = parts.next()?.trim();
            if store.is_empty() {
                return None;
            }
            return Some(Header { package, store });
        }
        if rest.starts_with("operation ") {
            return None;
        }
        // A legacy activation for a package named `journal` falls through to the
        // old header parser below.
    }
    // Legacy activation records begin with `# <package> <version> <store>`.
    if line.starts_with(OPERATION) {
        return None;
    }
    // the store is the rest of the line: a store path may hold spaces
    let mut parts = line.trim_start_matches('#').trim().splitn(3, ' ');
    let package = parts.next()?;
    parts.next()?;
    let store = parts.next()?.trim();
    if store.is_empty() {
        return None;
    }
    Some(Header { package, store })
}

/// Answers whether the database already holds the store a record names.
pub(super) fn landed(db: Option<&crate::db::Db>, text: &str) -> Result<bool> {
    let (Some(db), Some(header)) = (db, header_of(text)) else {
        return Ok(false);
    };
    Ok(db
        .package(header.package)?
        .map(|row| row.store_path == header.store)
        .unwrap_or(false))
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

/// The store directories a journal header names.
fn header_store(text: &str) -> Vec<String> {
    let mut stores = Vec::new();
    let header = header_of(text);
    if let Some(header) = header {
        if header.store.starts_with('/') {
            stores.push(header.store.to_string());
        }
    }
    for line in text.lines() {
        let line = line.trim_start();
        if let Some(store) = line.strip_prefix(STORE) {
            let store = store.trim();
            if store.starts_with('/') {
                stores.push(store.to_string());
            }
        }
    }
    for line in text.lines() {
        let line = line.trim_start();
        if line.starts_with('#') {
            for token in line.split_whitespace() {
                if token.starts_with('/') {
                    let store = token.trim_end_matches(',').to_string();
                    if !stores.contains(&store) {
                        stores.push(store);
                    }
                }
            }
        }
    }
    stores
}

/// True when `live` is missing or still points into a recorded store.
fn still_ours(target_root: &Path, live: &Path, stores: &[String]) -> bool {
    if stores.is_empty() {
        return true;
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
            if !crate::container::install::is_portalis_launcher(&body) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    #[derive(Clone, Copy)]
    enum LiveKind {
        File(&'static [u8]),
        Symlink,
    }

    struct RestoredCase {
        _dir: tempfile::TempDir,
        target_root: PathBuf,
        backup_root: PathBuf,
        backup: PathBuf,
        live: PathBuf,
        entry: Entry,
    }

    fn restored_case(live_kind: LiveKind) -> RestoredCase {
        let dir = tempfile::tempdir().expect("tempdir");
        let backup_root = dir.path().join("backup");
        let backup = backup_root.join("usr/bin/tool");
        std::fs::create_dir_all(backup.parent().expect("backup parent")).expect("backup dir");
        std::fs::write(&backup, b"original").expect("backup");
        let target_root = dir.path().join("root");
        let live = target_root.join("usr/bin/tool");
        std::fs::create_dir_all(live.parent().expect("live parent")).expect("live dir");
        match live_kind {
            LiveKind::File(content) => std::fs::write(&live, content).expect("live"),
            LiveKind::Symlink => std::os::unix::fs::symlink("/store/tool", &live).expect("link"),
        }
        let entry = Entry {
            path: "/usr/bin/tool".to_string(),
            previous: Previous::Restored {
                backup: backup.display().to_string(),
            },
        };
        RestoredCase {
            _dir: dir,
            target_root,
            backup_root,
            backup,
            live,
            entry,
        }
    }

    #[test]
    fn a_relative_link_into_the_store_is_ours() {
        let live = Path::new("/tmp/root/usr/lib/libfoo.so.1");
        let target = Path::new("../../usr/portalis/packages/foo-1/lib/libfoo.so.1");
        assert!(target_under_stores(
            Path::new("/tmp/root"),
            live,
            target,
            &["/tmp/root/usr/portalis/packages/foo-1".to_string()],
        ));
    }

    #[test]
    fn a_relative_link_outside_the_store_is_not_ours() {
        let live = Path::new("/tmp/root/usr/lib/libfoo.so.1");
        let target = Path::new("../../etc/passwd");
        assert!(!target_under_stores(
            Path::new("/tmp/root"),
            live,
            target,
            &["/tmp/root/usr/portalis/packages/foo-1".to_string()],
        ));
    }

    #[test]
    fn an_absolute_link_into_the_store_is_ours() {
        assert!(target_under_stores(
            Path::new("/"),
            Path::new("/usr/lib/libfoo.so.1"),
            Path::new("/usr/portalis/packages/foo-1/lib/libfoo.so.1"),
            &["/usr/portalis/packages/foo-1".to_string()],
        ));
    }

    #[test]
    fn a_relative_target_cannot_escape_above_the_root() {
        assert!(!target_under_stores(
            Path::new("/tmp/root"),
            Path::new("/tmp/root/usr/lib/libfoo.so.1"),
            Path::new("../../../../../../etc/passwd"),
            &["/tmp/root/usr/portalis/packages/foo-1".to_string()],
        ));
    }

    #[test]
    fn a_restored_file_with_a_live_backup_is_reconciled() {
        let case = restored_case(LiveKind::File(b"original"));
        assert_eq!(
            undo_restored(
                &case.target_root,
                &case.backup_root,
                &case.entry,
                &case.backup.display().to_string(),
                &case.live,
                true,
            )
            .expect("undo"),
            1
        );
        assert!(!case.live.exists(), "the live copy was not removed");
        assert!(case.backup.exists(), "the backup was removed");
    }

    #[test]
    fn a_restored_file_before_the_copy_is_left_alone() {
        let case = restored_case(LiveKind::Symlink);
        assert_eq!(
            undo_restored(
                &case.target_root,
                &case.backup_root,
                &case.entry,
                &case.backup.display().to_string(),
                &case.live,
                true,
            )
            .expect("undo"),
            0
        );
        assert!(case.live.is_symlink(), "the package link was changed");
        assert!(case.backup.exists(), "the backup was removed");
    }

    #[test]
    fn a_restored_file_is_left_alone_when_live_data_differs() {
        let case = restored_case(LiveKind::File(b"user edit"));
        assert_eq!(
            undo_restored(
                &case.target_root,
                &case.backup_root,
                &case.entry,
                &case.backup.display().to_string(),
                &case.live,
                true,
            )
            .expect("undo"),
            0
        );
        assert_eq!(std::fs::read(&case.live).expect("live"), b"user edit");
        assert_eq!(std::fs::read(&case.backup).expect("backup"), b"original");
    }

    #[test]
    fn a_user_file_is_not_removed_by_missing_file_recovery() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("root");
        let live = root.join("usr/local/bin/tool");
        std::fs::create_dir_all(live.parent().unwrap()).expect("parent");
        std::fs::write(&live, b"#!/bin/sh\necho user\n").expect("user file");
        let entry = Entry {
            path: "/usr/local/bin/tool".to_string(),
            previous: Previous::MissingFile,
        };
        assert_eq!(undo_missing_file(&root, &entry).expect("undo"), 0);
        assert!(live.exists(), "the user file was removed");
    }

    #[test]
    fn a_portalis_launcher_is_removed_by_missing_file_recovery() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("root");
        let live = root.join("usr/local/bin/tool");
        std::fs::create_dir_all(live.parent().unwrap()).expect("parent");
        std::fs::write(
            &live,
            b"#!/bin/sh\n# portalis-container-id=tool-0123456789ab\n",
        )
        .expect("launcher");
        let entry = Entry {
            path: "/usr/local/bin/tool".to_string(),
            previous: Previous::MissingFile,
        };
        assert_eq!(undo_missing_file(&root, &entry).expect("undo"), 1);
        assert!(!live.exists(), "the Portalis launcher was kept");
    }
}
