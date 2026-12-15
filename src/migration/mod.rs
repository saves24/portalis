//! One-time movement from the split `/var` layout to `/var/portalis`.
//!
//! The old and new trees are both below `/var`, so every completed step is a
//! rename and the migration marker records that a run is in progress. A later
//! invocation resumes the same plan instead of treating the old and new
//! locations as two independent installations.

use anyhow::{bail, Context, Result};
use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::paths::Paths;

mod fs;
mod launchers;
mod legacy;
mod plan;
mod rewrite;
mod unified;

use fs::{
    has_digest_journal, new_layout_has_data, remove_file_if_present, sync_dir, write_marker,
};
use launchers::preflight_launchers;
use legacy::Legacy;
use plan::Plan;
use rewrite::rewrite_legacy_references;
use unified::{migrate_unified, needs_unified_migration};

const LEGACY_STATE: &str = "/var/lib/portalis";
const LEGACY_DB: &str = "/var/db/portalis";
const LEGACY_LOG_ROOT: &str = "/var/log/portalis";
const LEGACY_BUILDS: &str = "/var/log/portalis/builds";
const MARKER: &str = ".migration";
const LOCK: &str = ".migration.lock";


#[derive(Debug)]
pub(crate) struct Migration {
    pub(crate) moved: bool,
}

const OLD_STORE: &str = "/usr/portalis/packages";
const OLD_STORE_ETC: &str = "/usr/portalis/etc";
const OLD_APPCONFIG: &str = "/usr/portalis/appconfig";
const OLD_DATA: &str = "/var/portalis";
const UNIFIED_MARKER: &str = ".legacy-v2.migration";

pub(crate) fn needs_migration(paths: &Paths) -> Result<bool> {
    paths.validate()?;
    if needs_unified_migration(paths)? {
        return Ok(true);
    }
    let legacy = Legacy::new(paths);
    // A migration marker means a previous run may have moved the data but not
    // finished rewriting references; the run must resume even when the legacy
    // tree now holds only its lock file.
    if paths.data_root().join(MARKER).exists() {
        return Ok(true);
    }
    Ok(legacy.any()? && legacy.has_data()?)
}

/// Moves an existing split layout into the unified tree. A fresh installation
/// has no legacy directory and returns without creating or changing anything.
pub(crate) fn migrate(paths: &Paths) -> Result<Migration> {
    paths.validate()?;
    // Migration rewrites the same data root as portalisd. Take the shared
    // external lock before touching any legacy or new-layout state.
    let _init_lock = crate::portalisd::lock::InitLock::acquire(paths)?;
    let mut moved = false;
    if needs_unified_migration(paths)? {
        migrate_unified(paths)?;
        moved = true;
    }
    let legacy = Legacy::new(paths);
    if !legacy.any()? {
        // A crash after the last old directory was removed leaves only the
        // marker. The new tree is already authoritative, so finish any
        // references that still name the old locations.
        let marker = paths.data_root().join(MARKER);
        if marker.exists() {
            preflight_launchers(paths, &legacy)?;
            rewrite_legacy_references(paths, &legacy)?;
            remove_file_if_present(&marker)?;
            remove_file_if_present(&paths.data_root().join(LOCK))?;
            ensure_initialized_markers(paths)?;
        }
        return Ok(Migration { moved });
    }

    paths.ensure_data_root()?;
    let _lock = MigrationLock::acquire(&paths.data_root())?;

    // Another process may have completed the migration while this one waited.
    if !legacy.any()? {
        remove_file_if_present(&paths.data_root().join(LOCK))?;
        if moved {
            ensure_initialized_markers(paths)?;
        }
        return Ok(Migration { moved });
    }

    let marker = paths.data_root().join(MARKER);
    let resuming = marker.exists();
    if !resuming && new_layout_has_data(&paths.data_root())? && legacy.has_data()? {
        bail!(
            "refusing to migrate: both the legacy layout ({}) and the new layout ({}) contain data; resolve the conflict before running Portalis",
            legacy.state.display(),
            paths.data_root().display()
        );
    }

    if has_digest_journal(&legacy.state)? || has_digest_journal(&paths.journals_dir())? {
        bail!(
            "refusing to migrate while a journal with recorded state digests is pending; finish or discard recovery with the version that wrote it first"
        );
    }

    paths.ensure_data_layout()?;
    let _legacy_lock = LegacyLock::acquire(&legacy.state)?;
    let plan = Plan::build(paths, &legacy)?;
    preflight_launchers(paths, &legacy)?;

    if !resuming {
        write_marker(&marker)?;
    }
    plan.execute()?;
    // Renamed directories keep the old mode; close the new layout down again.
    paths.ensure_data_layout()?;
    rewrite_legacy_references(paths, &legacy)?;
    plan.finish()?;
    remove_file_if_present(&marker)?;
    sync_dir(&paths.data_root())?;
    remove_file_if_present(&paths.data_root().join(LOCK))?;
    ensure_initialized_markers(paths)?;
    Ok(Migration { moved: true })
}

/// Legacy data is now the authoritative layout; publish the same markers
/// portalisd expects so the migrated installation can be used normally.
fn ensure_initialized_markers(paths: &Paths) -> Result<()> {
    let internal = paths.data_root().join(".initialized");
    if !internal.is_file() {
        write_marker(&internal)?;
    }
    let external = paths.etc().join("layout-initialized");
    if !external.is_file() {
        std::fs::create_dir_all(paths.etc())?;
        write_marker(&external)?;
    }
    Ok(())
}

/// A non-blocking lock for the migration itself. The file lives below the new
/// root so a second manager cannot start a second migration.
struct MigrationLock {
    file: File,
}

impl MigrationLock {
    fn acquire(root: &Path) -> Result<Self> {
        let path = root.join(LOCK);
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .with_context(|| format!("opening migration lock {}", path.display()))?;
        // Safety: the descriptor is owned by `file` and the operation only
        // takes an advisory lock.
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if result != 0 {
            let error = std::io::Error::last_os_error();
            if matches!(error.raw_os_error(), Some(libc::EWOULDBLOCK)) {
                bail!("another Portalis process is already migrating the data layout");
            }
            return Err(error).with_context(|| format!("locking {}", path.display()));
        }
        Ok(Self { file })
    }
}

impl Drop for MigrationLock {
    fn drop(&mut self) {
        // Safety: the descriptor is owned by `self.file`.
        let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Prevents an old manager from writing while its data is being renamed. A
/// missing old lock is fine: no old process has started a write command.
struct LegacyLock {
    _file: File,
}

impl LegacyLock {
    fn acquire(state: &Path) -> Result<Option<Self>> {
        let path = state.join("lock");
        let file = match OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("opening legacy lock {}", path.display()))
            }
        };
        // Safety: the descriptor is owned by `file` and the operation only
        // takes an advisory lock.
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if result != 0 {
            let error = std::io::Error::last_os_error();
            if matches!(error.raw_os_error(), Some(libc::EWOULDBLOCK)) {
                bail!("an old Portalis process is still running; stop it before migrating");
            }
            return Err(error).with_context(|| format!("locking {}", path.display()));
        }
        Ok(Some(Self { _file: file }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn scratch() -> (tempfile::TempDir, Paths) {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = Paths::at(dir.path());
        (dir, paths)
    }

    fn legacy(paths: &Paths, relative: &str) -> PathBuf {
        paths.under_path(Path::new(relative))
    }

    fn write_legacy_database(path: &Path, old_builds: &Path, old_backup: &Path) {
        let conn = rusqlite::Connection::open(path).expect("legacy database");
        conn.execute_batch(
            "CREATE TABLE packages (name TEXT, build_log TEXT);
             CREATE TABLE adopted (pkg TEXT, path TEXT, backup TEXT);
             CREATE TABLE generations (id INTEGER PRIMARY KEY, manifest TEXT);",
        )
        .expect("legacy schema");
        conn.execute(
            "INSERT INTO packages (name, build_log) VALUES ('tool', ?1)",
            rusqlite::params![format!("{}/tool-1.0.log", old_builds.display())],
        )
        .expect("package");
        conn.execute(
            "INSERT INTO adopted (pkg, path, backup) VALUES ('tool', '/usr/bin/tool', ?1)",
            rusqlite::params![format!("{}/usr/bin/tool", old_backup.display())],
        )
        .expect("adopted");
        conn.execute(
            "INSERT INTO generations (id, manifest) VALUES (1, ?1)",
            rusqlite::params![format!(
                "{{\"adopted\":[[\"tool\",\"/usr/bin/tool\",\"{}/usr/bin/tool\"]]}}",
                old_backup.display()
            )],
        )
        .expect("generation");
    }

    #[test]
    fn a_fresh_layout_creates_nothing() {
        let (_dir, paths) = scratch();
        let report = migrate(&paths).expect("migration");
        assert!(!report.moved);
        assert!(!paths.data_root().exists());
    }

    #[test]
    fn a_markerless_launcher_is_rewritten_and_gets_a_marker() {
        let (_dir, paths) = scratch();
        let old_containers = legacy(&paths, "/var/lib/portalis/containers");
        fs::create_dir_all(old_containers.join("app-1-abcdef/root")).unwrap();
        let launcher = legacy(&paths, "/usr/local/bin/app");
        fs::create_dir_all(launcher.parent().unwrap()).unwrap();
        fs::write(
            &launcher,
            format!(
                "#!/bin/sh\n# moirse launcher for app in container app; reinstall to refresh\nroot='{}/app-1-abcdef/root'\n",
                old_containers.display()
            ),
        )
        .unwrap();

        migrate(&paths).expect("migration");

        let body = fs::read_to_string(&launcher).unwrap();
        assert!(body.contains("# portalis-container-id=app-1-abcdef"));
        assert!(!body.contains(&old_containers.to_string_lossy().to_string()));
        assert!(body.contains(&paths.containers_dir().to_string_lossy().to_string()));
    }

    #[test]
    fn split_layout_is_moved_into_the_unified_tree() {
        let (_dir, paths) = scratch();
        let old_state = legacy(&paths, LEGACY_STATE);
        let old_db = legacy(&paths, LEGACY_DB);
        let old_logs = legacy(&paths, LEGACY_BUILDS);
        fs::create_dir_all(old_state.join("backup/usr/bin")).unwrap();
        fs::create_dir_all(old_state.join("containers/app-1-abcdef/root")).unwrap();
        fs::create_dir_all(old_state.join("host-deps/aa")).unwrap();
        fs::create_dir_all(old_state.join("build-abc")).unwrap();
        fs::create_dir_all(&old_db).unwrap();
        fs::create_dir_all(&old_logs).unwrap();
        fs::write(old_state.join("last-good.json"), b"{}\n").unwrap();
        fs::write(old_state.join("activating"), b"app 1\n").unwrap();
        fs::write(old_state.join("backup/usr/bin/tool"), b"old\n").unwrap();
        fs::write(
            old_state.join("activation-journal-tool.jsonl"),
            format!(
                "# journal activation tool 1 /store\n{{\"path\":\"/usr/bin/tool\",\"previous\":{{\"kind\":\"displaced\",\"backup\":\"{}/usr/bin/tool\"}}}}\n",
                old_state.join("backup").display()
            ),
        )
        .unwrap();
        fs::write(
            old_state.join("operation-journal-remove.jsonl"),
            b"# journal operation remove\n",
        )
        .unwrap();
        fs::write(old_state.join("rollback-adopted-1.json"), b"{}").unwrap();
        fs::write(old_state.join("build-abc/file"), b"build\n").unwrap();
        fs::write(old_state.join("lock"), b"").unwrap();
        let launcher = legacy(&paths, "/usr/local/bin/app@abcdef012345");
        fs::create_dir_all(launcher.parent().unwrap()).unwrap();
        fs::write(
            &launcher,
            format!(
                "#!/bin/sh\n# portalis-container-id=app-abcdef012345\nroot='{}/app-abcdef012345/root'\n",
                old_state.join("containers").display()
            ),
        )
        .unwrap();
        write_legacy_database(
            &old_db.join("db.sqlite"),
            &old_logs,
            &old_state.join("backup"),
        );
        fs::write(old_logs.join("hello-1.0.log"), b"log\n").unwrap();

        let report = migrate(&paths).expect("migration");
        assert!(report.moved);
        assert!(!old_state.exists());
        assert!(!old_db.exists());
        assert!(!old_logs.exists());
        assert!(!legacy(&paths, LEGACY_LOG_ROOT).exists());
        let database = rusqlite::Connection::open(paths.db_file()).expect("database");
        let build_log: String = database
            .query_row(
                "SELECT build_log FROM packages WHERE name = 'tool'",
                [],
                |row| row.get(0),
            )
            .expect("build log");
        assert!(
            build_log.starts_with(&paths.logs().to_string_lossy().to_string()),
            "{build_log}"
        );
        let backup: String = database
            .query_row("SELECT backup FROM adopted WHERE pkg = 'tool'", [], |row| {
                row.get(0)
            })
            .expect("adopted");
        assert!(
            backup.starts_with(&paths.backup_root().to_string_lossy().to_string()),
            "{backup}"
        );
        assert!(paths.db_dir().join("db.sqlite").exists());
        assert!(paths.state_dir().join("last-good.json").exists());
        assert!(paths.state_dir().join("activating").exists());
        assert!(paths.state_dir().join("build-abc/file").exists());
        assert_eq!(
            fs::read(paths.backup_root().join("usr/bin/tool")).expect("backup"),
            b"old\n"
        );
        assert!(paths.containers_dir().join("app-1-abcdef/root").is_dir());
        assert!(paths.host_deps_dir().join("aa").is_dir());
        let journal =
            fs::read_to_string(paths.journals_dir().join("activation-journal-tool.jsonl"))
                .expect("activation journal");
        assert!(journal.contains(&paths.backup_root().to_string_lossy().to_string()));
        assert!(!journal.contains(&old_state.to_string_lossy().to_string()));
        let launcher = fs::read_to_string(launcher).expect("launcher");
        assert!(launcher.contains(&paths.containers_dir().to_string_lossy().to_string()));
        assert!(!launcher.contains(&old_state.join("containers").to_string_lossy().to_string()));
        assert!(paths
            .journals_dir()
            .join("operation-journal-remove.jsonl")
            .exists());
        assert!(paths
            .journals_dir()
            .join("rollback-adopted-1.json")
            .exists());
        assert!(paths.logs().join("hello-1.0.log").exists());
        assert!(!paths.data_root().join(".migration").exists());
    }

    #[test]
    fn conflicting_layouts_are_left_untouched() {
        let (_dir, paths) = scratch();
        let old_db = legacy(&paths, LEGACY_DB);
        fs::create_dir_all(&old_db).unwrap();
        fs::write(old_db.join("db.sqlite"), b"old\n").unwrap();
        fs::create_dir_all(paths.db_dir()).unwrap();
        fs::write(paths.db_file(), b"new\n").unwrap();

        let error = migrate(&paths).expect_err("conflict accepted");
        assert!(format!("{error}").contains("both"), "{error:#}");
        assert_eq!(fs::read(old_db.join("db.sqlite")).unwrap(), b"old\n");
        assert_eq!(fs::read(paths.db_file()).unwrap(), b"new\n");
        assert!(!paths.data_root().join(MARKER).exists());
    }

    #[test]
    fn a_marker_resumes_a_partially_moved_state() {
        let (_dir, paths) = scratch();
        paths.ensure_data_layout().unwrap();
        let old_state = legacy(&paths, LEGACY_STATE);
        fs::create_dir_all(&old_state).unwrap();
        fs::write(old_state.join("last-good.json"), b"{}\n").unwrap();
        fs::write(paths.data_root().join(MARKER), b"1\n").unwrap();
        fs::rename(
            old_state.join("last-good.json"),
            paths.state_dir().join("last-good.json"),
        )
        .unwrap();

        let report = migrate(&paths).expect("resume");
        assert!(report.moved);
        assert!(!old_state.exists());
        assert!(paths.state_dir().join("last-good.json").exists());
        assert!(!paths.data_root().join(MARKER).exists());
    }

    #[test]
    fn unknown_legacy_data_blocks_the_migration() {
        let (_dir, paths) = scratch();
        let old_state = legacy(&paths, LEGACY_STATE);
        fs::create_dir_all(&old_state).unwrap();
        fs::write(old_state.join("unknown.txt"), b"keep\n").unwrap();

        let error = migrate(&paths).expect_err("unknown data accepted");
        assert!(format!("{error:#}").contains("unknown"), "{error:#}");
        assert!(old_state.join("unknown.txt").exists());
        assert!(!paths.state_dir().join("unknown.txt").exists());
        assert!(!paths.data_root().join(MARKER).exists());
    }

    #[test]
    fn a_completed_migration_is_idempotent() {
        let (_dir, paths) = scratch();
        let old_db = legacy(&paths, LEGACY_DB);
        fs::create_dir_all(&old_db).unwrap();
        write_legacy_database(
            &old_db.join("db.sqlite"),
            &legacy(&paths, LEGACY_BUILDS),
            &legacy(&paths, "/var/lib/portalis/backup"),
        );
        assert!(migrate(&paths).expect("first migration").moved);
        let report = migrate(&paths).expect("second migration");
        assert!(!report.moved);
        assert!(paths.db_file().exists());
        assert!(!old_db.exists());
    }
    #[test]
    fn unified_layout_is_copied_and_referenced_without_deleting_old_data() {
        let (_dir, paths) = scratch();
        let old_store = legacy(&paths, "/usr/portalis/packages/tool-1.0/usr/bin");
        fs::create_dir_all(&old_store).unwrap();
        fs::write(old_store.join("tool"), b"old binary\n").unwrap();
        let old_etc = legacy(&paths, "/usr/portalis/etc");
        fs::create_dir_all(old_etc.join("tool")).unwrap();
        std::os::unix::fs::symlink("../packages/tool-1.0/etc", old_etc.join("tool/default"))
            .unwrap();
        let old_appconfig = legacy(&paths, "/usr/portalis/appconfig");
        fs::create_dir_all(&old_appconfig).unwrap();
        fs::write(old_appconfig.join("tool.json"), b"{}\n").unwrap();
        let old_backup = legacy(&paths, "/var/portalis/backup/usr/bin");
        fs::create_dir_all(&old_backup).unwrap();
        fs::write(old_backup.join("tool"), b"backup\n").unwrap();
        let old_db = legacy(&paths, "/var/portalis/db");
        fs::create_dir_all(&old_db).unwrap();
        let conn = rusqlite::Connection::open(old_db.join("db.sqlite")).unwrap();
        conn.execute_batch(
            "CREATE TABLE packages (name TEXT, store_path TEXT);\n             CREATE TABLE files (path TEXT, link_target TEXT);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO packages VALUES ('tool', '/usr/portalis/packages/tool-1.0/usr/bin/tool')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO files VALUES ('/usr/bin/tool', '/usr/portalis/packages/tool-1.0/usr/bin/tool')",
            [],
        )
        .unwrap();
        drop(conn);
        let old_journals = legacy(&paths, "/var/portalis/journals");
        fs::create_dir_all(&old_journals).unwrap();
        fs::write(old_journals.join("activation-tool.jsonl"), b"journal\n").unwrap();

        let report = migrate(&paths).expect("unified migration");
        assert!(report.moved);
        assert!(paths.store().join("tool-1.0/usr/bin/tool").is_file());
        assert!(paths.store_etc().join("tool/default").is_symlink());
        assert!(paths.appconfig().join("tool.json").is_file());
        assert!(paths.archive_configs().join("usr/bin/tool").is_file());
        assert!(paths.journals_dir().join("activation-tool.jsonl").is_file());
        assert!(old_store.join("tool").is_file(), "old data was deleted");
        assert!(!paths.state_dir().join(UNIFIED_MARKER).exists());
        let conn = rusqlite::Connection::open(paths.db_file()).unwrap();
        let store_path: String = conn
            .query_row("SELECT store_path FROM packages WHERE name = 'tool'", [], |row| row.get(0))
            .unwrap();
        assert_eq!(store_path, "/portalis/store/tool-1.0/usr/bin/tool");
        let link_target: String = conn
            .query_row("SELECT link_target FROM files WHERE path = '/usr/bin/tool'", [], |row| row.get(0))
            .unwrap();
        assert_eq!(link_target, "/portalis/store/tool-1.0/usr/bin/tool");
    }

    #[test]
    fn a_unified_marker_resumes_after_the_database_was_already_copied() {
        let (_dir, paths) = scratch();
        let old_store = legacy(&paths, "/usr/portalis/packages/tool-1.0/usr/bin");
        fs::create_dir_all(&old_store).unwrap();
        fs::write(old_store.join("tool"), b"old binary\n").unwrap();
        fs::create_dir_all(paths.state_dir()).unwrap();
        fs::write(paths.state_dir().join(UNIFIED_MARKER), b"in progress\n").unwrap();
        fs::create_dir_all(paths.db_dir()).unwrap();
        fs::write(paths.db_file(), b"").unwrap();

        let report = migrate(&paths).expect("resumed unified migration");

        assert!(report.moved);
        assert!(paths.store().join("tool-1.0/usr/bin/tool").is_file());
        assert!(!paths.state_dir().join(UNIFIED_MARKER).exists());
        assert!(old_store.join("tool").is_file(), "old data was deleted");
    }

}
