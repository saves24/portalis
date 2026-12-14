//! One-time initialization for the portalisd MVP.
//!
//! This module owns the layout marker rules, the first/second-start
//! distinction, and publication plus verification of the bundled runtime.

use anyhow::{Context, Result};
use sha2::Digest;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::paths::Paths;
use crate::portalisd::lock::InitLock;
use crate::portalisd::recovery;

pub const INTERNAL_MARKER: &str = ".initialized";
pub const EXTERNAL_MARKER: &str = "layout-initialized";
pub const NEEDS_REINSTALL: &str = "needs-reinstall";
pub const INITIALIZING_MARKER: &str = ".initializing";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitOutcome {
    Initialized,
    AlreadyInitialized,
    RecoveredEmptyLayout,
    AttentionRequired,
}

impl InitOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Initialized => "initialized",
            Self::AlreadyInitialized => "already-initialized",
            Self::RecoveredEmptyLayout => "recovered-empty-layout",
            Self::AttentionRequired => "attention-required",
        }
    }
}

pub fn initialize(paths: &Paths) -> Result<InitOutcome> {
    paths.validate()?;
    let internal = paths.data_root().join(INTERNAL_MARKER);
    let external = paths.etc().join(EXTERNAL_MARKER);
    let initializing = paths.data_root().join(INITIALIZING_MARKER);
    let root_exists = paths.data_root().exists();

    // A complete marker pair wins, even if a previous process crashed after
    // publishing both markers but before deleting the in-progress marker.
    if root_exists && internal.is_file() && external.is_file() {
        // Lock protocol: CLI writers and this recovery path share the same
        // external lock file; the caller (initialize_locked) holds it
        // exclusively while the DB/live-tree recovery below runs.
        remove_file_if_present(&initializing)?;
        // An existing database with a known Portalis table is migrated in
        // place. Empty or damaged databases are rejected instead of being
        // mistaken for a fresh install.
        migrate_existing_database(paths)?;
        paths.ensure_data_layout()?;
        install_runtime(paths)?;
        recovery::recover_under_init_lock(paths)?;
        verify_required_layout(paths)?;
        return Ok(InitOutcome::AlreadyInitialized);
    }

    // Only a root created by portalisd carries this marker. A root without it
    // may be legacy/user data and must never be overwritten automatically.
    let resuming = root_exists && initializing.is_file();
    let recovering = external.is_file();
    if !root_exists {
        paths.ensure_data_root()?;
        write_marker(&initializing)?;
    } else if !resuming {
        return Ok(InitOutcome::AttentionRequired);
    }

    paths.ensure_layout()?;
    install_runtime(paths)?;
    ensure_database_file(paths)?;
    if recovering {
        write_marker(&paths.data_root().join(NEEDS_REINSTALL))?;
    } else {
        write_marker(&external)?;
    }
    write_marker(&internal)?;
    remove_file_if_present(&initializing)?;

    if recovering {
        Ok(InitOutcome::RecoveredEmptyLayout)
    } else {
        Ok(InitOutcome::Initialized)
    }
}

/// Initialization entry point that serializes against ordinary writers.
pub fn initialize_locked(paths: &Paths) -> Result<InitOutcome> {
    let _lock = InitLock::acquire(paths)?;
    initialize(paths)
}

/// Rebuild only when the data root disappeared but the external initialization
/// marker still proves that this machine previously completed initialization.
/// Existing roots are never overwritten by the maintenance path.
pub fn recover_missing_root(paths: &Paths) -> Result<Option<InitOutcome>> {
    let _lock = InitLock::acquire(paths)?;
    if paths.data_root().exists() {
        return Ok(None);
    }
    if !paths.etc().join(EXTERNAL_MARKER).is_file() {
        return Ok(None);
    }
    initialize(paths).map(Some)
}

pub fn verify_required_layout(paths: &Paths) -> Result<()> {
    for path in required_directories(paths) {
        if !path.is_dir() {
            anyhow::bail!("required Portalis directory is missing: {}", path.display());
        }
    }
    let internal = paths.data_root().join(INTERNAL_MARKER);
    if !internal.is_file() {
        anyhow::bail!("internal initialization marker is missing: {}", internal.display());
    }
    let external = paths.etc().join(EXTERNAL_MARKER);
    if !external.is_file() {
        anyhow::bail!("external initialization marker is missing: {}", external.display());
    }
    let initializing = paths.data_root().join(INITIALIZING_MARKER);
    if initializing.is_file() {
        anyhow::bail!("Portalis initialization is incomplete: {}", initializing.display());
    }
    let db = paths.db_file();
    if !db.is_file() {
        anyhow::bail!("Portalis database is missing: {}", db.display());
    }
    verify_runtime(paths)?;
    verify_database(&db)?;
    let software = crate::portalisd::integrity::failures(paths)?;
    if !software.is_empty() {
        anyhow::bail!(
            "Portalis software integrity check failed:\n{}",
            software.join("\n")
        );
    }
    Ok(())
}

fn install_runtime(paths: &Paths) -> Result<()> {
    let source = paths.pwrap_source();
    if !source.exists() {
        if paths.root == Path::new("/") {
            anyhow::bail!(
                "pwrap is missing from the installation: {}",
                source.display()
            );
        }
        return Ok(());
    }
    let metadata = fs::symlink_metadata(&source)
        .with_context(|| format!("reading {}", source.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        anyhow::bail!("refusing to install a non-regular pwrap: {}", source.display());
    }
    if paths.root == Path::new("/") {
        if metadata.uid() != 0 {
            anyhow::bail!("the distribution pwrap must be owned by root: {}", source.display());
        }
        if metadata.mode() & 0o022 != 0 {
            anyhow::bail!(
                "the distribution pwrap must not be writable by group or other: {}",
                source.display()
            );
        }
    }
    let runtime_dir = paths.runtime_dir();
    fs::create_dir_all(&runtime_dir)
        .with_context(|| format!("creating {}", runtime_dir.display()))?;
    let destination = paths.pwrap();
    let temporary = runtime_dir.join(format!(".pwrap.new.{}", std::process::id()));
    let _ = fs::remove_file(&temporary);
    let bytes = fs::read(&source)
        .with_context(|| format!("reading {}", source.display()))?;
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&temporary)
            .with_context(|| format!("creating {}", temporary.display()))?;
        file.write_all(&bytes)
            .with_context(|| format!("writing {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("syncing {}", temporary.display()))?;
    }
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("setting permissions on {}", temporary.display()))?;
    fs::rename(&temporary, &destination)
        .with_context(|| format!("publishing {}", destination.display()))?;
    sync_dir(&runtime_dir)?;
    let digest = format!("{:x}", sha2::Sha256::digest(&bytes));
    let version = format!("{}\n{digest}\n", env!("CARGO_PKG_VERSION"));
    let version_path = paths.pwrap_version();
    let version_tmp = runtime_dir.join(format!(".pwrap.version.{}", std::process::id()));
    let _ = fs::remove_file(&version_tmp);
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&version_tmp)
            .with_context(|| format!("creating {}", version_tmp.display()))?;
        file.write_all(version.as_bytes())
            .with_context(|| format!("writing {}", version_tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("syncing {}", version_tmp.display()))?;
    }
    fs::set_permissions(&version_tmp, fs::Permissions::from_mode(0o644))
        .with_context(|| format!("setting permissions on {}", version_tmp.display()))?;
    fs::rename(&version_tmp, &version_path)
        .with_context(|| format!("publishing {}", version_path.display()))?;
    sync_dir(&runtime_dir)?;
    Ok(())
}

fn verify_runtime(paths: &Paths) -> Result<()> {
    // Tests and sandboxed layouts do not carry a distribution copy of pwrap.
    if paths.root != Path::new("/") {
        return Ok(());
    }
    let path = paths.pwrap();
    let metadata = fs::symlink_metadata(&path)
        .with_context(|| format!("reading {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        anyhow::bail!("pwrap is not a regular file: {}", path.display());
    }
    if metadata.uid() != 0 {
        anyhow::bail!("pwrap must be owned by root: {}", path.display());
    }
    if metadata.mode() & 0o022 != 0 {
        anyhow::bail!("pwrap must not be writable by group or other: {}", path.display());
    }
    if metadata.mode() & 0o111 == 0 {
        anyhow::bail!("pwrap is not executable: {}", path.display());
    }
    if metadata.mode() & 0o444 == 0 {
        anyhow::bail!(
            "pwrap is not readable by unprivileged launchers: {}",
            path.display()
        );
    }
    if metadata.len() == 0 {
        anyhow::bail!("pwrap is empty: {}", path.display());
    }
    let version = paths.pwrap_version();
    let marker = fs::read_to_string(&version)
        .with_context(|| format!("reading {}", version.display()))?;
    let mut lines = marker.lines();
    let declared = lines.next().unwrap_or_default().trim();
    let digest = lines.next().unwrap_or_default().trim();
    if declared.is_empty() || digest.len() != 64 || !digest.chars().all(|c| c.is_ascii_hexdigit()) {
        anyhow::bail!("pwrap version marker is invalid: {}", version.display());
    }
    let bytes = fs::read(&path)
        .with_context(|| format!("reading {}", path.display()))?;
    let actual = format!("{:x}", sha2::Sha256::digest(&bytes));
    if !actual.eq_ignore_ascii_case(digest) {
        anyhow::bail!("pwrap integrity check failed: {}", path.display());
    }
    Ok(())
}

fn migrate_existing_database(paths: &Paths) -> Result<()> {
    let db = paths.db_file();
    if !db.is_file() {
        anyhow::bail!("Portalis database is missing: {}", db.display());
    }
    let conn = rusqlite::Connection::open(&db)
        .with_context(|| format!("opening {}", db.display()))?;
    crate::db_schema::migrate(&conn)
}

fn verify_database(db: &Path) -> Result<()> {
    use rusqlite::OpenFlags;
    let conn = rusqlite::Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("opening {}", db.display()))?;
    crate::db_schema::validate(&conn)
}

fn required_directories(paths: &Paths) -> [PathBuf; 12] {
    [
        paths.data_root(),
        paths.db_dir(),
        paths.state_dir(),
        paths.journals_dir(),
        paths.logs(),
        paths.appconfig(),
        paths.store(),
        paths.store_etc(),
        paths.containers_dir(),
        paths.runtime_dir(),
        paths.archive_root(),
        paths.archive_configs(),
    ]
}

fn remove_file_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
    }
}

fn sync_dir(path: &Path) -> Result<()> {
    std::fs::File::open(path)
        .with_context(|| format!("opening {} for sync", path.display()))?
        .sync_all()
        .with_context(|| format!("syncing {}", path.display()))?;
    Ok(())
}

fn ensure_database_file(paths: &Paths) -> Result<()> {
    let db = paths.db_file();
    if !db.is_file() {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&db)
            .with_context(|| format!("creating {}", db.display()))?;
    }
    let conn = rusqlite::Connection::open(&db)
        .with_context(|| format!("opening {}", db.display()))?;
    crate::db_schema::ensure(&conn)?;
    Ok(())
}

fn write_marker(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let temporary = path.with_file_name(format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("marker"),
        std::process::id()
    ));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .with_context(|| format!("creating {}", temporary.display()))?;
    file.write_all(b"1\n")?;
    file.sync_all()?;
    fs::rename(&temporary, path)
        .with_context(|| format!("publishing {}", path.display()))?;
    if let Some(parent) = path.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialization_is_one_time_and_recovers_after_root_deletion() {
        let work = tempfile::tempdir().expect("tempdir");
        let paths = Paths::at(work.path());
        assert_eq!(initialize(&paths).expect("first init"), InitOutcome::Initialized);
        assert!(paths.data_root().join(INTERNAL_MARKER).is_file());
        assert!(paths.etc().join(EXTERNAL_MARKER).is_file());
        assert_eq!(
            initialize(&paths).expect("second init"),
            InitOutcome::AlreadyInitialized
        );

        std::fs::remove_dir_all(paths.data_root()).expect("remove data root");
        assert_eq!(
            initialize(&paths).expect("recovery init"),
            InitOutcome::RecoveredEmptyLayout
        );
        assert!(paths.data_root().join(NEEDS_REINSTALL).is_file());
        assert!(paths.data_root().join(INTERNAL_MARKER).is_file());
    }

    #[test]
    fn maintenance_recovers_only_a_missing_root_with_the_external_marker() {
        let work = tempfile::tempdir().expect("tempdir");
        let paths = Paths::at(work.path());
        assert_eq!(initialize(&paths).expect("first init"), InitOutcome::Initialized);
        std::fs::remove_dir_all(paths.data_root()).expect("remove data root");
        assert_eq!(
            recover_missing_root(&paths).expect("maintenance").map(|outcome| outcome.as_str()),
            Some("recovered-empty-layout")
        );
        assert!(paths.data_root().join(INTERNAL_MARKER).is_file());
        assert!(paths.data_root().join(NEEDS_REINSTALL).is_file());
        assert_eq!(
            recover_missing_root(&paths).expect("second maintenance"),
            None
        );
    }

    #[test]
    fn initialize_resumes_an_interrupted_first_initialization() {
        let work = tempfile::tempdir().expect("tempdir");
        let paths = Paths::at(work.path());
        paths.ensure_data_root().expect("root");
        write_marker(&paths.data_root().join(INITIALIZING_MARKER)).expect("in-progress marker");
        assert_eq!(initialize(&paths).expect("resume"), InitOutcome::Initialized);
        assert!(paths.data_root().join(INTERNAL_MARKER).is_file());
        assert!(paths.etc().join(EXTERNAL_MARKER).is_file());
        assert!(!paths.data_root().join(INITIALIZING_MARKER).exists());
    }

    #[test]
    fn initialize_resumes_an_interrupted_recovery() {
        let work = tempfile::tempdir().expect("tempdir");
        let paths = Paths::at(work.path());
        initialize(&paths).expect("first init");
        std::fs::remove_dir_all(paths.data_root()).expect("remove root");
        paths.ensure_data_root().expect("new root");
        write_marker(&paths.data_root().join(INITIALIZING_MARKER)).expect("in-progress marker");
        assert_eq!(
            initialize(&paths).expect("resume recovery"),
            InitOutcome::RecoveredEmptyLayout
        );
        assert!(paths.data_root().join(NEEDS_REINSTALL).is_file());
        assert!(paths.data_root().join(INTERNAL_MARKER).is_file());
    }

    #[test]
    fn initialize_does_not_touch_an_unknown_root() {
        let work = tempfile::tempdir().expect("tempdir");
        let paths = Paths::at(work.path());
        std::fs::create_dir_all(paths.data_root()).expect("root");
        std::fs::write(paths.data_root().join("user-data"), b"keep").expect("user data");
        assert_eq!(
            initialize(&paths).expect("unknown root"),
            InitOutcome::AttentionRequired
        );
        assert_eq!(
            std::fs::read(paths.data_root().join("user-data")).expect("still there"),
            b"keep"
        );
        assert!(!paths.data_root().join(INTERNAL_MARKER).exists());
    }

    #[test]
    fn maintenance_does_not_rebuild_without_the_external_marker() {
        let work = tempfile::tempdir().expect("tempdir");
        let paths = Paths::at(work.path());
        initialize(&paths).expect("first init");
        std::fs::remove_dir_all(paths.data_root()).expect("remove data root");
        std::fs::remove_file(paths.etc().join(EXTERNAL_MARKER)).expect("remove external marker");
        assert_eq!(recover_missing_root(&paths).expect("maintenance"), None);
    }

    #[test]
    fn initialize_migrates_missing_tables_in_an_existing_database() {
        let work = tempfile::tempdir().expect("tempdir");
        let paths = Paths::at(work.path());
        initialize(&paths).expect("first init");
        {
            let conn = rusqlite::Connection::open(paths.db_file()).expect("database");
            conn.execute_batch("DROP TABLE commands;").expect("drop table");
        }
        assert_eq!(
            initialize(&paths).expect("migrate existing database"),
            InitOutcome::AlreadyInitialized
        );
        let conn = rusqlite::Connection::open(paths.db_file()).expect("database");
        let found: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'commands'",
                [],
                |row| row.get(0),
            )
            .expect("schema query");
        assert_eq!(found, 1);
    }

    #[test]
    fn verify_rejects_a_missing_internal_marker() {
        let work = tempfile::tempdir().expect("tempdir");
        let paths = Paths::at(work.path());
        initialize(&paths).expect("first init");
        std::fs::remove_file(paths.data_root().join(INTERNAL_MARKER)).expect("remove internal marker");
        let error = verify_required_layout(&paths).expect_err("marker must be required");
        assert!(format!("{error:#}").contains("internal initialization marker"));
    }

    #[test]
    fn initialize_rejects_an_empty_existing_database() {
        let work = tempfile::tempdir().expect("tempdir");
        let paths = Paths::at(work.path());
        initialize(&paths).expect("first init");
        std::fs::write(paths.db_file(), b"").expect("empty database");
        let error = initialize(&paths).expect_err("damage must not be reinitialized");
        assert!(format!("{error:#}").contains("Portalis schema"));
    }

    #[test]
    fn verify_rejects_an_empty_database() {
        let work = tempfile::tempdir().expect("tempdir");
        let paths = Paths::at(work.path());
        initialize(&paths).expect("first init");
        std::fs::write(paths.db_file(), b"").expect("empty database");
        let error = verify_required_layout(&paths).expect_err("empty database must fail");
        assert!(format!("{error:#}").contains("database schema"));
    }
}
