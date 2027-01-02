//! One-time initialization for the Portalis layout.
//!
//! This module owns the layout marker rules, the first/second-start
//! distinction.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use crate::paths::Paths;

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

pub fn initialize(paths: &Paths) -> Result<InitOutcome> {
    paths.validate()?;
    let internal = paths.data_root().join(INTERNAL_MARKER);
    let external = paths.etc().join(EXTERNAL_MARKER);
    let initializing = paths.data_root().join(INITIALIZING_MARKER);
    let root_exists = paths.data_root().exists();

    // A complete marker pair takes precedence over the in-progress marker.
    if root_exists && internal.is_file() && external.is_file() {
        // Lock protocol: CLI writers share the same external lock file;
        // callers hold it exclusively across recovery.
        remove_file_if_present(&initializing)?;
        // Migrate an existing database in place; reject empty or damaged ones.
        migrate_database(&paths.db_file())?;
        paths.ensure_data_layout()?;
        recover_under_init_lock(paths)?;
        verify_required_layout(paths)?;
        return Ok(InitOutcome::AlreadyInitialized);
    }

    // Only roots created by initialization carry this marker; never overwrite a root without it.
    let resuming = root_exists && initializing.is_file();
    let recovering = external.is_file();
    if !root_exists {
        paths.ensure_data_root()?;
        write_marker(&initializing)?;
    } else if !resuming {
        return Ok(InitOutcome::AttentionRequired);
    }

    paths.ensure_layout()?;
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

pub fn verify_required_layout(paths: &Paths) -> Result<()> {
    verify_required_layout_without_store(paths)?;
    let messages = crate::store::verify::inspect(paths)?;
    let failures = store_failures(messages);
    if !failures.is_empty() {
        bail!(
            "Portalis software integrity check failed:\n{}",
            failures.join("\n")
        );
    }
    Ok(())
}

fn store_failures(messages: Vec<String>) -> Vec<String> {
    messages
        .into_iter()
        .filter(|message| {
            !message.starts_with("unverified:") && !message.starts_with("manifest-missing:")
        })
        .collect()
}

/// All startup layout checks except the store integrity scan. Directory
/// existence and modes are already guaranteed by `ensure_data_layout`
/// (the paths layout definition), so they are not rescanned here.
fn verify_required_layout_without_store(paths: &Paths) -> Result<()> {
    let internal = paths.data_root().join(INTERNAL_MARKER);
    if !internal.is_file() {
        anyhow::bail!(
            "internal initialization marker is missing: {}",
            internal.display()
        );
    }
    let external = paths.etc().join(EXTERNAL_MARKER);
    if !external.is_file() {
        anyhow::bail!(
            "external initialization marker is missing: {}",
            external.display()
        );
    }
    let initializing = paths.data_root().join(INITIALIZING_MARKER);
    if initializing.is_file() {
        anyhow::bail!(
            "Portalis initialization is incomplete: {}",
            initializing.display()
        );
    }
    let db = paths.db_file();
    if db.is_file() {
        verify_database(&db)?;
    } else if !paths.is_user() {
        anyhow::bail!("Portalis database is missing: {}", db.display());
    }
    Ok(())
}

fn verify_database(db: &Path) -> Result<()> {
    use rusqlite::OpenFlags;
    let conn = rusqlite::Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("opening {}", db.display()))?;
    crate::db_schema::validate(&conn)
}

fn migrate_database(db: &Path) -> Result<()> {
    use rusqlite::OpenFlags;
    let conn = rusqlite::Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .with_context(|| format!("opening {}", db.display()))?;
    let known: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('stores', 'build_dependencies')",
            [],
            |row| row.get(0),
        )
        .with_context(|| format!("reading {}", db.display()))?;
    if known > 0 {
        crate::db_schema::ensure(&conn).with_context(|| format!("migrating {}", db.display()))?;
    }
    crate::db_schema::validate(&conn)
}

fn remove_file_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
    }
}

fn ensure_database_file(paths: &Paths) -> Result<()> {
    let db = paths.db_file();
    if !db.is_file() {
        crate::util::create_private(&db)?;
    }
    let conn =
        rusqlite::Connection::open(&db).with_context(|| format!("opening {}", db.display()))?;
    crate::db_schema::ensure(&conn)?;
    Ok(())
}

fn write_marker(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let temporary = crate::util::atomic_temp_path(path, "marker");
    crate::util::write_atomic(path, &temporary, b"1\n", 0o600, "init marker")
}


// InitLock

pub struct InitLock {
    _file: std::fs::File,
}

impl InitLock {
    pub fn acquire(paths: &Paths) -> Result<Self> {
        let path = paths.cross_process_lock_file();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        let file = crate::util::open_private(&path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting permissions on {}", path.display()))?;
        crate::util::lock_exclusive(&file, &path, Duration::from_secs(30))?;
        Ok(Self { _file: file })
    }
}

// Recovery

/// Replays interrupted store mutation records under the caller's lock.
pub fn recover_under_init_lock(paths: &Paths) -> Result<usize> {
    crate::install::recover_interrupted(paths)
}
