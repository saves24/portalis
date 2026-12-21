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
        migrate_database(&paths.db_file())?;
        paths.ensure_data_layout()?;
        install_runtime(paths)?;
        recovery::recover_under_init_lock(paths)?;
        verify_required_layout(paths)?;
        return Ok(InitOutcome::AlreadyInitialized);
    }

    // Only a root created by portalisd carries this marker. A root without it
    // may be user data and must never be overwritten automatically.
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
    let source = paths.pstratum_source();
    if !source.exists() {
        if paths.root == Path::new("/") {
            anyhow::bail!(
                "pstratum is missing from the installation: {}",
                source.display()
            );
        }
        return Ok(());
    }
    let metadata =
        fs::symlink_metadata(&source).with_context(|| format!("reading {}", source.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        anyhow::bail!(
            "refusing to install a non-regular pstratum: {}",
            source.display()
        );
    }
    if paths.root == Path::new("/") {
        if metadata.uid() != 0 {
            anyhow::bail!(
                "the distribution pstratum must be owned by root: {}",
                source.display()
            );
        }
        if metadata.mode() & 0o022 != 0 {
            anyhow::bail!(
                "the distribution pstratum must not be writable by group or other: {}",
                source.display()
            );
        }
    }
    let runtime_dir = paths.runtime_dir();
    fs::create_dir_all(&runtime_dir)
        .with_context(|| format!("creating {}", runtime_dir.display()))?;
    let destination = paths.pstratum();
    let temporary = runtime_dir.join(format!(".pstratum.new.{}", std::process::id()));
    let _ = fs::remove_file(&temporary);
    let bytes = fs::read(&source).with_context(|| format!("reading {}", source.display()))?;
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o4755)
            .open(&temporary)
            .with_context(|| format!("creating {}", temporary.display()))?;
        file.write_all(&bytes)
            .with_context(|| format!("writing {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("syncing {}", temporary.display()))?;
    }
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o4755))
        .with_context(|| format!("setting permissions on {}", temporary.display()))?;
    fs::rename(&temporary, &destination)
        .with_context(|| format!("publishing {}", destination.display()))?;
    sync_dir(&runtime_dir)?;
    let digest = format!("{:x}", sha2::Sha256::digest(&bytes));
    let version = format!("{}\n{digest}\n", env!("CARGO_PKG_VERSION"));
    let version_path = paths.pstratum_version();
    let version_tmp = runtime_dir.join(format!(".pstratum.version.{}", std::process::id()));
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
    // Tests and sandboxed layouts do not carry a distribution copy of pstratum.
    if paths.root != Path::new("/") {
        return Ok(());
    }
    let path = paths.pstratum();
    let metadata =
        fs::symlink_metadata(&path).with_context(|| format!("reading {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        anyhow::bail!("pstratum is not a regular file: {}", path.display());
    }
    if metadata.uid() != 0 {
        anyhow::bail!("pstratum must be owned by root: {}", path.display());
    }
    if metadata.mode() & 0o022 != 0 {
        anyhow::bail!(
            "pstratum must not be writable by group or other: {}",
            path.display()
        );
    }
    if metadata.mode() & 0o111 == 0 {
        anyhow::bail!("pstratum is not executable: {}", path.display());
    }
    if metadata.mode() & 0o4000 == 0 {
        anyhow::bail!(
            "pstratum must be setuid root for privileged launchers: {}",
            path.display()
        );
    }
    if metadata.mode() & 0o444 == 0 {
        anyhow::bail!(
            "pstratum is not readable by unprivileged launchers: {}",
            path.display()
        );
    }
    if metadata.len() == 0 {
        anyhow::bail!("pstratum is empty: {}", path.display());
    }
    let version = paths.pstratum_version();
    let marker =
        fs::read_to_string(&version).with_context(|| format!("reading {}", version.display()))?;
    let mut lines = marker.lines();
    let declared = lines.next().unwrap_or_default().trim();
    let digest = lines.next().unwrap_or_default().trim();
    if declared.is_empty() || digest.len() != 64 || !digest.chars().all(|c| c.is_ascii_hexdigit()) {
        anyhow::bail!("pstratum version marker is invalid: {}", version.display());
    }
    let bytes = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    let actual = format!("{:x}", sha2::Sha256::digest(&bytes));
    if !actual.eq_ignore_ascii_case(digest) {
        anyhow::bail!("pstratum integrity check failed: {}", path.display());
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
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN \
             ('software_profiles','commands','stores','services','build_dependencies')",
            [],
            |row| row.get(0),
        )
        .with_context(|| format!("reading {}", db.display()))?;
    if known > 0 {
        crate::db_schema::ensure(&conn).with_context(|| format!("migrating {}", db.display()))?;
    }
    crate::db_schema::validate(&conn)
}

fn required_directories(paths: &Paths) -> [PathBuf; 11] {
    [
        paths.data_root(),
        paths.db_dir(),
        paths.state_dir(),
        paths.journals_dir(),
        paths.logs(),
        paths.store(),
        paths.store_etc(),
        paths.stores_dir(),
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
    let conn =
        rusqlite::Connection::open(&db).with_context(|| format!("opening {}", db.display()))?;
    crate::db_schema::ensure(&conn)?;
    Ok(())
}

fn write_marker(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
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
    fs::rename(&temporary, path).with_context(|| format!("publishing {}", path.display()))?;
    if let Some(parent) = path.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
