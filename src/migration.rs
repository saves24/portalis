//! One-time movement from the split `/var` layout to `/var/portalis`.
//!
//! The old and new trees are both below `/var`, so every completed step is a
//! rename and the migration marker records that a run is in progress. A later
//! invocation resumes the same plan instead of treating the old and new
//! locations as two independent installations.

use anyhow::{bail, Context, Result};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::paths::{self, Paths};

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

pub(crate) fn needs_migration(paths: &Paths) -> Result<bool> {
    paths.validate()?;
    let legacy = Legacy::new(paths);
    Ok(legacy.any()? && legacy.has_data()?)
}

/// Moves an existing split layout into the unified tree. A fresh installation
/// has no legacy directory and returns without creating or changing anything.
pub(crate) fn migrate(paths: &Paths) -> Result<Migration> {
    paths.validate()?;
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
        }
        return Ok(Migration { moved: false });
    }

    paths.ensure_data_root()?;
    let _lock = MigrationLock::acquire(&paths.data_root())?;

    // Another process may have completed the migration while this one waited.
    if !legacy.any()? {
        remove_file_if_present(&paths.data_root().join(LOCK))?;
        return Ok(Migration { moved: false });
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
    Ok(Migration { moved: true })
}

struct Legacy {
    state: PathBuf,
    db: PathBuf,
    log_root: PathBuf,
    builds: PathBuf,
    containers: PathBuf,
    backup: PathBuf,
}

impl Legacy {
    fn new(paths: &Paths) -> Self {
        Self {
            state: paths.under_path(Path::new(LEGACY_STATE)),
            db: paths.under_path(Path::new(LEGACY_DB)),
            log_root: paths.under_path(Path::new(LEGACY_LOG_ROOT)),
            builds: paths.under_path(Path::new(LEGACY_BUILDS)),
            containers: paths.under_path(Path::new("/var/lib/portalis/containers")),
            backup: paths.under_path(Path::new("/var/lib/portalis/backup")),
        }
    }

    fn has_data(&self) -> Result<bool> {
        for path in [&self.db, &self.builds] {
            if let Ok(entries) = fs::read_dir(path) {
                if entries.flatten().next().is_some() {
                    return Ok(true);
                }
            }
        }
        if let Ok(entries) = fs::read_dir(&self.state) {
            for entry in entries.flatten() {
                if entry.file_name() != "lock" {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn any(&self) -> Result<bool> {
        for path in [&self.state, &self.db, &self.builds] {
            match fs::symlink_metadata(path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    bail!(
                        "refusing to migrate a symlinked legacy path: {}",
                        path.display()
                    )
                }
                Ok(_) => return Ok(true),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error).with_context(|| format!("inspecting {}", path.display()))
                }
            }
        }
        Ok(false)
    }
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

struct Move {
    source: PathBuf,
    target: PathBuf,
    is_dir: bool,
}

struct Plan {
    moves: Vec<Move>,
    old_state: PathBuf,
    old_db: PathBuf,
    old_builds: PathBuf,
    old_log_root: PathBuf,
    legacy_lock: Option<PathBuf>,
}

impl Plan {
    fn build(paths: &Paths, legacy: &Legacy) -> Result<Self> {
        let mut moves = Vec::new();
        let mut legacy_lock = None;

        if let Some(meta) = optional_metadata(&legacy.db)? {
            require_directory(&legacy.db, &meta, "legacy database directory")?;
            reject_symlinked_files(&legacy.db, "legacy database directory")?;
            add_move(&mut moves, &legacy.db, &paths.db_dir(), true)?;
        }
        if let Some(meta) = optional_metadata(&legacy.builds)? {
            require_directory(&legacy.builds, &meta, "legacy build log directory")?;
            reject_symlinked_files(&legacy.builds, "legacy build log directory")?;
            add_move(&mut moves, &legacy.builds, &paths.logs(), true)?;
        }

        if let Some(meta) = optional_metadata(&legacy.state)? {
            require_directory(&legacy.state, &meta, "legacy state directory")?;
            for entry in fs::read_dir(&legacy.state)
                .with_context(|| format!("reading {}", legacy.state.display()))?
            {
                let entry = entry?;
                let name = entry
                    .file_name()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("legacy state contains a non-UTF-8 name"))?;
                let source = entry.path();
                let target = match name.as_str() {
                    "lock" => {
                        legacy_lock = Some(source);
                        continue;
                    }
                    "last-good.json" | paths::OPERATION_MARKER | paths::ACTIVATING_MARKER => {
                        paths.state_dir().join(&name)
                    }
                    "backup" => paths.backup_root(),
                    "containers" => paths.containers_dir(),
                    "host-deps" => paths.host_deps_dir(),
                    _ if name.starts_with(paths::ACTIVATION_JOURNAL_PREFIX) => {
                        paths.journals_dir().join(&name)
                    }
                    _ if name.starts_with(paths::OPERATION_JOURNAL_PREFIX) => {
                        paths.journals_dir().join(&name)
                    }
                    _ if name.starts_with(paths::ROLLBACK_JOURNAL_PREFIX) => {
                        paths.journals_dir().join(&name)
                    }
                    _ if name.starts_with("build-") => paths.state_dir().join(&name),
                    _ => bail!(
                        "refusing to migrate unknown legacy state entry: {}",
                        source.display()
                    ),
                };
                let meta = entry.metadata()?;
                let is_dir = meta.is_dir();
                if !is_dir && !meta.is_file() {
                    bail!(
                        "refusing to migrate non-file legacy entry: {}",
                        source.display()
                    );
                }
                add_move(&mut moves, &source, &target, is_dir)?;
            }
        }

        Ok(Self {
            moves,
            old_state: legacy.state.clone(),
            old_db: legacy.db.clone(),
            old_builds: legacy.builds.clone(),
            old_log_root: legacy.log_root.clone(),
            legacy_lock,
        })
    }

    /// A migration moves directories with `rename`; refuse early when the old
    /// and new locations are on different filesystems instead of failing part
    /// way through the plan.
    fn check_filesystems(&self) -> Result<()> {
        for item in &self.moves {
            if !item.source.exists() {
                continue;
            }
            let source_dev = fs::metadata(&item.source)
                .with_context(|| format!("inspecting {}", item.source.display()))?
                .dev();
            let mut target = item.target.as_path();
            let target_dev = loop {
                match fs::metadata(target) {
                    Ok(metadata) => break metadata.dev(),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        target = target.parent().ok_or_else(|| {
                            anyhow::anyhow!(
                                "cannot find a filesystem for {}",
                                item.target.display()
                            )
                        })?;
                    }
                    Err(error) => {
                        return Err(error)
                            .with_context(|| format!("inspecting {}", target.display()));
                    }
                }
            };
            if source_dev != target_dev {
                bail!(
                    "refusing to migrate {} to {}: old and new data are on different filesystems; move the data to one filesystem before retrying",
                    item.source.display(),
                    item.target.display()
                );
            }
        }
        Ok(())
    }

    fn execute(&self) -> Result<()> {
        self.check_filesystems()?;
        for item in &self.moves {
            if !item.source.exists() {
                continue;
            }
            if item.target.exists() {
                let meta = fs::symlink_metadata(&item.target)
                    .with_context(|| format!("inspecting {}", item.target.display()))?;
                if !item.is_dir || !meta.is_dir() || !is_empty_dir(&item.target)? {
                    bail!(
                        "refusing to overwrite {} while migrating {}",
                        item.target.display(),
                        item.source.display()
                    );
                }
                fs::remove_dir(&item.target)
                    .with_context(|| format!("removing empty {}", item.target.display()))?;
            }
            if let Some(parent) = item.target.parent() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
            fs::rename(&item.source, &item.target).with_context(|| {
                format!(
                    "moving {} to {} (old and new data must be on the same filesystem)",
                    item.source.display(),
                    item.target.display()
                )
            })?;
            if let Some(parent) = item.target.parent() {
                sync_dir(parent)?;
            }
        }
        Ok(())
    }

    fn finish(&self) -> Result<()> {
        if let Some(lock) = &self.legacy_lock {
            remove_file_if_present(lock)?;
        }
        remove_empty_or_absent(&self.old_state)?;
        remove_empty_or_absent(&self.old_db)?;
        remove_empty_or_absent(&self.old_builds)?;
        if self.old_log_root.exists() && is_empty_dir(&self.old_log_root)? {
            fs::remove_dir(&self.old_log_root)
                .with_context(|| format!("removing {}", self.old_log_root.display()))?;
        }
        Ok(())
    }
}

fn add_move(moves: &mut Vec<Move>, source: &Path, target: &Path, is_dir: bool) -> Result<()> {
    let meta =
        fs::symlink_metadata(source).with_context(|| format!("inspecting {}", source.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing to migrate symlink {}", source.display());
    }
    if is_dir {
        require_directory(source, &meta, "legacy entry")?;
    } else if !meta.is_file() {
        bail!("refusing to migrate non-file {}", source.display());
    }
    if let Ok(target_meta) = fs::symlink_metadata(target) {
        if target_meta.file_type().is_symlink() {
            bail!("refusing to overwrite symlink {}", target.display());
        }
        if !is_dir || !target_meta.is_dir() || !is_empty_dir(target)? {
            bail!(
                "refusing to overwrite existing data at {} while migrating {}",
                target.display(),
                source.display()
            );
        }
    }
    moves.push(Move {
        source: source.to_path_buf(),
        target: target.to_path_buf(),
        is_dir,
    });
    Ok(())
}

fn optional_metadata(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!("refusing to migrate symlink {}", path.display())
        }
        Ok(meta) => Ok(Some(meta)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("inspecting {}", path.display())),
    }
}

fn require_directory(path: &Path, meta: &fs::Metadata, label: &str) -> Result<()> {
    if !meta.is_dir() {
        bail!("{label} is not a directory: {}", path.display());
    }
    Ok(())
}

fn reject_symlinked_files(path: &Path, label: &str) -> Result<()> {
    for entry in fs::read_dir(path).with_context(|| format!("reading {}", path.display()))? {
        let entry = entry?;
        let meta = fs::symlink_metadata(entry.path())?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            bail!(
                "{label} contains a non-file entry: {}",
                entry.path().display()
            );
        }
    }
    Ok(())
}

fn new_layout_has_data(root: &Path) -> Result<bool> {
    match fs::symlink_metadata(root) {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!("refusing a symlinked new data root: {}", root.display())
        }
        Ok(meta) if meta.is_dir() => contains_data(root),
        Ok(_) => bail!("new data root is not a directory: {}", root.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("inspecting {}", root.display())),
    }
}

fn has_digest_journal(dir: &Path) -> Result<bool> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).with_context(|| format!("reading {}", dir.display())),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        let journal = (name.starts_with(paths::ACTIVATION_JOURNAL_PREFIX)
            || name.starts_with(paths::OPERATION_JOURNAL_PREFIX))
            && name.ends_with(".jsonl");
        if !journal {
            continue;
        }
        let text = fs::read_to_string(entry.path())
            .with_context(|| format!("reading {}", entry.path().display()))?;
        if text.lines().any(|line| {
            line.trim_start().starts_with("# start ") || line.trim_start().starts_with("# target ")
        }) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn contains_data(dir: &Path) -> Result<bool> {
    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let name = entry.file_name();
        if name == MARKER || name == LOCK {
            continue;
        }
        let meta = entry.metadata()?;
        if meta.is_dir() {
            if contains_data(&entry.path())? {
                return Ok(true);
            }
        } else {
            return Ok(true);
        }
    }
    Ok(false)
}

fn is_empty_dir(path: &Path) -> Result<bool> {
    Ok(fs::read_dir(path)
        .with_context(|| format!("reading {}", path.display()))?
        .next()
        .is_none())
}

fn write_marker(path: &Path) -> Result<()> {
    let mut file = crate::util::open_private(path)?;
    file.write_all(b"1\n")?;
    file.sync_all()?;
    if let Some(parent) = path.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}

fn remove_file_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {
            if let Some(parent) = path.parent() {
                sync_dir(parent)?;
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
    }
}

fn remove_empty_or_absent(path: &Path) -> Result<()> {
    match fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| {
            format!(
                "removing the migrated legacy directory {} (it is not empty)",
                path.display()
            )
        }),
    }
}

fn sync_dir(path: &Path) -> Result<()> {
    File::open(path)
        .with_context(|| format!("opening {}", path.display()))?
        .sync_all()
        .with_context(|| format!("syncing {}", path.display()))
}

fn rewrite_legacy_references(paths: &Paths, legacy: &Legacy) -> Result<()> {
    let replacements = [
        (legacy.containers.as_path(), paths.containers_dir()),
        (legacy.backup.as_path(), paths.backup_root()),
        (legacy.builds.as_path(), paths.logs()),
    ];
    rewrite_database(paths, &replacements)?;
    rewrite_journals(paths, &replacements)?;
    rewrite_launchers(paths, legacy.containers.as_path(), &paths.containers_dir())?;
    crate::container::install::rewrite_publish_references(
        paths,
        legacy.containers.as_path(),
        &paths.containers_dir(),
    )?;
    Ok(())
}

fn rewrite_one(old: &str, new: &str, text: &str, changed: &mut bool) -> String {
    let old_prefix = format!("{old}/");
    let new_prefix = format!("{new}/");
    let mut result = text.replace(&old_prefix, &new_prefix);
    if result != text {
        *changed = true;
    }
    if result.contains(old) {
        let exact = result.replace(old, new);
        if exact != result {
            *changed = true;
        }
        result = exact;
    }
    result
}

fn rewrite_text(text: &str, replacements: &[(&Path, PathBuf)]) -> (String, bool) {
    let mut changed = false;
    let mut result = text.to_string();
    for (old, new) in replacements {
        let old = old.to_string_lossy();
        let new = new.to_string_lossy();
        result = rewrite_one(&old, &new, &result, &mut changed);
    }
    (result, changed)
}

fn rewrite_database(paths: &Paths, replacements: &[(&Path, PathBuf)]) -> Result<()> {
    use rusqlite::{params, Connection};

    let file = paths.db_file();
    if !file.exists() {
        return Ok(());
    }
    let mut conn = Connection::open(&file)
        .with_context(|| format!("opening migrated database {}", file.display()))?;
    conn.busy_timeout(std::time::Duration::from_secs(10))?;
    let tx = conn.transaction()?;
    let updates = [
        ("packages", "build_log"),
        ("pending_packages", "build_log"),
        ("adopted", "backup"),
        ("generations", "manifest"),
    ];
    for (table, column) in updates {
        if !table_has_column(&tx, table, column)? {
            continue;
        }
        for (old, new) in replacements {
            let old = old.to_string_lossy();
            let new = new.to_string_lossy();
            for (from, to) in [
                (format!("{old}/"), format!("{new}/")),
                (old.to_string(), new.to_string()),
            ] {
                let sql = format!(
                    "UPDATE {table} SET {column} = replace({column}, ?1, ?2) \
                     WHERE instr({column}, ?1) > 0"
                );
                tx.execute(&sql, params![from, to])?;
            }
        }
    }
    tx.commit()?;
    Ok(())
}

fn table_has_column(tx: &rusqlite::Transaction<'_>, table: &str, column: &str) -> Result<bool> {
    let sql = format!("PRAGMA table_info({table})");
    let mut statement = tx.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn rewrite_journals(paths: &Paths, replacements: &[(&Path, PathBuf)]) -> Result<()> {
    let dir = paths.journals_dir();
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", dir.display())),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        let is_journal = (name.starts_with(paths::ACTIVATION_JOURNAL_PREFIX)
            || name.starts_with(paths::OPERATION_JOURNAL_PREFIX))
            && name.ends_with(".jsonl")
            || name.starts_with(paths::ROLLBACK_JOURNAL_PREFIX) && name.ends_with(".json");
        if !is_journal {
            continue;
        }
        let meta = fs::symlink_metadata(entry.path())?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            bail!("journal is not a regular file: {}", entry.path().display());
        }
        let text = fs::read_to_string(entry.path())
            .with_context(|| format!("reading {}", entry.path().display()))?;
        let (rewritten, changed) = rewrite_text(&text, replacements);
        if changed {
            replace_private_file(&entry.path(), rewritten.as_bytes(), &meta)?;
        }
    }
    Ok(())
}

/// True for the shell launcher shape written by the retired alcove/container
/// generator. Ordinary user scripts that merely mention the old helper name do
/// not match this shape.
fn is_legacy_launcher_text(text: &str) -> bool {
    text.lines()
        .any(|line| line.trim_start().starts_with("# moirse launcher for "))
        && text.contains("root='")
        && text.contains("target='")
}

fn preflight_launchers(paths: &Paths, legacy: &Legacy) -> Result<()> {
    let bin = paths.under_path(Path::new("/usr/local/bin"));
    let entries = match fs::read_dir(&bin) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", bin.display())),
    };
    let old = legacy.containers.to_string_lossy();
    let marker = "# portalis-container-id=";
    for entry in entries {
        let entry = entry?;
        let meta = fs::symlink_metadata(entry.path())?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let bytes = fs::read(entry.path())
            .with_context(|| format!("reading launcher {}", entry.path().display()))?;
        let has_marker = bytes
            .windows(marker.len())
            .any(|window| window == marker.as_bytes());
        let mentions_old = bytes
            .windows(old.len())
            .any(|window| window == old.as_bytes());
        if !has_marker && !mentions_old {
            continue;
        }
        let text = String::from_utf8(bytes)
            .with_context(|| format!("launcher {} is not UTF-8", entry.path().display()))?;
        if !is_legacy_launcher_text(&text) || !text.contains("__landlock-exec") {
            continue;
        }
        let id = launcher_container_id(&text).ok_or_else(|| {
            anyhow::anyhow!(
                "legacy launcher {} has no container id for migration",
                entry.path().display()
            )
        })?;
        if legacy_launcher_values(&text).is_none() {
            bail!(
                "legacy launcher {} has no readable package/target for migration",
                entry.path().display()
            );
        }
        let old_root = legacy.containers.join(&id);
        let new_root = paths.containers_dir().join(&id);
        let old_manifest = old_root.join("manifest.json");
        let new_manifest = new_root.join("manifest.json");
        if old_manifest.is_file() {
            let manifest = crate::container::layout::read_manifest_at(&old_manifest, &id)?;
            manifest.permissions.policy()?;
        } else if new_manifest.is_file() {
            let manifest = crate::container::layout::read_manifest_at(&new_manifest, &id)?;
            manifest.permissions.policy()?;
        } else if !old_root.join("root/.complete").exists()
            && !new_root.join("root/.complete").exists()
        {
            bail!(
                "legacy launcher {} names container {id}, but neither its manifest nor its completion marker exists",
                entry.path().display()
            );
        }
    }
    Ok(())
}

fn rewrite_launchers(paths: &Paths, old_root: &Path, new_root: &Path) -> Result<()> {
    let bin = paths.under_path(Path::new("/usr/local/bin"));
    let entries = match fs::read_dir(&bin) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", bin.display())),
    };
    let old = old_root.to_string_lossy();
    let new = new_root.to_string_lossy();
    for entry in entries {
        let entry = entry?;
        let meta = fs::symlink_metadata(entry.path())?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let bytes = fs::read(entry.path())
            .with_context(|| format!("reading launcher {}", entry.path().display()))?;
        let marker = "# portalis-container-id=";
        let has_marker = bytes
            .windows(marker.len())
            .any(|window| window == marker.as_bytes());
        let mentions_old = bytes
            .windows(old.len())
            .any(|window| window == old.as_bytes());
        if !has_marker && !mentions_old {
            continue;
        }
        let text = String::from_utf8(bytes)
            .with_context(|| format!("launcher {} is not UTF-8", entry.path().display()))?;
        let mut changed = false;
        let mut rewritten = rewrite_one(&old, &new, &text, &mut changed);
        if is_legacy_launcher_text(&text) {
            if let Ok(executable) = std::env::current_exe() {
                if let Some(value) = executable.to_str() {
                    if let Some(updated) = rewrite_launcher_binary(&rewritten, value) {
                        rewritten = updated;
                        changed = true;
                    }
                }
            }
        }
        if !has_marker {
            let Some(id) = launcher_container_id(&text) else {
                if mentions_old {
                    bail!(
                        "legacy container launcher {} names the old root but has no container id",
                        entry.path().display()
                    );
                }
                continue;
            };
            let marker_line = format!("{marker}{id}\n");
            rewritten = match rewritten.find('\n') {
                Some(position) => {
                    let mut with_marker =
                        String::with_capacity(rewritten.len() + marker_line.len());
                    with_marker.push_str(&rewritten[..=position]);
                    with_marker.push_str(&marker_line);
                    with_marker.push_str(&rewritten[position + 1..]);
                    with_marker
                }
                None => format!("{marker_line}{rewritten}"),
            };
            changed = true;
        }
        if changed {
            replace_private_file(&entry.path(), rewritten.as_bytes(), &meta)?;
        }
    }
    Ok(())
}

/// Old launchers embedded the executable path that existed at install time.
/// Keep the fallback reachable after an upgrade changes that path.
fn rewrite_launcher_binary(text: &str, executable: &str) -> Option<String> {
    if executable.contains('\'') || executable.contains('\n') {
        return None;
    }
    let mut changed = false;
    let mut result = String::with_capacity(text.len());
    for line in text.lines() {
        if line.trim_start().starts_with("moirse=") {
            result.push_str(&format!("moirse='{executable}'\n"));
            changed = true;
        } else {
            result.push_str(line);
            result.push('\n');
        }
    }
    if !text.ends_with('\n') {
        result.pop();
    }
    changed.then_some(result)
}

fn legacy_launcher_values(text: &str) -> Option<(String, String)> {
    let mut package = None;
    let mut target = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("# moirse launcher for ") {
            package = rest.split(" in ").next().map(str::to_string);
        }
        if let Some(rest) = line.strip_prefix("target='") {
            if let Some(value) = rest.strip_suffix('\'') {
                target = Some(value.to_string());
            }
        }
    }
    Some((package?, target?))
}

fn launcher_container_id(text: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        let Some(value) = line.strip_prefix("root=") else {
            continue;
        };
        let value = value.trim().trim_matches('\'');
        let path = Path::new(value);
        if path.file_name().and_then(|name| name.to_str()) != Some("root") {
            continue;
        }
        let id = path.parent()?.file_name()?.to_str()?;
        if !id.is_empty() && !id.contains('/') && id != "." && id != ".." {
            return Some(id.to_string());
        }
    }
    None
}

fn replace_private_file(path: &Path, body: &[u8], meta: &fs::Metadata) -> Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("{} has no file name", path.display()))?
        .to_string_lossy();
    let temporary = path.with_file_name(format!(".{name}.migration-{}", std::process::id()));
    let mut file = crate::util::open_private(&temporary)?;
    file.write_all(body)?;
    file.sync_all()?;
    drop(file);
    fs::set_permissions(&temporary, meta.permissions())?;
    fs::rename(&temporary, path).with_context(|| format!("replacing {}", path.display()))?;
    if let Some(parent) = path.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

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
}
