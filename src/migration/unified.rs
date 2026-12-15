use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use super::fs::{new_layout_has_data, remove_file_if_present, sync_dir, write_marker};
use super::legacy::migrate_legacy_containers;
use super::rewrite::table_has_column;
use super::{MigrationLock, OLD_APPCONFIG, OLD_DATA, OLD_STORE, OLD_STORE_ETC, UNIFIED_MARKER};
use crate::paths::Paths;

pub(super) fn needs_unified_migration(paths: &Paths) -> Result<bool> {
    let old = [
        paths.under_path(Path::new(OLD_STORE)),
        paths.under_path(Path::new(OLD_STORE_ETC)),
        paths.under_path(Path::new(OLD_APPCONFIG)),
        paths.under_path(Path::new(OLD_DATA)),
    ];
    if !old.iter().any(|path| path.exists()) {
        return Ok(false);
    }
    // A marker means a previous unified migration was interrupted. Resume it
    // even after the database has been copied; the remaining directories and
    // references still need to converge.
    if paths.state_dir().join(UNIFIED_MARKER).exists() {
        return Ok(true);
    }
    Ok(!paths.db_file().exists())
}

pub(super) fn migrate_unified(paths: &Paths) -> Result<()> {
    let marker = paths.state_dir().join(UNIFIED_MARKER);
    if !marker.exists() && new_layout_has_data(&paths.data_root())? {
        bail!(
            "refusing to migrate: both the old layout and the new layout ({}) contain data; resolve the conflict before running Portalis",
            paths.data_root().display()
        );
    }
    paths.ensure_data_layout()?;
    let _lock = MigrationLock::acquire(&paths.data_root())?;
    write_marker(&marker)?;

    copy_tree(
        &paths.under_path(Path::new(OLD_STORE)),
        &paths.store(),
    )?;
    copy_tree(
        &paths.under_path(Path::new(OLD_STORE_ETC)),
        &paths.store_etc(),
    )?;
    copy_tree(
        &paths.under_path(Path::new(OLD_APPCONFIG)),
        &paths.appconfig(),
    )?;
    copy_tree(
        &paths.under_path(Path::new(OLD_DATA)).join("db"),
        &paths.db_dir(),
    )?;
    copy_tree(
        &paths.under_path(Path::new(OLD_DATA)).join("state"),
        &paths.state_dir(),
    )?;
    copy_tree(
        &paths.under_path(Path::new(OLD_DATA)).join("backup"),
        &paths.archive_configs(),
    )?;
    copy_tree(
        &paths.under_path(Path::new(OLD_DATA)).join("host-deps"),
        &paths.host_deps_dir(),
    )?;
    copy_tree(
        &paths.under_path(Path::new(OLD_DATA)).join("journals"),
        &paths.journals_dir(),
    )?;
    copy_tree(
        &paths.under_path(Path::new(OLD_DATA)).join("builds"),
        &paths.logs(),
    )?;
    // Old containers are copied as an untouched recovery set. Their versioned
    // layout is converted by the container migration below.
    copy_tree(
        &paths.under_path(Path::new(OLD_DATA)).join("containers"),
        &paths.archive_containers().join("_legacy"),
    )?;
    rewrite_unified_database(paths)?;
    rewrite_unified_store_etc(paths)?;
    rewrite_unified_live_links(paths)?;
    migrate_legacy_containers(paths)?;
    remove_file_if_present(&marker)?;
    sync_dir(&paths.data_root())?;
    Ok(())
}

pub(super) fn copy_tree(source: &Path, target: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = match fs::symlink_metadata(source) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("inspecting {}", source.display())),
    };
    if meta.file_type().is_symlink() {
        if fs::symlink_metadata(target).is_ok() {
            return Ok(());
        }
        let link = fs::read_link(source)?;
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        std::os::unix::fs::symlink(link, target)?;
        return Ok(());
    }
    if meta.is_dir() {
        fs::create_dir_all(target)?;
        fs::set_permissions(target, fs::Permissions::from_mode(meta.mode() & 0o7777))?;
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            copy_tree(&entry.path(), &target.join(entry.file_name()))?;
        }
        return Ok(());
    }
    if !meta.is_file() {
        return Ok(());
    }
    if target.exists() {
        return Ok(());
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(source, target)?;
    fs::set_permissions(target, fs::Permissions::from_mode(meta.mode() & 0o7777))?;
    Ok(())
}

fn unified_replacements() -> [(&'static str, &'static str); 11] {
    [
        (OLD_STORE_ETC, "/portalis/db/store-etc"),
        (OLD_STORE, "/portalis/store"),
        (OLD_APPCONFIG, "/portalis/db/appconfig"),
        ("/var/portalis/db", "/portalis/db"),
        ("/var/portalis/state", "/portalis/db/state"),
        ("/var/portalis/backup", "/portalis/archive/configs"),
        ("/var/portalis/host-deps", "/portalis/db/host-deps"),
        ("/var/portalis/journals", "/portalis/db/state/recovery"),
        ("/var/portalis/builds", "/portalis/db/builds"),
        ("/var/portalis/containers", "/portalis/containers"),
        (OLD_DATA, "/portalis/db"),
    ]
}

fn rewrite_unified_database(paths: &Paths) -> Result<()> {
    let file = paths.db_file();
    if !file.exists() {
        return Ok(());
    }
    let mut conn = rusqlite::Connection::open(&file)
        .with_context(|| format!("opening migrated database {}", file.display()))?;
    let tx = conn.transaction()?;
    let updates = [
        ("packages", "store_path"),
        ("packages", "build_log"),
        ("files", "link_target"),
        ("pending_packages", "store_path"),
        ("pending_packages", "build_log"),
        ("pending_files", "link_target"),
        ("adopted", "backup"),
        ("manifests", "canonical"),
        ("generations", "manifest"),
        ("meta", "value"),
    ];
    for (table, column) in updates {
        if !table_has_column(&tx, table, column)? {
            continue;
        }
        for (old, new) in unified_replacements() {
            let sql = format!(
                "UPDATE {table} SET {column} = replace({column}, ?1, ?2) \
                 WHERE instr({column}, ?1) > 0"
            );
            tx.execute(&sql, rusqlite::params![old, new])?;
        }
    }
    tx.commit()?;
    Ok(())
}

fn rewrite_unified_store_etc(paths: &Paths) -> Result<()> {
    let root = paths.store_etc();
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", root.display())),
    };
    for entry in entries {
        let entry = entry?;
        let meta = fs::symlink_metadata(entry.path())?;
        if !meta.file_type().is_symlink() {
            continue;
        }
        let target = fs::read_link(entry.path())?;
        let text = target.to_string_lossy();
        let rewritten = if let Some(rest) = text.strip_prefix("../packages/") {
            format!("../../store/{rest}")
        } else if let Some(rest) = text.strip_prefix("/usr/portalis/packages/") {
            format!("/portalis/store/{rest}")
        } else {
            continue;
        };
        fs::remove_file(entry.path())?;
        std::os::unix::fs::symlink(rewritten, entry.path())?;
    }
    Ok(())
}

fn rewrite_unified_live_links(paths: &Paths) -> Result<()> {
    let file = paths.db_file();
    if !file.exists() {
        return Ok(());
    }
    let conn = rusqlite::Connection::open_with_flags(
        &file,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let has_files: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'files')",
        [],
        |row| row.get(0),
    )?;
    if !has_files {
        return Ok(());
    }
    let mut stmt = conn.prepare("SELECT path, link_target FROM files")?;
    let rows = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?;
    for row in rows {
        let (path, target) = row?;
        let mut rewritten = target.clone();
        for (old, new) in unified_replacements() {
            rewritten = rewritten.replace(old, new);
        }
        if rewritten == target {
            continue;
        }
        let live = crate::links::live_path(&paths.target_root(), &path);
        let meta = match fs::symlink_metadata(&live) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error).with_context(|| format!("inspecting {}", live.display())),
        };
        if !meta.file_type().is_symlink() {
            continue;
        }
        let current = fs::read_link(&live)?;
        if current.to_string_lossy() != target {
            continue;
        }
        fs::remove_file(&live)?;
        std::os::unix::fs::symlink(&rewritten, &live)
            .with_context(|| format!("rewriting {}", live.display()))?;
    }
    Ok(())
}
