use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

use super::fs::replace_private_file;
use super::launchers::rewrite_launchers;
use super::legacy::Legacy;
use crate::paths::{self, Paths};

pub(super) fn rewrite_legacy_references(paths: &Paths, legacy: &Legacy) -> Result<()> {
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

pub(super) fn rewrite_one(old: &str, new: &str, text: &str, changed: &mut bool) -> String {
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

pub(super) fn table_has_column(tx: &rusqlite::Transaction<'_>, table: &str, column: &str) -> Result<bool> {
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
