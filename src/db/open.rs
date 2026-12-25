//! Opening the database, migrating it, and running a transaction.
use anyhow::Result;
use rusqlite::Connection;

use super::*;

impl Db {
    pub fn open(paths: &Paths, access: Access) -> Result<Self> {
        match access {
            Access::Read => Self::open_read(paths),
            Access::Write => Self::open_write(paths),
        }
    }

    /// A reading connection creates nothing: no file, no journal, no schema, so
    /// an account with read access can list what is installed.
    fn open_read(paths: &Paths) -> Result<Self> {
        let file = paths.db_file();
        // a reading connection cannot create the file, and a missing database is
        // not a permission problem: say which one it is
        if !file.exists() {
            bail!(
                "there is no package database yet ({}); install something first",
                file.display()
            );
        }
        let conn = Connection::open_with_flags(&file, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .with_context(|| format!("opening database {} for reading", file.display()))?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        for table in REQUIRED_TABLES {
            let mut stmt =
                conn.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1")?;
            let mut rows = stmt.query([table])?;
            if rows.next()?.is_none() {
                bail!(
                    "the package database has an unsupported schema (no {table} table); remove it and reinitialize"
                );
            }
        }
        Ok(Self { conn })
    }

    fn open_write(paths: &Paths) -> Result<Self> {
        let file = paths.db_file();
        let conn = Connection::open(&file)
            .with_context(|| format!("opening database {}", file.display()))?;
        // A second install may hold the write lock while it finishes a large
        // package; waiting longer turns a spurious failure into a short pause
        conn.busy_timeout(BUSY_TIMEOUT)?;
        // rollback journal: no shared-memory file next to the database
        if let Err(error) = conn.pragma_update(None, "journal_mode", "DELETE") {
            crate::util::warn(format_args!(
                "the package database keeps its current journal mode ({error}); \
                 other accounts may be unable to read it"
            ));
        }
        crate::db_schema::ensure(&conn)?;
        let db = Self { conn };
        Ok(db)
    }
}
