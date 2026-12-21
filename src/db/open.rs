//! Opening the database, migrating it, and running a transaction.
use anyhow::Result;
use rusqlite::Connection;

use super::*;

#[cfg(test)]
thread_local! {
    static FAIL_NEXT_COMMIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn fail_next_commit() {
    FAIL_NEXT_COMMIT.with(|flag| flag.set(true));
}

impl Db {
    /// True when this connection may write.
    pub fn is_writable(&self) -> bool {
        self.writable
    }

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
        for (table, column) in REQUIRED_COLUMNS {
            let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
            let mut rows = stmt.query([])?;
            let mut found = false;
            while let Some(row) = rows.next()? {
                let name: String = row.get(1)?;
                if name == column {
                    found = true;
                    break;
                }
            }
            if !found {
                bail!(
                    "the package database has an unsupported schema (no {table}.{column}); remove it and reinitialize"
                );
            }
        }
        Ok(Self {
            conn,
            writable: false,
        })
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
        let db = Self {
            conn,
            writable: true,
        };
        Ok(db)
    }

    /// Runs `body` inside a transaction, rolling back when it fails.
    pub(crate) fn in_transaction<T>(&self, body: impl FnOnce(&Self) -> Result<T>) -> Result<T> {
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        match body(self) {
            Ok(value) => {
                if let Err(error) = self.conn.execute_batch("COMMIT") {
                    let _ = self.conn.execute_batch("ROLLBACK");
                    return Err(error).context("committing the transaction");
                }
                Ok(value)
            }
            Err(error) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn begin(&self) -> Result<()> {
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        Ok(())
    }

    pub fn abort(&self) {
        let _ = self.conn.execute_batch("ROLLBACK");
    }

    pub fn commit(&self) -> Result<()> {
        #[cfg(test)]
        if FAIL_NEXT_COMMIT.with(|flag| flag.replace(false)) {
            let _ = self.conn.execute_batch("ROLLBACK");
            anyhow::bail!("injected database commit failure");
        }
        if let Err(error) = self.conn.execute_batch("COMMIT") {
            let _ = self.conn.execute_batch("ROLLBACK");
            return Err(error).context("committing the transaction");
        }
        Ok(())
    }
}
