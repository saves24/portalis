//! The database schema shared by the CLI and portalisd.

use anyhow::{bail, Result};
use rusqlite::{Connection, OptionalExtension};

const MAIN_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS build_dependencies (
    name TEXT PRIMARY KEY,
    version TEXT NOT NULL,
    store_path TEXT NOT NULL,
    depends TEXT NOT NULL DEFAULT '[]'
);
"#;

const REQUIRED_TABLES: &[&str] = &["build_dependencies"];

/// Validates an existing database without changing it.
pub fn validate(conn: &Connection) -> Result<()> {
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(|error| anyhow::anyhow!("database integrity check failed: {error}"))?;
    if integrity != "ok" {
        bail!("database integrity check failed: {integrity}");
    }
    for table in REQUIRED_TABLES {
        let found: Option<String> = conn
            .query_row(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| anyhow::anyhow!("reading database schema: {error}"))?;
        if found.is_none() {
            bail!("Portalis schema (database schema) is missing table {table}");
        }
    }
    Ok(())
}

pub fn ensure(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(MAIN_SCHEMA)?;
    Ok(())
}
