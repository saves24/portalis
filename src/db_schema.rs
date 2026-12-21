//! The database schema shared by the CLI and portalisd.

use anyhow::{bail, Result};
use rusqlite::{Connection, OptionalExtension};

const MAIN_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS software_profiles (
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    profile TEXT NOT NULL,
    host_support TEXT NOT NULL,
    store_support TEXT NOT NULL,
    PRIMARY KEY (name, version)
);
CREATE TABLE IF NOT EXISTS commands (
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    host_path TEXT NOT NULL,
    store_path TEXT NOT NULL,
    PRIMARY KEY (name, version, host_path)
);
CREATE TABLE IF NOT EXISTS stores (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    directory TEXT NOT NULL,
    archived INTEGER NOT NULL DEFAULT 0,
    manifest TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS services (
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    unit TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'not-started',
    PRIMARY KEY (name, version, unit)
);
CREATE TABLE IF NOT EXISTS build_dependencies (
    name TEXT PRIMARY KEY,
    version TEXT NOT NULL,
    store_path TEXT NOT NULL,
    depends TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS app_groups (
    name TEXT PRIMARY KEY,
    main_software TEXT NOT NULL,
    current_generation INTEGER NOT NULL,
    updated TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS app_group_members (
    group_name TEXT NOT NULL,
    role TEXT NOT NULL,
    required INTEGER NOT NULL,
    software TEXT NOT NULL,
    store_id TEXT NOT NULL,
    manifest_fingerprint TEXT NOT NULL,
    missing INTEGER NOT NULL DEFAULT 0,
    units TEXT NOT NULL,
    PRIMARY KEY (group_name, software)
);
CREATE TABLE IF NOT EXISTS app_group_snapshots (
    group_name TEXT NOT NULL,
    generation INTEGER NOT NULL,
    content_sha256 TEXT NOT NULL,
    created TEXT NOT NULL,
    PRIMARY KEY (group_name, generation)
);
"#;

const REQUIRED_TABLES: &[&str] = &[
    "software_profiles",
    "commands",
    "stores",
    "services",
    "build_dependencies",
];

const REQUIRED_COLUMNS: &[(&str, &str)] = &[("services", "mode")];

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
    for (table, column) in REQUIRED_COLUMNS {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let mut rows = stmt.query([])?;
        let mut found = false;
        while let Some(row) = rows.next()? {
            let name: String = row.get(1)?;
            if name == *column {
                found = true;
                break;
            }
        }
        if !found {
            bail!("Portalis schema (database schema) is missing column {table}.{column}");
        }
    }
    Ok(())
}

pub fn ensure(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(MAIN_SCHEMA)?;
    let mut stmt = conn.prepare("PRAGMA table_info(services)")?;
    let mut rows = stmt.query([])?;
    let mut has_mode = false;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == "mode" {
            has_mode = true;
            break;
        }
    }
    drop(rows);
    drop(stmt);
    if !has_mode {
        conn.execute_batch(
            "ALTER TABLE services ADD COLUMN mode TEXT NOT NULL DEFAULT 'not-started'",
        )?;
    }
    Ok(())
}
