//! The database schema shared by the CLI and portalisd.
//!
//! The CLI's write connection still performs column migrations after this
//! baseline schema is present. portalisd uses the same baseline so a fresh
//! data root is usable immediately after initialization.

use anyhow::{bail, Result};
use rusqlite::{Connection, OptionalExtension};

const MAIN_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS packages (
    name TEXT PRIMARY KEY,
    version TEXT NOT NULL,
    store_path TEXT NOT NULL,
    recipe_sha256 TEXT NOT NULL,
    manifest_digest TEXT NOT NULL,
    installed_at TEXT NOT NULL,
    build_log TEXT NOT NULL,
    signature TEXT,
    rpath TEXT NOT NULL DEFAULT '[]',
    state TEXT NOT NULL DEFAULT 'active',
    hooks TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS manifests (
    pkg TEXT PRIMARY KEY,
    canonical TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS adopted (
    pkg TEXT NOT NULL,
    path TEXT NOT NULL,
    backup TEXT NOT NULL,
    PRIMARY KEY (pkg, path)
);
CREATE TABLE IF NOT EXISTS files (
    pkg TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    link_target TEXT NOT NULL,
    mode INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (pkg, path)
);
CREATE TABLE IF NOT EXISTS generations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    note TEXT NOT NULL,
    manifest TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS depends (
    pkg TEXT NOT NULL,
    dep TEXT NOT NULL,
    PRIMARY KEY (pkg, dep)
);
CREATE TABLE IF NOT EXISTS software_profiles (
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    profile TEXT NOT NULL,
    host_support TEXT NOT NULL,
    container_support TEXT NOT NULL,
    PRIMARY KEY (name, version)
);
CREATE TABLE IF NOT EXISTS commands (
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    host_path TEXT NOT NULL,
    container_path TEXT NOT NULL,
    PRIMARY KEY (name, version, host_path)
);
CREATE TABLE IF NOT EXISTS containers (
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
CREATE TABLE IF NOT EXISTS transactions (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    path TEXT NOT NULL,
    committed INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
"#;

const LINK_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS sonames (
    soname TEXT NOT NULL,
    bits INTEGER NOT NULL,
    pkg TEXT NOT NULL,
    PRIMARY KEY (soname, bits, pkg)
);
CREATE TABLE IF NOT EXISTS needs (
    pkg TEXT NOT NULL,
    dep TEXT NOT NULL,
    soname TEXT NOT NULL,
    bits INTEGER NOT NULL,
    PRIMARY KEY (pkg, soname, bits)
);
"#;

const PENDING_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS pending_packages (
    name TEXT PRIMARY KEY,
    version TEXT NOT NULL,
    store_path TEXT NOT NULL,
    recipe_sha256 TEXT NOT NULL,
    manifest_digest TEXT NOT NULL,
    installed_at TEXT NOT NULL,
    build_log TEXT NOT NULL,
    signature TEXT,
    rpath TEXT NOT NULL DEFAULT '[]',
    hooks TEXT NOT NULL DEFAULT '{}',
    force INTEGER NOT NULL DEFAULT 0,
    manifest TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS pending_files (
    pkg TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    link_target TEXT NOT NULL,
    mode INTEGER NOT NULL DEFAULT 0,
    kind TEXT NOT NULL DEFAULT 'link',
    PRIMARY KEY (pkg, path)
);
"#;

const REQUIRED_TABLES: &[&str] = &[
    "packages",
    "manifests",
    "adopted",
    "files",
    "generations",
    "meta",
    "depends",
    "software_profiles",
    "commands",
    "containers",
    "services",
    "transactions",
    "sonames",
    "needs",
    "pending_packages",
    "pending_files",
];

/// Validates an existing database without changing it. Used by the read-only
/// portalisd status path so a present-but-broken file is not reported as clean.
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
            bail!("database schema is missing table {table}");
        }
    }
    Ok(())
}

/// Migrates an existing database that already contains at least one known
/// Portalis table. A database with no known tables is not treated as a fresh
/// install; it is either empty or damaged and must be rejected.
pub fn migrate(conn: &Connection) -> Result<()> {
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(|error| anyhow::anyhow!("database integrity check failed: {error}"))?;
    if integrity != "ok" {
        bail!("database integrity check failed: {integrity}");
    }

    let mut known = 0usize;
    for table in REQUIRED_TABLES {
        let found: Option<String> = conn
            .query_row(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| anyhow::anyhow!("reading database schema: {error}"))?;
        if found.is_some() {
            known += 1;
        }
    }
    if known == 0 {
        bail!("existing database contains no Portalis schema; refusing to treat it as a fresh install");
    }

    conn.execute_batch(MAIN_SCHEMA)
        .map_err(|error| anyhow::anyhow!("adding missing database tables: {error}"))?;
    conn.execute_batch(LINK_SCHEMA)
        .map_err(|error| anyhow::anyhow!("adding missing link tables: {error}"))?;
    conn.execute_batch(PENDING_SCHEMA)
        .map_err(|error| anyhow::anyhow!("adding missing pending tables: {error}"))?;
    validate(conn)
}

pub fn ensure(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(MAIN_SCHEMA)?;
    conn.execute_batch(LINK_SCHEMA)?;
    conn.execute_batch(PENDING_SCHEMA)?;
    Ok(())
}
