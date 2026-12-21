//! Database access shared by the CLI and portalisd.

use crate::paths::Paths;
use anyhow::{bail, Context};
use rusqlite::{Connection, OpenFlags};

mod open;
mod records;

/// Whether an open database may be written to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

/// How long a second command waits for the lock of a first one.
const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

pub struct Db {
    pub(crate) conn: Connection,
    writable: bool,
}

/// Tables a readable database has to carry.
const REQUIRED_TABLES: [&str; 5] = [
    "software_profiles",
    "commands",
    "stores",
    "services",
    "build_dependencies",
];

const REQUIRED_COLUMNS: [(&str, &str); 1] = [("services", "mode")];

pub fn line(label: &str, value: impl std::fmt::Display) {
    say!("{label:<10} {value}");
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BuildDependencyRow {
    pub name: String,
    pub version: String,
    pub store_path: String,
    pub depends: Vec<String>,
}
