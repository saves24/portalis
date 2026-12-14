use crate::paths::Paths;
use crate::recipe::{BuildManifest, ManifestFile};
use anyhow::{bail, Context, Result};
use std::collections::HashSet;

/// Row in `meta` that records when the derived index was last rebuilt.
pub(crate) const INDEX_META_KEY: &str = "edges_indexed_at";

/// Reads a JSON column. A row that does not parse is reported as an error.
fn json_column<T: serde::de::DeserializeOwned>(
    row: &rusqlite::Row,
    index: usize,
) -> rusqlite::Result<T> {
    let text: String = row.get(index)?;
    serde_json::from_str(&text).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(index, rusqlite::types::Type::Text, error.into())
    })
}

/// Version of the derived library-edge tables.
const LINK_SCHEMA_VERSION: i64 = 2;

/// Tables that hold derived library edges.
const LINK_TABLES_SQL: &str = "CREATE TABLE IF NOT EXISTS sonames (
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
             );";

/// One staged file: path, sha256, link target, mode, kind.
#[derive(Debug, Clone)]
pub(crate) struct PendingFile {
    pub path: String,
    pub sha256: String,
    pub link_target: String,
    pub mode: u32,
    pub kind: String,
}
use rusqlite::{params, Connection, OpenFlags, TransactionBehavior};

mod generations;
mod open;
mod records;

#[cfg(test)]
pub(crate) use open::fail_next_commit;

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

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PackageRow {
    pub name: String,
    pub version: String,
    pub store_path: String,
    pub recipe_sha256: String,
    pub manifest_digest: String,
    pub installed_at: String,
    pub build_log: String,
    pub signature: Option<String>,
    #[serde(default)]
    pub rpath: Vec<String>,
    #[serde(default)]
    pub state: PackageState,
    #[serde(default)]
    pub hooks: crate::recipe::Hooks,
}

/// What a package row represents: the live version or one waiting for a restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum PackageState {
    #[default]
    #[serde(rename = "active")]
    Active,
    #[serde(rename = "staged")]
    Staged,
    #[serde(rename = "staged-force")]
    StagedForced,
}

impl rusqlite::ToSql for PackageState {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'static>> {
        Ok(rusqlite::types::ToSqlOutput::from(self.as_str()))
    }
}

impl PackageState {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "active" => Ok(Self::Active),
            "staged" => Ok(Self::Staged),
            "staged-force" => Ok(Self::StagedForced),
            other => bail!("unknown package state: {other}"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Staged => "staged",
            Self::StagedForced => "staged-force",
        }
    }
}

/// Tables a readable database has to carry. A database written by an older
/// version is migrated by the first command that opens it for writing.
const REQUIRED_TABLES: [&str; 11] = [
    "packages",
    "files",
    "manifests",
    "generations",
    "pending_packages",
    "pending_files",
    "meta",
    "depends",
    "adopted",
    "sonames",
    "needs",
];

const REQUIRED_COLUMNS: [(&str, &str); 13] = [
    ("packages", "rpath"),
    ("packages", "state"),
    ("packages", "hooks"),
    ("packages", "signature"),
    ("files", "mode"),
    ("pending_packages", "manifest"),
    ("pending_packages", "rpath"),
    ("pending_packages", "hooks"),
    ("pending_packages", "force"),
    ("pending_files", "kind"),
    ("pending_files", "mode"),
    ("sonames", "bits"),
    ("needs", "bits"),
];

#[cfg(test)]
mod tests;

pub fn line(label: &str, value: impl std::fmt::Display) {
    say!("{label:<10} {value}");
}

/// Runs one legacy `ADD COLUMN` statement; a column that is already there is
/// not an error, everything else is.
fn add_column(conn: &Connection, sql: &str) -> Result<()> {
    match conn.execute(sql, []) {
        Ok(_) => Ok(()),
        Err(error) => {
            if error.to_string().contains("duplicate column name") {
                Ok(())
            } else {
                Err(error).with_context(|| format!("running {sql}"))
            }
        }
    }
}

/// Store path and RUNPATH pairs recorded across the retained generations, with a
/// count of manifests that could not be read.
pub type GenerationEntries = (Vec<(String, Vec<String>)>, usize);

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct State {
    pub packages: Vec<PackageRow>,
    pub files: Vec<FileRow>,
    // Signed manifests recorded with the generation.
    #[serde(default)]
    pub manifests: Vec<(String, String)>,
    /// Host files this generation took over, as `path -> backup` pairs.
    #[serde(default)]
    pub adopted: Vec<(String, String, String)>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FileRow {
    pub path: String,
    pub pkg: String,
    pub sha256: String,
    pub link_target: String,
    #[serde(default)]
    pub mode: u32,
}
