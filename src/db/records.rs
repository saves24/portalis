//! Database rows for build metadata.

use anyhow::Result;

use super::*;

impl Db {
    /// Records the store path and declared dependencies of a source-built package.
    pub fn record_build_dependency(
        &self,
        name: &str,
        version: &str,
        store_path: &str,
        depends: &[String],
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO build_dependencies (name, version, store_path, depends)
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![name, version, store_path, serde_json::to_string(depends)?],
        )?;
        Ok(())
    }

    /// Returns a recorded source-build dependency by package name.
    pub fn build_dependency(&self, name: &str) -> Result<Option<BuildDependencyRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT name, version, store_path, depends FROM build_dependencies WHERE name = ?1",
        )?;
        let mut rows = stmt.query(rusqlite::params![name])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let depends: String = row.get(3)?;
        Ok(Some(BuildDependencyRow {
            name: row.get(0)?,
            version: row.get(1)?,
            store_path: row.get(2)?,
            depends: serde_json::from_str(&depends)?,
        }))
    }

    /// Returns every recorded build dependency row.
    pub fn build_dependencies(&self) -> Result<Vec<BuildDependencyRow>> {
        let mut stmt = self
            .conn
            .prepare("SELECT name, version, store_path, depends FROM build_dependencies")?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let depends: String = row.get(3)?;
            out.push(BuildDependencyRow {
                name: row.get(0)?,
                version: row.get(1)?,
                store_path: row.get(2)?,
                depends: serde_json::from_str(&depends)?,
            });
        }
        Ok(out)
    }

    /// Removes build_dependencies rows whose recorded store_path no longer exists.
    pub fn prune_missing_build_dependencies(&self) -> Result<usize> {
        let rows = self.build_dependencies()?;
        let mut removed = 0usize;
        for row in rows {
            if !std::path::Path::new(&row.store_path).exists() {
                let changed = self.conn.execute(
                    "DELETE FROM build_dependencies WHERE name = ?1 AND store_path = ?2",
                    rusqlite::params![row.name, row.store_path],
                )?;
                removed += changed;
            }
        }
        Ok(removed)
    }

    /// True when a source-build dependency still references this store path.
    pub fn store_referenced(&self, store: &std::path::Path) -> Result<bool> {
        let mut stmt = self
            .conn
            .prepare("SELECT 1 FROM build_dependencies WHERE store_path = ?1 LIMIT 1")?;
        let mut rows = stmt.query(rusqlite::params![store.to_string_lossy().to_string()])?;
        Ok(rows.next()?.is_some())
    }
}
