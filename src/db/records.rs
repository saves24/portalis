//! Database rows for build metadata and store profiles.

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

    /// Records a payload-derived capability profile.
    pub fn record_software_profile(
        &self,
        name: &str,
        version: &str,
        profile: &crate::software_profile::SoftwareProfile,
        host_support: &str,
        store_support: &str,
    ) -> Result<()> {
        let body = serde_json::to_string(profile)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO software_profiles
             (name, version, profile, host_support, store_support)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![name, version, body, host_support, store_support],
        )?;
        let mut existing_modes = std::collections::BTreeMap::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT unit, mode FROM services WHERE name = ?1 AND version = ?2")?;
            let rows = stmt.query_map(rusqlite::params![name, version], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (unit, mode) = row?;
                existing_modes.insert(unit, mode);
            }
        }
        self.conn.execute(
            "DELETE FROM commands WHERE name = ?1 AND version = ?2",
            rusqlite::params![name, version],
        )?;
        self.conn.execute(
            "DELETE FROM services WHERE name = ?1 AND version = ?2",
            rusqlite::params![name, version],
        )?;
        for command in &profile.commands {
            self.conn.execute(
                "INSERT INTO commands
                 (name, version, host_path, store_path) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![
                    name,
                    version,
                    command.path,
                    format!("/usr/bin/{}", command.name)
                ],
            )?;
        }
        for unit in &profile.services {
            let mode = existing_modes
                .get(unit)
                .cloned()
                .unwrap_or_else(|| "not-started".to_string());
            self.conn.execute(
                "INSERT INTO services (name, version, unit, mode) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![name, version, unit, mode],
            )?;
        }
        Ok(())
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
