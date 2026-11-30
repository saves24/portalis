//! Rows describing what each package owns.
use anyhow::Result;

use super::*;

impl Db {
    /// Packages with activated file records but no package row. A crash or a
    /// hand edit can leave these behind, and no other check looks at them.
    pub fn owners_without_package(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT pkg FROM files \
             WHERE pkg NOT IN (SELECT name FROM packages) ORDER BY pkg",
        )?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<Vec<String>>>()?)
    }

    /// Packages with staged file records but no pending package row.
    pub fn staged_without_pending(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT pkg FROM pending_files \
             WHERE pkg NOT IN (SELECT name FROM pending_packages) ORDER BY pkg",
        )?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<Vec<String>>>()?)
    }

    /// Records where the file this package took over was moved to.
    pub fn set_adopted(&self, pkg: &str, path: &str, backup: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO adopted (pkg, path, backup) VALUES (?1, ?2, ?3)",
            params![pkg, path, backup],
        )?;
        Ok(())
    }

    /// Removes one adopted path from a package.
    pub fn clear_adopted_path(&self, pkg: &str, path: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM adopted WHERE pkg = ?1 AND path = ?2",
            params![pkg, path],
        )?;
        Ok(())
    }

    /// Every backup path recorded in the adopted table.
    pub fn adopted_backups(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare("SELECT backup FROM adopted")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Store paths and RUNPATHs recorded in the retained generations, with a
    /// count of the manifests that could not be read.
    pub fn generation_entries(&self) -> Result<GenerationEntries> {
        let mut stmt = self.conn.prepare("SELECT manifest FROM generations")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        let mut unreadable = 0usize;
        for row in rows {
            match serde_json::from_str::<State>(&row?) {
                Ok(state) => {
                    for pkg in state.packages {
                        out.push((pkg.store_path, pkg.rpath));
                    }
                }
                Err(_) => unreadable += 1,
            }
        }
        Ok((out, unreadable))
    }

    pub fn adopted_of(&self, pkg: &str) -> Result<Vec<(String, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT path, backup FROM adopted WHERE pkg = ?1")?;
        let rows = stmt.query_map(params![pkg], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn manifest_of(&self, pkg: &str) -> Result<Option<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT canonical FROM manifests WHERE pkg = ?1")?;
        let mut rows = stmt.query(params![pkg])?;
        match rows.next()? {
            Some(row) => Ok(Some(row.get(0)?)),
            None => Ok(None),
        }
    }
}

impl Db {
    pub fn delete_file(&self, pkg: &str, path: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM files WHERE pkg = ?1 AND path = ?2",
            params![pkg, path],
        )?;
        Ok(())
    }

    pub fn insert_file(&self, pkg: &str, file: &ManifestFile, link_target: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO files (pkg, path, sha256, link_target, mode)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(pkg, path) DO UPDATE SET
                 sha256 = excluded.sha256,
                 link_target = excluded.link_target,
                 mode = excluded.mode",
            params![pkg, file.path, file.sha256, link_target, file.mode],
        )?;
        Ok(())
    }

    pub fn package(&self, name: &str) -> Result<Option<PackageRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT name, version, store_path, recipe_sha256, manifest_digest, installed_at, build_log, signature, rpath, state, hooks
             FROM packages WHERE name = ?1",
        )?;
        let mut rows = stmt.query(params![name])?;
        if let Some(row) = rows.next()? {
            Ok(Some(PackageRow {
                name: row.get(0)?,
                version: row.get(1)?,
                store_path: row.get(2)?,
                recipe_sha256: row.get(3)?,
                manifest_digest: row.get(4)?,
                installed_at: row.get(5)?,
                build_log: row.get(6)?,
                signature: row.get(7)?,
                rpath: json_column(row, 8)?,
                state: PackageState::parse(&row.get::<_, String>(9)?).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        9,
                        rusqlite::types::Type::Text,
                        error.into(),
                    )
                })?,
                hooks: json_column(row, 10)?,
            }))
        } else {
            Ok(None)
        }
    }

    pub fn packages(&self) -> Result<Vec<PackageRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT name, version, store_path, recipe_sha256, manifest_digest, installed_at, build_log, signature, rpath, state, hooks
             FROM packages ORDER BY name",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(PackageRow {
                name: row.get(0)?,
                version: row.get(1)?,
                store_path: row.get(2)?,
                recipe_sha256: row.get(3)?,
                manifest_digest: row.get(4)?,
                installed_at: row.get(5)?,
                build_log: row.get(6)?,
                signature: row.get(7)?,
                rpath: json_column(row, 8)?,
                state: PackageState::parse(&row.get::<_, String>(9)?).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        9,
                        rusqlite::types::Type::Text,
                        error.into(),
                    )
                })?,
                hooks: json_column(row, 10)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn all_files(&self) -> Result<Vec<(String, String, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT pkg, path, link_target FROM files ORDER BY pkg, path")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn files_of(&self, pkg: &str) -> Result<Vec<(String, String, String, u32)>> {
        let mut stmt = self.conn.prepare(
            "SELECT path, sha256, link_target, mode FROM files WHERE pkg = ?1 ORDER BY path",
        )?;
        let rows = stmt.query_map(params![pkg], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn stage_package(
        &self,
        manifest: &BuildManifest,
        store_path: &str,
        log: &str,
        sig: Option<&str>,
        hooks: &crate::recipe::Hooks,
        force: bool,
    ) -> Result<()> {
        let canonical = String::from_utf8(manifest.canonical_bytes()?)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO pending_packages
             (name, version, store_path, recipe_sha256, manifest_digest, installed_at, build_log, signature, rpath, hooks, force, manifest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                manifest.name,
                manifest.version,
                store_path,
                manifest.recipe_sha256,
                manifest.digest()?,
                crate::now(),
                log,
                sig,
                serde_json::to_string(&manifest.rpath)?,
                serde_json::to_string(hooks)?,
                force as i32,
                canonical
            ],
        )?;
        Ok(())
    }

    pub fn pending_packages(&self) -> Result<Vec<PackageRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT name, version, store_path, recipe_sha256, manifest_digest, installed_at, build_log, signature, rpath, hooks, force
             FROM pending_packages ORDER BY name",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(PackageRow {
                name: row.get(0)?,
                version: row.get(1)?,
                store_path: row.get(2)?,
                recipe_sha256: row.get(3)?,
                manifest_digest: row.get(4)?,
                installed_at: row.get(5)?,
                build_log: row.get(6)?,
                signature: row.get(7)?,
                rpath: json_column(row, 8)?,
                hooks: json_column(row, 9)?,
                state: if row.get::<_, i32>(10)? != 0 {
                    PackageState::StagedForced
                } else {
                    PackageState::Staged
                },
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn promote_pending(&self, pkg: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO packages
             (name, version, store_path, recipe_sha256, manifest_digest, installed_at, build_log, signature, rpath, state, hooks)
             SELECT name, version, store_path, recipe_sha256, manifest_digest, installed_at, build_log, signature, rpath, 'active', hooks
             FROM pending_packages WHERE name = ?1",
            params![pkg],
        )?;
        // the manifest is recorded when the package is activated
        self.conn.execute(
            "INSERT OR REPLACE INTO manifests (pkg, canonical)
             SELECT name, manifest FROM pending_packages WHERE name = ?1 AND manifest <> ''",
            params![pkg],
        )?;
        self.conn
            .execute("DELETE FROM pending_packages WHERE name = ?1", params![pkg])?;
        Ok(())
    }

    pub fn drop_pending(&self, pkg: &str) -> Result<()> {
        let tx = rusqlite::Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM pending_packages WHERE name = ?1", params![pkg])?;
        tx.execute("DELETE FROM pending_files WHERE pkg = ?1", params![pkg])?;
        tx.commit()?;
        Ok(())
    }

    pub fn stage_file(
        &self,
        pkg: &str,
        file: &ManifestFile,
        link_target: &str,
        kind: &str,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO pending_files (pkg, path, sha256, link_target, mode, kind)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(pkg, path) DO UPDATE SET
                 sha256 = excluded.sha256,
                 link_target = excluded.link_target,
                 mode = excluded.mode,
                 kind = excluded.kind",
            params![pkg, file.path, file.sha256, link_target, file.mode, kind],
        )?;
        Ok(())
    }

    pub fn set_file_target(&self, pkg: &str, path: &str, target: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE files SET link_target = ?3 WHERE pkg = ?1 AND path = ?2",
            params![pkg, path, target],
        )?;
        Ok(())
    }

    pub fn pending_of(&self, pkg: &str) -> Result<Vec<PendingFile>> {
        let mut stmt = self.conn.prepare(
            "SELECT path, sha256, link_target, mode, kind FROM pending_files WHERE pkg = ?1 ORDER BY path",
        )?;
        let rows = stmt.query_map(params![pkg], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// The manifest a staged package will carry when it is activated.
    pub fn pending_manifest(&self, pkg: &str) -> Result<Option<crate::recipe::BuildManifest>> {
        let mut stmt = self
            .conn
            .prepare("SELECT manifest FROM pending_packages WHERE name = ?1")?;
        let mut rows = stmt.query(params![pkg])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let text: String = row.get(0)?;
        if text.is_empty() {
            return Ok(None);
        }
        Ok(Some(serde_json::from_str(&text)?))
    }

    pub fn pending_owner(&self, path: &str) -> Result<Option<(String, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT pkg, link_target FROM pending_files WHERE path = ?1")?;
        let mut rows = stmt.query(params![path])?;
        match rows.next()? {
            Some(row) => {
                let first = (row.get::<_, String>(0)?, row.get::<_, String>(1)?);
                if rows.next()?.is_some() {
                    anyhow::bail!("path is recorded by more than one package: {path}");
                }
                Ok(Some(first))
            }
            None => Ok(None),
        }
    }

    pub fn clear_pending(&self, pkg: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM pending_files WHERE pkg = ?1", params![pkg])?;
        Ok(())
    }

    /// Paths recorded by more than one package.
    pub fn duplicate_paths(&self) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT path FROM files GROUP BY path HAVING COUNT(*) > 1 ORDER BY path")?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<Vec<String>>>()?)
    }

    pub fn owner(&self, path: &str) -> Result<Option<(String, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT pkg, sha256 FROM files WHERE path = ?1")?;
        let mut rows = stmt.query(params![path])?;
        if let Some(row) = rows.next()? {
            Ok(Some((row.get(0)?, row.get(1)?)))
        } else {
            Ok(None)
        }
    }

    pub fn delete_package(&self, pkg: &str) -> Result<()> {
        // one transaction; the package row is deleted last
        let tx = rusqlite::Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM files WHERE pkg = ?1", params![pkg])?;
        tx.execute("DELETE FROM pending_files WHERE pkg = ?1", params![pkg])?;
        tx.execute("DELETE FROM pending_packages WHERE name = ?1", params![pkg])?;
        tx.execute(
            "DELETE FROM depends WHERE pkg = ?1 OR dep = ?1",
            params![pkg],
        )?;
        tx.execute("DELETE FROM sonames WHERE pkg = ?1", params![pkg])?;
        tx.execute("DELETE FROM needs WHERE pkg = ?1 OR dep = ?1", params![pkg])?;
        tx.execute("DELETE FROM manifests WHERE pkg = ?1", params![pkg])?;
        tx.execute("DELETE FROM adopted WHERE pkg = ?1", params![pkg])?;
        tx.execute("DELETE FROM packages WHERE name = ?1", params![pkg])?;
        tx.commit()?;
        Ok(())
    }

    pub fn current_files(&self) -> Result<Vec<FileRow>> {
        let mut stmt = self
            .conn
            .prepare("SELECT path, pkg, sha256, link_target, mode FROM files ORDER BY path")?;
        let rows = stmt.query_map([], |row| {
            Ok(FileRow {
                path: row.get(0)?,
                pkg: row.get(1)?,
                sha256: row.get(2)?,
                link_target: row.get(3)?,
                mode: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}
