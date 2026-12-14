//! Rows describing what each package owns.
use anyhow::Result;

use super::*;

fn package_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PackageRow> {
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
            rusqlite::Error::FromSqlConversionFailure(9, rusqlite::types::Type::Text, error.into())
        })?,
        hooks: json_column(row, 10)?,
    })
}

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

    /// Every file target recorded by the readable generations, as
    /// `(path, target, is_symlink)`.
    ///
    /// A regular file records the store path it was linked from and a non-empty
    /// SHA-256. A symlink records its link target and an empty SHA-256. Both are
    /// store references and both are returned. Duplicate rows across generations
    /// are removed here; unreadable manifests are counted by
    /// `generation_entries` and contribute no references.
    pub fn generation_link_targets(&self) -> Result<Vec<(String, String, bool)>> {
        let mut stmt = self.conn.prepare("SELECT manifest FROM generations")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = std::collections::BTreeSet::new();
        for row in rows {
            let Ok(state) = serde_json::from_str::<State>(&row?) else {
                continue;
            };
            for file in state.files {
                if !file.link_target.is_empty() {
                    let is_symlink = file.sha256.is_empty();
                    out.insert((file.path, file.link_target, is_symlink));
                }
            }
        }
        Ok(out.into_iter().collect::<Vec<_>>())
    }

    /// Backup paths named by the retained generation snapshots.
    pub fn generation_adopted_backups(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare("SELECT manifest FROM generations")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = std::collections::BTreeSet::new();
        for row in rows {
            let Ok(state) = serde_json::from_str::<State>(&row?) else {
                continue;
            };
            for (_, _, backup) in state.adopted {
                out.insert(backup);
            }
        }
        Ok(out.into_iter().collect())
    }

    /// Records that a prebuilt activation for `pkg` may use protected paths
    /// even when the thread-local import scope is no longer present.
    pub fn set_protected_scope(&self, pkg: &str, allowed: bool) -> Result<()> {
        let key = format!("protected-scope:{pkg}");
        if allowed {
            self.conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, '1')",
                params![key],
            )?;
        } else {
            self.conn
                .execute("DELETE FROM meta WHERE key = ?1", params![key])?;
        }
        Ok(())
    }

    pub fn protected_scope(&self, pkg: &str) -> Result<bool> {
        let key = format!("protected-scope:{pkg}");
        let mut stmt = self.conn.prepare("SELECT value FROM meta WHERE key = ?1")?;
        let mut rows = stmt.query(params![key])?;
        let Some(row) = rows.next()? else {
            return Ok(false);
        };
        let value: String = row.get(0)?;
        Ok(value == "1")
    }

    /// Drops prebuilt-package scopes left by a crashed command. This is only
    /// called after journal recovery while the global state lock is held; a
    /// fresh command has not set a scope yet, so every remaining row is stale
    /// unless its package is still staged for a later activation.
    pub fn clear_protected_scopes(&self) -> Result<usize> {
        Ok(self.conn.execute(
            "DELETE FROM meta WHERE key LIKE 'protected-scope:%' \
             AND substr(key, 17) NOT IN (SELECT name FROM pending_packages)",
            [],
        )?)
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

    /// Restores only a manifest row that is currently absent. Recovery never
    /// replaces a row when both copies disagree.
    pub fn insert_recovered_manifest(&self, pkg: &str, canonical: &str) -> Result<usize> {
        Ok(self.conn.execute(
            "INSERT INTO manifests (pkg, canonical)
             SELECT ?1, ?2
             WHERE NOT EXISTS (SELECT 1 FROM manifests WHERE pkg = ?1)",
            params![pkg, canonical],
        )?)
    }

    /// Fills a package's manifest digest only when the current value is empty.
    pub fn set_recovered_manifest_digest(&self, pkg: &str, digest: &str) -> Result<usize> {
        Ok(self.conn.execute(
            "UPDATE packages SET manifest_digest = ?2
             WHERE name = ?1 AND manifest_digest = ''",
            params![pkg, digest],
        )?)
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
            let package = package_from_row(row)?;
            if rows.next()?.is_some() {
                anyhow::bail!("the database holds more than one package named {name}");
            }
            Ok(Some(package))
        } else {
            Ok(None)
        }
    }

    pub fn packages(&self) -> Result<Vec<PackageRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT name, version, store_path, recipe_sha256, manifest_digest, installed_at, build_log, signature, rpath, state, hooks
             FROM packages ORDER BY name",
        )?;
        let rows = stmt.query_map([], package_from_row)?;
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

    /// Every target recorded in the live ledger, as
    /// `(path, target, is_symlink)`.
    ///
    /// A regular file records the store path it was linked from and a non-empty
    /// SHA-256. A symlink records its link target and an empty SHA-256. Both are
    /// store references: a regular file's target is its own store path, so
    /// filtering this to symlinks would drop live store protection.
    pub fn link_files(&self) -> Result<Vec<(String, String, bool)>> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT path, link_target, sha256 FROM files \
             WHERE link_target != '' ORDER BY path",
        )?;
        let rows = stmt.query_map([], |row| {
            let path: String = row.get(0)?;
            let target: String = row.get(1)?;
            let sha256: String = row.get(2)?;
            Ok((path, target, sha256.is_empty()))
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
            Ok(PendingFile {
                path: row.get(0)?,
                sha256: row.get(1)?,
                link_target: row.get(2)?,
                mode: row.get(3)?,
                kind: row.get(4)?,
            })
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

    /// Removes staged paths that activation could not install. The staged
    /// manifest and its digest are narrowed with the file rows; a partial
    /// package must not keep claiming files it left untouched.
    pub fn exclude_pending_paths(
        &self,
        pkg: &str,
        paths: &std::collections::BTreeSet<String>,
    ) -> Result<()> {
        if paths.is_empty() {
            return Ok(());
        }
        for path in paths {
            self.conn.execute(
                "DELETE FROM pending_files WHERE pkg = ?1 AND path = ?2",
                params![pkg, path],
            )?;
        }
        let Some(mut manifest) = self.pending_manifest(pkg)? else {
            return Ok(());
        };
        manifest.files.retain(|file| !paths.contains(&file.path));
        let canonical = String::from_utf8(manifest.canonical_bytes()?)?;
        self.conn.execute(
            "UPDATE pending_packages
             SET manifest = ?2, manifest_digest = ?3, signature = NULL
             WHERE name = ?1",
            params![pkg, canonical, manifest.digest()?],
        )?;
        Ok(())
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
            let owner = (row.get(0)?, row.get(1)?);
            if rows.next()?.is_some() {
                anyhow::bail!(
                    "the database records {path} as owned by more than one package; run `moirse --verify` and repair the duplicate record"
                );
            }
            Ok(Some(owner))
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

impl Db {
    /// Records a payload-derived capability profile. Failure to record is not
    /// fatal to an install, but the caller reports it.
    pub fn record_software_profile(
        &self,
        name: &str,
        version: &str,
        profile: &crate::software_profile::SoftwareProfile,
        host_support: &str,
        container_support: &str,
    ) -> Result<()> {
        let body = serde_json::to_string(profile)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO software_profiles
             (name, version, profile, host_support, container_support)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![name, version, body, host_support, container_support],
        )?;
        for command in &profile.commands {
            self.conn.execute(
                "INSERT OR REPLACE INTO commands
                 (name, version, host_path, container_path) VALUES (?1, ?2, ?3, ?4)",
                params![
                    name,
                    version,
                    command.path,
                    format!("/usr/bin/{}", command.name)
                ],
            )?;
        }
        for unit in &profile.services {
            self.conn.execute(
                "INSERT OR REPLACE INTO services (name, version, unit) VALUES (?1, ?2, ?3)",
                params![name, version, unit],
            )?;
        }
        Ok(())
    }
}
