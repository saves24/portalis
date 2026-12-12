//! Content-addressed storage for host dependency files.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub(crate) struct CasStore {
    root: PathBuf,
}

impl CasStore {
    pub(crate) fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn add_file(&self, source: &Path) -> Result<String> {
        let metadata = fs::symlink_metadata(source)
            .with_context(|| format!("reading {}", source.display()))?;
        if !metadata.file_type().is_file() {
            bail!("CAS source is not a regular file: {}", source.display());
        }
        fs::create_dir_all(&self.root)
            .with_context(|| format!("creating {}", self.root.display()))?;
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = self
            .root
            .join(format!(".{}.{sequence}.tmp", std::process::id()));
        let mut created = false;
        let result = (|| -> Result<String> {
            use std::os::unix::fs::OpenOptionsExt;
            let mut input = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(source)
                .with_context(|| format!("opening {}", source.display()))?;
            if !input.metadata()?.is_file() {
                bail!("CAS source is not a regular file: {}", source.display());
            }
            let mut output = crate::util::create_private(&temporary)?;
            created = true;
            std::io::copy(&mut input, &mut output)
                .with_context(|| format!("copying {} into CAS", source.display()))?;
            output
                .sync_all()
                .with_context(|| format!("flushing {}", temporary.display()))?;
            drop(output);
            let hash = crate::util::sha256_file(&temporary)
                .with_context(|| format!("hashing CAS temporary file {}", temporary.display()))?;
            let target = self.root.join(&hash);
            if target.exists() {
                verify_entry(&target, &hash)?;
                fs::remove_file(&temporary)
                    .with_context(|| format!("removing {}", temporary.display()))?;
                return Ok(hash);
            }
            fs::set_permissions(&temporary, fs::Permissions::from_mode(0o444))
                .with_context(|| format!("setting permissions on {}", temporary.display()))?;
            match fs::hard_link(&temporary, &target) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    verify_entry(&target, &hash)?;
                }
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("publishing CAS entry {}", target.display()));
                }
            }
            fs::remove_file(&temporary)
                .with_context(|| format!("removing {}", temporary.display()))?;
            Ok(hash)
        })();
        if result.is_err() && created {
            let _ = fs::remove_file(&temporary);
        }
        let hash = result?;
        crate::util::sync_dir(&self.root)
            .with_context(|| format!("syncing {}", self.root.display()))?;
        Ok(hash)
    }
    /// Removes unreferenced content entries. The caller supplies the hashes
    /// used by every published container, so another container's cache is
    /// never removed.
    pub(crate) fn gc(&self, referenced: &std::collections::HashSet<String>) -> Result<usize> {
        let entries = match fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", self.root.display()))
            }
        };
        let mut removed = 0usize;
        for entry in entries {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if name.len() != 64
                || !name.chars().all(|character| {
                    character.is_ascii_hexdigit() && !character.is_ascii_uppercase()
                })
                || referenced.contains(&name)
            {
                continue;
            }
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if !meta.file_type().is_file() {
                continue;
            }
            fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
            removed += 1;
        }
        if removed > 0 {
            crate::util::sync_dir(&self.root)
                .with_context(|| format!("syncing {}", self.root.display()))?;
        }
        Ok(removed)
    }
}

/// Removes CAS entries not named by any published container manifest.
pub(crate) fn gc(paths: &crate::paths::Paths) -> Result<usize> {
    if has_pending_transaction(paths)? {
        return Ok(0);
    }
    let mut referenced = crate::container::layout::referenced_cas(paths)?;
    referenced.extend(generation_references(paths)?);
    CasStore::new(crate::container::layout::cas(paths)).gc(&referenced)
}

fn has_pending_transaction(paths: &crate::paths::Paths) -> Result<bool> {
    let directory = crate::container::layout::containers(paths);
    let entries = match fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", directory.display()))
        }
    };
    for entry in entries {
        let name = entry?.file_name().to_string_lossy().to_string();
        if name.starts_with(".publish-tx-")
            || name.starts_with(".remove-tx-")
            || name.starts_with(".tmp")
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Hashes mentioned by retained generation snapshots are conservative
/// protection for rollback data, even though generations normally carry host
/// manifests rather than CAS references.
fn generation_references(paths: &crate::paths::Paths) -> Result<std::collections::HashSet<String>> {
    use rusqlite::{Connection, OpenFlags};
    let mut referenced = std::collections::HashSet::new();
    let file = paths.db_file();
    if !file.is_file() {
        return Ok(referenced);
    }
    let conn = Connection::open_with_flags(
        &file,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| format!("opening {} for generation references", file.display()))?;
    let mut statement = conn
        .prepare("SELECT manifest FROM generations")
        .with_context(|| format!("reading generation references from {}", file.display()))?;
    let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
    for row in rows {
        let manifest = row?;
        for token in manifest.split(|character: char| !character.is_ascii_hexdigit()) {
            if token.len() == 64
                && token.chars().all(|character| {
                    character.is_ascii_hexdigit() && !character.is_ascii_uppercase()
                })
            {
                referenced.insert(token.to_string());
            }
        }
    }
    Ok(referenced)
}

/// Removes temporary copies left by an interrupted `add_file`.
pub(crate) fn cleanup_temporaries(root: &Path) -> Result<()> {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", root.display())),
    };
    for entry in entries {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if !is_temporary_name(&name) {
            continue;
        }
        let path = entry.path();
        if !entry.file_type()?.is_file() {
            continue;
        }
        fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
    }
    Ok(())
}

fn is_temporary_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix('.') else {
        return false;
    };
    let Some(rest) = rest.strip_suffix(".tmp") else {
        return false;
    };
    let mut parts = rest.split('.');
    let (Some(pid), Some(sequence), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    !pid.is_empty()
        && !sequence.is_empty()
        && pid.bytes().all(|byte| byte.is_ascii_digit())
        && sequence.bytes().all(|byte| byte.is_ascii_digit())
}

fn verify_entry(path: &Path, expected_hash: &str) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("reading CAS entry {}", path.display()))?;
    if !metadata.file_type().is_file() {
        bail!("CAS entry is not a regular file: {}", path.display());
    }
    let actual = crate::util::sha256_file(path)
        .with_context(|| format!("hashing CAS entry {}", path.display()))?;
    if actual != expected_hash {
        bail!(
            "CAS entry {} does not match its content hash",
            path.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write(path: &Path, body: &[u8]) {
        let mut file = fs::File::create(path).unwrap();
        file.write_all(body).unwrap();
    }

    #[test]
    fn deduplicates_identical_files() {
        let work = tempfile::tempdir().unwrap();
        let source = work.path().join("source");
        let store = CasStore::new(work.path().join("cas"));
        write(&source, b"same bytes");
        let first = store.add_file(&source).unwrap();
        let second = store.add_file(&source).unwrap();
        assert_eq!(first, second);
        assert!(store.root().join(&first).is_file());
        assert_eq!(fs::read_dir(store.root()).unwrap().count(), 1);
    }

    #[test]
    fn stores_different_files_under_different_hashes() {
        let work = tempfile::tempdir().unwrap();
        let one = work.path().join("one");
        let two = work.path().join("two");
        let store = CasStore::new(work.path().join("cas"));
        write(&one, b"one");
        write(&two, b"two");
        let first = store.add_file(&one).unwrap();
        let second = store.add_file(&two).unwrap();
        assert_ne!(first, second);
        assert_eq!(fs::read_dir(store.root()).unwrap().count(), 2);
    }

    #[test]
    fn rejects_a_symlink_source() {
        let work = tempfile::tempdir().unwrap();
        let source = work.path().join("source");
        let link = work.path().join("link");
        let store = CasStore::new(work.path().join("cas"));
        write(&source, b"content");
        std::os::unix::fs::symlink(&source, &link).unwrap();
        assert!(store.add_file(&link).is_err());
    }

    #[test]
    fn verifies_an_existing_entry_instead_of_trusting_its_name() {
        let work = tempfile::tempdir().unwrap();
        let source = work.path().join("source");
        let store = CasStore::new(work.path().join("cas"));
        write(&source, b"expected");
        let hash = crate::util::sha256_file(&source).unwrap();
        fs::create_dir_all(store.root()).unwrap();
        write(&store.root().join(hash), b"corrupt");
        assert!(store.add_file(&source).is_err());
    }

    #[test]
    fn cleanup_removes_only_its_temporary_files() {
        let work = tempfile::tempdir().unwrap();
        let root = work.path().join("cas");
        fs::create_dir_all(&root).unwrap();
        let temporary = root.join(format!(".{}.0.tmp", std::process::id()));
        let finished = root.join("deadbeef");
        let unrelated = root.join("notes.tmp");
        write(&temporary, b"partial");
        write(&finished, b"complete");
        write(&unrelated, b"notes");

        cleanup_temporaries(&root).unwrap();

        assert!(!temporary.exists());
        assert!(finished.is_file());
        assert!(unrelated.is_file());
    }

    #[test]
    fn garbage_collection_keeps_referenced_entries() {
        let work = tempfile::tempdir().unwrap();
        let root = work.path().join("cas");
        fs::create_dir_all(&root).unwrap();
        let referenced = "a".repeat(64);
        let orphan = "b".repeat(64);
        write(&root.join(&referenced), b"keep");
        write(&root.join(&orphan), b"drop");
        let mut keep = std::collections::HashSet::new();
        keep.insert(referenced.clone());
        let store = CasStore::new(root.clone());

        assert_eq!(store.gc(&keep).unwrap(), 1);

        assert!(root.join(referenced).is_file());
        assert!(!root.join(orphan).exists());
    }
}
