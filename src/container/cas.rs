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
}
