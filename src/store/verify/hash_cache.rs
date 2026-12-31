//! Persistent hash cache for store file verification used by portalisd
//! repeated scans. The CLI verify/doctor paths keep hashing without a cache.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::paths::Paths;

pub(crate) const HASH_CACHE_FILE_NAME: &str = "verify-hash-cache.json";

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct HashCacheEntry {
    pub(crate) len: u64,
    pub(crate) mtime_sec: i64,
    pub(crate) mtime_nsec: i64,
    pub(crate) ino: u64,
    pub(crate) sha256: String,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HashCache {
    entries: BTreeMap<String, HashCacheEntry>,
    #[serde(skip)]
    dirty: bool,
    #[serde(skip)]
    used: BTreeSet<String>,
}

fn cache_path(paths: &Paths) -> std::path::PathBuf {
    paths.state_dir().join(HASH_CACHE_FILE_NAME)
}

impl HashCache {
    pub(crate) fn load(paths: &Paths) -> Self {
        let path = cache_path(paths);
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            return Self::default();
        };
        if !metadata.file_type().is_file() {
            return Self::default();
        }
        if metadata.uid() != unsafe { libc::geteuid() } {
            return Self::default();
        }
        if metadata.mode() & 0o022 != 0 {
            return Self::default();
        }
        let Ok(bytes) = std::fs::read(&path) else {
            return Self::default();
        };
        let Ok(entries) = serde_json::from_slice::<BTreeMap<String, HashCacheEntry>>(&bytes) else {
            return Self::default();
        };
        Self {
            entries,
            dirty: false,
            used: BTreeSet::new(),
        }
    }

    pub(crate) fn lookup(&mut self, path: &Path, metadata: &std::fs::Metadata) -> Option<String> {
        let key = path.to_string_lossy().into_owned();
        let entry = self.entries.get(&key)?;
        if entry.len == metadata.len()
            && entry.mtime_sec == metadata.mtime()
            && entry.mtime_nsec == metadata.mtime_nsec()
            && entry.ino == metadata.ino()
        {
            self.used.insert(key);
            Some(entry.sha256.clone())
        } else {
            None
        }
    }

    pub(crate) fn insert(&mut self, path: &Path, metadata: &std::fs::Metadata, sha256: &str) {
        let key = path.to_string_lossy().into_owned();
        let entry = HashCacheEntry {
            len: metadata.len(),
            mtime_sec: metadata.mtime(),
            mtime_nsec: metadata.mtime_nsec(),
            ino: metadata.ino(),
            sha256: sha256.to_string(),
        };
        match self.entries.get(&key) {
            Some(old) if old == &entry => {}
            _ => self.dirty = true,
        }
        self.entries.insert(key.clone(), entry);
        self.used.insert(key);
    }

    pub(crate) fn save(mut self, paths: &Paths) -> std::io::Result<()> {
        let used = self.used.clone();
        let before = self.entries.len();
        self.entries.retain(|key, _| used.contains(key));
        let removed = self.entries.len() != before;
        if removed {
            self.dirty = true;
        }
        if !self.dirty && !removed {
            return Ok(());
        }
        let state_dir = paths.state_dir();
        std::fs::create_dir_all(&state_dir)?;
        let final_path = cache_path(paths);
        let tmp_path = state_dir.join(format!(".verify-hash-cache.{}.tmp", std::process::id()));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp_path)?;
        let bytes = serde_json::to_string(&self.entries).map_err(std::io::Error::other)?;
        use std::io::Write;
        file.write_all(bytes.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, &final_path)?;
        crate::util::sync_dir(&state_dir).ok();
        Ok(())
    }
}

