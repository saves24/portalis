//! Profile and generation model.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::paths::Paths;

/// Schema version of [`ProfileManifest`].
pub(crate) const PROFILE_SCHEMA: u32 = 1;

/// A single member of a profile: a store object pinned to a version.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ProfileMember {
    pub(crate) name: String,
    pub(crate) store_id: crate::store::layout::StoreId,
    pub(crate) version: String,
    pub(crate) active: bool,
    pub(crate) priority: i32,
}

/// A profile generation: an immutable snapshot recorded as a manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ProfileManifest {
    pub(crate) schema: u32,
    pub(crate) profile: String,
    pub(crate) generation: u64,
    pub(crate) created_at: u64,
    pub(crate) members: Vec<ProfileMember>,
}

impl ProfileManifest {
    /// Checks the manifest belongs to the expected profile and generation.
    pub(crate) fn validate_identity(
        &self,
        manifest_path: &Path,
        expected_profile: &str,
        expected_generation: u64,
    ) -> Result<()> {
        if self.profile != expected_profile {
            bail!(
                "manifest {} belongs to profile {}, not {}",
                manifest_path.display(),
                self.profile,
                expected_profile
            );
        }
        if self.generation != expected_generation {
            bail!(
                "manifest {} records generation {}, not {}",
                manifest_path.display(),
                self.generation,
                expected_generation
            );
        }
        Ok(())
    }
}

/// Root directory holding all profile trees.
pub(crate) fn profiles_root(paths: &Paths) -> PathBuf {
    paths.data_root().join("profiles")
}

/// Directory for a single named profile.
pub(crate) fn profile_dir(paths: &Paths, name: &str) -> PathBuf {
    profiles_root(paths).join(name)
}

/// Directory holding the generation snapshots of a profile.
pub(crate) fn generations_dir(paths: &Paths, name: &str) -> PathBuf {
    profile_dir(paths, name).join("generations")
}

/// Directory holding the manifest of one generation of a profile.
pub(crate) fn generation_dir(paths: &Paths, name: &str, generation: u64) -> PathBuf {
    generations_dir(paths, name).join(generation.to_string())
}

/// Path of the `current` symlink pointing at the active generation.
pub(crate) fn current_path(paths: &Paths, name: &str) -> PathBuf {
    profile_dir(paths, name).join("current")
}

/// Path of the manifest file inside a generation directory.
pub(crate) fn manifest_path_in_generation(dir: &Path) -> PathBuf {
    dir.join("manifest.json")
}

/// Profile name for the given paths.
pub(crate) fn profile_name(paths: &Paths) -> String {
    if paths.is_user() {
        "user".to_string()
    } else {
        "system".to_string()
    }
}

/// Current Unix time in seconds.
pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Reads and validates a manifest file.
pub(crate) fn read_manifest(path: &Path) -> Result<ProfileManifest> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("reading manifest {}", path.display()))?;
    let manifest: ProfileManifest = serde_json::from_str(&raw)
        .with_context(|| format!("parsing manifest {}", path.display()))?;
    if manifest.schema == 0 || manifest.schema > PROFILE_SCHEMA {
        bail!(
            "manifest {} has unsupported schema {} (supported: 1..={})",
            path.display(),
            manifest.schema,
            PROFILE_SCHEMA
        );
    }
    Ok(manifest)
}

/// Writes a manifest atomically: temp file in the target directory, fsync,
/// then rename. The final file is mode 0644 and its parent directory 0755.
pub(crate) fn write_manifest(path: &Path, manifest: &ProfileManifest) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating directory {}", parent.display()))?;
        set_dir_private(parent)?;
    }

    let json = serde_json::to_string_pretty(manifest).context("serializing manifest")?;

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!(".manifest-{}-{unique}.tmp", std::process::id()));

    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("creating temp manifest {}", tmp.display()))?;
    file.write_all(json.as_bytes())
        .with_context(|| format!("writing temp manifest {}", tmp.display()))?;
    file.sync_all()
        .with_context(|| format!("syncing temp manifest {}", tmp.display()))?;
    drop(file);

    fs::rename(&tmp, path)
        .with_context(|| format!("renaming {} to {}", tmp.display(), path.display()))?;
    set_file_readable(path)?;
    if let Some(parent) = path.parent() {
        crate::util::sync_dir(parent)
            .with_context(|| format!("syncing directory {}", parent.display()))?;
    }
    Ok(())
}

/// Returns the generation number the `current` symlink points at, using only
/// the last path component of the target (relative or absolute).
pub(crate) fn current_generation(paths: &Paths, name: &str) -> Option<u64> {
    let target = fs::read_link(current_path(paths, name)).ok()?;
    let component = target.file_name()?;
    component.to_string_lossy().parse().ok()
}

/// Lists all numeric generation directories of a profile, ascending.
pub(crate) fn list_generations(paths: &Paths, name: &str) -> Result<Vec<u64>> {
    let dir = generations_dir(paths, name);
    let mut generations = Vec::new();
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(generations),
        Err(err) => {
            return Err(err).with_context(|| format!("reading {}", dir.display()));
        }
    };
    for entry in entries {
        let entry = entry.with_context(|| format!("reading entry in {}", dir.display()))?;
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        if let Ok(n) = entry.file_name().to_string_lossy().parse::<u64>() {
            generations.push(n);
        }
    }
    generations.sort_unstable();
    Ok(generations)
}

/// Reads the manifest of the currently active generation, if one is linked.
pub(crate) fn read_current_manifest(paths: &Paths, name: &str) -> Result<Option<ProfileManifest>> {
    match current_generation(paths, name) {
        Some(generation) => {
            let path = manifest_path_in_generation(&generation_dir(paths, name, generation));
            Ok(Some(read_manifest(&path)?))
        }
        None => Ok(None),
    }
}

fn set_dir_private(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("setting permissions on {}", dir.display()))
}

fn set_file_readable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o644))
        .with_context(|| format!("setting permissions on {}", path.display()))
}

