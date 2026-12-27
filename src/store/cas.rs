//! Content-addressed storage for host dependency files.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub(crate) struct CasStore {
    root: PathBuf,
    validated: std::cell::Cell<bool>,
}

impl CasStore {
    pub(crate) fn new(root: PathBuf) -> Self {
        Self {
            root,
            validated: std::cell::Cell::new(false),
        }
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    fn expected_owner() -> u32 {
        unsafe { libc::geteuid() }
    }

    fn validate_object_metadata(path: &Path, metadata: &fs::Metadata) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        if !metadata.file_type().is_file() {
            bail!("CAS entry is not a regular file: {}", path.display());
        }
        let expected = Self::expected_owner();
        if metadata.uid() != expected {
            bail!(
                "CAS entry {} must be owned by uid {expected}, found {}",
                path.display(),
                metadata.uid()
            );
        }
        let mode = metadata.permissions().mode() & 0o7777;
        if mode & 0o077 != 0 || mode & 0o400 == 0 {
            bail!(
                "CAS entry {} has unsafe permissions {:o}; expected owner-only readable mode",
                path.display(),
                mode
            );
        }
        Ok(())
    }

    /// Makes the CAS root private and safely migrates legacy 0444 objects to
    /// owner-only mode after validating type, ownership and path.
    pub(crate) fn ensure_private_storage(&self) -> Result<()> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        if self.validated.get() {
            return Ok(());
        }
        if !self.root.exists() {
            fs::create_dir_all(&self.root)
                .with_context(|| format!("creating {}", self.root.display()))?;
        }
        let metadata = fs::symlink_metadata(&self.root)
            .with_context(|| format!("reading {}", self.root.display()))?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("CAS root {} is not a real directory", self.root.display());
        }
        if metadata.uid() != Self::expected_owner() {
            bail!(
                "CAS root {} must be owned by uid {}, found {}",
                self.root.display(),
                Self::expected_owner(),
                metadata.uid()
            );
        }
        if let Some(parent) = self.root.parent() {
            if !parent.as_os_str().is_empty() {
                let parent_metadata = fs::symlink_metadata(parent)
                    .with_context(|| format!("reading CAS parent {}", parent.display()))?;
                if parent_metadata.file_type().is_symlink() || !parent_metadata.is_dir() {
                    bail!("CAS parent {} is not a real directory", parent.display());
                }
                if parent_metadata.uid() != Self::expected_owner() {
                    bail!(
                        "CAS parent {} must be owned by uid {}, found {}",
                        parent.display(),
                        Self::expected_owner(),
                        parent_metadata.uid()
                    );
                }
                let parent_mode = parent_metadata.permissions().mode() & 0o7777;
                if parent_mode & 0o022 != 0 {
                    bail!(
                        "CAS parent {} must not be group/other writable (mode {parent_mode:o})",
                        parent.display()
                    );
                }
            }
        }
        let directory = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&self.root)
            .with_context(|| format!("opening CAS root {}", self.root.display()))?;
        if directory.metadata()?.permissions().mode() & 0o7777 != 0o700 {
            directory
                .set_permissions(fs::Permissions::from_mode(0o700))
                .with_context(|| format!("closing CAS root {}", self.root.display()))?;
        }
        let entries = fs::read_dir(&self.root)
            .with_context(|| format!("reading CAS root {}", self.root.display()))?;
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)
                .with_context(|| format!("reading CAS entry {}", path.display()))?;
            if metadata.file_type().is_symlink() {
                bail!(
                    "CAS entry {} is a symbolic link; refusing to touch it",
                    path.display()
                );
            }
            let is_object = name.len() == 64
                && name.chars().all(|character| {
                    character.is_ascii_hexdigit() && !character.is_ascii_uppercase()
                });
            if !is_object {
                if name.starts_with('.') {
                    continue;
                }
                bail!("unexpected non-object entry in CAS: {}", path.display());
            }
            if !metadata.file_type().is_file() {
                bail!("CAS entry is not a regular file: {}", path.display());
            }
            let expected_owner = Self::expected_owner();
            if metadata.uid() != expected_owner {
                bail!(
                    "CAS entry {} must be owned by uid {expected_owner}, found {}",
                    path.display(),
                    metadata.uid()
                );
            }
            let current_mode = metadata.permissions().mode() & 0o7777;
            let legacy_readonly = current_mode == 0o444;
            if !legacy_readonly && (current_mode & 0o077 != 0 || current_mode & 0o400 == 0) {
                bail!(
                    "CAS entry {} has unsafe permissions {:o}",
                    path.display(),
                    current_mode
                );
            }
            if current_mode != 0o400 {
                let file = fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(&path)
                    .with_context(|| format!("opening CAS entry {}", path.display()))?;
                let opened = file.metadata()?;
                if !opened.file_type().is_file() || opened.uid() != expected_owner {
                    bail!("CAS entry {} changed while securing it", path.display());
                }
                file.set_permissions(fs::Permissions::from_mode(0o400))
                    .with_context(|| format!("securing CAS entry {}", path.display()))?;
            }
        }
        self.validated.set(true);
        Ok(())
    }

    pub(crate) fn copy_verified_to(
        &self,
        expected_hash: &str,
        destination: &Path,
        mode: u32,
    ) -> Result<()> {
        use sha2::{Digest, Sha256};
        use std::io::{Read, Seek, SeekFrom};
        use std::os::unix::fs::OpenOptionsExt;
        if expected_hash.len() != 64
            || !expected_hash
                .chars()
                .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase())
        {
            bail!("invalid CAS content hash");
        }
        let root_metadata = fs::symlink_metadata(&self.root)
            .with_context(|| format!("reading CAS root {}", self.root.display()))?;
        if root_metadata.file_type().is_symlink()
            || !root_metadata.is_dir()
            || root_metadata.uid() != Self::expected_owner()
            || root_metadata.permissions().mode() & 0o7777 != 0o700
        {
            bail!(
                "CAS root {} is not a private root-owned directory",
                self.root.display()
            );
        }
        let source = self.root.join(expected_hash);
        let mut input = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&source)
            .with_context(|| format!("opening CAS entry {}", source.display()))?;
        let metadata = input.metadata()?;
        Self::validate_object_metadata(&source, &metadata)?;
        crate::file_capability::ensure_open_file_absent(&input, &source, "CAS entry")?;
        let mut hasher = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let read = input.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        let actual = format!("{:x}", hasher.finalize());
        if actual != expected_hash {
            bail!(
                "CAS entry {} does not match its content hash (expected {expected_hash}, got {actual})",
                source.display()
            );
        }
        input.seek(SeekFrom::Start(0))?;
        let mut output = crate::util::create_private(destination)
            .with_context(|| format!("creating store file {}", destination.display()))?;
        std::io::copy(&mut input, &mut output)
            .with_context(|| format!("copying CAS entry to {}", destination.display()))?;
        drop(output);
        fs::set_permissions(destination, fs::Permissions::from_mode(mode))
            .with_context(|| format!("setting permissions on {}", destination.display()))?;
        crate::file_capability::ensure_absent(destination, "store file")?;
        Ok(())
    }

    pub(crate) fn add_file(&self, source: &Path) -> Result<String> {
        let metadata = fs::symlink_metadata(source)
            .with_context(|| format!("reading {}", source.display()))?;
        if !metadata.file_type().is_file() {
            bail!("CAS source is not a regular file: {}", source.display());
        }
        self.ensure_private_storage()?;
        let mut input = {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(source)
                .with_context(|| format!("opening {}", source.display()))?
        };
        if !input.metadata()?.is_file() {
            bail!("CAS source is not a regular file: {}", source.display());
        }
        crate::file_capability::ensure_open_file_absent(&input, source, "CAS input")?;
        let source_hash = crate::util::sha256_file_handle(&mut input)
            .with_context(|| format!("hashing {}", source.display()))?;
        let existing = self.root.join(&source_hash);
        if existing.exists() {
            verify_entry(&existing, &source_hash)?;
            return Ok(source_hash);
        }
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = self
            .root
            .join(format!(".{}.{sequence}.tmp", std::process::id()));
        let mut created = false;
        let result = (|| -> Result<String> {
            let mut output = crate::util::create_private(&temporary)?;
            created = true;
            std::io::copy(&mut input, &mut output)
                .with_context(|| format!("copying {} into CAS", source.display()))?;
            drop(output);
            crate::file_capability::ensure_absent(&temporary, "CAS staging file")?;
            let hash = crate::util::sha256_file(&temporary)
                .with_context(|| format!("hashing CAS temporary file {}", temporary.display()))?;
            let target = self.root.join(&hash);
            if target.exists() {
                verify_entry(&target, &hash)?;
                fs::remove_file(&temporary)
                    .with_context(|| format!("removing {}", temporary.display()))?;
                return Ok(hash);
            }
            fs::set_permissions(&temporary, fs::Permissions::from_mode(0o400))
                .with_context(|| format!("setting permissions on {}", temporary.display()))?;
            match fs::hard_link(&temporary, &target) {
                Ok(()) => {
                    verify_entry(&target, &hash)?;
                }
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
        result
    }
    /// Removes unreferenced content entries. The caller supplies the hashes
    /// used by every published store; another store's cache is
    /// never removed.
    pub(crate) fn gc(&self, referenced: &std::collections::HashSet<String>) -> Result<usize> {
        if self.root.exists() {
            self.ensure_private_storage()?;
        }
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

fn hash_source_file(source: &Path, allow_capability: bool) -> Result<String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut input = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(source)
        .with_context(|| format!("opening {}", source.display()))?;
    if !input.metadata()?.is_file() {
        bail!("package source is not a regular file: {}", source.display());
    }
    if allow_capability {
        match crate::file_capability::inspect_open_file(&input) {
            crate::file_capability::FileCapabilityState::Absent
            | crate::file_capability::FileCapabilityState::Present { .. } => {}
            other => bail!(
                "package source {} could not be inspected safely: {}",
                source.display(),
                other.description()
            ),
        }
    } else {
        crate::file_capability::ensure_open_file_absent(&input, source, "package source")?;
    }
    let hash = crate::util::sha256_file_handle(&mut input)
        .with_context(|| format!("hashing {}", source.display()))?;
    Ok(hash)
}

/// Hashes a source file without publishing it into the CAS.
pub(crate) fn hash_verified_source(source: &Path) -> Result<String> {
    hash_source_file(source, false)
}

/// Hashes a host package source whose capability is recorded in the plan.
pub(crate) fn hash_verified_source_allow_capability(source: &Path) -> Result<String> {
    hash_source_file(source, true)
}

/// Mutable store state paths are verified through their manifest mode,
/// type and runtime rules, not by requiring a CAS object.
pub(crate) fn manifest_path_tracks_cas(target: &str) -> bool {
    const MUTABLE_ROOTS: [&str; 9] = [
        "/etc", "/var", "/tmp", "/run", "/home", "/root", "/proc", "/sys", "/dev",
    ];
    !MUTABLE_ROOTS.iter().any(|root| {
        target == *root
            || target
                .strip_prefix(root)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Verifies one CAS object without migrating or modifying it.
pub(crate) fn inspect_object(path: &Path, expected_hash: &str) -> Result<()> {
    if expected_hash.len() != 64
        || !expected_hash
            .chars()
            .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase())
    {
        bail!("invalid CAS content hash");
    }
    verify_entry(path, expected_hash)
}

/// Removes CAS entries not named by any published store manifest.
pub(crate) fn gc(paths: &crate::paths::Paths) -> Result<usize> {
    if has_pending_transaction(paths)? {
        return Ok(0);
    }
    let referenced = crate::store::layout::referenced_cas(paths)?;
    CasStore::new(crate::store::layout::cas(paths)).gc(&referenced)
}

pub(crate) fn has_pending_transaction(paths: &crate::paths::Paths) -> Result<bool> {
    let directory = crate::store::layout::stores(paths);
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
    CasStore::validate_object_metadata(path, &metadata)?;
    crate::file_capability::ensure_absent(path, "CAS entry")?;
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
