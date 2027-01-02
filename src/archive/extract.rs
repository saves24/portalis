//! Shared extraction flow: root handle, budgets, member paths and the
//! directory metadata applied once every member is in place.

use anyhow::{bail, Result};
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;

use super::budget::ArchiveBudget;
use super::fd::{apply_metadata_fd, ensure_dirs, open_member_at, open_root};
use super::paths::{absolute_parts, safe_parts};

/// A member path split into an open parent directory and its final name.
pub(crate) struct PreparedEntry {
    pub(crate) parts: Vec<String>,
    pub(crate) name: CString,
    pub(crate) dir: OwnedFd,
}

/// Directory metadata deferred until all members are in place.
pub(crate) struct DirectoryMetadata {
    pub(crate) parts: Vec<String>,
    pub(crate) mode: u32,
    pub(crate) mtime: Option<u32>,
    pub(crate) uid: Option<u32>,
    pub(crate) gid: Option<u32>,
}

/// One archive extraction: root handle, shared budget, deferred directories.
pub(crate) struct Extractor {
    root_file: std::fs::File,
    pub(crate) root_fd: RawFd,
    budget: ArchiveBudget,
    directories: Vec<DirectoryMetadata>,
}

impl Extractor {
    pub(crate) fn new(root: &Path) -> Result<Self> {
        let root_file = open_root(root)?;
        let root_fd = root_file.as_raw_fd();
        Ok(Self {
            root_file,
            root_fd,
            budget: ArchiveBudget::new(),
            directories: Vec::new(),
        })
    }

    /// Counts a relative member and its whole path against the shared budgets.
    pub(crate) fn claim(&mut self, path: &str, bytes: u64, label: &str) -> Result<Vec<String>> {
        self.budget.add_member(label)?;
        let parts = safe_parts(path)?;
        self.claim_parts(parts, bytes, label)
    }

    /// Counts a member whose path is written from the filesystem root.
    pub(crate) fn claim_absolute(
        &mut self,
        path: &str,
        bytes: u64,
        label: &str,
    ) -> Result<Vec<String>> {
        self.budget.add_member(label)?;
        let parts = absolute_parts(path)?;
        self.claim_parts(parts, bytes, label)
    }

    fn claim_parts(&mut self, parts: Vec<String>, bytes: u64, label: &str) -> Result<Vec<String>> {
        self.budget.add_path_components(parts.len().max(1), label)?;
        self.budget.add_bytes(bytes, label)?;
        Ok(parts)
    }

    /// Opens the parent directories for a member that already passed `claim`.
    pub(crate) fn prepare(
        &self,
        parts: Vec<String>,
        is_directory: bool,
        path: &str,
    ) -> Result<Option<PreparedEntry>> {
        if parts.is_empty() {
            // An archive built with `tar .` names its root "./"; there is
            // nothing to create for it.
            if is_directory {
                return Ok(None);
            }
            bail!("archive member has no usable path: {path:?}");
        }
        let Some((name, dirs)) = parts.split_last() else {
            unreachable!("parts checked above");
        };
        let dir = ensure_dirs(self.root_fd, dirs)?;
        let name = CString::new(name.as_str())?;
        Ok(Some(PreparedEntry { parts, name, dir }))
    }

    /// Creates a directory member and defers its metadata, deepest first.
    pub(crate) fn create_directory(
        &mut self,
        dir_fd: RawFd,
        name: &CString,
        metadata: DirectoryMetadata,
    ) -> Result<()> {
        super::create_directory_at(dir_fd, name)?;
        self.directories.push(metadata);
        Ok(())
    }

    /// Applies directory metadata, closes the root handle and validates links.
    pub(crate) fn finish(self, root: &Path) -> Result<usize> {
        let Self {
            root_file,
            root_fd,
            budget,
            mut directories,
        } = self;
        directories.sort_by_key(|entry| std::cmp::Reverse(entry.parts.len()));
        for entry in directories {
            let fd = ensure_dirs(root_fd, &entry.parts)?;
            // An archive that carries no mode for its directory still gets one
            // that can be entered.
            let mode = if entry.mode & 0o777 == 0 {
                0o755
            } else {
                entry.mode
            };
            apply_metadata_fd(fd.as_raw_fd(), mode, entry.uid, entry.gid, entry.mtime)?;
        }
        drop(root_file);
        crate::archive::validate_tree_links(root, true)?;
        Ok(budget.member_count())
    }
}

/// Creates a member file under `dir_fd` and applies its metadata.
pub(crate) fn create_member_file(
    dir_fd: RawFd,
    name: &CString,
    mode: u32,
    uid: Option<u32>,
    gid: Option<u32>,
    mtime: Option<u32>,
    fill: impl FnOnce(&mut std::fs::File) -> Result<()>,
) -> Result<()> {
    let fd = open_member_at(dir_fd, name)?;
    // Safety: open_member_at returns a fresh descriptor owned here.
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    fill(&mut file)?;
    apply_metadata_fd(file.as_raw_fd(), mode, uid, gid, mtime)?;
    Ok(())
}
