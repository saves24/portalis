//! Budgets an archive may claim: member count, path components, unpacked bytes,
//! and metadata sizes, plus the decompression ceiling on the target filesystem.
use anyhow::{bail, Result};
use std::path::Path;

/// An archive of a source tree or a binary package stays well under these.
pub(crate) const MAX_MEMBERS: usize = 1_000_000;
/// Upper bound on the path components the unpacker will create.
pub(crate) const MAX_PATH_COMPONENTS: usize = 4_000_000;
pub(crate) const MAX_UNPACKED_BYTES: u64 = 32 * 1024 * 1024 * 1024;
/// A long name or a pax header is metadata, not payload; anything larger is a
/// sign the archive is not to be trusted.
pub(crate) const MAX_METADATA: u64 = 1024 * 1024;
pub(crate) const MAX_METADATA_TOTAL: u64 = 256 * 1024 * 1024;
/// Space kept back on the target filesystem while decompressing.
pub(crate) const DECOMPRESS_RESERVE: u64 = 256 * 1024 * 1024;

/// Running tallies of what an archive has claimed against its budgets.
pub(crate) struct ArchiveBudget {
    members: usize,
    bytes: u64,
    path_components: usize,
    max_bytes: u64,
}

impl ArchiveBudget {
    pub(crate) fn new() -> Self {
        Self {
            members: 0,
            bytes: 0,
            path_components: 0,
            max_bytes: MAX_UNPACKED_BYTES,
        }
    }

    pub(crate) fn member_count(&self) -> usize {
        self.members
    }

    /// Counts one more member, refusing past `MAX_MEMBERS`.
    pub(crate) fn add_member(&mut self, label: &str) -> Result<()> {
        if self.members >= MAX_MEMBERS {
            bail!("{label} holds more than {MAX_MEMBERS} members");
        }
        self.members += 1;
        Ok(())
    }

    /// Counts path components, refusing past `MAX_PATH_COMPONENTS`.
    pub(crate) fn add_path_components(&mut self, count: usize, label: &str) -> Result<()> {
        self.path_components = self.path_components.saturating_add(count);
        if self.path_components > MAX_PATH_COMPONENTS {
            bail!("{label} holds more than {MAX_PATH_COMPONENTS} path components");
        }
        Ok(())
    }

    /// Counts unpacked bytes, refusing past the ceiling.
    pub(crate) fn add_bytes(&mut self, count: u64, label: &str) -> Result<()> {
        self.bytes = self.bytes.saturating_add(count);
        if self.bytes > self.max_bytes {
            bail!("{label} expands past {} bytes", self.max_bytes);
        }
        Ok(())
    }
}

/// The byte ceiling a decompression may write to: the build limit, cut down by
/// the free space on the target filesystem with a reserve kept back.
pub(crate) fn decompress_ceiling(parent: Option<&Path>) -> Result<u64> {
    let room = parent
        .and_then(crate::util::free_bytes)
        .map(|free| free.saturating_sub(DECOMPRESS_RESERVE))
        .unwrap_or(u64::MAX);
    if room == 0 {
        // room is only zero when a parent exists; u64::MAX is the fallback.
        let here = parent.unwrap_or(std::path::Path::new("."));
        bail!(
            "cannot decompress to {}: the target filesystem has no free space left; more available space is needed",
            here.display()
        );
    }
    Ok(MAX_UNPACKED_BYTES.min(room))
}
