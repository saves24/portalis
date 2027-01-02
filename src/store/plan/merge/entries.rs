//! Plan entry insertion and completeness checks.

use anyhow::Result;

use super::super::{
    normalized_symlink_target, PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan,
};

impl StorePlan {
    pub(crate) fn is_complete(&self) -> bool {
        self.missing.is_empty()
    }

    pub(crate) fn insert_entry(&mut self, entry: PlanEntry) -> Result<()> {
        if let Some(existing) = self.entries.iter().find(|item| item.target == entry.target) {
            if existing == &entry {
                return Ok(());
            }
            if matches!(existing.kind, PlanEntryKind::Directory)
                && matches!(entry.kind, PlanEntryKind::Directory)
            {
                return Ok(());
            }
            // Host usrmerge alias symlinks (e.g. Fedora's /usr/sbin -> bin)
            // collide with package-owned directories at the same path. When the
            // host symlink resolves into another usrmerge directory, the package
            // directory wins.
            if existing.origin == PlanEntryOrigin::Host
                && entry.origin == PlanEntryOrigin::Package
                && matches!(entry.kind, PlanEntryKind::Directory)
            {
                if let PlanEntryKind::Symlink { target: link } = &existing.kind {
                    let resolved = normalized_symlink_target(&existing.target, link);
                    if matches!(
                        resolved.as_str(),
                        "/usr/bin" | "/usr/sbin" | "/usr/lib" | "/usr/lib64"
                    ) {
                        if let Some(index) = self
                            .entries
                            .iter()
                            .position(|item| item.target == entry.target && item == existing)
                        {
                            self.entries[index] = entry;
                        } else {
                            self.entries.push(entry);
                        }
                        return Ok(());
                    }
                    // Non-usrmerge host symlink: keep the host link untouched.
                    crate::util::warn(format_args!(
                        "host symlink at {} does not resolve into a usrmerge directory; keeping host link",
                        entry.target
                    ));
                    return Ok(());
                }
            }
            // Package entries win over host entries at the same path.
            if existing.origin == PlanEntryOrigin::Host && entry.origin == PlanEntryOrigin::Package
            {
                crate::util::warn(format_args!(
                    "package entry replaces host entry at {}",
                    entry.target
                ));
                if let Some(index) = self
                    .entries
                    .iter()
                    .position(|item| item.target == entry.target && item == existing)
                {
                    self.entries[index] = entry;
                } else {
                    self.entries.push(entry);
                }
                return Ok(());
            }
            if existing.origin == PlanEntryOrigin::Package && entry.origin == PlanEntryOrigin::Host
            {
                crate::util::warn(format_args!(
                    "host entry conflicts with package entry at {}; keeping package entry",
                    entry.target
                ));
                return Ok(());
            }
            crate::util::warn(format_args!(
                "two sources map different content to {}; keeping first",
                entry.target
            ));
            return Ok(());
        }
        self.entries.push(entry);
        Ok(())
    }
}
