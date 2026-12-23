use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;

use crate::util::normalize_relative;

/// Counts every name that points at one inode below `root`.
fn inode_names(root: &std::path::Path) -> std::collections::HashMap<(u64, u64), u64> {
    let mut counts = std::collections::HashMap::new();
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .follow_root_links(false)
        .into_iter()
        .flatten()
    {
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_file() || meta.nlink() <= 1 {
            continue;
        }
        use std::os::unix::fs::MetadataExt;
        *counts.entry((meta.dev(), meta.ino())).or_insert(0) += 1;
    }
    counts
}

pub(super) fn normalize_owner(
    path: &Path,
    allowed_setuid: &[String],
    groups: &std::collections::HashMap<String, u32>,
) -> Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let aliases = inode_names(path);

    for entry in walkdir::WalkDir::new(path)
        .follow_links(false)
        .follow_root_links(false)
    {
        let entry = entry?;
        if entry.file_type().is_symlink() {
            continue;
        }
        if !entry.file_type().is_file() && !entry.file_type().is_dir() {
            bail!(
                "unsupported file type in build tree: {} (only regular files, directories and symlinks are packaged)",
                entry.path().display()
            );
        }
        let relative = entry
            .path()
            .strip_prefix(path)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .trim_start_matches('/')
            .to_string();
        let group = groups.get(&relative).copied().unwrap_or(0);
        let handle = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(entry.path())
            .with_context(|| format!("opening {}", entry.path().display()))?;

        let meta = handle
            .metadata()
            .with_context(|| format!("reading {}", entry.path().display()))?;
        if meta.is_file() && meta.nlink() > 1 {
            use std::os::unix::fs::MetadataExt;
            let names = aliases.get(&(meta.dev(), meta.ino())).copied().unwrap_or(0);
            if names < meta.nlink() {
                bail!(
                    "refusing to normalize the hard-linked entry {}: {} link(s) outside the tree",
                    entry.path().display(),
                    meta.nlink() - names
                );
            }
        }
        let fd = handle.as_raw_fd();
        let declared_suid = allowed_setuid
            .iter()
            .any(|p| normalize_relative(p) == relative);
        let declared_sgid = groups.contains_key(&relative);
        if unsafe { libc::geteuid() } == 0 {
            // Safety: fd is an open descriptor for the entry and stays alive
            // through both calls.
            if unsafe { libc::fchown(fd, 0, group) } != 0 {
                bail!(
                    "setting the owner of {}: {}",
                    entry.path().display(),
                    std::io::Error::last_os_error()
                );
            }
        } else if declared_suid || declared_sgid {
            bail!("user scope cannot build setuid/setgid targets; use system/root scope");
        }
        if meta.file_type().is_file() {
            // privileged bits apply only where the recipe declares them
            let had_bits = meta.mode() & 0o6000 != 0;
            let mut mode = meta.mode() & 0o7777 & !0o6000 & !0o022;
            if declared_suid {
                mode |= 0o4000;
            }
            if declared_sgid {
                mode |= 0o2000;
            }
            if had_bits && !declared_suid && !declared_sgid {
                say!("drop privileged bits on {}", entry.path().display());
            }
            if meta.mode() & 0o022 != 0 {
                say!("drop shared-write bits on {}", entry.path().display());
            }
            // Safety: fd is the descriptor opened above.
            if unsafe { libc::fchmod(fd, mode as libc::mode_t) } != 0 {
                bail!(
                    "setting the set-user-id bit on {}: {}",
                    entry.path().display(),
                    std::io::Error::last_os_error()
                );
            }
        } else if meta.file_type().is_dir() {
            let mut mode = meta.mode() & 0o7777 & !0o6000 & !0o022;
            if declared_sgid {
                mode |= 0o2000;
            }
            if mode != meta.mode() {
                // Safety: fd is the descriptor opened above.
                if unsafe { libc::fchmod(fd, mode as libc::mode_t) } != 0 {
                    bail!(
                        "setting the mode of {}: {}",
                        entry.path().display(),
                        std::io::Error::last_os_error()
                    );
                }
            }
        }
    }
    Ok(())
}
