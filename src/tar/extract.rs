//! Unpacking member data below a root, through directory handles that never
//! follow a symlink.
use anyhow::{bail, Result};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::path::Path;

use crate::archive::extract::{create_member_file, DirectoryMetadata, Extractor};
use crate::archive::fd::{create_symlink_at, link_at_anchored};
use crate::archive::safe_parts;

use super::cursor::Cursor;
use super::types::Kind;

/// Unpacks every member below `root`. Paths are created only through directory
/// handles opened without following symlinks. A member that is not a file,
/// directory or link is refused.
pub fn extract<R: Read>(reader: &mut R, root: &Path) -> Result<usize> {
    extract_with_times(reader, root, true)
}

fn extract_with_times<R: Read>(reader: &mut R, root: &Path, preserve_times: bool) -> Result<usize> {
    let mut extractor = Extractor::new(root)?;
    let root_fd = extractor.root_fd;
    let mut cursor = Cursor::new(reader);
    let mut created = 0usize;

    while let Some(member) = cursor.next()? {
        let parts = extractor.claim(&member.path, member.size, "archive")?;
        let Some(entry) = extractor.prepare(parts, member.kind == Kind::Directory, &member.path)?
        else {
            // an archive built with `tar .` names its root "./"; there is
            // nothing to create for it
            continue;
        };
        let mtime = if preserve_times && member.mtime >= 0 {
            Some(member.mtime as u32)
        } else {
            None
        };

        match member.kind {
            Kind::Directory => {
                extractor.create_directory(
                    entry.dir.as_raw_fd(),
                    &entry.name,
                    DirectoryMetadata {
                        parts: entry.parts.clone(),
                        mode: member.mode & 0o1777,
                        mtime,
                        uid: member.uid,
                        gid: member.gid,
                    },
                )?;
            }
            Kind::File => {
                create_member_file(
                    entry.dir.as_raw_fd(),
                    &entry.name,
                    member.mode & 0o777,
                    member.uid,
                    member.gid,
                    mtime,
                    |file| cursor.copy_data(member.size, file),
                )?;
            }
            Kind::Symlink => {
                let target = member.link_target.clone().unwrap_or_default();
                create_symlink_at(
                    entry.dir.as_raw_fd(),
                    &entry.name,
                    &member.path,
                    &target,
                    member.uid,
                    member.gid,
                    mtime,
                )?;
            }
            Kind::HardLink => {
                let target = member.link_target.clone().unwrap_or_default();
                let target_parts = safe_parts(&target)?;
                link_at_anchored(
                    root_fd,
                    &target_parts,
                    entry.dir.as_raw_fd(),
                    &entry.name,
                    &member.path,
                )?;
            }
            Kind::Unsupported(kind) => bail!(
                "archive member {:?} has an unsupported type ({kind})",
                member.path
            ),
        }
        if member.kind != Kind::File && member.size > 0 {
            // links and directories carry no data; the size the header claims is skipped
            cursor.skip_data(member.size)?;
        }
        created += 1;
    }

    extractor.finish(root)?;
    Ok(created)
}

