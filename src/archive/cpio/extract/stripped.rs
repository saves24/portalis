//! Stripped cpio extraction.

use anyhow::{bail, Result};
use std::collections::BTreeMap;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::path::Path;

use crate::archive::extract::{create_member_file, DirectoryMetadata, Extractor};
use crate::archive::fd::{create_symlink_at, ensure_dirs, link_at_anchored};

use super::super::links::skip_padding;
use super::super::links::{copy_exact, skip_name_padding};
use super::super::metadata::{hex, resolve_owner};
use super::RpmPayloadFile;
use super::HEADER;

pub(crate) fn read_stripped_trailer<R: Read>(reader: &mut R, magic: &[u8; 6]) -> Result<()> {
    let mut header = [0u8; HEADER];
    header[..6].copy_from_slice(magic);
    reader.read_exact(&mut header[6..])?;
    let namesize = hex(&header[94..102])? as usize;
    if namesize == 0 || namesize > 1 << 20 {
        bail!("RPM payload trailer has an invalid name length");
    }
    let mut name = vec![0u8; namesize];
    reader.read_exact(&mut name)?;
    skip_name_padding(reader, namesize)?;
    let name = name
        .strip_suffix(&[0])
        .ok_or_else(|| anyhow::anyhow!("RPM payload trailer name is not NUL terminated"))?;
    if name != b"TRAILER!!!" {
        bail!(
            "unexpected cpio member in stripped RPM payload: {:?}",
            String::from_utf8_lossy(name)
        );
    }
    Ok(())
}

/// Extracts an RPM v6 (or large-file v4) stripped-cpio payload using file
/// metadata from the RPM header.
pub(crate) fn extract_stripped_cpio<R: Read>(
    reader: &mut R,
    root: &Path,
    files: &[RpmPayloadFile],
) -> Result<usize> {
    let mut extractor = Extractor::new(root)?;
    let root_fd = extractor.root_fd;
    let mut hardlinks: BTreeMap<(u32, u32), Vec<String>> = BTreeMap::new();
    let mut pending_hardlinks: BTreeMap<(u32, u32), Vec<Vec<String>>> = BTreeMap::new();
    let mut hardlink_counts: BTreeMap<(u32, u32), usize> = BTreeMap::new();
    let mut last_index: BTreeMap<(u32, u32), usize> = BTreeMap::new();
    for (index, file) in files.iter().enumerate() {
        if file.mode & 0o170000 == 0o100000 && file.inode != 0 {
            let key = (file.device, file.inode);
            *hardlink_counts.entry(key).or_default() += 1;
            last_index.insert(key, index);
        }
    }
    let mut first = true;
    let mut finished = false;
    loop {
        let mut magic = [0u8; 6];
        match reader.read_exact(&mut magic) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof && first => break,
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                bail!("RPM payload ends inside a member header")
            }
            Err(error) => return Err(error.into()),
        }
        first = false;
        if &magic == b"070701" || &magic == b"070702" {
            read_stripped_trailer(reader, &magic)?;
            finished = true;
            break;
        }
        if &magic != b"07070X" {
            bail!(
                "unsupported RPM stripped cpio magic: {:?}",
                String::from_utf8_lossy(&magic)
            );
        }
        let mut index_field = [0u8; 8];
        reader.read_exact(&mut index_field)?;
        let mut header_padding = [0u8; 2];
        reader.read_exact(&mut header_padding)?;
        let index = hex(&index_field)? as usize;
        if index == u32::MAX as usize {
            finished = true;
            break;
        }
        let Some(file) = files.get(index) else {
            bail!("RPM payload references missing file metadata index {index}");
        };
        let file_mode = file.mode;
        let kind = file_mode & 0o170000;
        let key = (file.device, file.inode);
        let is_hardlink = kind == 0o100000
            && file.inode != 0
            && hardlink_counts.get(&key).copied().unwrap_or(0) > 1;
        let data_member = !is_hardlink || last_index.get(&key) == Some(&index);
        let data_size = if kind == 0o100000 && !data_member {
            0
        } else {
            file.size
        };
        let parts = extractor.claim_absolute(&file.path, data_size, "RPM payload")?;
        let Some(entry) = extractor.prepare(parts, kind == 0o040000, &file.path)? else {
            bail!("RPM payload member has no usable path: {:?}", file.path);
        };
        let relative = entry.parts.join("/");
        match kind {
            0o040000 => {
                let (uid, gid) = resolve_owner(&file.user, &file.group);
                extractor.create_directory(
                    entry.dir.as_raw_fd(),
                    &entry.name,
                    DirectoryMetadata {
                        parts: entry.parts.clone(),
                        mode: file_mode & 0o1777,
                        mtime: Some(file.mtime),
                        uid: Some(uid),
                        gid: Some(gid),
                    },
                )?;
                if file.size > 0 {
                    copy_exact(reader, &mut std::io::sink(), file.size)?;
                    skip_padding(reader, file.size as usize)?;
                }
            }
            0o100000 => {
                if is_hardlink && !data_member {
                    if let Some(target) = hardlinks.get(&key).cloned() {
                        link_at_anchored(
                            root_fd,
                            &target,
                            entry.dir.as_raw_fd(),
                            &entry.name,
                            &relative,
                        )?;
                    } else {
                        // cpio may list the zero-data hardlink before the
                        // member that carries the content. Keep a placeholder
                        // and replace it when that member arrives.
                        create_member_file(
                            entry.dir.as_raw_fd(),
                            &entry.name,
                            file_mode & 0o777,
                            None,
                            None,
                            None,
                            |_| Ok(()),
                        )?;
                        pending_hardlinks
                            .entry(key)
                            .or_default()
                            .push(entry.parts.clone());
                    }
                } else {
                    let (uid, gid) = resolve_owner(&file.user, &file.group);
                    create_member_file(
                        entry.dir.as_raw_fd(),
                        &entry.name,
                        file_mode & 0o777,
                        Some(uid),
                        Some(gid),
                        Some(file.mtime),
                        |output| copy_exact(reader, output, data_size),
                    )?;
                    if is_hardlink {
                        for pending in pending_hardlinks.remove(&key).unwrap_or_default() {
                            let (pending_name, pending_dirs) =
                                pending.split_last().ok_or_else(|| {
                                    anyhow::anyhow!("RPM pending hardlink has no path")
                                })?;
                            let pending_dir_fd = ensure_dirs(root_fd, pending_dirs)?;
                            let pending_c = std::ffi::CString::new(pending_name.as_str())?;
                            link_at_anchored(
                                root_fd,
                                &entry.parts,
                                pending_dir_fd.as_raw_fd(),
                                &pending_c,
                                &relative,
                            )?;
                        }
                        hardlinks.insert(key, entry.parts.clone());
                    }
                    skip_padding(reader, data_size as usize)?;
                }
            }
            0o120000 => {
                if file.size > 1 << 20 {
                    bail!("RPM symlink payload is too large: {:?}", file.path);
                }
                let mut payload = vec![0u8; file.size as usize];
                reader.read_exact(&mut payload)?;
                skip_padding(reader, file.size as usize)?;
                let target = file
                    .link_target
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("RPM symlink has no target metadata"))?;
                if payload != target.as_bytes() {
                    bail!(
                        "RPM symlink payload disagrees with header target: {:?}",
                        file.path
                    );
                }
                let (uid, gid) = resolve_owner(&file.user, &file.group);
                // Safety: create_symlink_at only reads the strings and descriptor.
                create_symlink_at(
                    entry.dir.as_raw_fd(),
                    &entry.name,
                    &relative,
                    target,
                    Some(uid),
                    Some(gid),
                    Some(file.mtime),
                )?;
            }
            _ => bail!(
                "RPM payload member {:?} has an unsupported file type",
                file.path
            ),
        }
    }
    if !finished {
        bail!("RPM payload has no trailer");
    }
    if !pending_hardlinks.is_empty() {
        bail!("RPM payload has hardlinks without a data member");
    }
    extractor.finish(root)
}
