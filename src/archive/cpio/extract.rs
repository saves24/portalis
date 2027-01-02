use anyhow::{bail, Result};
use std::collections::BTreeMap;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::path::Path;

use crate::archive::extract::{create_member_file, DirectoryMetadata, Extractor};
use crate::archive::fd::{create_symlink_at, ensure_dirs, link_at_anchored};

use super::links::skip_padding;
use super::links::{copy_exact, skip_name_padding};
use super::metadata::hex;
use super::RpmPayloadFile;
use super::HEADER;

mod stripped;
pub(crate) use stripped::extract_stripped_cpio;

pub(crate) fn extract_cpio<R: Read>(reader: &mut R, root: &Path) -> Result<usize> {
    let mut extractor = Extractor::new(root)?;
    let root_fd = extractor.root_fd;
    // Hardlink bookkeeping is keyed by inode and stores the member's parts.
    let mut hardlinks: BTreeMap<(u32, u32, u32), Vec<String>> = BTreeMap::new();
    let mut pending_hardlinks: BTreeMap<(u32, u32, u32), Vec<Vec<String>>> = BTreeMap::new();
    let mut first = true;
    loop {
        let mut header = [0u8; HEADER];
        match reader.read_exact(&mut header) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof && first => {
                bail!("cpio archive is empty")
            }
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                bail!("cpio archive ends inside a header")
            }
            Err(error) => return Err(error.into()),
        }
        first = false;
        let magic = &header[..6];
        if magic != b"070701" && magic != b"070702" {
            bail!(
                "unsupported cpio magic: {:?}",
                String::from_utf8_lossy(magic)
            );
        }
        let inode = hex(&header[6..14])?;
        let mode = hex(&header[14..22])?;
        let uid = hex(&header[22..30])?;
        let gid = hex(&header[30..38])?;
        let nlink = hex(&header[38..46])?;
        let mtime = hex(&header[46..54])?;
        let filesize = hex(&header[54..62])? as u64;
        let devmajor = hex(&header[62..70])?;
        let devminor = hex(&header[70..78])?;
        let namesize = hex(&header[94..102])? as usize;
        if namesize == 0 || namesize > 1 << 20 {
            bail!("cpio member has an invalid name length");
        }
        let mut name = vec![0u8; namesize];
        reader.read_exact(&mut name)?;
        let name = name
            .strip_suffix(&[0])
            .ok_or_else(|| anyhow::anyhow!("cpio member name is not NUL terminated"))?;
        let path = std::str::from_utf8(name)
            .map_err(|_| anyhow::anyhow!("cpio member name is not UTF-8"))?;
        skip_name_padding(reader, namesize)?;
        if path == "TRAILER!!!" {
            break;
        }
        let parts = extractor.claim(
            path,
            filesize.saturating_add(namesize as u64 + HEADER as u64),
            "cpio archive",
        )?;
        let Some(entry) = extractor.prepare(parts, false, path)? else {
            bail!("cpio member has no usable path: {path:?}");
        };
        let relative = entry.parts.join("/");
        let kind = mode & 0o170000;
        match kind {
            0o040000 => {
                extractor.create_directory(
                    entry.dir.as_raw_fd(),
                    &entry.name,
                    DirectoryMetadata {
                        parts: entry.parts.clone(),
                        mode: mode & 0o1777,
                        mtime: Some(mtime),
                        uid: Some(uid),
                        gid: Some(gid),
                    },
                )?;
                if filesize > 0 {
                    copy_exact(reader, &mut std::io::sink(), filesize)?;
                    skip_padding(reader, filesize as usize)?;
                }
            }
            0o100000 => {
                let data_size = filesize;
                let is_hardlink = nlink > 1;
                let key = (devmajor, devminor, inode);
                if is_hardlink && data_size == 0 {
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
                            mode & 0o777,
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
                    create_member_file(
                        entry.dir.as_raw_fd(),
                        &entry.name,
                        mode & 0o777,
                        Some(uid),
                        Some(gid),
                        Some(mtime),
                        |file| copy_exact(reader, file, data_size),
                    )?;
                    if is_hardlink {
                        for pending in pending_hardlinks.remove(&key).unwrap_or_default() {
                            let (pending_name, pending_dirs) =
                                pending.split_last().ok_or_else(|| {
                                    anyhow::anyhow!("cpio pending hardlink has no path")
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
                }
                skip_padding(reader, filesize as usize)?;
            }
            0o120000 => {
                if filesize > 1 << 20 {
                    bail!("cpio symlink target is too large");
                }
                let mut target = vec![0u8; filesize as usize];
                reader.read_exact(&mut target)?;
                skip_padding(reader, filesize as usize)?;
                let target = std::str::from_utf8(&target)
                    .map_err(|_| anyhow::anyhow!("cpio symlink target is not UTF-8"))?;
                // Safety: create_symlink_at only reads the strings and descriptor.
                create_symlink_at(
                    entry.dir.as_raw_fd(),
                    &entry.name,
                    &relative,
                    target,
                    Some(uid),
                    Some(gid),
                    Some(mtime),
                )?;
            }
            _ => bail!("cpio member {path:?} has an unsupported file type"),
        }
    }
    for (_, paths) in pending_hardlinks {
        if paths.len() > 1 {
            let target = paths[0].clone();
            for link in paths.iter().skip(1) {
                let (link_name, link_dirs) = link.split_last().expect("pending hardlink has parts");
                let link_dir_fd = ensure_dirs(root_fd, link_dirs)?;
                let link_c = std::ffi::CString::new(link_name.as_str())?;
                link_at_anchored(
                    root_fd,
                    &target,
                    link_dir_fd.as_raw_fd(),
                    &link_c,
                    link_name,
                )?;
            }
        }
    }
    extractor.finish(root)
}
