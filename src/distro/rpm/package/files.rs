//! RPM header file list parsing.

use anyhow::{bail, Result};

use super::constants::*;
use super::header::Header;

pub(super) fn parse_files(header: &Header) -> Result<Vec<crate::archive::RpmPayloadFile>> {
    let rpm_format = header
        .int32_array(TAG_RPMFORMAT)
        .and_then(|values| values.first().copied())
        .unwrap_or(0);
    let basenames = header.string_array(TAG_BASENAMES).unwrap_or_default();
    let mut files = Vec::new();
    if !basenames.is_empty() {
        let dirnames = header.string_array(TAG_DIRNAMES).unwrap_or_default();
        let dirindexes = header.int32_array(TAG_DIRINDEXES).unwrap_or_default();
        let modes = header.int16_array(TAG_FILEMODES).unwrap_or_default();
        let long_sizes = header.int64_array(TAG_LONGFILESIZES).unwrap_or_default();
        let sizes = header.int32_array(TAG_FILESIZES).unwrap_or_default();
        let mtimes = header.int32_array(TAG_FILEMTIMES).unwrap_or_default();
        let linktos = header.string_array(TAG_FILELINKTOS).unwrap_or_default();
        let usernames = header.string_array(TAG_FILEUSERNAME).unwrap_or_default();
        let groupnames = header.string_array(TAG_FILEGROUPNAME).unwrap_or_default();
        let inodes = header.int32_array(TAG_FILEINODES).unwrap_or_default();
        let devices = header.int32_array(TAG_FILEDEVICES).unwrap_or_default();
        let count = basenames.len();
        let complete = dirindexes.len() == count
            && modes.len() == count
            && mtimes.len() == count
            && linktos.len() == count
            && usernames.len() == count
            && groupnames.len() == count
            && inodes.len() == count
            && devices.len() == count
            && (long_sizes.len() == count || sizes.len() == count);
        if complete {
            for index in 0..count {
                let dir_index = dirindexes[index] as usize;
                let Some(dirname) = dirnames.get(dir_index) else {
                    if rpm_format == 6 {
                        bail!("RPM v6 file index points to a missing directory");
                    }
                    files.clear();
                    break;
                };
                let size = if long_sizes.len() == count {
                    long_sizes[index]
                } else {
                    sizes[index] as u64
                };
                let target = if linktos[index].is_empty() {
                    None
                } else {
                    Some(linktos[index].clone())
                };
                files.push(crate::archive::RpmPayloadFile {
                    path: format!("{}{}", dirname, basenames[index]),
                    mode: modes[index] as u32,
                    size,
                    mtime: mtimes[index],
                    link_target: target,
                    device: devices[index],
                    inode: inodes[index],
                    user: usernames[index].clone(),
                    group: groupnames[index].clone(),
                });
            }
        } else if rpm_format == 6 {
            bail!("RPM v6 header has inconsistent file metadata arrays");
        }
    }
    Ok(files)
}
