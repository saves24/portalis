//! Safe extraction of the `newc` cpio stream inside an RPM payload.
//!
//! Member paths and modes are untrusted. Extract below a private root without
//! following package-created symlinks.

use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const HEADER: usize = 110;
const MAX_MEMBERS: usize = 1_000_000;

fn create_directory(path: &Path, mode: u32, directories: &mut Vec<(PathBuf, u32)>) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!(
                "cpio directory member is a symbolic link: {}",
                path.display()
            )
        }
        Ok(metadata) if !metadata.is_dir() => {
            bail!(
                "cpio directory member is not a directory: {}",
                path.display()
            )
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(path)
                .with_context(|| format!("creating directory {}", path.display()))?;
        }
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", path.display()));
        }
    }
    // Keep the directory traversable until its members are in place. The
    // archive's mode is applied after extraction, with identity-changing bits
    // removed; a 0555 directory cannot receive its own contents.
    directories.push((path.to_path_buf(), mode & 0o1777));
    Ok(())
}

fn apply_directory_modes(directories: &mut [(PathBuf, u32)]) -> Result<()> {
    // Deepest directories first, matching the tar extractor.
    directories.sort_by_key(|(path, _)| std::cmp::Reverse(path.components().count()));
    for (path, mode) in directories.iter() {
        let mode = if mode & 0o777 == 0 { 0o755 } else { *mode };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("setting permissions on {}", path.display()))?;
    }
    Ok(())
}

pub(crate) fn extract_cpio<R: Read>(reader: &mut R, root: &Path) -> Result<usize> {
    let mut members = 0usize;
    let mut unpacked: u64 = 0;
    let mut hardlinks: BTreeMap<(u32, u32, u32), PathBuf> = BTreeMap::new();
    let mut pending_hardlinks: BTreeMap<(u32, u32, u32), Vec<PathBuf>> = BTreeMap::new();
    let mut symlinks = BTreeSet::new();
    let mut directories: Vec<(PathBuf, u32)> = Vec::new();
    let mut directory_metadata: Vec<(PathBuf, u32, u32, u32)> = Vec::new();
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
        let name = std::str::from_utf8(name)
            .map_err(|_| anyhow::anyhow!("cpio member name is not UTF-8"))?;
        skip_name_padding(reader, namesize)?;
        if name == "TRAILER!!!" {
            break;
        }
        unpacked = unpacked.saturating_add(filesize as u64);
        unpacked = unpacked.saturating_add(namesize as u64 + HEADER as u64);
        if unpacked > crate::tar::max_unpacked_bytes() {
            bail!(
                "cpio archive expands past {} bytes",
                crate::tar::max_unpacked_bytes()
            );
        }
        let parts = safe_parts(name)?;
        if parts.is_empty() {
            bail!("cpio member has no usable path: {name:?}");
        }
        if parts
            .iter()
            .take(parts.len() - 1)
            .scan(String::new(), |prefix, part| {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(part);
                Some(prefix.clone())
            })
            .any(|prefix| symlinks.contains(&prefix))
        {
            bail!("cpio member traverses a package-created symlink: {name:?}");
        }
        let relative = parts.join("/");
        let path = root.join(&relative);
        let kind = mode & 0o170000;
        match kind {
            0o040000 => {
                create_directory(&path, mode, &mut directories)?;
                directory_metadata.push((path.clone(), uid, gid, mtime));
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
                    if let Some(target) = hardlinks.get(&key) {
                        if let Some(parent) = path.parent() {
                            std::fs::create_dir_all(parent)?;
                        }
                        std::fs::hard_link(target, &path)
                            .with_context(|| format!("creating hardlink {}", path.display()))?;
                    } else {
                        // cpio may list the zero-data hardlink before the
                        // member that carries the content. Keep a placeholder
                        // and replace it when that member arrives.
                        if let Some(parent) = path.parent() {
                            std::fs::create_dir_all(parent)?;
                        }
                        let file = std::fs::OpenOptions::new()
                            .create_new(true)
                            .write(true)
                            .open(&path)
                            .with_context(|| format!("creating {}", path.display()))?;
                        file.set_permissions(std::fs::Permissions::from_mode(mode & 0o777))?;
                        pending_hardlinks.entry(key).or_default().push(path);
                    }
                } else {
                    if let Some(parent) = path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    let mut file = std::fs::OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .open(&path)
                        .with_context(|| format!("creating {}", path.display()))?;
                    copy_exact(reader, &mut file, data_size)?;
                    file.set_permissions(std::fs::Permissions::from_mode(mode & 0o777))?;
                    apply_metadata(&path, uid, gid, mtime, false)?;
                    if is_hardlink {
                        for pending in pending_hardlinks.remove(&key).unwrap_or_default() {
                            let _ = std::fs::remove_file(&pending);
                            std::fs::hard_link(&path, &pending).with_context(|| {
                                format!("linking pending hardlink {}", pending.display())
                            })?;
                        }
                        hardlinks.insert(key, path);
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
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::os::unix::fs::symlink(target, &path)
                    .with_context(|| format!("creating symlink {}", path.display()))?;
                apply_metadata(&path, uid, gid, mtime, true)?;
                symlinks.insert(relative);
            }
            _ => bail!("cpio member {name:?} has an unsupported file type"),
        }
        members += 1;
        if members > MAX_MEMBERS {
            bail!("cpio archive holds more than {MAX_MEMBERS} members");
        }
    }
    for (_, paths) in pending_hardlinks {
        if paths.len() > 1 {
            let target = paths[0].clone();
            for link in paths.iter().skip(1) {
                if std::fs::symlink_metadata(link).is_ok() {
                    std::fs::remove_file(link)?;
                }
                std::fs::hard_link(&target, link)?;
            }
        }
    }
    apply_directory_modes(&mut directories)?;
    directory_metadata.sort_by_key(|(path, _, _, _)| std::cmp::Reverse(path.components().count()));
    for (path, uid, gid, mtime) in directory_metadata {
        apply_metadata(&path, uid, gid, mtime, false)?;
    }
    Ok(members)
}

fn hex(field: &[u8]) -> Result<u32> {
    let text = std::str::from_utf8(field)
        .map_err(|_| anyhow::anyhow!("cpio numeric field is not UTF-8"))?;
    u32::from_str_radix(text, 16).map_err(|_| anyhow::anyhow!("invalid cpio numeric field"))
}

fn safe_parts(name: &str) -> Result<Vec<String>> {
    if name.starts_with('/') || name.contains('\0') {
        bail!("cpio member has an absolute or NUL path: {name:?}");
    }
    let mut parts = Vec::new();
    for part in name.trim_start_matches("./").split('/') {
        match part {
            "" | "." => {}
            ".." => bail!("cpio member climbs out of the root: {name:?}"),
            part => parts.push(part.to_string()),
        }
    }
    Ok(parts)
}

fn skip_padding<R: Read>(reader: &mut R, size: usize) -> Result<()> {
    let padding = (4 - size % 4) % 4;
    let mut bytes = [0u8; 3];
    reader.read_exact(&mut bytes[..padding])?;
    Ok(())
}

fn skip_name_padding<R: Read>(reader: &mut R, namesize: usize) -> Result<()> {
    let padding = (4 - (HEADER + namesize) % 4) % 4;
    let mut bytes = [0u8; 3];
    reader.read_exact(&mut bytes[..padding])?;
    Ok(())
}

fn copy_exact<R: Read, W: Write>(reader: &mut R, writer: &mut W, size: u64) -> Result<()> {
    let mut remaining = size;
    let mut buffer = [0u8; 64 * 1024];
    while remaining > 0 {
        let wanted = remaining.min(buffer.len() as u64) as usize;
        reader.read_exact(&mut buffer[..wanted])?;
        writer.write_all(&buffer[..wanted])?;
        remaining -= wanted as u64;
    }
    Ok(())
}

/// File metadata from an RPM header used by the stripped cpio payload format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RpmPayloadFile {
    pub(crate) path: String,
    pub(crate) mode: u32,
    pub(crate) size: u64,
    pub(crate) mtime: u32,
    pub(crate) link_target: Option<String>,
    pub(crate) device: u32,
    pub(crate) inode: u32,
    pub(crate) user: String,
    pub(crate) group: String,
}

fn stripped_parts(path: &str) -> Result<Vec<String>> {
    if path.contains('\0') || !path.starts_with('/') {
        bail!("RPM payload member has an absolute or NUL path: {path:?}");
    }
    let mut parts = Vec::new();
    for part in path[1..].split('/') {
        match part {
            "" | "." => {}
            ".." => bail!("RPM payload member climbs out of the root: {path:?}"),
            part => parts.push(part.to_string()),
        }
    }
    if parts.is_empty() {
        bail!("RPM payload member has no usable path: {path:?}");
    }
    Ok(parts)
}

fn lookup_uid(name: &str) -> Option<u32> {
    if name.is_empty() || name == "root" {
        return Some(0);
    }
    let Ok(value) = std::ffi::CString::new(name) else {
        return None;
    };
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buffer = [0 as libc::c_char; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // Safety: all buffers live for the duration of the call.
    let code = unsafe {
        libc::getpwnam_r(
            value.as_ptr(),
            &mut entry,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut result,
        )
    };
    if code == 0 && !result.is_null() {
        Some(entry.pw_uid)
    } else {
        None
    }
}

fn lookup_gid(name: &str) -> Option<u32> {
    if name.is_empty() || name == "root" {
        return Some(0);
    }
    let Ok(value) = std::ffi::CString::new(name) else {
        return None;
    };
    let mut entry: libc::group = unsafe { std::mem::zeroed() };
    let mut buffer = [0 as libc::c_char; 4096];
    let mut result: *mut libc::group = std::ptr::null_mut();
    // Safety: all buffers live for the duration of the call.
    let code = unsafe {
        libc::getgrnam_r(
            value.as_ptr(),
            &mut entry,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut result,
        )
    };
    if code == 0 && !result.is_null() {
        Some(entry.gr_gid)
    } else {
        None
    }
}

pub(crate) fn host_user_exists(name: &str) -> bool {
    !name.is_empty() && lookup_uid(name).is_some()
}

pub(crate) fn host_group_exists(name: &str) -> bool {
    !name.is_empty() && lookup_gid(name).is_some()
}

pub(crate) fn resolve_owner(user: &str, group: &str) -> (u32, u32) {
    let uid = lookup_uid(user).unwrap_or_else(|| {
        crate::util::warn(format_args!(
            "RPM owner user {user:?} does not exist; using root"
        ));
        0
    });
    let gid = lookup_gid(group).unwrap_or_else(|| {
        crate::util::warn(format_args!(
            "RPM owner group {group:?} does not exist; using root"
        ));
        0
    });
    (uid, gid)
}

pub(crate) fn apply_metadata(
    path: &Path,
    uid: u32,
    gid: u32,
    mtime: u32,
    symlink: bool,
) -> Result<()> {
    if unsafe { libc::geteuid() } == 0
        || (uid == unsafe { libc::geteuid() } && gid == unsafe { libc::getegid() })
    {
        if symlink {
            std::os::unix::fs::lchown(path, Some(uid), Some(gid))
                .with_context(|| format!("setting ownership on {}", path.display()))?;
        } else {
            std::os::unix::fs::chown(path, Some(uid), Some(gid))
                .with_context(|| format!("setting ownership on {}", path.display()))?;
        }
    }
    apply_mtime(path, mtime)
}

fn apply_owner(path: &Path, user: &str, group: &str, mtime: u32, symlink: bool) -> Result<()> {
    let (uid, gid) = resolve_owner(user, group);
    apply_metadata(path, uid, gid, mtime, symlink)
}

fn apply_mtime(path: &Path, mtime: u32) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let path_value = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| anyhow::anyhow!("RPM payload path contains NUL"))?;
    let times = [
        libc::timespec {
            tv_sec: mtime as libc::time_t,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: mtime as libc::time_t,
            tv_nsec: 0,
        },
    ];
    // Safety: path_value and times are valid for the duration of the call.
    let result = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            path_value.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("setting mtime on {}", path.display()));
    }
    Ok(())
}

fn read_stripped_trailer<R: Read>(reader: &mut R, magic: &[u8; 6]) -> Result<()> {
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
    let mut directories: Vec<(PathBuf, u32)> = Vec::new();
    let mut directory_metadata: Vec<(PathBuf, String, String, u32)> = Vec::new();
    let mut hardlinks: BTreeMap<(u32, u32), PathBuf> = BTreeMap::new();
    let mut pending_hardlinks: BTreeMap<(u32, u32), Vec<PathBuf>> = BTreeMap::new();
    let mut symlinks = BTreeSet::new();
    let mut hardlink_counts: BTreeMap<(u32, u32), usize> = BTreeMap::new();
    let mut last_index: BTreeMap<(u32, u32), usize> = BTreeMap::new();
    for (index, file) in files.iter().enumerate() {
        if file.mode & 0o170000 == 0o100000 && file.inode != 0 {
            let key = (file.device, file.inode);
            *hardlink_counts.entry(key).or_default() += 1;
            last_index.insert(key, index);
        }
    }
    let mut members = 0usize;
    let mut unpacked: u64 = 0;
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
        let parts = stripped_parts(&file.path)?;
        if parts
            .iter()
            .take(parts.len() - 1)
            .scan(String::new(), |prefix, part| {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(part);
                Some(prefix.clone())
            })
            .any(|prefix| symlinks.contains(&prefix))
        {
            bail!(
                "RPM payload member traverses a package-created symlink: {:?}",
                file.path
            );
        }
        let relative = parts.join("/");
        let path = root.join(&relative);
        let kind = file.mode & 0o170000;
        match kind {
            0o040000 => {
                create_directory(&path, file.mode, &mut directories)?;
                if file.size > 0 {
                    unpacked = unpacked.saturating_add(file.size);
                    if unpacked > crate::tar::max_unpacked_bytes() {
                        bail!(
                            "RPM payload expands past {} bytes",
                            crate::tar::max_unpacked_bytes()
                        );
                    }
                    copy_exact(reader, &mut std::io::sink(), file.size)?;
                    skip_padding(reader, file.size as usize)?;
                }
                directory_metadata.push((path, file.user.clone(), file.group.clone(), file.mtime));
            }
            0o100000 => {
                let is_hardlink = file.inode != 0
                    && hardlink_counts
                        .get(&(file.device, file.inode))
                        .copied()
                        .unwrap_or(0)
                        > 1;
                let key = (file.device, file.inode);
                let data_member = !is_hardlink || last_index.get(&key) == Some(&index);
                let data_size = if data_member { file.size } else { 0 };
                unpacked = unpacked.saturating_add(data_size);
                if unpacked > crate::tar::max_unpacked_bytes() {
                    bail!(
                        "RPM payload expands past {} bytes",
                        crate::tar::max_unpacked_bytes()
                    );
                }
                if is_hardlink && !data_member {
                    if let Some(target) = hardlinks.get(&key) {
                        if let Some(parent) = path.parent() {
                            std::fs::create_dir_all(parent)?;
                        }
                        std::fs::hard_link(target, &path)
                            .with_context(|| format!("creating hardlink {}", path.display()))?;
                    } else {
                        if let Some(parent) = path.parent() {
                            std::fs::create_dir_all(parent)?;
                        }
                        let placeholder = std::fs::OpenOptions::new()
                            .create_new(true)
                            .write(true)
                            .open(&path)
                            .with_context(|| format!("creating {}", path.display()))?;
                        drop(placeholder);
                        pending_hardlinks.entry(key).or_default().push(path);
                    }
                } else {
                    if let Some(parent) = path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    let mut output = std::fs::OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .open(&path)
                        .with_context(|| format!("creating {}", path.display()))?;
                    copy_exact(reader, &mut output, data_size)?;
                    std::fs::set_permissions(
                        &path,
                        std::fs::Permissions::from_mode(file.mode & 0o777),
                    )
                    .with_context(|| format!("setting permissions on {}", path.display()))?;
                    apply_owner(&path, &file.user, &file.group, file.mtime, false)?;
                    if is_hardlink {
                        for pending in pending_hardlinks.remove(&key).unwrap_or_default() {
                            let _ = std::fs::remove_file(&pending);
                            std::fs::hard_link(&path, &pending).with_context(|| {
                                format!("linking pending hardlink {}", pending.display())
                            })?;
                        }
                        hardlinks.insert(key, path);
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
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::os::unix::fs::symlink(target, &path)
                    .with_context(|| format!("creating symlink {}", path.display()))?;
                apply_owner(&path, &file.user, &file.group, file.mtime, true)?;
                symlinks.insert(relative);
            }
            _ => bail!(
                "RPM payload member {:?} has an unsupported file type",
                file.path
            ),
        }
        members += 1;
        if members > MAX_MEMBERS {
            bail!("RPM payload holds more than {MAX_MEMBERS} members");
        }
    }
    if !finished {
        bail!("RPM payload has no trailer");
    }
    if !pending_hardlinks.is_empty() {
        bail!("RPM payload has hardlinks without a data member");
    }
    apply_directory_modes(&mut directories)?;
    directory_metadata.sort_by_key(|(path, _, _, _)| std::cmp::Reverse(path.components().count()));
    for (path, user, group, mtime) in directory_metadata {
        apply_owner(&path, &user, &group, mtime, false)?;
    }
    Ok(members)
}

#[cfg(test)]
mod tests;
