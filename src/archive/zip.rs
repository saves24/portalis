//! Reading ZIP archives without trusting their member names.
use ::zip::System;
use anyhow::{bail, Context, Result};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use super::stream::MemberMode;
use crate::tar::extract::{ensure_dirs, ensure_link_stays_inside, open_member_at, safe_parts};
use crate::tar::{max_unpacked_bytes, MAX_MEMBERS, MAX_PATH_COMPONENTS};

/// ZIP local, empty-archive, and spanned markers.
pub(crate) fn is_zip(magic: &[u8]) -> bool {
    magic.starts_with(b"PK\x03\x04")
        || magic.starts_with(b"PK\x05\x06")
        || magic.starts_with(b"PK\x07\x08")
}

const EOCD_SIGNATURE: [u8; 4] = *b"PK\x05\x06";
const ZIP64_LOCATOR_SIGNATURE: [u8; 4] = *b"PK\x06\x07";
const ZIP64_EOCD_SIGNATURE: [u8; 4] = *b"PK\x06\x06";

/// A ZIP archive is read through its central directory, so its size and that
/// directory are bounded before the `zip` crate allocates anything.
const MAX_ARCHIVE_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MAX_CENTRAL_DIRECTORY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MEMBER_PATH_BYTES: usize = 64 * 1024;
const MAX_TOTAL_PATH_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug)]
struct Directory {
    entries: u64,
    size: u64,
    offset: u64,
}

const S_IFMT: u32 = libc::S_IFMT;
const S_IFREG: u32 = libc::S_IFREG;
const S_IFDIR: u32 = libc::S_IFDIR;
const S_IFLNK: u32 = libc::S_IFLNK;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MemberKind {
    Dir,
    File,
    Symlink,
}

/// The `zip` crate clears setuid, setgid and sticky from `unix_mode`; recover
/// them from the raw external attributes so source builds can see them, like tar.
fn entry_mode(entry: &::zip::read::ZipFile<'_, &mut File>) -> Option<u32> {
    let mode = entry.unix_mode()?;
    if entry.system() == System::Dos {
        return Some(mode);
    }
    Some(mode | ((entry.external_attributes() >> 16) & 0o7000))
}

fn entry_kind(entry: &::zip::read::ZipFile<'_, &mut File>, path: &str) -> Result<MemberKind> {
    let Some(mode) = entry.unix_mode() else {
        return Ok(if entry.is_dir() {
            MemberKind::Dir
        } else {
            MemberKind::File
        });
    };
    match mode & S_IFMT {
        S_IFDIR => Ok(MemberKind::Dir),
        S_IFREG => Ok(MemberKind::File),
        S_IFLNK => Ok(MemberKind::Symlink),
        0 => Ok(if entry.is_dir() {
            MemberKind::Dir
        } else {
            MemberKind::File
        }),
        kind => bail!("ZIP member {path:?} has unsupported type 0o{kind:o}"),
    }
}

fn le_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn le_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn le_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

fn preflight(source: &mut File) -> Result<()> {
    let length = source.seek(SeekFrom::End(0))?;
    if length > MAX_ARCHIVE_BYTES {
        bail!("ZIP archive is larger than {MAX_ARCHIVE_BYTES} bytes");
    }
    let directory = directory_info(source, length)?;
    if directory.entries > MAX_MEMBERS as u64 {
        bail!("archive holds more than {MAX_MEMBERS} members");
    }
    if directory.size > MAX_CENTRAL_DIRECTORY_BYTES {
        bail!("ZIP central directory is larger than {MAX_CENTRAL_DIRECTORY_BYTES} bytes");
    }
    let within_archive = directory
        .offset
        .checked_add(directory.size)
        .is_some_and(|end| end <= length);
    if !within_archive {
        bail!("ZIP central directory lies outside the archive");
    }
    Ok(())
}

/// Reads only the EOCD and, when needed, the ZIP64 EOCD. The central directory
/// itself is not parsed here.
fn directory_info(source: &mut File, length: u64) -> Result<Directory> {
    if length < 22 {
        bail!("ZIP archive has no end-of-central-directory record");
    }
    let tail_len = length.min(22 + u64::from(u16::MAX));
    let tail_start = length - tail_len;
    let mut tail = vec![0u8; tail_len as usize];
    source.seek(SeekFrom::Start(tail_start))?;
    source.read_exact(&mut tail)?;

    let Some(index) = (0..=tail.len() - 22).rev().find(|index| {
        if tail[*index..*index + 4] != EOCD_SIGNATURE {
            return false;
        }
        let comment = usize::from(le_u16(&tail, *index + 20));
        *index + 22 + comment <= tail.len()
    }) else {
        bail!("ZIP archive has no usable end-of-central-directory record");
    };
    let eocd = &tail[index..index + 22];
    let disk = le_u16(eocd, 4);
    let directory_disk = le_u16(eocd, 6);
    let entries_on_disk = le_u16(eocd, 8);
    let entries = le_u16(eocd, 10);
    let size = le_u32(eocd, 12);
    let offset = le_u32(eocd, 16);

    if disk != 0 || directory_disk != 0 {
        bail!("multi-disk ZIP archives are not supported");
    }
    let eocd_offset = tail_start + index as u64;
    let zip64 = entries == u16::MAX || size == u32::MAX || offset == u32::MAX;
    if zip64 && has_zip64_locator(source, eocd_offset)? {
        return zip64_directory(source, length, eocd_offset);
    }
    if entries_on_disk != entries {
        bail!("multi-disk ZIP archives are not supported");
    }
    Ok(Directory {
        entries: u64::from(entries),
        size: u64::from(size),
        offset: u64::from(offset),
    })
}

fn has_zip64_locator(source: &mut File, eocd_offset: u64) -> Result<bool> {
    let Some(locator_offset) = eocd_offset.checked_sub(20) else {
        return Ok(false);
    };
    let mut signature = [0u8; 4];
    source.seek(SeekFrom::Start(locator_offset))?;
    source.read_exact(&mut signature)?;
    Ok(signature == ZIP64_LOCATOR_SIGNATURE)
}

fn zip64_directory(source: &mut File, length: u64, eocd_offset: u64) -> Result<Directory> {
    let locator_offset = eocd_offset
        .checked_sub(20)
        .ok_or_else(|| anyhow::anyhow!("ZIP64 locator does not fit in the archive"))?;
    let mut locator = [0u8; 20];
    source.seek(SeekFrom::Start(locator_offset))?;
    source.read_exact(&mut locator)?;
    if locator[..4] != ZIP64_LOCATOR_SIGNATURE {
        bail!("ZIP64 locator is missing");
    }
    let record_offset = le_u64(&locator, 8);
    let record_end = record_offset
        .checked_add(12)
        .ok_or_else(|| anyhow::anyhow!("ZIP64 end record offset overflows"))?;
    let mut header = [0u8; 12];
    source.seek(SeekFrom::Start(record_offset))?;
    source.read_exact(&mut header)?;
    if header[..4] != ZIP64_EOCD_SIGNATURE {
        bail!("ZIP64 end record is missing");
    }
    let record_size = le_u64(&header, 4);
    let declared_end = record_end
        .checked_add(record_size)
        .ok_or_else(|| anyhow::anyhow!("ZIP64 end record size overflows"))?;
    if declared_end != locator_offset {
        bail!("ZIP64 end record does not end at its locator");
    }
    if record_size < 44 || declared_end > length {
        bail!("ZIP64 end record is truncated");
    }
    let mut record = [0u8; 56];
    source.seek(SeekFrom::Start(record_offset))?;
    source.read_exact(&mut record)?;
    let disk = le_u32(&record, 16);
    let directory_disk = le_u32(&record, 20);
    if disk != 0 || directory_disk != 0 {
        bail!("multi-disk ZIP archives are not supported");
    }
    Ok(Directory {
        entries: le_u64(&record, 32),
        size: le_u64(&record, 40),
        offset: le_u64(&record, 48),
    })
}

fn check_path_budget(path: &str, total: &mut usize) -> Result<()> {
    if path.len() > MAX_MEMBER_PATH_BYTES {
        bail!("ZIP member path is longer than {MAX_MEMBER_PATH_BYTES} bytes");
    }
    *total = total.saturating_add(path.len());
    if *total > MAX_TOTAL_PATH_BYTES {
        bail!("ZIP member paths exceed {MAX_TOTAL_PATH_BYTES} bytes");
    }
    Ok(())
}

const KNOWN_ZIP_EXTRA_IDS: &[u16] = &[
    0x0001, // Zip64 extended information
    0x000a, // NTFS
    0x000d, // PKWARE Unix
    0x5455, // extended timestamp
    0x5855, // Info-ZIP Unix
    0x6375, // Info-ZIP Unicode comment
    0x7075, // Info-ZIP Unicode path
    0x7875, // Info-ZIP Unix UID/GID
    0x9901, // AE-x encryption
    0xa11e, // data stream alignment
];

fn zip_extra_contains_capability(payload: &[u8]) -> bool {
    const MARKERS: &[&[u8]] = &[
        b"security.capability",
        b"SCHILY.xattr.",
        b"LIBARCHIVE.xattr.",
    ];
    MARKERS.iter().any(|marker| {
        payload
            .windows(marker.len())
            .any(|window| window == *marker)
    })
}

fn scan_zip_extra_data(data: &[u8], member: &str) -> Result<()> {
    let mut offset = 0usize;
    while offset < data.len() {
        if data.len() - offset < 4 {
            bail!("ZIP member {member} has truncated extra field metadata");
        }
        let id = u16::from_le_bytes([data[offset], data[offset + 1]]);
        let size = u16::from_le_bytes([data[offset + 2], data[offset + 3]]) as usize;
        let start = offset + 4;
        let end = start
            .checked_add(size)
            .ok_or_else(|| anyhow::anyhow!("ZIP member {member} has an overflowing extra field"))?;
        if end > data.len() {
            bail!("ZIP member {member} has a truncated extra field 0x{id:04x}");
        }
        let payload = &data[start..end];
        if zip_extra_contains_capability(payload) {
            bail!(
                "ZIP member {member} extra field 0x{id:04x} references security.capability or xattrs; refusing"
            );
        }
        if !KNOWN_ZIP_EXTRA_IDS.contains(&id) {
            bail!(
                "ZIP member {member} has unrecognized extra field 0x{id:04x}; cannot confirm it does not carry security.capability metadata"
            );
        }
        offset = end;
    }
    Ok(())
}

fn inspect_zip_extra_fields(entry: &::zip::read::ZipFile<'_, &mut File>) -> Result<()> {
    let member = entry.name()?.into_owned();
    for field in entry.extra_data_fields() {
        if let ::zip::ExtraField::Custom(custom) = field {
            if !KNOWN_ZIP_EXTRA_IDS.contains(&custom.header_id)
                || zip_extra_contains_capability(&custom.data)
            {
                bail!(
                    "ZIP member {member} has unrecognized or capability-bearing extra field 0x{:04x}; refusing",
                    custom.header_id
                );
            }
        }
    }
    if let Some(extra) = entry.extra_data() {
        scan_zip_extra_data(&extra, &member)?;
    }
    Ok(())
}

fn open(source: &mut File) -> Result<::zip::ZipArchive<&mut File>> {
    preflight(source)?;
    source.seek(SeekFrom::Start(0))?;
    let mut archive = ::zip::ZipArchive::new(source).context("reading the ZIP directory")?;
    if archive.len() > MAX_MEMBERS {
        bail!("archive holds more than {MAX_MEMBERS} members");
    }
    if archive.has_duplicate_names() {
        bail!("ZIP archive has duplicate member names");
    }
    archive
        .validate_header_consistency()
        .context("validating the ZIP headers")?;
    for index in 0..archive.len() {
        let entry = archive.by_index(index)?;
        inspect_zip_extra_fields(&entry)?;
    }
    Ok(archive)
}

/// Member paths and modes, read without unpacking anything.
pub(crate) fn member_modes(source: &mut File) -> Result<Vec<MemberMode>> {
    let mut archive = open(source)?;
    let mut members = Vec::with_capacity(archive.len());
    let mut path_bytes = 0usize;
    for index in 0..archive.len() {
        let entry = archive.by_index(index)?;
        if entry.encrypted() {
            bail!("encrypted ZIP members are not supported");
        }
        let path = entry.name()?.into_owned();
        check_path_budget(&path, &mut path_bytes)?;
        let kind = entry_kind(&entry, &path)?;
        let fallback = if kind == MemberKind::Dir {
            0o40755
        } else {
            0o100644
        };
        members.push(MemberMode {
            path,
            mode: entry_mode(&entry).unwrap_or(fallback),
            uid: None,
            gid: None,
            gname: None,
            mtime: 0,
            capability: None,
        });
    }
    Ok(members)
}

/// Unpacks every member below `dest`, using the same no-follow path handling as
/// the tar extractor.
pub(crate) fn unpack(source: &mut File, dest: &Path) -> Result<()> {
    let mut archive = open(source)?;
    let root = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dest)
        .with_context(|| format!("opening {}", dest.display()))?;
    let root_fd = root.as_raw_fd();
    let mut created = 0usize;
    let mut unpacked: u64 = 0;
    let mut path_components: usize = 0;
    let mut path_bytes = 0usize;
    let mut directories: Vec<(Vec<String>, u32)> = Vec::new();
    let ceiling = max_unpacked_bytes();

    for index in 0..archive.len() {
        if created >= MAX_MEMBERS {
            bail!("archive holds more than {MAX_MEMBERS} members");
        }
        let mut entry = archive.by_index(index)?;
        if entry.encrypted() {
            bail!("encrypted ZIP members are not supported");
        }
        let path = entry.name()?.into_owned();
        check_path_budget(&path, &mut path_bytes)?;
        let kind = entry_kind(&entry, &path)?;
        let parts = safe_parts(&path)?;
        path_components = path_components.saturating_add(parts.len().max(1));
        if path_components > MAX_PATH_COMPONENTS {
            bail!("archive holds more than {MAX_PATH_COMPONENTS} path components");
        }
        unpacked = unpacked.saturating_add(entry.size());
        if unpacked > ceiling {
            bail!("archive expands past {ceiling} bytes");
        }

        if parts.is_empty() {
            if kind == MemberKind::Dir {
                continue;
            }
            bail!("archive member has no usable path: {path:?}");
        }
        let Some((name, dirs)) = parts.split_last() else {
            bail!("archive member has no usable path: {path:?}");
        };
        let dir = ensure_dirs(root_fd, dirs)?;
        let name_c = std::ffi::CString::new(name.as_str())?;

        match kind {
            MemberKind::Dir => {
                create_directory(dir.as_raw_fd(), &name_c, &entry, &parts, &mut directories)?;
            }
            MemberKind::Symlink => {
                create_symlink(&mut entry, dir.as_raw_fd(), &name_c, &path)?;
            }
            MemberKind::File => {
                create_file(&mut entry, dir.as_raw_fd(), &name_c, &path)?;
            }
        }
        created += 1;
    }

    directories.sort_by_key(|(parts, _)| std::cmp::Reverse(parts.len()));
    for (parts, mode) in directories {
        let fd = ensure_dirs(root_fd, &parts)?;
        let mode = if mode & 0o777 == 0 { 0o755 } else { mode };
        // Safety: the descriptor belongs to this directory and fchmod only reads
        // it.
        if unsafe { libc::fchmod(fd.as_raw_fd(), mode) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    Ok(())
}

fn create_directory(
    dir_fd: RawFd,
    name: &std::ffi::CString,
    entry: &::zip::read::ZipFile<'_, &mut File>,
    parts: &[String],
    directories: &mut Vec<(Vec<String>, u32)>,
) -> Result<()> {
    // Safety: mkdirat only reads the arguments it is given.
    let rc = unsafe { libc::mkdirat(dir_fd, name.as_ptr(), 0o700) };
    if rc != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(error.into());
        }
        // Safety: openat only reads its arguments; O_NOFOLLOW refuses a symlink.
        let fd = unsafe {
            libc::openat(
                dir_fd,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // Safety: fd came from openat above and is not used again.
        unsafe { libc::close(fd) };
    }
    let mode = entry_mode(entry).map(|mode| mode & 0o1777).unwrap_or(0o755);
    directories.push((parts.to_vec(), mode));
    Ok(())
}

fn create_file(
    entry: &mut ::zip::read::ZipFile<'_, &mut File>,
    dir_fd: RawFd,
    name: &std::ffi::CString,
    path: &str,
) -> Result<()> {
    use std::io::Write as _;

    let fd = open_member_at(dir_fd, name)?;
    // Safety: fd came from openat just above and is owned here.
    let mut file = unsafe { File::from_raw_fd(fd) };
    let mode = entry_mode(entry)
        .map(|mode| mode & 0o777)
        .filter(|mode| *mode != 0)
        .unwrap_or(0o644);
    let size = entry.size();
    let mut limited = (&mut *entry).take(size.saturating_add(1));
    let copied = std::io::copy(&mut limited, &mut file)
        .with_context(|| format!("writing ZIP member {path:?}"))?;
    if copied != size {
        bail!("ZIP member {path:?} changed size while it was being unpacked");
    }
    file.flush()?;
    // the archive's mode applies, minus the bits that change identity
    // Safety: fchmod only reads the descriptor and the mode.
    if unsafe { libc::fchmod(file.as_raw_fd(), mode) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

fn create_symlink(
    entry: &mut ::zip::read::ZipFile<'_, &mut File>,
    dir_fd: RawFd,
    name: &std::ffi::CString,
    path: &str,
) -> Result<()> {
    let mut data = Vec::new();
    (&mut *entry)
        .take(4097)
        .read_to_end(&mut data)
        .with_context(|| format!("reading the link target of {path:?}"))?;
    if data.len() > 4096 {
        bail!("ZIP member {path:?} has an oversized link target");
    }
    let target = String::from_utf8(data)
        .map_err(|_| anyhow::anyhow!("ZIP member {path:?} has a non-UTF-8 link target"))?;
    ensure_link_stays_inside(path, &target)?;
    let target_c = std::ffi::CString::new(target)?;
    // Safety: symlinkat only reads both strings.
    let rc = unsafe { libc::symlinkat(target_c.as_ptr(), dir_fd, name.as_ptr()) };
    if rc != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(error.into());
        }
        // Safety: name and dir_fd are valid for the entry just created.
        if unsafe { libc::unlinkat(dir_fd, name.as_ptr(), 0) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // Safety: the same strings and directory descriptor as the first call.
        let retry = unsafe { libc::symlinkat(target_c.as_ptr(), dir_fd, name.as_ptr()) };
        if retry != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod zip_extra_capability_tests;
