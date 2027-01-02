//! Reading ZIP archives without trusting their member names.
use ::zip::System;
use anyhow::{bail, Context, Result};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::path::Path;

mod directory;
mod extra;
use super::extract::{create_member_file, DirectoryMetadata, Extractor};
use super::fd::create_symlink_at;
use super::stream::MemberMode;
use crate::archive::budget::MAX_MEMBERS;
use directory::preflight;
use extra::inspect_zip_extra_fields;

/// ZIP local, empty-archive, and spanned markers.
pub(crate) fn is_zip(magic: &[u8]) -> bool {
    magic.starts_with(b"PK\x03\x04")
        || magic.starts_with(b"PK\x05\x06")
        || magic.starts_with(b"PK\x07\x08")
}

pub(super) const EOCD_SIGNATURE: [u8; 4] = *b"PK\x05\x06";
pub(super) const ZIP64_LOCATOR_SIGNATURE: [u8; 4] = *b"PK\x06\x07";
pub(super) const ZIP64_EOCD_SIGNATURE: [u8; 4] = *b"PK\x06\x06";

/// Upper bounds for archive size and central directory.
pub(super) const MAX_ARCHIVE_BYTES: u64 = 8 * 1024 * 1024 * 1024;
pub(super) const MAX_CENTRAL_DIRECTORY_BYTES: u64 = 64 * 1024 * 1024;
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

/// Recover setuid/setgid/sticky bits from raw external attributes.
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

pub(super) const KNOWN_ZIP_EXTRA_IDS: &[u16] = &[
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
            gid: None,
            gname: None,
            capability: None,
        });
    }
    Ok(members)
}

/// Unpacks every member below `dest`.
pub(crate) fn unpack(source: &mut File, dest: &Path) -> Result<()> {
    let mut archive = open(source)?;
    let mut extractor = Extractor::new(dest)?;
    let mut path_bytes = 0usize;

    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        if entry.encrypted() {
            bail!("encrypted ZIP members are not supported");
        }
        let path = entry.name()?.into_owned();
        check_path_budget(&path, &mut path_bytes)?;
        let kind = entry_kind(&entry, &path)?;
        let parts = extractor.claim(&path, entry.size(), "archive")?;
        let Some(prepared) = extractor.prepare(parts, kind == MemberKind::Dir, &path)? else {
            continue;
        };

        match kind {
            MemberKind::Dir => {
                extractor.create_directory(
                    prepared.dir.as_raw_fd(),
                    &prepared.name,
                    DirectoryMetadata {
                        parts: prepared.parts.clone(),
                        mode: entry_mode(&entry)
                            .map(|mode| mode & 0o1777)
                            .unwrap_or(0o755),
                        mtime: None,
                        uid: None,
                        gid: None,
                    },
                )?;
            }
            MemberKind::Symlink => {
                let mut data = Vec::new();
                (&mut entry)
                    .take(4097)
                    .read_to_end(&mut data)
                    .with_context(|| format!("reading the link target of {path:?}"))?;
                if data.len() > 4096 {
                    bail!("ZIP member {path:?} has an oversized link target");
                }
                let target = String::from_utf8(data).map_err(|_| {
                    anyhow::anyhow!("ZIP member {path:?} has a non-UTF-8 link target")
                })?;
                create_symlink_at(
                    prepared.dir.as_raw_fd(),
                    &prepared.name,
                    &path,
                    &target,
                    None,
                    None,
                    None,
                )?;
            }
            MemberKind::File => {
                create_file(&mut entry, prepared.dir.as_raw_fd(), &prepared.name, &path)?;
            }
        }
    }

    extractor.finish(dest)?;
    Ok(())
}

fn create_file(
    entry: &mut ::zip::read::ZipFile<'_, &mut File>,
    dir_fd: std::os::fd::RawFd,
    name: &std::ffi::CString,
    path: &str,
) -> Result<()> {
    use std::io::Write as _;

    let mode = entry_mode(entry)
        .map(|mode| mode & 0o777)
        .filter(|mode| *mode != 0)
        .unwrap_or(0o644);
    let size = entry.size();
    create_member_file(dir_fd, name, mode, None, None, None, |file| {
        let mut limited = (&mut *entry).take(size.saturating_add(1));
        let copied = std::io::copy(&mut limited, file)
            .with_context(|| format!("writing ZIP member {path:?}"))?;
        if copied != size {
            bail!("ZIP member {path:?} changed size while it was being unpacked");
        }
        file.flush()?;
        Ok(())
    })
}

