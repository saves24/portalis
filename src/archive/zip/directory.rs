//! ZIP central directory parsing helpers.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

use anyhow::{bail, Result};

use super::{
    Directory, EOCD_SIGNATURE, MAX_ARCHIVE_BYTES, MAX_CENTRAL_DIRECTORY_BYTES,
    ZIP64_EOCD_SIGNATURE, ZIP64_LOCATOR_SIGNATURE,
};
use crate::archive::budget::MAX_MEMBERS;

pub(super) fn le_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

pub(super) fn le_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

pub(super) fn le_u64(bytes: &[u8], offset: usize) -> u64 {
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

pub(super) fn preflight(source: &mut File) -> Result<()> {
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

/// Reads the EOCD and, when needed, the ZIP64 EOCD.
pub(super) fn directory_info(source: &mut File, length: u64) -> Result<Directory> {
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

pub(super) fn has_zip64_locator(source: &mut File, eocd_offset: u64) -> Result<bool> {
    let Some(locator_offset) = eocd_offset.checked_sub(20) else {
        return Ok(false);
    };
    let mut signature = [0u8; 4];
    source.seek(SeekFrom::Start(locator_offset))?;
    source.read_exact(&mut signature)?;
    Ok(signature == ZIP64_LOCATOR_SIGNATURE)
}

pub(super) fn zip64_directory(
    source: &mut File,
    length: u64,
    eocd_offset: u64,
) -> Result<Directory> {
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
