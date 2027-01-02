//! Reading individual members or the member list without unpacking.

use anyhow::{bail, Result};
use std::io::Read;

use super::cursor::Cursor;
use super::parse::{padding, skip_bytes};
use super::types::{Kind, Member};
use crate::archive::budget::ArchiveBudget;

/// Reads the first regular member whose path equals `want`, without unpacking
/// anything else. Used to read a package's metadata before installing it.
pub fn read_member<R: Read>(reader: &mut R, want: &str) -> Result<Option<Vec<u8>>> {
    let mut cursor = Cursor::new(reader);
    let mut budget = ArchiveBudget::new();
    while let Some(member) = cursor.next()? {
        budget.add_bytes(member.size, "archive")?;
        let path = member
            .path
            .trim_start_matches("./")
            .trim_start_matches('/')
            .to_string();
        if member.kind == Kind::File && path == want {
            // A header may claim any size; metadata files are small.
            const MAX_MEMBER_BYTES: u64 = 8 * 1024 * 1024;
            if member.size > MAX_MEMBER_BYTES {
                bail!(
                    "member {path} claims {} bytes; metadata that large is refused",
                    member.size
                );
            }
            let mut data = vec![0u8; member.size as usize];
            cursor.reader.read_exact(&mut data)?;
            skip_bytes(&mut cursor.reader, padding(member.size))?;
            return Ok(Some(data));
        }
        if member.size > 0 {
            cursor.skip_data(member.size)?;
        }
    }
    Ok(None)
}

/// Reads every header in the archive, skipping file contents. Used to inspect
/// member modes before an import is accepted.
pub fn members<R: Read>(reader: &mut R) -> Result<Vec<Member>> {
    let mut cursor = Cursor::new(reader);
    let mut found = Vec::new();
    let mut budget = ArchiveBudget::new();
    while let Some(member) = cursor.next()? {
        budget.add_bytes(member.size, "archive")?;
        if member.size > 0 {
            cursor.skip_data(member.size)?;
        }
        found.push(member);
    }
    Ok(found)
}
