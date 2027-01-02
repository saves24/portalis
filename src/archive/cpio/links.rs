use anyhow::Result;
use std::io::{Read, Write};

use super::HEADER;

pub(super) fn skip_padding<R: Read>(reader: &mut R, size: usize) -> Result<()> {
    let padding = (4 - size % 4) % 4;
    let mut bytes = [0u8; 3];
    reader.read_exact(&mut bytes[..padding])?;
    Ok(())
}

pub(super) fn skip_name_padding<R: Read>(reader: &mut R, namesize: usize) -> Result<()> {
    let padding = (4 - (HEADER + namesize) % 4) % 4;
    let mut bytes = [0u8; 3];
    reader.read_exact(&mut bytes[..padding])?;
    Ok(())
}

pub(super) fn copy_exact<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    size: u64,
) -> Result<()> {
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
