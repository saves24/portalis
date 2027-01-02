//! RPM header structure parsing and tag access.

use anyhow::{bail, Result};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};

use super::super::capabilities::parse_capability_text;
use super::constants::*;

#[derive(Debug)]
pub(crate) struct Header {
    pub(in crate::distro::rpm) entries: BTreeMap<u32, HeaderEntry>,
    pub(in crate::distro::rpm) data: Vec<u8>,
}

#[derive(Debug)]
pub(crate) struct HeaderEntry {
    pub(in crate::distro::rpm) kind: u32,
    pub(in crate::distro::rpm) offset: u32,
    pub(in crate::distro::rpm) count: u32,
}

pub(in crate::distro::rpm) fn read_header(file: &mut std::fs::File) -> Result<(Header, u64)> {
    let mut fixed = [0u8; 16];
    file.read_exact(&mut fixed)?;
    if fixed[..4] != RPM_HEADER {
        bail!("RPM header has a bad magic");
    }
    let index_count = be32(&fixed[8..12]) as usize;
    let data_size = be32(&fixed[12..16]) as usize;
    if index_count > 1_000_000 || data_size > MAX_HEADER_DATA {
        bail!("RPM header is too large");
    }
    let mut index = vec![0u8; index_count.saturating_mul(16)];
    file.read_exact(&mut index)?;
    let mut data = vec![0u8; data_size];
    file.read_exact(&mut data)?;
    let mut entries = BTreeMap::new();
    for chunk in index.as_chunks::<16>().0 {
        let tag = be32(&chunk[0..4]);
        let kind = be32(&chunk[4..8]);
        let offset = be32(&chunk[8..12]);
        let count = be32(&chunk[12..16]);
        if offset as usize >= data.len() && data_size > 0 {
            bail!("RPM header entry points outside its data");
        }
        entries.insert(
            tag,
            HeaderEntry {
                kind,
                offset,
                count,
            },
        );
    }
    Ok((
        Header { entries, data },
        (16 + index_count * 16 + data_size) as u64,
    ))
}

pub(in crate::distro::rpm) fn skip_alignment(file: &mut std::fs::File, size: u64) -> Result<()> {
    let padding = (8 - size % 8) % 8;
    if padding > 0 {
        file.seek(SeekFrom::Current(padding as i64))?;
    }
    Ok(())
}

impl Header {
    pub(in crate::distro::rpm) fn string(&self, tag: u32) -> Option<String> {
        let entry = self.entries.get(&tag)?;
        if entry.kind != 6 {
            return None;
        }
        let start = entry.offset as usize;
        let rest = self.data.get(start..)?;
        let end = rest.iter().position(|byte| *byte == 0)?;
        String::from_utf8(rest[..end].to_vec()).ok()
    }

    pub(in crate::distro::rpm) fn string_array(&self, tag: u32) -> Option<Vec<String>> {
        let entry = self.entries.get(&tag)?;
        if entry.kind != 8 {
            return None;
        }
        let mut values = Vec::new();
        let mut offset = entry.offset as usize;
        if entry.count as usize > self.data.len().saturating_sub(offset) {
            return None;
        }
        for _ in 0..entry.count {
            let rest = self.data.get(offset..)?;
            let end = rest.iter().position(|byte| *byte == 0)?;
            values.push(String::from_utf8(rest[..end].to_vec()).ok()?);
            offset += end + 1;
        }
        Some(values)
    }

    /// Reads RPM file-capability metadata.
    pub(in crate::distro::rpm) fn file_capabilities(
        &self,
        files: &[crate::archive::RpmPayloadFile],
    ) -> Result<std::collections::BTreeMap<String, Vec<u8>>> {
        let xattr_dict = if self.entries.contains_key(&TAG_XATTRSDICT) {
            self.string_array(TAG_XATTRSDICT).ok_or_else(|| {
                anyhow::anyhow!("RPM xattr dictionary metadata (tag {TAG_XATTRSDICT}) is malformed")
            })?
        } else {
            Vec::new()
        };
        let dict_declares_capability = xattr_dict
            .iter()
            .any(|name| name.trim() == "security.capability");
        if self.entries.contains_key(&TAG_FILEXATTRSX) {
            let entry = self.entries.get(&TAG_FILEXATTRSX).expect("checked tag");
            if entry.kind != 4 {
                bail!(
                    "RPM file xattr metadata has unexpected type {} (tag {TAG_FILEXATTRSX})",
                    entry.kind
                );
            }
            if entry.count > 0 {
                let start = entry.offset as usize;
                let bytes = (entry.count as usize)
                    .checked_mul(4)
                    .ok_or_else(|| anyhow::anyhow!("RPM file xattr metadata size overflows"))?;
                let end = start
                    .checked_add(bytes)
                    .ok_or_else(|| anyhow::anyhow!("RPM file xattr metadata offset overflows"))?;
                if self.data.get(start..end).is_none() {
                    bail!("RPM file xattr metadata is truncated or malformed");
                }
                if dict_declares_capability {
                    bail!("RPM package declares security.capability xattr metadata");
                }
                if xattr_dict.is_empty() {
                    bail!(
                        "RPM file xattr metadata is present without an xattr dictionary; cannot inspect it safely"
                    );
                }
                bail!(
                    "RPM file xattr metadata is present but its values cannot be safely interpreted; refusing"
                );
            }
        }
        if dict_declares_capability {
            bail!("RPM xattr dictionary declares security.capability; refusing");
        }
        let mut capabilities = std::collections::BTreeMap::new();
        let values = if self.entries.contains_key(&TAG_FILECAPS) {
            self.string_array(TAG_FILECAPS).ok_or_else(|| {
                anyhow::anyhow!("RPM package has malformed file capability metadata")
            })?
        } else {
            Vec::new()
        };
        if values.len() != files.len() {
            if values.iter().all(|value| value.trim().is_empty()) {
                return Ok(capabilities);
            }
            bail!("RPM file capability metadata does not match the file list");
        }
        for (file, value) in files.iter().zip(values.iter()) {
            let text = value.trim();
            if text.is_empty() {
                continue;
            }
            capabilities.insert(file.path.clone(), parse_capability_text(text)?);
        }
        Ok(capabilities)
    }

    pub(in crate::distro::rpm) fn int16_array(&self, tag: u32) -> Option<Vec<u16>> {
        let entry = self.entries.get(&tag)?;
        if entry.kind != 3 {
            return None;
        }
        let start = entry.offset as usize;
        let end = start.checked_add(entry.count as usize * 2)?;
        let data = self.data.get(start..end)?;
        Some(
            data.as_chunks::<2>()
                .0
                .iter()
                .map(|chunk| u16::from_be_bytes([chunk[0], chunk[1]]))
                .collect(),
        )
    }

    pub(in crate::distro::rpm) fn int64_array(&self, tag: u32) -> Option<Vec<u64>> {
        let entry = self.entries.get(&tag)?;
        if entry.kind != 5 {
            return None;
        }
        let start = entry.offset as usize;
        let end = start.checked_add(entry.count as usize * 8)?;
        let data = self.data.get(start..end)?;
        Some(
            data.as_chunks::<8>()
                .0
                .iter()
                .map(|chunk| {
                    u64::from_be_bytes([
                        chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6],
                        chunk[7],
                    ])
                })
                .collect(),
        )
    }

    pub(in crate::distro::rpm) fn int32_array(&self, tag: u32) -> Option<Vec<u32>> {
        let entry = self.entries.get(&tag)?;
        if entry.kind != 4 {
            return None;
        }
        let start = entry.offset as usize;
        let end = start.checked_add(entry.count as usize * 4)?;
        let data = self.data.get(start..end)?;
        Some(
            data.as_chunks::<4>()
                .0
                .iter()
                .map(|chunk| be32(chunk))
                .collect(),
        )
    }
}

pub(in crate::distro::rpm) fn be32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}
