//! ZIP extra field and capability scanning.

use std::fs::File;

use anyhow::{bail, Result};

use super::KNOWN_ZIP_EXTRA_IDS;

pub(super) fn zip_extra_contains_capability(payload: &[u8]) -> bool {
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

pub(crate) fn scan_zip_extra_data(data: &[u8], member: &str) -> Result<()> {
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

pub(super) fn inspect_zip_extra_fields(entry: &::zip::read::ZipFile<'_, &mut File>) -> Result<()> {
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
