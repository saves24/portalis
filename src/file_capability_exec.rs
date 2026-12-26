//! Exec-bit decoding of validated `security.capability` values.
//!
//! Compiled into both the library (test-only, via `file_capability.rs`) and
//! pstratum (via `#[path]`).

use crate::file_capability::validate_capability_xattr;
use anyhow::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExecCapabilities {
    pub(crate) effective: bool,
    pub(crate) permitted: [u32; 2],
    pub(crate) inheritable: [u32; 2],
    pub(crate) rootid: u32,
}

pub(crate) fn exec_capabilities(data: &[u8]) -> Result<ExecCapabilities> {
    validate_capability_xattr(data)
        .map_err(|reason| anyhow::anyhow!("security.capability metadata is invalid: {reason}"))?;
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let revision = magic & 0xff00_0000;
    let effective = magic & 0x0000_0001 != 0;
    let word = |offset: usize| -> u32 {
        if data.len() >= offset + 4 {
            u32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ])
        } else {
            0
        }
    };
    let permitted = [word(4), if revision >= 0x0200_0000 { word(12) } else { 0 }];
    let inheritable = [word(8), if revision >= 0x0200_0000 { word(16) } else { 0 }];
    let rootid = if revision >= 0x0300_0000 { word(20) } else { 0 };
    Ok(ExecCapabilities {
        effective,
        permitted,
        inheritable,
        rootid,
    })
}
