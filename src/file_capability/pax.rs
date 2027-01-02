//! PAX record parsing for `security.capability` metadata.

use super::validate_capability_xattr;
use crate::pax::next_pax_record;
use anyhow::{bail, Result};

/// Extracts and validates `security.capability` from raw PAX records.
pub(crate) fn pax_body_security_capability(body: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut cursor = 0;
    let mut found: Option<Vec<u8>> = None;
    while let Some(record) = next_pax_record(body, &mut cursor) {
        if !record.has_separator || record.key.is_empty() {
            continue;
        }
        if is_security_capability_key(record.key) {
            let value = record.value;
            let decoded = if validate_capability_xattr(value).is_ok() {
                value.to_vec()
            } else if let Some(decoded) = decode_base64(value) {
                validate_capability_xattr(&decoded)
                    .map_err(|reason| {
                        anyhow::anyhow!("security.capability PAX xattr is invalid: {reason}")
                    })
                    .map(|()| decoded)?
            } else {
                let reason = validate_capability_xattr(value)
                    .err()
                    .unwrap_or("invalid value");
                bail!("security.capability PAX xattr is invalid: {reason}");
            };
            match &found {
                Some(existing) if existing != &decoded => {
                    bail!("archive carries conflicting security.capability PAX xattrs");
                }
                _ => found = Some(decoded),
            }
        }
    }
    Ok(found)
}

pub(crate) fn is_security_capability_key(key: &[u8]) -> bool {
    key == b"security.capability" || key.ends_with(b"xattr.security.capability")
}



fn decode_base64(value: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0u8;
    for byte in value.iter().copied() {
        if byte == b'=' || byte.is_ascii_whitespace() {
            continue;
        }
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(digit);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}
