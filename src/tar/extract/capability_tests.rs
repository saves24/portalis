use super::extract;
use std::io::Cursor;

fn tar_header(name: &str, size: usize, typeflag: u8) -> [u8; 512] {
    let mut header = [0u8; 512];
    let name_bytes = name.as_bytes();
    header[..name_bytes.len().min(100)].copy_from_slice(&name_bytes[..name_bytes.len().min(100)]);
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    header[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = typeflag;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    header
}

fn capability_value() -> Vec<u8> {
    let mut value = vec![0u8; 20];
    value[..4].copy_from_slice(&0x0200_0001u32.to_le_bytes());
    value[4..8].copy_from_slice(&(1u32 << 13).to_le_bytes());
    value
}

fn pax_body(key: &[u8], value: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    let mut length = 1usize;
    loop {
        let total = format!("{length} ").len() + key.len() + 1 + value.len() + 1;
        if total == length {
            break;
        }
        length = total;
    }
    body.extend_from_slice(format!("{length} ").as_bytes());
    body.extend_from_slice(key);
    body.push(b'=');
    body.extend_from_slice(value);
    body.push(b'\n');
    body
}

#[test]
fn captures_tar_pax_security_capability_without_setting_xattr() {
    let value = capability_value();
    let body = pax_body(b"SCHILY.xattr.security.capability", &value);
    let mut archive = Vec::new();
    archive.extend_from_slice(&tar_header("PaxHeaders/app", body.len(), b'x'));
    archive.extend_from_slice(&body);
    archive.resize(512 + body.len().div_ceil(512) * 512, 0);
    archive.extend_from_slice(&tar_header("app", 4, b'0'));
    archive.extend_from_slice(b"test");
    archive.resize(archive.len() + 512 - 4, 0);
    archive.extend_from_slice(&[0u8; 1024]);

    let members = crate::tar::members(&mut Cursor::new(archive.clone())).unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].capability.as_deref(), Some(value.as_slice()));

    let work = tempfile::tempdir().unwrap();
    extract(&mut Cursor::new(archive), work.path()).unwrap();
    let state = crate::file_capability::inspect_regular_path(&work.path().join("app"));
    assert!(state.is_absent(), "{}", state.description());
}

#[test]
fn rejects_invalid_tar_pax_security_capability_value() {
    let body = pax_body(b"SCHILY.xattr.security.capability", b"\x01\x00\x00\x02");
    let mut archive = Vec::new();
    archive.extend_from_slice(&tar_header("PaxHeaders/app", body.len(), b'x'));
    archive.extend_from_slice(&body);
    archive.resize(512 + body.len().div_ceil(512) * 512, 0);
    archive.extend_from_slice(&[0u8; 1024]);
    let work = tempfile::tempdir().unwrap();
    let error = extract(&mut Cursor::new(archive), work.path()).unwrap_err();
    assert!(error.to_string().contains("security.capability"), "{error}");
}
