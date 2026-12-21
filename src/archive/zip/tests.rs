use super::*;
use std::io::Write;

fn u16le(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn u32le(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn u64le(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn eocd(entries: u16, size: u32, offset: u32) -> Vec<u8> {
    let mut out = Vec::new();
    u32le(&mut out, 0x0605_4b50);
    u16le(&mut out, 0);
    u16le(&mut out, 0);
    u16le(&mut out, entries);
    u16le(&mut out, entries);
    u32le(&mut out, size);
    u32le(&mut out, offset);
    u16le(&mut out, 0);
    out
}

fn stored_zip(members: &[(&str, &[u8])]) -> Vec<u8> {
    let members: Vec<_> = members
        .iter()
        .map(|(name, body)| (*name, *body, 0o100644u32))
        .collect();
    stored_zip_with_modes(&members)
}

fn stored_zip_with_modes(members: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let mut archive = Vec::new();
    let mut central = Vec::new();
    for (name, body, mode) in members {
        let mode = *mode;
        let offset = archive.len() as u32;
        let body_len = body.len() as u32;
        let crc = crc32(body);

        u32le(&mut archive, 0x0403_4b50);
        u16le(&mut archive, 20);
        u16le(&mut archive, 0);
        u16le(&mut archive, 0);
        u16le(&mut archive, 0);
        u16le(&mut archive, 0);
        u32le(&mut archive, crc);
        u32le(&mut archive, body_len);
        u32le(&mut archive, body_len);
        u16le(&mut archive, name.len() as u16);
        u16le(&mut archive, 0);
        archive.extend_from_slice(name.as_bytes());
        archive.extend_from_slice(body);

        u32le(&mut central, 0x0201_4b50);
        u16le(&mut central, 0x031e);
        u16le(&mut central, 20);
        u16le(&mut central, 0);
        u16le(&mut central, 0);
        u16le(&mut central, 0);
        u16le(&mut central, 0);
        u32le(&mut central, crc);
        u32le(&mut central, body_len);
        u32le(&mut central, body_len);
        u16le(&mut central, name.len() as u16);
        u16le(&mut central, 0);
        u16le(&mut central, 0);
        u16le(&mut central, 0);
        u16le(&mut central, 0);
        u32le(&mut central, mode << 16);
        u32le(&mut central, offset);
        central.extend_from_slice(name.as_bytes());
    }
    let central_offset = archive.len() as u32;
    let central_size = central.len() as u32;
    archive.extend_from_slice(&central);
    archive.extend_from_slice(&eocd(members.len() as u16, central_size, central_offset));
    archive
}

fn zip64_with_entries(entries: u64) -> Vec<u8> {
    let mut out = Vec::new();
    u32le(&mut out, 0x0606_4b50);
    u64le(&mut out, 44);
    u16le(&mut out, 45);
    u16le(&mut out, 45);
    u32le(&mut out, 0);
    u32le(&mut out, 0);
    u64le(&mut out, entries);
    u64le(&mut out, entries);
    u64le(&mut out, 0);
    u64le(&mut out, 0);
    u32le(&mut out, 0x0706_4b50);
    u32le(&mut out, 0);
    u64le(&mut out, 0);
    u32le(&mut out, 1);
    let mut end = Vec::new();
    u32le(&mut end, 0x0605_4b50);
    u16le(&mut end, 0);
    u16le(&mut end, 0);
    u16le(&mut end, u16::MAX);
    u16le(&mut end, u16::MAX);
    u32le(&mut end, u32::MAX);
    u32le(&mut end, u32::MAX);
    u16le(&mut end, 0);
    out.extend_from_slice(&end);
    out
}

fn file(bytes: &[u8]) -> File {
    let mut file = tempfile::tempfile().expect("tempfile");
    file.write_all(bytes).expect("write");
    file.seek(SeekFrom::Start(0)).expect("seek");
    file
}

#[test]
fn preflight_rejects_an_oversized_central_directory() {
    let bytes = eocd(0, (MAX_CENTRAL_DIRECTORY_BYTES + 1) as u32, 0);
    let mut file = file(&bytes);
    let error = preflight(&mut file).expect_err("oversized directory accepted");
    assert!(format!("{error:#}").contains("central directory"));
}

#[test]
fn preflight_rejects_too_many_zip64_entries() {
    let bytes = zip64_with_entries(MAX_MEMBERS as u64 + 1);
    let mut file = file(&bytes);
    let error = preflight(&mut file).expect_err("too many entries accepted");
    assert!(format!("{error:#}").contains("more than"));
}

#[test]
fn open_rejects_duplicate_member_names() {
    let bytes = stored_zip(&[("same", b"one"), ("same", b"two")]);
    let mut file = file(&bytes);
    let error = match open(&mut file) {
        Ok(_) => panic!("duplicate names accepted"),
        Err(error) => error,
    };
    assert!(format!("{error:#}").contains("duplicate"));
}

#[test]
fn open_rejects_mismatched_local_and_central_headers() {
    let mut bytes = stored_zip(&[("file", b"data")]);
    let central_offset = bytes.len() - 22 - (46 + "file".len());
    bytes[central_offset + 16] ^= 0xff;
    let mut file = file(&bytes);
    let error = match open(&mut file) {
        Ok(_) => panic!("mismatched headers accepted"),
        Err(error) => error,
    };
    assert!(format!("{error:#}").contains("header inconsistency"));
}

#[test]
fn member_modes_preserves_an_advertised_setuid_bit() {
    let bytes = stored_zip_with_modes(&[("tool", b"#!/bin/sh\n", 0o104755)]);
    let mut file = file(&bytes);
    let members = member_modes(&mut file).expect("member modes");
    assert_ne!(members[0].mode & 0o4000, 0);
}

#[test]
fn unpack_strips_setuid_bits() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let bytes = stored_zip_with_modes(&[("tool", b"hi", 0o104755)]);
    let mut file = file(&bytes);
    unpack(&mut file, dir.path()).expect("unpacks");
    let mode = std::fs::metadata(dir.path().join("tool"))
        .expect("file")
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(mode & 0o6000, 0, "setuid or setgid survived: {mode:o}");
}

#[test]
fn member_modes_rejects_special_member_types() {
    let bytes = stored_zip_with_modes(&[("pipe", b"", 0o010644)]);
    let mut file = file(&bytes);
    let error = match member_modes(&mut file) {
        Ok(_) => panic!("FIFO member accepted"),
        Err(error) => error,
    };
    assert!(format!("{error:#}").contains("unsupported type"));
}

#[test]
fn path_budget_rejects_a_long_member_name() {
    let mut total = 0usize;
    let path = "a".repeat(MAX_MEMBER_PATH_BYTES + 1);
    let error = check_path_budget(&path, &mut total).expect_err("long path accepted");
    assert!(format!("{error:#}").contains("longer than"));
}

#[test]
fn path_budget_rejects_an_oversized_total() {
    let mut total = MAX_TOTAL_PATH_BYTES;
    let error = check_path_budget("a", &mut total).expect_err("oversized total accepted");
    assert!(format!("{error:#}").contains("exceed"));
}
