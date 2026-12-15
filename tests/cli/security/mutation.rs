use super::*;

/// Bytes flipped across a valid archive end in a refusal or an install, never
/// in a crash: the parser and the unpacker may reject anything they cannot read.
#[test]
fn a_mutated_archive_never_crashes_the_cli() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let rounds: usize = std::env::var("PORTALIS_FUZZ_ROUNDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(40);
    let archive = fixture(
        &sb,
        "mutated",
        "1.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/bin && cp payload.txt $DESTDIR$PREFIX/bin/mutated",
    );
    // the plain tar reaches the header parser; the gzip one stops at the stream
    let plain_dir = sb.root.join("fixtures/plain");
    fs::create_dir_all(&plain_dir).expect("plain dir");
    fs::write(plain_dir.join("payload.txt"), b"payload\n").expect("payload");
    let plain = sb.root.join("fixtures/mutated-case-1.0.tar");
    let packed = Command::new("tar")
        .arg("-cf")
        .arg(&plain)
        .arg("-C")
        .arg(&plain_dir)
        .arg("payload.txt")
        .output()
        .expect("running tar");
    assert!(packed.status.success(), "tar failed: {packed:?}");

    for (label, original, file_name) in [
        (
            "tar",
            fs::read(&plain).expect("plain tar"),
            "mutated-case-1.0.tar",
        ),
        (
            "tar.gz",
            fs::read(&archive).expect("archive"),
            "mutated-case-1.0.tar.gz",
        ),
    ] {
        let path = sb.root.join(format!("fixtures/{file_name}"));
        let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
        for round in 0..rounds {
            let mut bytes = original.clone();
            for _ in 0..8 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let index = (seed as usize) % bytes.len();
                bytes[index] = (seed >> 32) as u8;
            }
            fs::write(&path, &bytes).expect("write case");
            let out = sb.run(&["install", path.to_str().unwrap()]);
            let code = out.status.code();
            assert!(
                code == Some(0) || code == Some(1),
                "{label} round {round} ended with {code:?} instead of a refusal: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

/// Rewrites one header field of a member and repairs the header checksum.
fn field_mutation(tar: &[u8], offset: usize, value: &[u8], length: usize) -> Vec<u8> {
    let mut bytes = tar.to_vec();
    let start = offset;
    let end = start + length;
    for byte in &mut bytes[start..end] {
        *byte = 0;
    }
    bytes[start..start + value.len()].copy_from_slice(value);
    for byte in &mut bytes[148..156] {
        *byte = b' ';
    }
    let sum: u32 = bytes[..512].iter().map(|byte| *byte as u32).sum();
    let text = format!("{sum:06o}\0 ");
    bytes[148..156].copy_from_slice(text.as_bytes());
    bytes
}

/// Fields the parser reads are changed one at a time: every case ends in a
/// refusal or an install, and none may crash.

#[test]
fn a_mutated_header_field_never_crashes_the_cli() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let mut tar = raw_tar(&[("payload.txt", b"payload\n")]);
    // pad to a whole member plus a terminator, as a real archive is
    tar.resize(tar.len().div_ceil(1024) * 1024, 0);
    let path = sb.root.join("fixtures/field-1.0.tar");
    fs::create_dir_all(path.parent().expect("fixtures")).expect("fixtures");

    let cases: [(&str, usize, &[u8], usize); 8] = [
        ("name", 0, b"../../etc/shadow", 100),
        ("mode", 100, b"0000009\0", 8),
        ("size", 124, b"99999999999\0", 12),
        ("typeflag", 156, b"5", 1),
        ("linkname", 157, b"../../../etc/passwd", 100),
        ("long name", 0, &[b'a'; 100], 100),
        ("gid", 116, b"7777777\0", 8),
        ("mtime", 136, b"77777777777\0", 12),
    ];
    for (label, offset, value, length) in cases {
        fs::write(&path, field_mutation(&tar, offset, value, length)).expect("write case");
        let out = sb.run(&["install", path.to_str().unwrap()]);
        let code = out.status.code();
        assert!(
            code == Some(0) || code == Some(1),
            "{label} ended with {code:?} instead of a refusal: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
