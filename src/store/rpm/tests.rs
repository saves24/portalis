use super::{drain_decompressor_tail, extract_payload};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

#[test]
fn a_short_trailer_is_accepted() {
    let mut stream = std::io::repeat(0u8).take(4096);
    drain_decompressor_tail(&mut stream).expect("short trailer");
}

#[test]
fn a_trailer_over_the_limit_is_rejected() {
    let limit = 16 * 1024 * 1024;
    let mut stream = std::io::repeat(0u8).take(limit + 1);
    assert!(drain_decompressor_tail(&mut stream).is_err());
}
#[test]
fn rpm_v6_fixture_extracts_payload_and_metadata() {
    let fixture =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rpm-v6-fixture.rpm");
    let package = crate::distro::rpm::read_package(&fixture).expect("RPM v6 header");
    assert_eq!(package.metadata.name, "portalis-v6-fixture");
    assert_eq!(package.files.len(), 7);
    assert!(package.metadata.depends.is_empty());
    let work = tempfile::tempdir().unwrap();
    extract_payload(&fixture, &package, work.path()).expect("RPM v6 payload");
    let data = work.path().join("opt/portalis-v6-fixture/data.txt");
    let hardlink = work.path().join("opt/portalis-v6-fixture/hardlink.txt");
    assert_eq!(std::fs::read(&data).unwrap(), b"payload-data\n");
    assert_eq!(std::fs::read(&hardlink).unwrap(), b"payload-data\n");
    assert_eq!(
        std::fs::metadata(&data).unwrap().ino(),
        std::fs::metadata(&hardlink).unwrap().ino()
    );
    assert_eq!(
        std::fs::metadata(&data).unwrap().permissions().mode() & 0o777,
        0o644
    );
    let binary = work.path().join("usr/bin/portalis-v6-fixture");
    assert_eq!(
        std::fs::metadata(&binary).unwrap().permissions().mode() & 0o777,
        0o755
    );
    let output = std::process::Command::new(&binary).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&output.stdout), "v6-ok\n");
    assert_eq!(
        std::fs::read_link(work.path().join("usr/bin/portalis-v6-fixture-link")).unwrap(),
        std::path::Path::new("/usr/bin/portalis-v6-fixture")
    );
    assert!(work.path().join("opt/portalis-v6-fixture/subdir").is_dir());
    assert_eq!(
        std::fs::read_to_string(work.path().join("etc/portalis-v6-fixture.conf")).unwrap(),
        "config=1\n"
    );
}
