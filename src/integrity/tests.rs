use super::{inspect, sidecar_path};
use std::fs;

fn fixture(contents: &[u8], pin: Option<String>) -> std::path::PathBuf {
    let dir = tempfile::tempdir().expect("tempdir");
    let archive = dir.keep().join("app.deb");
    fs::write(&archive, contents).expect("archive");
    if let Some(pin) = pin {
        fs::write(sidecar_path(&archive), format!("{pin}  app.deb\n")).expect("sidecar");
    }
    archive
}

#[test]
fn a_matching_pin_is_accepted() {
    let archive = fixture(b"archive", None);
    let digest = crate::util::sha256_file(&archive).expect("digest");
    fs::write(sidecar_path(&archive), &digest).expect("sidecar");
    let found = inspect(&archive).expect("trusted");
    assert_eq!(found.sha256, digest);
}

#[test]
fn a_missing_pin_is_allowed_and_reported() {
    let archive = fixture(b"archive", None);
    let found = inspect(&archive).expect("unpinned archive");
    assert_eq!(
        found.sha256,
        crate::util::sha256_file(&archive).expect("digest")
    );
}

#[test]
fn a_mismatched_pin_is_refused() {
    let archive = fixture(b"archive", Some("0".repeat(64)));
    assert!(inspect(&archive).is_err());
}

#[test]
fn a_malformed_pin_is_refused() {
    let archive = fixture(b"archive", Some("not-a-digest".into()));
    assert!(inspect(&archive).is_err());
}

#[test]
fn a_bsd_style_pin_is_parsed() {
    let archive = fixture(b"archive", None);
    let digest = crate::util::sha256_file(&archive).expect("digest");
    fs::write(
        sidecar_path(&archive),
        format!("SHA256 (app.deb) = {digest}\n"),
    )
    .expect("sidecar");
    let found = inspect(&archive).expect("trusted");
    assert_eq!(found.sha256, digest);
}
