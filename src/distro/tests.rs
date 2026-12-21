use super::*;

#[test]
fn a_private_copy_keeps_the_checksum_sidecar() {
    let dir = tempfile::tempdir().expect("tempdir");
    let archive = dir.path().join("app.deb");
    std::fs::write(&archive, b"archive").expect("archive");
    let pin = "a".repeat(64);
    std::fs::write(archive.with_extension("deb.sha256"), &pin).expect("sidecar");
    let copy = copy_package(&archive, "package.deb").expect("copy");
    let sidecar = copy.archive.with_extension("deb.sha256");
    assert_eq!(
        std::fs::read_to_string(sidecar).expect("copied sidecar"),
        pin
    );
}

#[test]
fn a_dangling_sidecar_symlink_is_not_ignored() {
    let dir = tempfile::tempdir().expect("tempdir");
    let archive = dir.path().join("app.deb");
    std::fs::write(&archive, b"archive").expect("archive");
    std::os::unix::fs::symlink("missing.sha256", archive.with_extension("deb.sha256"))
        .expect("sidecar symlink");
    assert!(copy_package(&archive, "package.deb").is_err());
}

#[test]
fn reads_id_and_id_like() {
    let ids = os_release_ids(
        "NAME=\"Arch Linux\"\nID=arch\nID_LIKE=\"arch\"\nPRETTY_NAME=\"Arch Linux\"\n",
    );
    assert_eq!(ids, vec!["arch", "arch"]);
}

#[test]
fn chooses_adapter_by_identifier() {
    assert_eq!(native_kind(&["debian".into()]), Some(NativeKind::Dpkg));
    assert_eq!(native_kind(&["arch".into()]), Some(NativeKind::Pacman));
    assert_eq!(native_kind(&["fedora".into()]), Some(NativeKind::Rpm));
    assert_eq!(native_kind(&["alpine".into()]), Some(NativeKind::Apk));
    assert_eq!(native_kind(&["unknown".into()]), None);
}
