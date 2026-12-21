use super::{dependency_order, private_store_copy};
use crate::store::deb::metadata_from_control;

#[test]
fn orders_store_batch_dependencies_first() {
    let nginx = metadata_from_control("Package: nginx\nVersion: 1\nDepends: nginx-common (= 1)\n")
        .expect("nginx metadata");
    let common =
        metadata_from_control("Package: nginx-common\nVersion: 1\n").expect("common metadata");
    assert_eq!(dependency_order(&[nginx, common]), vec![1, 0]);
}

#[test]
fn the_store_copy_is_stable_and_keeps_the_sidecar() {
    let dir = tempfile::tempdir().expect("tempdir");
    let archive = dir.path().join("app.deb");
    std::fs::write(&archive, b"first").expect("archive");
    std::fs::write(archive.with_extension("deb.sha256"), b"pin").expect("sidecar");
    let copy = private_store_copy(&archive).expect("copy");
    std::fs::write(&archive, b"second").expect("replace original");
    assert_eq!(
        std::fs::read(copy.archive.as_path()).expect("copied bytes"),
        b"first"
    );
    assert_eq!(
        std::fs::read_to_string(copy.archive.with_extension("deb.sha256")).expect("sidecar"),
        "pin"
    );
}
