use super::*;
use std::os::unix::fs::symlink;

#[test]
fn host_target_resolves_symlinked_directory() {
    let work = tempfile::tempdir().expect("tempdir");
    let real = work.path().join("real");
    std::fs::create_dir(&real).expect("real");
    let link = work.path().join("link");
    symlink("real", &link).expect("link");
    assert_eq!(
        host_target(&link).expect("target"),
        std::fs::canonicalize(&real).expect("canonical")
    );
}

#[test]
fn host_target_rejects_non_directory() {
    let work = tempfile::tempdir().expect("tempdir");
    let file = work.path().join("file");
    std::fs::write(&file, b"x").expect("file");
    assert!(host_target(&file).is_none());
}
