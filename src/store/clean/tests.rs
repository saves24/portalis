use super::*;
use crate::store::layout;

#[test]
fn keeps_all_versions_when_no_launcher_identifies_the_active_one() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    let archive_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let id = layout::store_id("app", "1", archive_sha256);
    let directory = layout::directory(&paths, &id);
    std::fs::create_dir_all(&directory).unwrap();
    let plan = crate::store::plan::empty_test_plan();
    layout::write_manifest_at(
        &layout::manifest(&paths, &id),
        &id,
        archive_sha256.into(),
        None,
        &plan,
    )
    .unwrap();

    clean(&paths, true).unwrap();

    assert!(directory.exists());
    assert!(layout::read_manifest(&paths, &id).is_ok());
}

#[test]
fn clean_reclaims_orphan_cas_objects_without_stores() {
    use std::os::unix::fs::PermissionsExt;
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    let cas = layout::cas(&paths);
    std::fs::create_dir_all(&cas).unwrap();
    std::fs::set_permissions(&cas, std::fs::Permissions::from_mode(0o700)).unwrap();
    let orphan = cas.join("e".repeat(64));
    std::fs::write(&orphan, b"orphan").unwrap();
    std::fs::set_permissions(&orphan, std::fs::Permissions::from_mode(0o400)).unwrap();

    clean(&paths, true).unwrap();

    assert!(!orphan.exists());
}

#[test]
fn clean_refuses_to_delete_while_a_manifest_is_corrupt() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    let directory = layout::stores(&paths)
        .join("app")
        .join("app-1@aaaaaaaaaaaa");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join("manifest.json"), b"corrupt").unwrap();

    let error = clean(&paths, true).unwrap_err();

    assert!(format!("{error:#}").contains("manifest"), "{error:#}");
    assert!(directory.exists());
}
