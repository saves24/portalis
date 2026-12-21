use super::*;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

fn temp_store(name: &str) -> (tempfile::TempDir, CasStore) {
    let work = tempfile::tempdir().unwrap();
    let root = work.path().join(name);
    (work, CasStore::new(root))
}

#[test]
fn cas_root_and_objects_are_private_and_legacy_objects_migrate() {
    let (_work, store) = temp_store("cas");
    let source = _work.path().join("source");
    fs::write(&source, b"data").unwrap();
    let hash = store.add_file(&source).unwrap();
    assert_eq!(
        fs::symlink_metadata(store.root())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let object = store.root().join(&hash);
    assert_eq!(
        fs::symlink_metadata(&object).unwrap().permissions().mode() & 0o777,
        0o400
    );

    let legacy_root = _work.path().join("legacy");
    fs::create_dir_all(&legacy_root).unwrap();
    let legacy_object = legacy_root.join("a".repeat(64));
    fs::write(&legacy_object, b"legacy").unwrap();
    fs::set_permissions(&legacy_object, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&legacy_root, fs::Permissions::from_mode(0o755)).unwrap();
    let legacy = CasStore::new(legacy_root.clone());
    legacy.ensure_private_storage().unwrap();
    assert_eq!(
        fs::symlink_metadata(&legacy_root)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::symlink_metadata(&legacy_object)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o400
    );
}

#[test]
fn copy_verified_checks_hash_permissions_and_capability() {
    let (work, store) = temp_store("cas-copy");
    let source = work.path().join("source");
    fs::write(&source, b"data").unwrap();
    let hash = store.add_file(&source).unwrap();
    let destination = work.path().join("destination");
    store.copy_verified_to(&hash, &destination, 0o755).unwrap();
    assert_eq!(fs::read(&destination).unwrap(), b"data");
    assert_eq!(
        fs::symlink_metadata(&destination)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );

    let destination2 = work.path().join("destination2");
    let object = store.root().join(&hash);
    fs::set_permissions(&object, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(store.copy_verified_to(&hash, &destination2, 0o755).is_err());
    assert!(!destination2.exists());

    fs::set_permissions(&object, fs::Permissions::from_mode(0o400)).unwrap();
    fs::remove_file(&object).unwrap();
    let mut replacement = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o400)
        .open(&object)
        .unwrap();
    replacement.write_all(b"tampered").unwrap();
    drop(replacement);
    let destination3 = work.path().join("destination3");
    assert!(store.copy_verified_to(&hash, &destination3, 0o755).is_err());
    assert!(!destination3.exists());
}

#[test]
fn cas_rejects_a_writable_or_symlinked_parent_directory() {
    use std::os::unix::fs::PermissionsExt;
    let work = tempfile::tempdir().unwrap();
    let parent = work.path().join("parent");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o777)).unwrap();
    let store = CasStore::new(parent.join("cas"));
    let source = work.path().join("source");
    fs::write(&source, b"payload").unwrap();
    assert!(store.add_file(&source).is_err());
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    let store_ok = CasStore::new(parent.join("cas-ok"));
    store_ok.add_file(&source).unwrap();

    let link_parent = work.path().join("link-parent");
    let real_parent = work.path().join("real-parent");
    fs::create_dir(&real_parent).unwrap();
    std::os::unix::fs::symlink(&real_parent, &link_parent).unwrap();
    let link_store = CasStore::new(link_parent.join("cas"));
    assert!(link_store.add_file(&source).is_err());
}
