use super::*;
use std::os::unix::fs::MetadataExt;

#[test]
fn copy_tree_over_preserves_cross_directory_hardlinks() {
    let work = tempfile::tempdir().unwrap();
    let source = work.path().join("source");
    fs::create_dir_all(source.join("etc/sub")).unwrap();
    let first = source.join("etc/a.conf");
    let second = source.join("etc/sub/b.conf");
    fs::write(&first, b"shared").unwrap();
    fs::hard_link(&first, &second).unwrap();
    let target = work.path().join("target");
    copy_tree_over(&source, &target, &mut BTreeMap::new()).unwrap();
    let a = target.join("etc/a.conf");
    let b = target.join("etc/sub/b.conf");
    assert_eq!(
        fs::metadata(&a).unwrap().ino(),
        fs::metadata(&b).unwrap().ino()
    );
    fs::remove_file(&a).unwrap();
    assert_eq!(fs::read(&b).unwrap(), b"shared");
}

#[test]
fn merge_tree_preserves_hardlinks_without_dangling_targets() {
    let work = tempfile::tempdir().unwrap();
    let source = work.path().join("source");
    fs::create_dir_all(source.join("etc/one")).unwrap();
    fs::create_dir_all(source.join("etc/two")).unwrap();
    let first = source.join("etc/one/a.conf");
    let second = source.join("etc/two/b.conf");
    fs::write(&first, b"shared").unwrap();
    fs::hard_link(&first, &second).unwrap();
    let target = work.path().join("target");
    let mut warnings = Vec::new();
    merge_tree(
        &source.join("etc"),
        &target,
        Path::new("etc"),
        None,
        &mut warnings,
        &mut BTreeMap::new(),
    )
    .unwrap();
    let a = target.join("one/a.conf");
    let b = target.join("two/b.conf");
    assert_eq!(
        fs::metadata(&a).unwrap().ino(),
        fs::metadata(&b).unwrap().ino()
    );
    fs::remove_file(&b).unwrap();
    assert_eq!(fs::read(&a).unwrap(), b"shared");
}

#[test]
fn copied_state_files_do_not_retain_privileged_bits() {
    let work = tempfile::tempdir().unwrap();
    let source = work.path().join("source");
    fs::create_dir_all(source.join("etc")).unwrap();
    let file = source.join("etc/helper");
    fs::write(&file, b"helper").unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&file, fs::Permissions::from_mode(0o4755)).unwrap();
    let target = work.path().join("target");
    copy_tree_over(&source, &target, &mut BTreeMap::new()).unwrap();
    let metadata = fs::symlink_metadata(target.join("etc/helper")).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o7777, 0o755);
}
