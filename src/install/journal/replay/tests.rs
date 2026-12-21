use super::*;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy)]
enum LiveKind {
    File(&'static [u8]),
    Symlink,
}

struct RestoredCase {
    _dir: tempfile::TempDir,
    target_root: PathBuf,
    backup_root: PathBuf,
    backup: PathBuf,
    live: PathBuf,
    entry: Entry,
}

fn restored_case(live_kind: LiveKind) -> RestoredCase {
    let dir = tempfile::tempdir().expect("tempdir");
    let backup_root = dir.path().join("backup");
    let backup = backup_root.join("usr/bin/tool");
    std::fs::create_dir_all(backup.parent().expect("backup parent")).expect("backup dir");
    std::fs::write(&backup, b"original").expect("backup");
    let target_root = dir.path().join("root");
    let live = target_root.join("usr/bin/tool");
    std::fs::create_dir_all(live.parent().expect("live parent")).expect("live dir");
    match live_kind {
        LiveKind::File(content) => std::fs::write(&live, content).expect("live"),
        LiveKind::Symlink => std::os::unix::fs::symlink("/store/tool", &live).expect("link"),
    }
    let entry = Entry {
        path: "/usr/bin/tool".to_string(),
        previous: Previous::Restored {
            backup: backup.display().to_string(),
        },
    };
    RestoredCase {
        _dir: dir,
        target_root,
        backup_root,
        backup,
        live,
        entry,
    }
}

#[test]
fn a_relative_link_into_the_store_is_ours() {
    let live = Path::new("/tmp/root/usr/lib/libfoo.so.1");
    let target = Path::new("../../portalis/store/foo-1/lib/libfoo.so.1");
    assert!(target_under_stores(
        Path::new("/tmp/root"),
        live,
        target,
        &["/tmp/root/portalis/store/foo-1".to_string()],
    ));
}

#[test]
fn a_relative_link_outside_the_store_is_not_ours() {
    let live = Path::new("/tmp/root/usr/lib/libfoo.so.1");
    let target = Path::new("../../etc/passwd");
    assert!(!target_under_stores(
        Path::new("/tmp/root"),
        live,
        target,
        &["/tmp/root/portalis/store/foo-1".to_string()],
    ));
}

#[test]
fn an_absolute_link_into_the_store_is_ours() {
    assert!(target_under_stores(
        Path::new("/"),
        Path::new("/usr/lib/libfoo.so.1"),
        Path::new("/portalis/store/foo-1/lib/libfoo.so.1"),
        &["/portalis/store/foo-1".to_string()],
    ));
}

#[test]
fn a_relative_target_cannot_escape_above_the_root() {
    assert!(!target_under_stores(
        Path::new("/tmp/root"),
        Path::new("/tmp/root/usr/lib/libfoo.so.1"),
        Path::new("../../../../../../etc/passwd"),
        &["/tmp/root/portalis/store/foo-1".to_string()],
    ));
}

#[test]
fn a_restored_file_with_a_live_backup_is_reconciled() {
    let case = restored_case(LiveKind::File(b"original"));
    assert_eq!(
        undo_restored(
            &case.target_root,
            &case.backup_root,
            &case.entry,
            &case.backup.display().to_string(),
            &case.live,
            true,
        )
        .expect("undo"),
        1
    );
    assert!(!case.live.exists(), "the live copy was not removed");
    assert!(case.backup.exists(), "the backup was removed");
}

#[test]
fn a_restored_file_before_the_copy_is_left_alone() {
    let case = restored_case(LiveKind::Symlink);
    assert_eq!(
        undo_restored(
            &case.target_root,
            &case.backup_root,
            &case.entry,
            &case.backup.display().to_string(),
            &case.live,
            true,
        )
        .expect("undo"),
        0
    );
    assert!(case.live.is_symlink(), "the package link was changed");
    assert!(case.backup.exists(), "the backup was removed");
}

#[test]
fn a_restored_file_is_left_alone_when_live_data_differs() {
    let case = restored_case(LiveKind::File(b"user edit"));
    assert_eq!(
        undo_restored(
            &case.target_root,
            &case.backup_root,
            &case.entry,
            &case.backup.display().to_string(),
            &case.live,
            true,
        )
        .expect("undo"),
        0
    );
    assert_eq!(std::fs::read(&case.live).expect("live"), b"user edit");
    assert_eq!(std::fs::read(&case.backup).expect("backup"), b"original");
}

#[test]
fn a_user_file_is_not_removed_by_missing_file_recovery() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    let live = root.join("usr/local/bin/tool");
    std::fs::create_dir_all(live.parent().unwrap()).expect("parent");
    std::fs::write(&live, b"#!/bin/sh\necho user\n").expect("user file");
    let entry = Entry {
        path: "/usr/local/bin/tool".to_string(),
        previous: Previous::MissingFile,
    };
    assert_eq!(undo_missing_file(&root, &entry).expect("undo"), 0);
    assert!(live.exists(), "the user file was removed");
}

#[test]
fn a_portalis_launcher_is_removed_by_missing_file_recovery() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    let live = root.join("usr/local/bin/tool");
    std::fs::create_dir_all(live.parent().unwrap()).expect("parent");
    std::fs::write(&live, b"#!/bin/sh\n# portalis-store-id=tool-0123456789ab\n").expect("launcher");
    let entry = Entry {
        path: "/usr/local/bin/tool".to_string(),
        previous: Previous::MissingFile,
    };
    assert_eq!(undo_missing_file(&root, &entry).expect("undo"), 1);
    assert!(!live.exists(), "the Portalis launcher was kept");
}
