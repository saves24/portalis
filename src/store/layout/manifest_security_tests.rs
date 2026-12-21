use super::*;
use crate::store::plan::{PackageMetadata, StorePlan};
use std::os::unix::fs::PermissionsExt;

fn plan() -> StorePlan {
    StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: Vec::new(),
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    }
}

fn write_fixture(root: &std::path::Path) -> std::path::PathBuf {
    std::fs::create_dir_all(root).unwrap();
    let path = root.join("manifest.json");
    let id = "app-1-aaaaaaaaaaaa".to_string();
    write_manifest_at(&path, &id, "a".repeat(64), None, &plan()).unwrap();
    path
}

#[test]
fn manifest_rejects_unsafe_mode_and_parent() {
    let work = tempfile::tempdir().unwrap();
    let path = write_fixture(work.path());
    let id = "app-1-aaaaaaaaaaaa";
    read_manifest_at(&path, id).unwrap();

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read_manifest_at(&path, id).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    read_manifest_at(&path, id).unwrap();

    std::fs::set_permissions(work.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(read_manifest_at(&path, id).is_err());
    assert!(write_manifest_at(&path, id, "a".repeat(64), None, &plan()).is_err());
    std::fs::set_permissions(work.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    read_manifest_at(&path, id).unwrap();
}

#[test]
fn manifest_rejects_symlink() {
    let work = tempfile::tempdir().unwrap();
    let path = write_fixture(work.path());
    let real = work.path().join("real.json");
    std::fs::rename(&path, &real).unwrap();
    std::os::unix::fs::symlink(&real, &path).unwrap();
    assert!(read_manifest_at(&path, "app-1-aaaaaaaaaaaa").is_err());
}

#[test]
fn store_parent_directory_is_explicitly_safe() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    let parent = stores(&paths).join("app");
    ensure_store_parent(&paths, &parent).unwrap();
    assert_eq!(
        std::fs::symlink_metadata(&parent)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(ensure_store_parent(&paths, &parent).is_err());
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
    fs::remove_dir(&parent).unwrap();
    let outside = work.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, &parent).unwrap();
    assert!(ensure_store_parent(&paths, &parent).is_err());
}

#[test]
fn manifest_rejects_wrong_owner_and_symlinked_parent() {
    let work = tempfile::tempdir().unwrap();
    let path = write_fixture(work.path());
    let id = "app-1-aaaaaaaaaaaa";
    if unsafe { libc::geteuid() } == 0 {
        let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::chown(c.as_ptr(), 65534, 65534) }, 0);
        assert!(read_manifest_at(&path, id).is_err());
        assert_eq!(unsafe { libc::chown(c.as_ptr(), 0, 0) }, 0);
        read_manifest_at(&path, id).unwrap();
    }

    let real_parent = work.path().join("real");
    std::fs::create_dir(&real_parent).unwrap();
    std::fs::set_permissions(&real_parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    let link_parent = work.path().join("link");
    std::os::unix::fs::symlink(&real_parent, &link_parent).unwrap();
    let linked_path = link_parent.join("manifest.json");
    assert!(write_manifest_at(&linked_path, id, "a".repeat(64), None, &plan()).is_err());
}

#[test]
fn manifest_failure_before_renames_keeps_primary_and_backup_unchanged() {
    let work = tempfile::tempdir().unwrap();
    let path = write_fixture(work.path());
    let id = "app-1-aaaaaaaaaaaa";
    let mut next = read_manifest_at(&path, id).unwrap();
    next.plan.entries.push(crate::store::plan::PlanEntry {
        source: std::path::PathBuf::new(),
        target: "/opt".into(),
        host_path: None,
        package: None,
        original_mode: None,
        original_capability: None,
        identity: None,
        mode: 0o755,
        kind: crate::store::plan::PlanEntryKind::Directory,
        origin: crate::store::plan::PlanEntryOrigin::Package,
    });
    assert!(write_manifest_file_with_hook(&path, &next, |_| {
        anyhow::bail!("injected failure before rename")
    })
    .is_err());
    assert!(read_manifest_at(&path, id).unwrap().plan.entries.is_empty());
    let backup = manifest_backup_path(&path);
    assert!(read_manifest_file(&backup).unwrap().plan.entries.is_empty());
    assert!(!path
        .with_file_name(format!(".manifest.json.{}.tmp", std::process::id()))
        .exists());
}

#[test]
fn manifest_failure_after_backup_rename_keeps_old_primary_authoritative() {
    let work = tempfile::tempdir().unwrap();
    let path = write_fixture(work.path());
    let id = "app-1-aaaaaaaaaaaa";
    let mut next = read_manifest_at(&path, id).unwrap();
    next.plan.entries.push(crate::store::plan::PlanEntry {
        source: std::path::PathBuf::new(),
        target: "/opt".into(),
        host_path: None,
        package: None,
        original_mode: None,
        original_capability: None,
        identity: None,
        mode: 0o755,
        kind: crate::store::plan::PlanEntryKind::Directory,
        origin: crate::store::plan::PlanEntryOrigin::Package,
    });
    assert!(write_manifest_file_with_hook(&path, &next, |stage| {
        if stage == ManifestWriteStage::BeforePrimaryRename {
            anyhow::bail!("injected failure before primary rename");
        }
        Ok(())
    })
    .is_err());
    assert!(read_manifest_at(&path, id).unwrap().plan.entries.is_empty());
    let backup = manifest_backup_path(&path);
    assert_eq!(read_manifest_file(&backup).unwrap().plan.entries.len(), 1);
    assert!(!path
        .with_file_name(format!(".manifest.json.{}.tmp", std::process::id()))
        .exists());
}

#[test]
fn manifest_backup_temp_write_failure_leaves_existing_pair_intact() {
    let work = tempfile::tempdir().unwrap();
    let path = write_fixture(work.path());
    let id = "app-1-aaaaaaaaaaaa";
    let blocker = work
        .path()
        .join(format!(".manifest.json.bak.{}.tmp", std::process::id()));
    std::fs::create_dir(&blocker).unwrap();
    let mut next = read_manifest_at(&path, id).unwrap();
    next.plan.entries.push(crate::store::plan::PlanEntry {
        source: std::path::PathBuf::new(),
        target: "/opt".into(),
        host_path: None,
        package: None,
        original_mode: None,
        original_capability: None,
        identity: None,
        mode: 0o755,
        kind: crate::store::plan::PlanEntryKind::Directory,
        origin: crate::store::plan::PlanEntryOrigin::Package,
    });
    assert!(write_manifest_file_with_hook(&path, &next, |_| Ok(())).is_err());
    assert!(read_manifest_at(&path, id).unwrap().plan.entries.is_empty());
    assert!(read_manifest_file(&manifest_backup_path(&path))
        .unwrap()
        .plan
        .entries
        .is_empty());
    std::fs::remove_dir(&blocker).unwrap();
}

#[test]
fn manifest_primary_temp_write_failure_leaves_existing_pair_intact() {
    let work = tempfile::tempdir().unwrap();
    let path = write_fixture(work.path());
    let id = "app-1-aaaaaaaaaaaa";
    let blocker = work
        .path()
        .join(format!(".manifest.json.{}.tmp", std::process::id()));
    std::fs::create_dir(&blocker).unwrap();
    let mut next = read_manifest_at(&path, id).unwrap();
    next.plan.entries.push(crate::store::plan::PlanEntry {
        source: std::path::PathBuf::new(),
        target: "/opt".into(),
        host_path: None,
        package: None,
        original_mode: None,
        original_capability: None,
        identity: None,
        mode: 0o755,
        kind: crate::store::plan::PlanEntryKind::Directory,
        origin: crate::store::plan::PlanEntryOrigin::Package,
    });
    assert!(write_manifest_file_with_hook(&path, &next, |_| Ok(())).is_err());
    assert!(read_manifest_at(&path, id).unwrap().plan.entries.is_empty());
    assert!(read_manifest_file(&manifest_backup_path(&path))
        .unwrap()
        .plan
        .entries
        .is_empty());
    std::fs::remove_dir(&blocker).unwrap();
}
