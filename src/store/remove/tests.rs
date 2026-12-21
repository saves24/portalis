use super::*;
use crate::store::plan::{PackageMetadata, StorePlan};

fn prepared_journal(paths: &Paths, committed: bool) -> (PathBuf, String, PathBuf) {
    let id = "app-1-abcdef123456".to_string();
    let directory = layout::directory_name("app", "1", &id);
    let destination = layout::active_store_path(paths, "app", &directory);
    let transaction = layout::stores(paths).join(".remove-tx-test");
    fs::create_dir_all(transaction.join(&id)).unwrap();
    fs::write(transaction.join(&id).join("payload"), b"store").unwrap();
    let record = RemovalRecord {
        id: id.clone(),
        name: "app".into(),
        path: crate::store::install::logical_path(paths, &destination),
        qualified: Some(b"old qualified".to_vec()),
        bare_path: Some("/usr/bin/app".into()),
        removes_bare: true,
        bare: Some(b"old bare".to_vec()),
        launchers: Vec::new(),
        host_integration: Vec::new(),
    };
    write_journal(
        &transaction,
        &RemovalJournal {
            committed,
            entries: vec![record],
        },
    )
    .unwrap();
    (transaction, id, destination)
}

fn published_entry(paths: &Paths, seed: &str, version: &str) -> StoreEntry {
    let archive_sha256 = seed.repeat(64);
    let id = layout::store_id("app", version, &archive_sha256);
    let path =
        layout::active_store_path(paths, "app", &layout::directory_name("app", version, &id));
    fs::create_dir_all(&path).unwrap();
    fs::write(path.join("payload"), b"store").unwrap();
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: version.into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: Vec::new(),
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    layout::write_manifest_at(
        &path.join("manifest.json"),
        &id,
        archive_sha256.clone(),
        None,
        &plan,
    )
    .unwrap();
    StoreEntry {
        id: id.clone(),
        path,
        archived: false,
        manifest: layout::Manifest {
            id,
            archive_sha256,
            entry: None,
            commands: Vec::new(),
            host_entry: None,
            plan: StorePlan {
                metadata: PackageMetadata {
                    name: "app".into(),
                    version: version.into(),
                    depends: Vec::new(),
                },
                packages: Vec::new(),
                entries: Vec::new(),
                missing: Vec::new(),
                package_lifecycle: Vec::new(),
                owners: std::collections::BTreeMap::new(),
                hardlinks: std::collections::BTreeMap::new(),
            },
            active: false,
            host_integration: Vec::new(),
            runtime_capability: None,
            dependency_layers: Vec::new(),
        },
    }
}

#[test]
fn removes_multiple_stores_as_one_batch() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    let entries = vec![
        published_entry(&paths, "1", "1"),
        published_entry(&paths, "2", "2"),
    ];

    remove_entries(&paths, &entries).unwrap();

    assert!(!entries.iter().any(|entry| entry.path.exists()));
    recover_pending(&paths).unwrap();
}

#[test]
fn rejects_an_active_marker_that_points_to_a_missing_store() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    let bare = layout::bare_launcher(&paths, "app");
    fs::create_dir_all(bare.parent().unwrap()).unwrap();
    fs::write(&bare, "#!/bin/sh\n# portalis-store-id=missing-app\n").unwrap();

    assert!(validate_active_entry(&paths, "app", &[]).is_err());
}

#[test]
fn recovers_an_interrupted_removal_by_restoring_directories_and_launchers() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    let (transaction, id, destination) = prepared_journal(&paths, false);

    recover_pending(&paths).unwrap();

    assert!(destination.join("payload").is_file());
    assert!(layout::find_selector(&paths, &layout::selector("app", &id)).is_err());
    assert!(!transaction.exists());
    assert_eq!(
        fs::read(layout::qualified_launcher(&paths, "app", "abcdef123456")).unwrap(),
        b"old qualified"
    );
    assert_eq!(
        fs::read(paths.under_path(Path::new("/usr/bin/app"))).unwrap(),
        b"old bare"
    );
}

#[test]
fn finishes_cleanup_for_a_committed_removal() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    let (transaction, id, destination) = prepared_journal(&paths, true);

    recover_pending(&paths).unwrap();

    assert!(!destination.exists());
    assert!(!layout::directory(&paths, &id).exists());
    assert!(!transaction.exists());
}

#[test]
fn committed_recovery_removes_recorded_host_integration() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    let id = "app-1-abcdef123456".to_string();
    let directory = layout::directory_name("app", "1", &id);
    let destination = layout::active_store_path(&paths, "app", &directory);
    let transaction = layout::stores(&paths).join(".remove-tx-host");
    fs::create_dir_all(transaction.join(&id)).unwrap();
    fs::write(transaction.join(&id).join("payload"), b"store").unwrap();
    let host = paths.under_path(Path::new("/usr/local/lib/systemd/system/app.service"));
    fs::create_dir_all(host.parent().unwrap()).unwrap();
    let target = destination.to_string_lossy().to_string();
    std::os::unix::fs::symlink(&target, &host).unwrap();
    let record = RemovalRecord {
        id: id.clone(),
        name: "app".into(),
        path: crate::store::install::logical_path(&paths, &destination),
        qualified: None,
        bare_path: Some("/usr/local/bin/app".into()),
        removes_bare: false,
        bare: None,
        launchers: Vec::new(),
        host_integration: vec![layout::HostIntegrationEntry {
            path: "/usr/local/lib/systemd/system/app.service".into(),
            mode: 0o777,
            kind: crate::store::plan::PlanEntryKind::Symlink { target },
        }],
    };
    write_journal(
        &transaction,
        &RemovalJournal {
            committed: true,
            entries: vec![record],
        },
    )
    .unwrap();

    recover_pending(&paths).unwrap();

    assert!(!host.exists());
    assert!(!transaction.exists());
    assert!(!layout::directory(&paths, &id).exists());
}

#[test]
fn recovery_removes_crash_temporaries_and_keeps_finished_entries() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    let stores = layout::stores(&paths);
    fs::create_dir_all(&stores).unwrap();

    let staging = stores.join(".tmpstale");
    fs::create_dir_all(staging.join("root")).unwrap();
    fs::write(staging.join("root").join("payload"), b"partial").unwrap();

    let archive_sha = "0".repeat(64);
    let id = layout::store_id("app", "1", &archive_sha);
    let directory =
        layout::active_store_path(&paths, "app", &layout::directory_name("app", "1", &id));
    fs::create_dir_all(&directory).unwrap();
    let plan = StorePlan {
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
    };
    layout::write_manifest_at(
        &directory.join("manifest.json"),
        &id,
        archive_sha,
        None,
        &plan,
    )
    .unwrap();
    let manifest_temporary = directory.join(format!("manifest.json.{}.tmp", std::process::id()));
    fs::write(&manifest_temporary, b"partial").unwrap();

    let cas = layout::cas(&paths);
    fs::create_dir_all(&cas).unwrap();
    let cas_temporary = cas.join(format!(".{}.0.tmp", std::process::id()));
    let cas_entry = cas.join("deadbeef");
    fs::write(&cas_temporary, b"partial").unwrap();
    fs::write(&cas_entry, b"complete").unwrap();

    let launcher = layout::bare_launcher(&paths, "app");
    fs::create_dir_all(launcher.parent().unwrap()).unwrap();
    let launcher_temporary = launcher.with_extension("4242.tmp");
    let launcher_kept = launcher.with_extension("keep.tmp");
    fs::write(&launcher_temporary, b"partial").unwrap();
    fs::write(&launcher_kept, b"not ours").unwrap();

    recover_pending(&paths).unwrap();

    assert!(!staging.exists(), "stale staging directory survived");
    assert!(
        !manifest_temporary.exists(),
        "stale manifest temporary survived"
    );
    assert!(!cas_temporary.exists(), "stale CAS temporary survived");
    assert!(
        !launcher_temporary.exists(),
        "stale launcher temporary survived"
    );
    assert!(cas_entry.is_file(), "a finished CAS entry was removed");
    assert!(
        launcher_kept.is_file(),
        "an unrelated launcher file was removed"
    );
    assert!(layout::read_manifest(&paths, &id).is_ok());
}

#[test]
fn host_symlink_is_not_a_portalis_launcher() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    let link = paths.under_path(Path::new("/usr/bin/foo"));
    fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink("/bin/true", &link).unwrap();
    assert!(read_bare_launcher(&link).unwrap().is_none());
}

#[test]
fn rollback_restores_a_grouped_store_to_its_original_path() {
    for archived in [false, true] {
        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        paths.ensure_layout().unwrap();
        let id = "app-1-abcdef123456".to_string();
        let name = layout::directory_name("app", "1", &id);
        let original = if archived {
            layout::archive_store_path(&paths, "app", &name)
        } else {
            layout::active_store_path(&paths, "app", &name)
        };
        fs::create_dir_all(original.join("root")).unwrap();
        fs::write(original.join("payload"), b"store").unwrap();
        let journal = RemovalJournal {
            committed: false,
            entries: vec![RemovalRecord {
                id: id.clone(),
                name: "app".into(),
                path: crate::store::install::logical_path(&paths, &original),
                qualified: None,
                bare_path: Some("/usr/local/bin/app".into()),
                removes_bare: false,
                bare: None,
                launchers: Vec::new(),
                host_integration: Vec::new(),
            }],
        };
        let transaction = create_transaction_dir(&paths).unwrap();
        write_journal(&transaction, &journal).unwrap();
        fs::rename(&original, transaction.join(&id)).unwrap();
        rollback_transaction(&paths, &transaction, &journal).unwrap();
        assert!(original.join("payload").is_file());
        assert!(!transaction.exists());
    }
}

#[test]
fn cleanup_only_scans_known_store_locations_and_archive_temporaries() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    let id = layout::store_id("app", "1", &"a".repeat(64));
    let directory = layout::directory_name("app", "1", &id);
    let active = layout::active_store_path(&paths, "app", &directory);
    let nested = active.join("usr/share/app/deep");
    fs::create_dir_all(&nested).unwrap();
    let nested_temporary = nested.join(format!(".manifest.json.{}.tmp", std::process::id()));
    fs::write(&nested_temporary, b"not a manifest temporary").unwrap();
    let active_temporary = active.join(format!(".manifest.json.{}.tmp", std::process::id()));
    fs::write(&active_temporary, b"partial").unwrap();
    let archived = layout::archive_store_path(&paths, "app", &directory);
    fs::create_dir_all(&archived).unwrap();
    let archive_temporary = archived.join(format!("manifest.json.{}.tmp", std::process::id()));
    fs::write(&archive_temporary, b"partial").unwrap();
    let blocked = active.join("usr/blocked");
    fs::create_dir_all(&blocked).unwrap();
    std::fs::set_permissions(
        &blocked,
        std::os::unix::fs::PermissionsExt::from_mode(0o000),
    )
    .unwrap();

    recover_pending(&paths).unwrap();

    assert!(!active_temporary.exists());
    assert!(!archive_temporary.exists());
    assert!(nested_temporary.is_file());
    assert!(blocked.is_dir());
}

#[test]
fn recovery_reports_archive_directory_io_errors() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    let archive = layout::archive_stores(&paths);
    fs::remove_dir_all(&archive).unwrap();
    recover_pending(&paths).unwrap();

    fs::write(&archive, b"not a directory").unwrap();
    let error = recover_pending(&paths).unwrap_err();
    assert!(format!("{error:#}").contains("archive"), "{error:#}");
}

#[test]
fn rejects_removal_journals_with_host_paths_and_traversal() {
    for path in [
        "/etc/passwd",
        "/portalis/stores/../etc/passwd",
        "/portalis/stores/app/../../etc/passwd",
        "/portalis/stores/app",
        "portalis/stores/app/version",
    ] {
        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        paths.ensure_layout().unwrap();
        let (transaction, id) = {
            let id = "app-1-abcdef123456".to_string();
            let transaction = layout::stores(&paths).join(".remove-tx-bad");
            fs::create_dir_all(transaction.join(&id)).unwrap();
            write_journal(
                &transaction,
                &RemovalJournal {
                    committed: false,
                    entries: vec![RemovalRecord {
                        id: id.clone(),
                        name: "app".into(),
                        path: path.into(),
                        qualified: None,
                        bare_path: Some("/usr/local/bin/app".into()),
                        removes_bare: false,
                        bare: None,
                        launchers: Vec::new(),
                        host_integration: Vec::new(),
                    }],
                },
            )
            .unwrap();
            (transaction, id)
        };
        let error = recover_pending(&paths).unwrap_err();
        assert!(format!("{error:#}").contains("path"), "{path}: {error:#}");
        assert!(transaction.join(&id).exists());
    }
}

#[test]
fn rollback_refuses_a_replaced_ancestor_symlink() {
    let work = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    let id = "app-1-abcdef123456".to_string();
    let directory = layout::directory_name("app", "1", &id);
    let destination = layout::active_store_path(&paths, "app", &directory);
    let transaction = create_transaction_dir(&paths).unwrap();
    fs::create_dir_all(transaction.join(&id)).unwrap();
    fs::write(transaction.join(&id).join("payload"), b"store").unwrap();
    let group = destination.parent().unwrap();
    fs::create_dir_all(group).unwrap();
    fs::remove_dir_all(group).unwrap();
    std::os::unix::fs::symlink(outside.path(), group).unwrap();
    let journal = RemovalJournal {
        committed: false,
        entries: vec![RemovalRecord {
            id: id.clone(),
            name: "app".into(),
            path: crate::store::install::logical_path(&paths, &destination),
            qualified: None,
            bare_path: Some("/usr/local/bin/app".into()),
            removes_bare: false,
            bare: None,
            launchers: Vec::new(),
            host_integration: Vec::new(),
        }],
    };
    write_journal(&transaction, &journal).unwrap();
    let error = rollback_transaction(&paths, &transaction, &journal).unwrap_err();
    assert!(format!("{error:#}").contains("rollback"), "{error:#}");
    assert!(!outside.path().join(&directory).exists());
    assert!(transaction.join(&id).exists());
}

#[test]
fn removal_warns_about_capability_but_still_removes_store() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    let entry = published_entry(&paths, "3", "3");
    let payload = entry.path.join("payload");
    let mut value = [0u8; 20];
    value[..4].copy_from_slice(&0x0200_0001u32.to_le_bytes());
    let name = std::ffi::CString::new("security.capability").unwrap();
    let path_c = std::ffi::CString::new(payload.to_str().unwrap()).unwrap();
    let set = unsafe {
        libc::setxattr(
            path_c.as_ptr(),
            name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        ) == 0
    };
    if !set {
        return;
    }
    remove_entries(&paths, std::slice::from_ref(&entry)).unwrap();
    assert!(!entry.path.exists());
    recover_pending(&paths).unwrap();
}
