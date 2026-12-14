use super::*;
use crate::container::plan::{ContainerPlan, PackageMetadata};

fn prepared_journal(paths: &Paths, committed: bool) -> (PathBuf, String) {
    let id = "app-1-abcdef123456".to_string();
    let transaction = layout::containers(paths).join(".remove-tx-test");
    fs::create_dir_all(transaction.join(&id)).unwrap();
    fs::write(transaction.join(&id).join("payload"), b"container").unwrap();
    let record = RemovalRecord {
        id: id.clone(),
        name: "app".into(),
        qualified: Some(b"old qualified".to_vec()),
        bare_path: Some("/usr/bin/app".into()),
        removes_bare: true,
        bare: Some(b"old bare".to_vec()),
        runtime_views: Vec::new(),
        launchers: Vec::new(),
    };
    write_journal(
        &transaction,
        &RemovalJournal {
            committed,
            entries: vec![record],
        },
    )
    .unwrap();
    (transaction, id)
}

fn published_entry(paths: &Paths, id: &str, version: &str) -> ContainerEntry {
    let path = layout::directory(paths, id);
    fs::create_dir_all(&path).unwrap();
    fs::write(path.join("payload"), b"container").unwrap();
    ContainerEntry {
        id: id.into(),
        path,
        archived: false,
        manifest: layout::Manifest {
            id: id.into(),
            archive_sha256: "0".repeat(64),
            entry: None,
            commands: Vec::new(),
            host_entry: None,
            plan: ContainerPlan {
                metadata: PackageMetadata {
                    name: "app".into(),
                    version: version.into(),
                    depends: Vec::new(),
                },
                packages: Vec::new(),
                entries: Vec::new(),
                missing: Vec::new(),
            },
            permissions: super::super::permission_data::PermissionSet::default(),
            active: false,
            host_integration: Vec::new(),
            runtime_capability: None,
        },
    }
}

#[test]
fn removes_multiple_containers_as_one_batch() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    let entries = vec![
        published_entry(&paths, "app-1-111111111111", "1"),
        published_entry(&paths, "app-2-222222222222", "2"),
    ];

    remove_entries(&paths, &entries).unwrap();

    assert!(!entries.iter().any(|entry| entry.path.exists()));
    recover_pending(&paths).unwrap();
}

#[test]
fn rejects_an_active_marker_that_points_to_a_missing_container() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    let bare = layout::bare_launcher(&paths, "app");
    fs::create_dir_all(bare.parent().unwrap()).unwrap();
    fs::write(&bare, "#!/bin/sh\n# portalis-container-id=missing-app\n").unwrap();

    assert!(validate_active_entry(&paths, "app", &[]).is_err());
}

#[test]
fn recovers_an_interrupted_removal_by_restoring_directories_and_launchers() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    let (transaction, id) = prepared_journal(&paths, false);

    recover_pending(&paths).unwrap();

    assert!(layout::directory(&paths, &id).join("payload").is_file());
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
    let (transaction, id) = prepared_journal(&paths, true);

    recover_pending(&paths).unwrap();

    assert!(!layout::directory(&paths, &id).exists());
    assert!(!transaction.exists());
}

#[test]
fn recovery_removes_crash_temporaries_and_keeps_finished_entries() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    let containers = layout::containers(&paths);
    fs::create_dir_all(&containers).unwrap();

    let staging = containers.join(".tmpstale");
    fs::create_dir_all(staging.join("root")).unwrap();
    fs::write(staging.join("root").join("payload"), b"partial").unwrap();

    let archive_sha = "0".repeat(64);
    let id = layout::container_id("app", "1", &archive_sha);
    let directory = layout::directory(&paths, &id);
    fs::create_dir_all(&directory).unwrap();
    let plan = ContainerPlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: Vec::new(),
        missing: Vec::new(),
    };
    layout::write_manifest_at(
        &layout::manifest(&paths, &id),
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
