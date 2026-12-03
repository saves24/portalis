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
        removes_bare: true,
        bare: Some(b"old bare".to_vec()),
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
        manifest: layout::Manifest {
            id: id.into(),
            archive_sha256: "0".repeat(64),
            entry: None,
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
        fs::read(layout::bare_launcher(&paths, "app")).unwrap(),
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
