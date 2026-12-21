use super::*;

#[test]
fn makes_a_stable_id() {
    assert_eq!(
        store_id("less", "590:2", "0123456789abcdef"),
        "less-590_2-0123456789ab"
    );
    assert_eq!(
        store_id("bad name", "1", "0123456789abcdef"),
        "bad_name-1-0123456789ab"
    );
}

#[test]
fn builds_and_parses_user_selectors() {
    let id = "app-1-0123456789ab";
    assert_eq!(short_id(id), "0123456789ab");
    assert_eq!(selector("app", id), "app@0123456789ab");
    assert_eq!(
        parse_selector("app@0123456789ab").unwrap(),
        ("app".to_string(), "0123456789ab".to_string())
    );
    assert!(parse_selector("app").is_err());
    assert!(parse_selector("app@0123456789AB").is_err());
    assert!(parse_selector("app@short").is_err());
    assert!(parse_selector("bad name@0123456789ab").is_err());
}

#[test]
fn places_state_below_the_root() {
    let paths = Paths::at("/tmp/portalis-layout-test");
    assert_eq!(
        stores(&paths),
        PathBuf::from("/tmp/portalis-layout-test/portalis/stores")
    );
    assert_eq!(
        root(&paths, "app-1-abcdef"),
        PathBuf::from("/tmp/portalis-layout-test/portalis/stores/app-1-abcdef")
    );
}

#[test]
fn a_manifest_does_not_persist_host_source_paths() {
    use crate::store::plan::{PackageMetadata, PlanEntry, PlanEntryKind, PlanEntryOrigin};
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    let archive_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let id = store_id("app", "1", archive_sha256);
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![PlanEntry {
            source: std::path::PathBuf::from("/host/store/usr/bin/app"),
            target: "/usr/bin/app".into(),
            host_path: None,
            package: None,
            original_mode: None,
            original_capability: None,
            identity: None,
            mode: 0o755,
            kind: PlanEntryKind::Directory,
            origin: PlanEntryOrigin::Package,
        }],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    let path = manifest(&paths, &id);
    write_manifest_at(&path, &id, archive_sha256.into(), None, &plan).unwrap();
    let body = std::fs::read_to_string(&path).unwrap();
    assert!(
        !body.contains("/host/store"),
        "a host source path was persisted:\n{body}"
    );
    assert!(body.contains("\"/usr/bin/app\""));
}

#[test]
fn writes_and_reads_a_manifest() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    let archive_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let id = store_id("app", "1", archive_sha256);
    let plan = crate::store::plan::empty_test_plan();
    write_manifest_at(
        &manifest(&paths, &id),
        &id,
        archive_sha256.into(),
        Some("/usr/bin/app".into()),
        &plan,
    )
    .unwrap();
    let manifest = read_manifest(&paths, &id).unwrap();
    assert_eq!(manifest.id, id);
    assert_eq!(manifest.archive_sha256, archive_sha256);
    assert_eq!(manifest.entry, Some("/usr/bin/app".into()));
    assert_eq!(manifest.plan.metadata.name, "app");

    let path = super::manifest(&paths, &id);
    let mut damaged = read_manifest(&paths, &id).unwrap();
    damaged.id = "different-id".into();
    std::fs::write(&path, serde_json::to_vec(&damaged).unwrap()).unwrap();
    assert!(read_manifest(&paths, &id).is_err());
    damaged.id = id.clone();
    damaged.plan.metadata.name = "../escape".into();
    std::fs::write(&path, serde_json::to_vec(&damaged).unwrap()).unwrap();
    assert!(read_manifest(&paths, &id).is_err());
}

#[test]
fn a_missing_manifest_uses_its_backup() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    let archive_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let id = store_id("app", "1", archive_sha256);
    let plan = crate::store::plan::empty_test_plan();
    let path = manifest(&paths, &id);
    write_manifest_at(&path, &id, archive_sha256.into(), None, &plan).unwrap();
    let backup = manifest_backup_path(&path);
    assert!(backup.is_file(), "the manifest backup was not written");
    std::fs::remove_file(&path).unwrap();

    let recovered = read_manifest(&paths, &id).unwrap();
    assert_eq!(recovered.archive_sha256, archive_sha256);
    assert_eq!(recovered.plan.metadata.name, "app");

    std::fs::remove_file(&backup).unwrap();
    assert!(
        list_entries(&paths).unwrap().is_empty(),
        "a store with neither manifest nor backup was not skipped"
    );
}

#[test]
fn archived_matching_requires_exact_identity_and_unique_candidate() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    crate::runtime::backend::install_test_runtime(&paths).unwrap();
    let archive_sha = "c".repeat(64);
    let id = store_id("app", "1", &archive_sha);
    let plan = crate::store::plan::empty_test_plan();
    let group = archive_stores(&paths).join("app");
    fs::create_dir_all(&group).unwrap();
    let directory = group.join(directory_name("app", "1", &id));
    fs::create_dir_all(&directory).unwrap();
    write_manifest_file(
        &directory.join("manifest.json"),
        &Manifest {
            id: id.clone(),
            archive_sha256: archive_sha.clone(),
            entry: None,
            commands: Vec::new(),
            host_entry: None,
            plan: plan.clone(),
            active: false,
            host_integration: Vec::new(),
            runtime_capability: None,
            dependency_layers: Vec::new(),
        },
    )
    .unwrap();
    assert_eq!(
        archived_store_matching(&paths, "app", "1", &archive_sha)
            .unwrap()
            .unwrap()
            .id,
        id
    );
    assert!(archived_store_matching(&paths, "app", "1", &"d".repeat(64))
        .unwrap()
        .is_none());
    assert!(archived_store_matching(&paths, "other", "1", &archive_sha)
        .unwrap()
        .is_none());

    let duplicate = group.join("duplicate");
    fs::create_dir_all(&duplicate).unwrap();
    write_manifest_at(
        &duplicate.join("manifest.json"),
        &id,
        archive_sha.clone(),
        None,
        &plan,
    )
    .unwrap();
    assert!(archived_store_matching(&paths, "app", "1", &archive_sha).is_err());
}

#[test]
fn version_rollback_switches_a_unique_store() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    let archive_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    use crate::store::plan::PackageMetadata;
    let id = store_id("app", "1.0", archive_sha256);
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1.0".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: Vec::new(),
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    crate::runtime::backend::install_test_runtime(&paths).unwrap();
    let directory = active_store_path(&paths, "app", &directory_name("app", "1.0", &id));
    fs::create_dir_all(&directory).unwrap();
    write_manifest_at(
        &directory.join("manifest.json"),
        &id,
        archive_sha256.into(),
        Some("/usr/bin/app".into()),
        &plan,
    )
    .unwrap();

    let selected = super::super::switch::rollback_version(&paths, "app", "1.0").unwrap();
    assert_eq!(selected, selector("app", &id));
    let launcher = bare_launcher(&paths, "app");
    let body = std::fs::read_to_string(&launcher).unwrap();
    assert!(body.contains(&format!("# portalis-store-id={id}")));
}

#[test]
fn active_id_comes_from_a_machine_readable_marker() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    let launcher = bare_launcher(&paths, "app");
    std::fs::create_dir_all(launcher.parent().unwrap()).unwrap();
    std::fs::write(
        &launcher,
        "#!/bin/sh\n# portalis-store-id=app-1-abcdef123456\n",
    )
    .unwrap();
    assert_eq!(
        active_id(&paths, "app").unwrap().as_deref(),
        Some("app-1-abcdef123456")
    );
    std::fs::write(&launcher, "#!/bin/sh\necho user script\n").unwrap();
    assert_eq!(active_id(&paths, "app").unwrap(), None);
    std::fs::write(
        &launcher,
        "#!/bin/sh\n# moirse launcher for app\n# runtime=pstratum\n",
    )
    .unwrap();
    assert!(active_id(&paths, "app").is_err());
    std::fs::write(&launcher, "#!/bin/sh\n# portalis-store-id=bad id\n").unwrap();
    assert!(active_id(&paths, "app").is_err());
    std::fs::remove_file(&launcher).unwrap();
    let external = work.path().join("external-launcher");
    std::fs::write(
        &external,
        "#!/bin/sh\n# portalis-store-id=app-1-abcdef123456\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(&external, &launcher).unwrap();
    assert!(active_id(&paths, "app").is_err());
    std::fs::remove_file(&launcher).unwrap();
    std::os::unix::fs::symlink(work.path().join("missing-target"), &launcher).unwrap();
    assert!(active_id(&paths, "app").is_err());
}

#[test]
fn damaged_manifests_are_reported_instead_of_hidden() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    let broken = directory(&paths, "broken");
    std::fs::create_dir_all(&broken).unwrap();
    std::fs::write(manifest(&paths, "broken"), b"{").unwrap();
    assert!(
        list_entries(&paths).unwrap().is_empty(),
        "a damaged manifest was not skipped"
    );
}
#[test]
fn a_manifest_command_missing_from_the_plan_is_rejected() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    let archive_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let id = store_id("app", "1", archive_sha256);
    let path = manifest(&paths, &id);
    let plan = crate::store::plan::empty_test_plan();
    write_manifest_at(&path, &id, archive_sha256.into(), None, &plan).unwrap();
    let mut damaged: Manifest = read_manifest(&paths, &id).unwrap();
    damaged.commands = vec!["/usr/bin/app".into()];
    write_manifest_file(&path, &damaged).unwrap();
    assert!(read_manifest(&paths, &id).is_err());
}
