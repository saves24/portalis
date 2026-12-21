use super::*;
use crate::paths::Paths;
use crate::store::layout;
use crate::store::plan::{PackageMetadata, PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan};
use std::fs;

fn fixture() -> (tempfile::TempDir, Paths, String) {
    let work = tempfile::tempdir().expect("tempdir");
    let paths = Paths::at(work.path());
    paths.ensure_layout().expect("layout");
    fs::create_dir_all(paths.under_path(Path::new("/usr/local/bin"))).expect("entries");
    let archive_sha256 = "a".repeat(64);
    let id = layout::store_id("app", "1", &archive_sha256);
    let directory = layout::directory_name("app", "1", &id);
    let root = layout::stores(&paths).join("app").join(directory);
    fs::create_dir_all(&root).expect("store root");
    let plan = crate::store::plan::empty_test_plan();
    layout::write_manifest_at(
        &root.join("manifest.json"),
        &id,
        archive_sha256,
        None,
        &plan,
    )
    .expect("manifest");
    (work, paths, id)
}

#[test]
fn an_entry_plan_writes_and_records_owned_host_entries() {
    let (_work, paths, id) = fixture();
    apply_entry_plan(
        &paths,
        &id,
        &[
            HostEntryAction::WriteFile {
                path: "/usr/local/bin/app".into(),
                bytes: b"#!/bin/sh\nexit 0\n".to_vec(),
                mode: 0o755,
            },
            HostEntryAction::Symlink {
                path: "/usr/local/bin/app-link".into(),
                target: "app".into(),
            },
        ],
    )
    .expect("apply entry plan");
    let manifest = layout::read_manifest(&paths, &id).expect("manifest");
    assert_eq!(manifest.host_integration.len(), 2);
    assert_eq!(
        fs::read(paths.under_path(Path::new("/usr/local/bin/app"))).unwrap(),
        b"#!/bin/sh\nexit 0\n"
    );
    assert_eq!(
        fs::read_link(paths.under_path(Path::new("/usr/local/bin/app-link"))).unwrap(),
        Path::new("app")
    );
    apply_entry_plan(
        &paths,
        &id,
        &[HostEntryAction::Remove {
            path: "/usr/local/bin/app".into(),
        }],
    )
    .expect("remove entry");
    let manifest = layout::read_manifest(&paths, &id).expect("manifest");
    assert_eq!(manifest.host_integration.len(), 1);
    assert!(!paths.under_path(Path::new("/usr/local/bin/app")).exists());
}

#[test]
fn an_entry_plan_refuses_to_overwrite_an_unowned_file() {
    let (_work, paths, id) = fixture();
    let path = paths.under_path(Path::new("/usr/local/bin/existing"));
    fs::write(&path, b"user file").expect("existing");
    let error = apply_entry_plan(
        &paths,
        &id,
        &[HostEntryAction::WriteFile {
            path: "/usr/local/bin/existing".into(),
            bytes: b"replacement".to_vec(),
            mode: 0o755,
        }],
    )
    .expect_err("unowned file must be refused");
    assert!(format!("{error:#}").contains("unowned"));
    assert_eq!(fs::read(&path).unwrap(), b"user file");
    assert!(layout::read_manifest(&paths, &id)
        .expect("manifest")
        .host_integration
        .is_empty());
}
#[test]
fn integrates_matching_service_units_as_disabled_symlinks() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    let unit_dir = root.join("usr/lib/systemd/system");
    fs::create_dir_all(&unit_dir).expect("unit dir");
    fs::write(unit_dir.join("app.service"), b"[Service]\n").expect("unit");
    let integrated = integrate_systemd_units(
        &paths,
        &id,
        &root,
        "app",
        &["/usr/lib/systemd/system/app.service".into()],
    )
    .expect("integrate");
    assert_eq!(integrated, vec!["app.service"]);
    let link = paths.under_path(Path::new("/usr/local/lib/systemd/system/app.service"));
    assert_eq!(
        fs::read_link(&link).expect("link"),
        unit_dir.join("app.service")
    );
    let manifest = layout::read_manifest(&paths, &id).expect("manifest");
    assert!(manifest
        .host_integration
        .iter()
        .any(|entry| entry.path == "/usr/local/lib/systemd/system/app.service"));
    release_systemd_units(&paths, &root, &manifest).expect("release");
    assert!(fs::symlink_metadata(&link).is_err());
}

#[test]
fn release_removes_systemd_enable_links_pointing_to_removed_unit() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    let unit_dir = root.join("usr/lib/systemd/system");
    fs::create_dir_all(&unit_dir).expect("unit dir");
    fs::write(unit_dir.join("app.service"), b"[Service]\n").expect("unit");
    integrate_systemd_units(
        &paths,
        &id,
        &root,
        "app",
        &["/usr/lib/systemd/system/app.service".into()],
    )
    .expect("integrate");
    let etc = paths.under_path(Path::new("/etc/systemd/system"));
    fs::create_dir_all(etc.join("multi-user.target.wants")).expect("wants");
    let host_unit = paths.under_path(Path::new("/usr/local/lib/systemd/system/app.service"));
    std::os::unix::fs::symlink(&host_unit, etc.join("app.service")).expect("etc link");
    std::os::unix::fs::symlink(&host_unit, etc.join("multi-user.target.wants/app.service"))
        .expect("wants link");
    std::os::unix::fs::symlink(
        "/usr/lib/systemd/system/other.service",
        etc.join("multi-user.target.wants/other.service"),
    )
    .expect("unrelated");
    let manifest = layout::read_manifest(&paths, &id).expect("manifest");
    release_systemd_units(&paths, &root, &manifest).expect("release");
    assert!(fs::symlink_metadata(etc.join("app.service")).is_err());
    assert!(fs::symlink_metadata(etc.join("multi-user.target.wants/app.service")).is_err());
    assert!(fs::symlink_metadata(etc.join("multi-user.target.wants/other.service")).is_ok());
}

#[test]
fn integrates_matching_sysusers_and_tmpfiles() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    for (dir, name, content) in [
        (
            "usr/lib/sysusers.d",
            "app.conf",
            "u app - \"App\" /nonexistent /usr/sbin/nologin\n",
        ),
        (
            "usr/lib/tmpfiles.d",
            "app.conf",
            "d /run/app 0755 root root -\n",
        ),
    ] {
        let path = root.join(dir);
        fs::create_dir_all(&path).expect("config dir");
        fs::write(path.join(name), content).expect("config");
    }
    let sysusers = vec!["/usr/lib/sysusers.d/app.conf".to_string()];
    let tmpfiles = vec!["/usr/lib/tmpfiles.d/app.conf".to_string()];
    let integrated = integrate_systemd_configs(
        &paths,
        &id,
        &root,
        "app",
        &sysusers,
        "/usr/local/lib/sysusers.d",
    )
    .expect("sysusers");
    assert_eq!(integrated, vec!["app.conf"]);
    let integrated = integrate_systemd_configs(
        &paths,
        &id,
        &root,
        "app",
        &tmpfiles,
        "/usr/local/lib/tmpfiles.d",
    )
    .expect("tmpfiles");
    assert_eq!(integrated, vec!["app.conf"]);
    let manifest = layout::read_manifest(&paths, &id).expect("manifest");
    for logical in [
        "/usr/local/lib/sysusers.d/app.conf",
        "/usr/local/lib/tmpfiles.d/app.conf",
    ] {
        assert!(manifest
            .host_integration
            .iter()
            .any(|entry| entry.path == logical));
        assert!(fs::symlink_metadata(paths.under_path(Path::new(logical))).is_ok());
    }
    release_systemd_units(&paths, &root, &manifest).expect("release");
    for logical in [
        "/usr/local/lib/sysusers.d/app.conf",
        "/usr/local/lib/tmpfiles.d/app.conf",
    ] {
        assert!(fs::symlink_metadata(paths.under_path(Path::new(logical))).is_err());
    }
}

#[test]
fn archived_release_removes_portalis_links_and_clears_ownership() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    let unit_dir = root.join("usr/lib/systemd/system");
    fs::create_dir_all(&unit_dir).expect("unit dir");
    fs::write(unit_dir.join("app.service"), b"[Service]\n").expect("unit");
    integrate_systemd_units(
        &paths,
        &id,
        &root,
        "app",
        &["/usr/lib/systemd/system/app.service".into()],
    )
    .expect("integrate");
    let link = paths.under_path(Path::new("/usr/local/lib/systemd/system/app.service"));
    assert!(fs::symlink_metadata(&link).is_ok());
    let directory = layout::directory_name("app", "1", &id);
    let archived = layout::archive_store_path(&paths, "app", &directory);
    fs::create_dir_all(archived.parent().unwrap()).expect("archive parent");
    fs::rename(&root, &archived).expect("archive move");
    release_archived_host_integration(&paths, &id, &root, &archived).expect("release");
    assert!(fs::symlink_metadata(&link).is_err());
    let manifest = layout::read_manifest(&paths, &id).expect("manifest");
    assert!(!manifest
        .host_integration
        .iter()
        .any(|entry| is_managed_host_integration_path(&entry.path)));
}

#[test]
fn archived_release_never_deletes_user_files() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    let directory = layout::directory_name("app", "1", &id);
    let archived = layout::archive_store_path(&paths, "app", &directory);
    fs::create_dir_all(archived.parent().unwrap()).expect("archive parent");
    fs::rename(&root, &archived).expect("archive move");
    let mut manifest = layout::read_manifest(&paths, &id).expect("manifest");
    manifest
        .host_integration
        .push(layout::HostIntegrationEntry {
            path: "/usr/local/lib/systemd/system/app.service".into(),
            mode: 0o644,
            kind: PlanEntryKind::Symlink {
                target: "app.service".into(),
            },
        });
    layout::write_manifest(&paths, &id, &manifest).expect("write manifest");
    let user_file = paths.under_path(Path::new("/usr/local/lib/systemd/system/app.service"));
    fs::create_dir_all(user_file.parent().unwrap()).expect("host dir");
    fs::write(&user_file, b"[Service]\n# user owned\n").expect("user file");
    release_archived_host_integration(&paths, &id, &root, &archived).expect("release");
    assert_eq!(fs::read(&user_file).unwrap(), b"[Service]\n# user owned\n");
}

fn set_plan_ownership(paths: &Paths, id: &str, entries: &[(&str, &str)]) {
    let mut manifest = layout::read_manifest(paths, id).expect("manifest");
    manifest.plan.entries = entries
        .iter()
        .map(|(target, package)| PlanEntry {
            source: std::path::PathBuf::new(),
            target: (*target).into(),
            host_path: None,
            package: Some((*package).into()),
            original_mode: None,
            original_capability: None,
            identity: None,
            mode: 0o644,
            kind: PlanEntryKind::File {
                sha256: "0".repeat(64),
            },
            origin: PlanEntryOrigin::Package,
        })
        .collect();
    layout::write_manifest(paths, id, &manifest).expect("write manifest");
}

#[test]
fn integrates_root_package_unit_even_when_name_differs() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    let target = "/usr/lib/systemd/system/daemon.service";
    set_plan_ownership(&paths, &id, &[(target, "app")]);
    let unit_dir = root.join("usr/lib/systemd/system");
    fs::create_dir_all(&unit_dir).expect("unit dir");
    fs::write(unit_dir.join("daemon.service"), b"[Service]\n").expect("unit");
    let integrated =
        integrate_systemd_units(&paths, &id, &root, "app", &[target.into()]).expect("integrate");
    assert_eq!(integrated, vec!["daemon.service"]);
    let link = paths.under_path(Path::new("/usr/local/lib/systemd/system/daemon.service"));
    assert_eq!(
        fs::read_link(&link).expect("link"),
        unit_dir.join("daemon.service")
    );
}

#[test]
fn skips_units_and_configs_owned_by_dependency_packages() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    set_plan_ownership(
        &paths,
        &id,
        &[
            ("/usr/lib/systemd/system/dep.service", "dependency"),
            ("/usr/lib/sysusers.d/dep.conf", "dependency"),
            ("/usr/lib/systemd/system/app.service", "app"),
        ],
    );
    let unit_dir = root.join("usr/lib/systemd/system");
    let config_dir = root.join("usr/lib/sysusers.d");
    fs::create_dir_all(&unit_dir).expect("unit dir");
    fs::create_dir_all(&config_dir).expect("config dir");
    fs::write(unit_dir.join("dep.service"), b"[Service]\n").expect("dep unit");
    fs::write(config_dir.join("dep.conf"), b"u dep\n").expect("dep config");
    let integrated = integrate_systemd_units(
        &paths,
        &id,
        &root,
        "app",
        &["/usr/lib/systemd/system/dep.service".into()],
    )
    .expect("integrate");
    assert!(integrated.is_empty());
    assert!(fs::symlink_metadata(
        paths.under_path(Path::new("/usr/local/lib/systemd/system/dep.service"))
    )
    .is_err());
    let integrated = integrate_systemd_configs(
        &paths,
        &id,
        &root,
        "app",
        &["/usr/lib/sysusers.d/dep.conf".into()],
        "/usr/local/lib/sysusers.d",
    )
    .expect("configs");
    assert!(integrated.is_empty());
    assert!(fs::symlink_metadata(
        paths.under_path(Path::new("/usr/local/lib/sysusers.d/dep.conf"))
    )
    .is_err());
}

#[test]
fn integrates_multiple_root_package_units() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    set_plan_ownership(
        &paths,
        &id,
        &[
            ("/usr/lib/systemd/system/app.service", "app"),
            ("/usr/lib/systemd/system/app.socket", "app"),
        ],
    );
    let unit_dir = root.join("usr/lib/systemd/system");
    fs::create_dir_all(&unit_dir).expect("unit dir");
    for name in ["app.service", "app.socket"] {
        fs::write(unit_dir.join(name), b"[Service]\n").expect("unit");
    }
    let integrated = integrate_systemd_units(
        &paths,
        &id,
        &root,
        "app",
        &[
            "/usr/lib/systemd/system/app.service".into(),
            "/usr/lib/systemd/system/app.socket".into(),
        ],
    )
    .expect("integrate");
    assert_eq!(integrated.len(), 2);
}

#[test]
fn does_not_replace_a_user_owned_unit_with_a_different_name() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    set_plan_ownership(
        &paths,
        &id,
        &[("/usr/lib/systemd/system/daemon.service", "app")],
    );
    let unit_dir = root.join("usr/lib/systemd/system");
    fs::create_dir_all(&unit_dir).expect("unit dir");
    fs::write(unit_dir.join("daemon.service"), b"[Service]\n").expect("unit");
    let user_unit = paths.under_path(Path::new("/usr/local/lib/systemd/system/daemon.service"));
    fs::create_dir_all(user_unit.parent().unwrap()).expect("host dir");
    fs::write(&user_unit, b"user unit\n").expect("user unit");
    let integrated = integrate_systemd_units(
        &paths,
        &id,
        &root,
        "app",
        &["/usr/lib/systemd/system/daemon.service".into()],
    )
    .expect("integrate");
    assert!(integrated.is_empty());
    assert_eq!(fs::read(&user_unit).unwrap(), b"user unit\n");
}

#[test]
fn integrates_root_package_configs_with_different_names_and_skips_dependency_configs() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    set_plan_ownership(
        &paths,
        &id,
        &[
            ("/usr/lib/tmpfiles.d/custom.conf", "app"),
            ("/usr/lib/tmpfiles.d/other.conf", "dependency"),
        ],
    );
    let config_dir = root.join("usr/lib/tmpfiles.d");
    fs::create_dir_all(&config_dir).expect("config dir");
    fs::write(
        config_dir.join("custom.conf"),
        b"d /run/custom 0755 root root -\n",
    )
    .expect("config");
    fs::write(
        config_dir.join("other.conf"),
        b"d /run/other 0755 root root -\n",
    )
    .expect("config");
    let integrated = integrate_systemd_configs(
        &paths,
        &id,
        &root,
        "app",
        &[
            "/usr/lib/tmpfiles.d/custom.conf".into(),
            "/usr/lib/tmpfiles.d/other.conf".into(),
        ],
        "/usr/local/lib/tmpfiles.d",
    )
    .expect("configs");
    assert_eq!(integrated, vec!["custom.conf"]);
    assert!(fs::symlink_metadata(
        paths.under_path(Path::new("/usr/local/lib/tmpfiles.d/custom.conf"))
    )
    .is_ok());
    assert!(fs::symlink_metadata(
        paths.under_path(Path::new("/usr/local/lib/tmpfiles.d/other.conf"))
    )
    .is_err());
}

#[test]
fn matches_only_software_named_systemd_units() {
    assert!(software_unit_matches(
        "nginx",
        "/usr/lib/systemd/system/nginx.service"
    ));
    assert!(software_unit_matches(
        "nginx",
        "/usr/lib/systemd/system/nginx@.service"
    ));
    assert!(software_unit_matches(
        "nginx",
        "/usr/lib/systemd/system/nginx-worker.service"
    ));
    assert!(!software_unit_matches(
        "nginx",
        "/usr/lib/systemd/system/sshd.service"
    ));
    assert!(!software_unit_matches(
        "nginx",
        "/usr/lib/systemd/system/nginx.conf"
    ));
}

#[test]
fn bare_launcher_conflict_protects_a_host_command() {
    let (_work, paths, id) = fixture();
    let host = paths.under_path(Path::new("/usr/bin/conflict"));
    fs::create_dir_all(host.parent().unwrap()).unwrap();
    fs::write(&host, b"#!/bin/sh\n").unwrap();
    assert!(bare_launcher_conflict(&paths, "conflict", "app", &id, &[]).unwrap());
    let free = bare_launcher_conflict(&paths, "free-command", "app", &id, &[]).unwrap();
    assert!(!free);
}

#[test]
fn an_unowned_legacy_launcher_is_only_replaceable_for_its_software() {
    let (_work, paths, id) = fixture();
    let legacy = layout::bare_launcher(&paths, "app");
    fs::create_dir_all(legacy.parent().unwrap()).unwrap();
    fs::write(
        &legacy,
        "#!/bin/sh\n# moirse launcher for app in store app; reinstall to refresh\n",
    )
    .unwrap();
    assert!(!bare_launcher_conflict(&paths, "app", "app", &id, &[]).unwrap());
    assert!(bare_launcher_conflict(&paths, "app", "other", &id, &[]).unwrap());
}

#[test]
fn rewritten_systemd_unit_uses_launcher_and_is_removed_safely() {
    let (work, paths, id) = fixture();
    let mut manifest = layout::read_manifest(&paths, &id).expect("manifest");
    manifest.plan.entries.push(PlanEntry {
        source: std::path::PathBuf::new(),
        target: "/usr/libexec/daemon".into(),
        host_path: None,
        package: Some("app".into()),
        original_mode: None,
        original_capability: None,
        identity: None,
        mode: 0o755,
        kind: PlanEntryKind::File {
            sha256: "1".repeat(64),
        },
        origin: PlanEntryOrigin::Package,
    });
    manifest.plan.entries.push(PlanEntry {
        source: std::path::PathBuf::new(),
        target: "/usr/lib/systemd/system/app.service".into(),
        host_path: None,
        package: Some("app".into()),
        original_mode: None,
        original_capability: None,
        identity: None,
        mode: 0o644,
        kind: PlanEntryKind::File {
            sha256: "2".repeat(64),
        },
        origin: PlanEntryOrigin::Package,
    });
    layout::write_manifest(&paths, &id, &manifest).expect("write manifest");
    let root = layout::root(&paths, &id);
    let unit_dir = root.join("usr/lib/systemd/system");
    fs::create_dir_all(&unit_dir).expect("unit dir");
    fs::write(
        unit_dir.join("app.service"),
        "[Service]\nType=notify\nExecStart=/usr/libexec/daemon --serve\nExecStartPre=/bin/true\n",
    )
    .expect("unit");
    let integrated = integrate_systemd_units(
        &paths,
        &id,
        &root,
        "app",
        &["/usr/lib/systemd/system/app.service".into()],
    )
    .expect("integrate");
    assert_eq!(integrated, vec!["app.service"]);
    let host_unit = paths.under_path(Path::new("/usr/local/lib/systemd/system/app.service"));
    let metadata = fs::symlink_metadata(&host_unit).expect("host unit");
    assert!(metadata.file_type().is_file());
    let text = fs::read_to_string(&host_unit).expect("host unit text");
    assert!(text.contains("# portalis-store-id="));
    let launcher = format!("/usr/local/lib/portalis/launchers/{id}/app.service/usr/libexec/daemon");
    assert!(
        text.contains(&format!("ExecStart={launcher} --serve")),
        "{text}"
    );
    assert!(paths.under_path(Path::new(&launcher)).is_file());
    assert!(text.contains("ExecStartPre=/bin/true"));
    let manifest = layout::read_manifest(&paths, &id).expect("manifest after");
    assert!(manifest
        .host_integration
        .iter()
        .any(|entry| entry.path == "/usr/local/lib/systemd/system/app.service"));
    release_systemd_units(&paths, &root, &manifest).expect("release");
    assert!(!host_unit.exists());
    let _ = work;
}

#[test]
fn incompatible_systemd_unit_is_not_linked_into_host() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    let unit_dir = root.join("usr/lib/systemd/system");
    fs::create_dir_all(&unit_dir).expect("unit dir");
    fs::write(
        unit_dir.join("app.service"),
        "[Service]\nUser=daemon\nExecStart=/usr/bin/app\n",
    )
    .expect("unit");
    let integrated = integrate_systemd_units(
        &paths,
        &id,
        &root,
        "app",
        &["/usr/lib/systemd/system/app.service".into()],
    )
    .expect("integrate");
    assert!(integrated.is_empty());
    let host_unit = paths.under_path(Path::new("/usr/local/lib/systemd/system/app.service"));
    assert!(fs::symlink_metadata(&host_unit).is_err());
}

#[test]
fn unowned_regular_systemd_unit_is_not_overwritten() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    let unit_dir = root.join("usr/lib/systemd/system");
    fs::create_dir_all(&unit_dir).expect("unit dir");
    fs::write(
        unit_dir.join("app.service"),
        "[Service]\nExecStart=/usr/libexec/daemon\n",
    )
    .expect("unit");
    let host_dir = paths.under_path(Path::new("/usr/local/lib/systemd/system"));
    fs::create_dir_all(&host_dir).expect("host dir");
    let host_unit = host_dir.join("app.service");
    fs::write(&host_unit, "[Service]\nExecStart=/usr/bin/user\n").expect("user unit");
    let integrated = integrate_systemd_units(
        &paths,
        &id,
        &root,
        "app",
        &["/usr/lib/systemd/system/app.service".into()],
    )
    .expect("integrate");
    assert!(integrated.is_empty());
    assert_eq!(
        fs::read_to_string(&host_unit).expect("user unit text"),
        "[Service]\nExecStart=/usr/bin/user\n"
    );
}

#[test]
fn same_unit_is_not_taken_over_from_another_active_store_or_archived_store() {
    let (_work, paths, id1) = fixture();
    let root1 = layout::root(&paths, &id1);
    let unit1 = root1.join("usr/lib/systemd/system/app.service");
    fs::create_dir_all(unit1.parent().unwrap()).unwrap();
    fs::write(&unit1, b"[Service]\n").unwrap();
    assert_eq!(
        integrate_systemd_units(
            &paths,
            &id1,
            &root1,
            "app",
            &["/usr/lib/systemd/system/app.service".into()]
        )
        .unwrap(),
        vec!["app.service"]
    );
    let host_unit = paths.under_path(Path::new("/usr/local/lib/systemd/system/app.service"));
    assert_eq!(fs::read_link(&host_unit).unwrap(), unit1);

    let archive_sha2 = "b".repeat(64);
    let id2 = layout::store_id("app", "2", &archive_sha2);
    let directory2 = layout::directory_name("app", "2", &id2);
    let root2 = layout::stores(&paths).join("app").join(directory2);
    fs::create_dir_all(root2.join("usr/lib/systemd/system")).unwrap();
    fs::write(
        root2.join("usr/lib/systemd/system/app.service"),
        b"[Service]\n",
    )
    .unwrap();
    let plan2 = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "2".into(),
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
        &root2.join("manifest.json"),
        &id2,
        archive_sha2.clone(),
        None,
        &plan2,
    )
    .unwrap();
    let integrated2 = integrate_systemd_units(
        &paths,
        &id2,
        &root2,
        "app",
        &["/usr/lib/systemd/system/app.service".into()],
    )
    .unwrap();
    assert!(integrated2.is_empty());
    assert_eq!(fs::read_link(&host_unit).unwrap(), unit1);

    let dir1 = root1.file_name().unwrap().to_string_lossy().to_string();
    let archived1 = layout::archive_store_path(&paths, "app", &dir1);
    fs::create_dir_all(archived1.parent().unwrap()).unwrap();
    fs::rename(&root1, &archived1).unwrap();
    let integrated2 = integrate_systemd_units(
        &paths,
        &id2,
        &root2,
        "app",
        &["/usr/lib/systemd/system/app.service".into()],
    )
    .unwrap();
    assert_eq!(integrated2, vec!["app.service"]);
    assert_eq!(
        fs::read_link(&host_unit).unwrap(),
        root2.join("usr/lib/systemd/system/app.service")
    );
    release_archived_host_integration(&paths, &id1, &root1, &archived1).unwrap();
    assert_eq!(
        fs::read_link(&host_unit).unwrap(),
        root2.join("usr/lib/systemd/system/app.service")
    );
}

#[test]
fn accepts_games_directory_as_a_command_root() {
    assert_eq!(
        validate_entry_path("/usr/games/cowsay").unwrap(),
        "/usr/games/cowsay"
    );
}

#[test]
fn restricted_service_gets_prepared_view_dropin_and_keeps_sandbox() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    let unit_dir = root.join("usr/lib/systemd/system");
    fs::create_dir_all(&unit_dir).unwrap();
    fs::create_dir_all(root.join("usr/bin")).unwrap();
    fs::create_dir_all(root.join("var/lib/app")).unwrap();
    let mut plan = crate::store::plan::empty_test_plan();
    for target in ["/usr/bin/app", "/usr/lib/systemd/system/app.service"] {
        plan.entries.push(PlanEntry {
            source: std::path::PathBuf::from("/nonexistent"),
            target: target.into(),
            host_path: (target == "/usr/bin/app").then(|| "/usr/bin/app".into()),
            package: Some("app".into()),
            original_mode: None,
            original_capability: None,
            identity: None,
            mode: if target.ends_with(".service") {
                0o644
            } else {
                0o755
            },
            kind: PlanEntryKind::File {
                sha256: "0".repeat(64),
            },
            origin: PlanEntryOrigin::Package,
        });
    }
    layout::write_manifest_at(
        &root.join("manifest.json"),
        &id,
        "a".repeat(64),
        Some("/usr/bin/app".into()),
        &plan,
    )
    .unwrap();
    let unit = "[Service]\nExecStart=/usr/bin/app\nRestrictNamespaces=yes\nSystemCallFilter=~@mount\nProtectSystem=full\nPrivateTmp=yes\nNoNewPrivileges=yes\n";
    fs::write(unit_dir.join("app.service"), unit).unwrap();
    let integrated = integrate_systemd_units(
        &paths,
        &id,
        &root,
        "app",
        &["/usr/lib/systemd/system/app.service".into()],
    )
    .unwrap();
    assert_eq!(integrated, vec!["app.service"]);
    let host_unit = paths.under_path(Path::new("/usr/local/lib/systemd/system/app.service"));
    let unit_text = fs::read_to_string(&host_unit).unwrap();
    assert!(unit_text.contains("RestrictNamespaces=yes"));
    assert!(unit_text.contains("SystemCallFilter=~@mount"));
    assert!(unit_text.contains("NoNewPrivileges=yes"));
    let launcher = paths.under_path(Path::new(&format!(
        "/usr/local/lib/portalis/launchers/{}/app.service/usr/bin/app",
        id
    )));
    let launcher_text = fs::read_to_string(launcher).unwrap();
    assert!(!launcher_text.contains("prepared_view"), "{launcher_text}");
    assert!(
        launcher_text.contains("# runtime=pstratum"),
        "{launcher_text}"
    );
    let key = crate::runtime::protocol::store_view_key(&root);
    let dropin = paths.under_path(Path::new(
        "/usr/local/lib/systemd/system/app.service.d/portalis-view.conf",
    ));
    let dropin_text = fs::read_to_string(&dropin).unwrap();
    assert!(
        dropin_text.contains(&format!(
            "BindReadOnlyPaths=/run/portalis/views/{key}/usr:/usr"
        )),
        "{dropin_text}"
    );
    assert!(
        dropin_text.contains(&format!("BindPaths=/run/portalis/views/{key}/var:/var")),
        "{dropin_text}"
    );
    let view_unit_name = view_unit_name(&root);
    let view_unit = paths.under_path(Path::new(&format!(
        "/usr/local/lib/systemd/system/{view_unit_name}"
    )));
    let view_text = fs::read_to_string(&view_unit).unwrap();
    assert!(view_text.contains("--portalis-internal-lifecycle prepare"));
    assert!(view_text.contains("--portalis-internal-lifecycle release"));
    let manifest = layout::read_manifest(&paths, &id).unwrap();
    for path in [
        format!("/usr/local/lib/systemd/system/{view_unit_name}"),
        "/usr/local/lib/systemd/system/app.service.d/portalis-view.conf".into(),
    ] {
        assert!(manifest
            .host_integration
            .iter()
            .any(|entry| entry.path == path));
    }
    release_systemd_units(&paths, &root, &manifest).unwrap();
    assert!(fs::symlink_metadata(&dropin).is_err());
    assert!(fs::symlink_metadata(&view_unit).is_err());
}
