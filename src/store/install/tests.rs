use super::*;
use crate::store::host::HostPackage;
use crate::store::layout;
use crate::store::plan::{PackageMetadata, PlanEntryKind, PlanEntryOrigin};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

struct EmptyHost;

impl HostIndex for EmptyHost {
    fn package(
        &self,
        _name: &str,
        _constraint: Option<&crate::store::depends::VersionConstraint>,
    ) -> Result<Option<HostPackage>> {
        Ok(None)
    }
}

fn build_deb_version(work: &Path, version: &str, body: &str) -> PathBuf {
    let package = work.join("package");
    fs::create_dir_all(package.join("DEBIAN")).unwrap();
    let mut control = fs::File::create(package.join("DEBIAN/control")).unwrap();
    control
            .write_all(
                format!(
                    "Package: app\nVersion: {version}\nArchitecture: amd64\nMaintainer: test\nDescription: test\n"
                )
                .as_bytes(),
            )
            .unwrap();
    fs::create_dir_all(package.join("usr/bin")).unwrap();
    let binary = package.join("usr/bin/app");
    fs::write(&binary, body.as_bytes()).unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
    let deb = work.join("app.deb");
    let status = Command::new("dpkg-deb")
        .arg("--build")
        .arg(&package)
        .arg(&deb)
        .status()
        .unwrap();
    assert!(status.success());
    deb
}

fn build_deb(work: &Path) -> PathBuf {
    build_deb_version(work, "1", "#!/bin/sh\nexit 0\n")
}

#[test]
fn recovery_does_not_replace_a_user_launcher() {
    let work = tempfile::tempdir().unwrap();
    let launcher = work.path().join("app");
    fs::write(&launcher, b"#!/bin/sh\n# user program\n").unwrap();
    let error = restore_entry(&launcher, Some(b"#!/bin/sh\n# moirse launcher\n"))
        .expect_err("recovery replaced a user file");
    assert!(format!("{error:#}").contains("not a Portalis launcher"));
    assert_eq!(fs::read(&launcher).unwrap(), b"#!/bin/sh\n# user program\n");
    let error = restore_entry(&launcher, None).expect_err("recovery removed a user file");
    assert!(format!("{error:#}").contains("not a Portalis launcher"));
    assert!(launcher.exists());
}

#[test]
fn publishes_a_store_and_manifest() {
    let work = tempfile::tempdir().unwrap();
    let archive = build_deb(work.path());
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    crate::runtime::backend::install_test_runtime(&paths).unwrap();
    let digest = crate::util::sha256_file(&archive).unwrap();
    let installed = install(
        &paths,
        &archive,
        &digest,
        &EmptyHost,
        &crate::store::lifecycle::LifecycleMode::Install,
    )
    .unwrap();
    let plan = &installed.plan;
    let id = &installed.id;
    assert_eq!(
        id,
        &layout::store_id(
            &plan.metadata.name,
            &plan.metadata.version,
            &crate::util::sha256_file(&archive).unwrap()
        )
    );
    assert!(layout::root(&paths, id).join("usr/bin/app").is_file());
    assert_eq!(
        fs::metadata(layout::directory(&paths, id))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
    let qualified = layout::qualified_launcher(&paths, "app", layout::short_id(id));
    assert!(paths.under_path(Path::new("/usr/bin/app")).is_file());
    let launcher = fs::read_to_string(paths.under_path(Path::new("/usr/bin/app"))).unwrap();
    assert!(launcher.contains(&format!("# portalis-store-id={id}")));
    let manifest = layout::read_manifest(&paths, id).unwrap();
    assert_eq!(manifest.plan.metadata.name, "app");
    assert_eq!(manifest.entry.as_deref(), Some("/usr/bin/app"));
    assert_eq!(
        manifest.archive_sha256,
        crate::util::sha256_file(&archive).unwrap()
    );
    assert_eq!(
        plan.metadata,
        PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        }
    );
    assert_eq!(installed.entry.as_deref(), Some("/usr/bin/app"));
    let entry = paths.under_path(Path::new("/usr/bin/app"));
    crate::store::remove::remove(&paths, &layout::selector("app", id)).unwrap();
    assert!(!layout::root(&paths, id).exists());
    assert!(!entry.exists());
    let _ = qualified;
    assert!(layout::read_manifest(&paths, id).is_err());
}

#[test]
fn replacing_an_active_store_clears_the_archived_active_flag() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    crate::runtime::backend::install_test_runtime(&paths).unwrap();
    let first = build_deb_version(&work.path().join("v1"), "1", "#!/bin/sh\necho one\n");
    let second = build_deb_version(&work.path().join("v2"), "2", "#!/bin/sh\necho two\n");
    let first_digest = crate::util::sha256_file(&first).unwrap();
    let first_installed = install(
        &paths,
        &first,
        &first_digest,
        &EmptyHost,
        &crate::store::lifecycle::LifecycleMode::Install,
    )
    .unwrap();
    let second_digest = crate::util::sha256_file(&second).unwrap();
    let second_installed = install(
        &paths,
        &second,
        &second_digest,
        &EmptyHost,
        &crate::store::lifecycle::LifecycleMode::Install,
    )
    .unwrap();

    let entries = layout::list_entries(&paths).unwrap();
    assert_eq!(entries.len(), 2);
    let old = entries
        .iter()
        .find(|entry| entry.id == first_installed.id)
        .unwrap();
    let new = entries
        .iter()
        .find(|entry| entry.id == second_installed.id)
        .unwrap();
    assert!(old.archived);
    assert!(!old.manifest.active);
    assert!(!new.archived);
    assert!(new.manifest.active);
    assert_eq!(
        layout::active_id(&paths, "app").unwrap().as_deref(),
        Some(second_installed.id.as_str())
    );

    crate::store::switch::rollback_version(&paths, "app", "1").unwrap();
    let entries = layout::list_entries(&paths).unwrap();
    let old = entries
        .iter()
        .find(|entry| entry.id == first_installed.id)
        .unwrap();
    let new = entries
        .iter()
        .find(|entry| entry.id == second_installed.id)
        .unwrap();
    assert!(!old.archived);
    assert!(old.manifest.active);
    assert!(new.archived);
    assert!(!new.manifest.active);
    assert_eq!(
        layout::active_id(&paths, "app").unwrap().as_deref(),
        Some(first_installed.id.as_str())
    );

    let archived = layout::archived_store_matching(&paths, "app", "2", &second_digest)
        .unwrap()
        .unwrap();
    crate::store::switch::switch(&paths, &layout::selector("app", &archived.id)).unwrap();
    assert_eq!(
        layout::active_id(&paths, "app").unwrap().as_deref(),
        Some(second_installed.id.as_str())
    );
    crate::store::switch::rollback_version(&paths, "app", "1").unwrap();
    assert_eq!(
        layout::active_id(&paths, "app").unwrap().as_deref(),
        Some(first_installed.id.as_str())
    );
}

#[test]
fn installing_an_identical_archive_does_not_create_duplicate_stores() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    crate::runtime::backend::install_test_runtime(&paths).unwrap();
    let archive = build_deb_version(&work.path().join("same"), "1", "#!/bin/sh\necho one\n");
    let digest = crate::util::sha256_file(&archive).unwrap();
    let installed = install(
        &paths,
        &archive,
        &digest,
        &EmptyHost,
        &crate::store::lifecycle::LifecycleMode::Install,
    )
    .unwrap();
    let error = match install(
        &paths,
        &archive,
        &digest,
        &EmptyHost,
        &crate::store::lifecycle::LifecycleMode::Install,
    ) {
        Ok(_) => panic!("duplicate store install succeeded"),
        Err(error) => error,
    };
    assert!(format!("{error:#}").contains("already exists"), "{error:#}");
    let entries = layout::list_entries(&paths).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].id, installed.id);
    assert!(!entries[0].archived);
}

#[test]
fn finds_a_symlinked_entry() {
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![crate::store::plan::PlanEntry {
            source: PathBuf::from("/nonexistent"),
            target: "/usr/bin/app".into(),
            host_path: None,
            package: None,
            original_mode: None,
            original_capability: None,
            identity: None,
            mode: 0o777,
            kind: PlanEntryKind::Symlink {
                target: "/opt/app".into(),
            },
            origin: PlanEntryOrigin::Package,
        }],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    assert_eq!(find_entry(&plan).as_deref(), Some("/usr/bin/app"));
}

#[test]
fn recover_publish_rolls_back_an_uncommitted_transaction() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    let id = "app-1-abc".to_string();
    let qualified = layout::qualified_launcher(&paths, "app", layout::short_id(&id));
    let bare = layout::bare_launcher(&paths, "app");
    let record = PublishJournal {
        committed: false,
        id: id.clone(),
        name: "app".into(),
        qualified: Some(b"#!/bin/sh\n# portalis-store-id=old\n".to_vec()),
        activate_bare: true,
        bare: None,
        bare_path: Some("/usr/local/bin/app".into()),
        active_path: None,
        archived_path: None,
        archived_id: None,
        archived_qualified: None,
        archived_manifest: None,
        launcher_backups: Vec::new(),
    };
    let transaction = create_publish_transaction(&paths, &record).unwrap();
    let destination = layout::directory(&paths, &id);
    fs::create_dir_all(destination.join("root")).unwrap();
    fs::create_dir_all(bare.parent().unwrap()).unwrap();
    fs::write(&qualified, b"#!/bin/sh\n# portalis-store-id=new\n").unwrap();
    fs::write(&bare, b"#!/bin/sh\n# portalis-store-id=new\n").unwrap();

    recover_publish(&paths).unwrap();

    assert!(!destination.exists());
    assert_eq!(
        fs::read(&qualified).unwrap(),
        b"#!/bin/sh\n# portalis-store-id=old\n"
    );
    assert!(!bare.exists(), "the new bare launcher survived rollback");
    assert!(!transaction.exists());
}

#[test]
fn recover_publish_rolls_back_a_failed_first_install() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    let id = "app-1-first".to_string();
    let qualified = layout::qualified_launcher(&paths, "app", layout::short_id(&id));
    let bare = layout::bare_launcher(&paths, "app");
    let record = PublishJournal {
        committed: false,
        id: id.clone(),
        name: "app".into(),
        qualified: None,
        activate_bare: true,
        bare: None,
        bare_path: Some("/usr/local/bin/app".into()),
        active_path: None,
        archived_path: None,
        archived_id: None,
        archived_qualified: None,
        archived_manifest: None,
        launcher_backups: Vec::new(),
    };
    let transaction = create_publish_transaction(&paths, &record).unwrap();
    let destination = layout::directory(&paths, &id);
    fs::create_dir_all(destination.join("root")).unwrap();
    fs::create_dir_all(bare.parent().unwrap()).unwrap();
    fs::write(&bare, b"#!/bin/sh\n# portalis-store-id=new\n").unwrap();

    recover_publish(&paths).unwrap();

    assert!(!destination.exists());
    assert!(!qualified.exists());
    assert!(!bare.exists());
    assert!(!transaction.exists());
}

#[test]
fn recover_publish_restores_the_archived_store_and_its_active_flag() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    let plan = crate::store::plan::empty_test_plan();
    let old_sha = "a".repeat(64);
    let old_id = layout::store_id("app", "1", &old_sha);
    let old_directory = layout::directory_name("app", "1", &old_id);
    let old_path = layout::active_store_path(&paths, "app", &old_directory);
    fs::create_dir_all(&old_path).unwrap();
    layout::write_manifest_at_with_host_active(
        &old_path.join("manifest.json"),
        &old_id,
        old_sha,
        None,
        None,
        &plan,
        true,
    )
    .unwrap();
    let old_manifest = fs::read(old_path.join("manifest.json")).unwrap();
    let archive_path = layout::archive_store_path(&paths, "app", &old_directory);
    fs::create_dir_all(archive_path.parent().unwrap()).unwrap();
    fs::rename(&old_path, &archive_path).unwrap();

    let new_sha = "b".repeat(64);
    let new_id = layout::store_id("app", "2", &new_sha);
    let new_directory = layout::directory_name("app", "2", &new_id);
    let new_path = layout::active_store_path(&paths, "app", &new_directory);
    fs::create_dir_all(&new_path).unwrap();
    let mut new_plan = plan.clone();
    new_plan.metadata.version = "2".into();
    layout::write_manifest_at_with_host_active(
        &new_path.join("manifest.json"),
        &new_id,
        new_sha,
        None,
        None,
        &new_plan,
        false,
    )
    .unwrap();
    let record = PublishJournal {
        committed: false,
        id: new_id,
        name: "app".into(),
        qualified: None,
        activate_bare: false,
        bare: None,
        bare_path: None,
        active_path: Some(logical_path(&paths, &old_path)),
        archived_path: Some(logical_path(&paths, &archive_path)),
        archived_id: Some(old_id.clone()),
        archived_qualified: None,
        archived_manifest: Some(old_manifest),
        launcher_backups: Vec::new(),
    };
    let transaction = create_publish_transaction(&paths, &record).unwrap();

    recover_publish(&paths).unwrap();

    assert!(!transaction.exists());
    assert!(!new_path.exists());
    assert!(!archive_path.exists());
    assert!(old_path.is_dir());
    let manifest = layout::read_manifest(&paths, &old_id).unwrap();
    assert!(manifest.active);
}

#[test]
fn recover_publish_keeps_a_committed_transaction() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    let id = "app-1-def".to_string();
    let destination = layout::directory(&paths, &id);
    fs::create_dir_all(&destination).unwrap();
    let record = PublishJournal {
        committed: true,
        id,
        name: "app".into(),
        qualified: None,
        activate_bare: false,
        bare: None,
        bare_path: None,
        active_path: None,
        archived_path: None,
        archived_id: None,
        archived_qualified: None,
        archived_manifest: None,
        launcher_backups: Vec::new(),
    };
    let transaction = create_publish_transaction(&paths, &record).unwrap();

    recover_publish(&paths).unwrap();

    assert!(destination.exists());
    assert!(!transaction.exists());
}

fn build_deb_privileged(work: &Path, version: &str, uid: u32, gid: u32, mode: u32) -> PathBuf {
    let package = work.join("package");
    fs::create_dir_all(package.join("DEBIAN")).unwrap();
    let mut control = fs::File::create(package.join("DEBIAN/control")).unwrap();
    control
        .write_all(
            format!(
                "Package: app\nVersion: {version}\nArchitecture: amd64\nMaintainer: test\nDescription: test\n"
            )
            .as_bytes(),
        )
        .unwrap();
    fs::create_dir_all(package.join("usr/bin")).unwrap();
    let binary = package.join("usr/bin/app");
    fs::write(&binary, b"#!/bin/sh\nexit 0\n").unwrap();
    if uid != 0 || gid != 0 {
        let path = std::ffi::CString::new(binary.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::chown(path.as_ptr(), uid, gid) }, 0);
    }
    fs::set_permissions(&binary, fs::Permissions::from_mode(mode)).unwrap();
    let deb = work.join("app.deb");
    let status = Command::new("dpkg-deb")
        .arg("--build")
        .arg(&package)
        .arg(&deb)
        .status()
        .unwrap();
    assert!(status.success());
    deb
}

#[test]
fn install_succeeds_without_runtime_and_preserves_privileged_metadata() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    let archive = build_deb_privileged(&work.path().join("v1"), "1", 1, 1, 0o6755);
    let digest = crate::util::sha256_file(&archive).unwrap();
    let installed = install(
        &paths,
        &archive,
        &digest,
        &EmptyHost,
        &crate::store::lifecycle::LifecycleMode::Install,
    )
    .unwrap();
    let manifest = layout::read_manifest(&paths, &installed.id).unwrap();
    let entry = manifest
        .plan
        .entries
        .iter()
        .find(|entry| entry.target == "/usr/bin/app")
        .unwrap();
    assert_eq!(entry.mode, 0o755);
    assert_eq!(entry.original_mode, Some(0o6755));
    assert_eq!(
        manifest
            .plan
            .owners
            .get("/usr/bin/app")
            .map(|(uid, gid, _)| (*uid, *gid)),
        Some((1, 1))
    );
    let disk = layout::root(&paths, &installed.id).join("usr/bin/app");
    let mode = fs::metadata(&disk).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o755);
    let reasons = crate::store::runtime_status::unavailable_reasons(&paths, &installed.plan);
    assert!(!reasons
        .iter()
        .any(|reason| reason.contains("privileged metadata")));
    assert!(reasons.iter().any(|reason| reason.contains("pstratum")));
    let qualified = layout::qualified_launcher(&paths, "app", layout::short_id(&installed.id));
    assert!(!paths.under_path(Path::new("/usr/bin/app")).exists());
    assert!(!qualified.exists());
}

#[test]
fn upgrade_rollback_and_remove_work_without_runtime() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    let v1 = build_deb_privileged(&work.path().join("v1"), "1", 1, 1, 0o6755);
    let d1 = crate::util::sha256_file(&v1).unwrap();
    let first = install(
        &paths,
        &v1,
        &d1,
        &EmptyHost,
        &crate::store::lifecycle::LifecycleMode::Install,
    )
    .unwrap();
    let v2 = build_deb_privileged(&work.path().join("v2"), "2", 0, 0, 0o4755);
    let d2 = crate::util::sha256_file(&v2).unwrap();
    let second = install(
        &paths,
        &v2,
        &d2,
        &EmptyHost,
        &crate::store::lifecycle::LifecycleMode::Upgrade {
            old_version: "1".into(),
        },
    )
    .unwrap();
    let second_manifest = layout::read_manifest(&paths, &second.id).unwrap();
    let second_entry = second_manifest
        .plan
        .entries
        .iter()
        .find(|entry| entry.target == "/usr/bin/app")
        .unwrap();
    assert_eq!(second_entry.original_mode, Some(0o4755));
    assert_eq!(second_entry.mode, 0o755);
    crate::store::switch::rollback_version(&paths, "app", "1").unwrap();
    let first_manifest = layout::read_manifest(&paths, &first.id).unwrap();
    let first_entry = first_manifest
        .plan
        .entries
        .iter()
        .find(|entry| entry.target == "/usr/bin/app")
        .unwrap();
    assert_eq!(first_entry.original_mode, Some(0o6755));
    assert_eq!(first_entry.mode, 0o755);
    crate::store::remove::remove(&paths, &layout::selector("app", &second.id)).unwrap();
    crate::store::remove::remove(&paths, &layout::selector("app", &first.id)).unwrap();
    assert!(layout::list_entries(&paths).unwrap().is_empty());
}

#[test]
fn privileged_commands_preserve_privileged_metadata_with_runtime() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    crate::runtime::backend::install_test_runtime(&paths).unwrap();
    let archive = build_deb_privileged(&work.path().join("v1"), "1", 1, 1, 0o6755);
    let digest = crate::util::sha256_file(&archive).unwrap();
    let installed = install(
        &paths,
        &archive,
        &digest,
        &EmptyHost,
        &crate::store::lifecycle::LifecycleMode::Install,
    )
    .unwrap();
    assert!(!paths.under_path(Path::new("/usr/bin/app")).is_file());
    let manifest = layout::read_manifest(&paths, &installed.id).unwrap();
    let entry = manifest
        .plan
        .entries
        .iter()
        .find(|entry| entry.target == "/usr/bin/app")
        .unwrap();
    assert_eq!(entry.original_mode, Some(0o6755));
    assert_eq!(entry.mode, 0o755);
}
