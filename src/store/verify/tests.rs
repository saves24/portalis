use super::{inspect, verify};
use crate::paths::Paths;
use crate::store::layout;
use crate::store::plan::{PackageMetadata, PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::path::PathBuf;

fn seed_cas(paths: &Paths, body: &[u8]) -> String {
    let root = layout::cas(paths);
    fs::create_dir_all(&root).expect("cas root");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("cas mode");
    let hash = crate::util::sha256_bytes(body);
    let object = root.join(&hash);
    fs::write(&object, body).expect("cas object");
    fs::set_permissions(&object, fs::Permissions::from_mode(0o400)).expect("cas object mode");
    hash
}

fn fixture() -> (tempfile::TempDir, Paths, String) {
    let work = tempfile::tempdir().expect("tempdir");
    let paths = Paths::at(work.path());
    paths.ensure_layout().expect("layout");
    let archive_sha256 = "a".repeat(64);
    let id = layout::store_id("app", "1", &archive_sha256);
    let root = layout::stores(&paths)
        .join("app")
        .join(layout::directory_name("app", "1", &id));
    fs::create_dir_all(root.join("usr/bin")).expect("root");
    fs::set_permissions(root.join("usr"), fs::Permissions::from_mode(0o755)).expect("usr mode");
    fs::set_permissions(root.join("usr/bin"), fs::Permissions::from_mode(0o755)).expect("bin mode");
    fs::write(root.join("usr/bin/app"), b"payload").expect("payload");
    fs::set_permissions(root.join("usr/bin/app"), fs::Permissions::from_mode(0o755))
        .expect("app mode");
    std::os::unix::fs::symlink("app", root.join("usr/bin/app-link")).expect("symlink");
    let sha256 = crate::util::sha256_file(&root.join("usr/bin/app")).expect("digest");
    assert_eq!(seed_cas(&paths, b"payload"), sha256);
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![
            PlanEntry {
                source: PathBuf::new(),
                target: "/usr".into(),
                host_path: None,
                package: None,
                original_mode: None,
                original_capability: None,
                identity: None,
                mode: 0o755,
                kind: PlanEntryKind::Directory,
                origin: PlanEntryOrigin::Package,
            },
            PlanEntry {
                source: PathBuf::new(),
                target: "/usr/bin".into(),
                host_path: None,
                package: None,
                original_mode: None,
                original_capability: None,
                identity: None,
                mode: 0o755,
                kind: PlanEntryKind::Directory,
                origin: PlanEntryOrigin::Package,
            },
            PlanEntry {
                source: PathBuf::new(),
                target: "/usr/bin/app".into(),
                host_path: None,
                package: None,
                original_mode: None,
                original_capability: None,
                identity: None,
                mode: 0o755,
                kind: PlanEntryKind::File { sha256 },
                origin: PlanEntryOrigin::Package,
            },
            PlanEntry {
                source: PathBuf::new(),
                target: "/usr/bin/app-link".into(),
                host_path: None,
                package: None,
                original_mode: None,
                original_capability: None,
                identity: None,
                mode: 0o777,
                kind: PlanEntryKind::Symlink {
                    target: "app".into(),
                },
                origin: PlanEntryOrigin::Package,
            },
        ],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    layout::write_manifest_at_with_host_active(
        &root.join("manifest.json"),
        &id,
        archive_sha256,
        Some("/usr/bin/app".into()),
        None,
        &plan,
        false,
    )
    .expect("manifest");
    (work, paths, id)
}

#[test]
fn a_clean_store_has_no_problems() {
    let (_work, paths, _id) = fixture();
    assert_eq!(verify(&paths).expect("verify"), 0);
}

#[test]
fn a_clean_store_has_no_structured_problems() {
    let (_work, paths, _id) = fixture();
    assert!(inspect(&paths).expect("inspect").is_empty());
}

#[test]
fn missing_and_corrupt_cas_objects_are_reported() {
    let (_work, paths, id) = fixture();
    let manifest = layout::read_manifest(&paths, &id).unwrap();
    let hash = manifest
        .plan
        .entries
        .iter()
        .find_map(|entry| {
            (entry.target == "/usr/bin/app").then_some(match &entry.kind {
                PlanEntryKind::File { sha256 } => sha256.clone(),
                _ => String::new(),
            })
        })
        .unwrap();
    let object = layout::cas(&paths).join(&hash);
    fs::remove_file(&object).unwrap();
    let problems = inspect(&paths).unwrap();
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("CAS object") && problem.contains("is missing")),
        "{problems:?}"
    );
    fs::write(&object, b"corrupt").unwrap();
    fs::set_permissions(&object, fs::Permissions::from_mode(0o400)).unwrap();
    let problems = inspect(&paths).unwrap();
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("CAS object") && problem.contains("is invalid")),
        "{problems:?}"
    );
}

#[test]
fn duplicate_store_ids_are_reported_without_path_misattribution() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    let archived =
        layout::archive_store_path(&paths, "app", &layout::directory_name("app", "1", &id));
    fs::create_dir_all(archived.parent().unwrap()).unwrap();
    let status = std::process::Command::new("cp")
        .arg("-a")
        .arg(&root)
        .arg(&archived)
        .status()
        .expect("copy store");
    assert!(status.success());
    let problems = inspect(&paths).unwrap();
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("appears in multiple store locations")),
        "{problems:?}"
    );
    assert!(
        !problems
            .iter()
            .any(|problem| problem.contains("mtime") || problem.contains("has mode")),
        "duplicate diagnostic was misattributed to metadata: {problems:?}"
    );
}

#[test]
fn invalid_cas_hash_is_reported_without_path_traversal() {
    let (_work, paths, id) = fixture();
    let mut manifest = layout::read_manifest(&paths, &id).unwrap();
    for entry in &mut manifest.plan.entries {
        if entry.target == "/usr/bin/app" {
            entry.kind = PlanEntryKind::File {
                sha256: "../../../../etc/passwd".into(),
            };
        }
    }
    layout::write_manifest(&paths, &id, &manifest).unwrap();
    let problems = inspect(&paths).unwrap();
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("invalid CAS content hash")),
        "{problems:?}"
    );
}

#[test]
fn a_corrupt_manifest_is_reported_as_a_store_problem() {
    let (_work, paths, id) = fixture();
    let manifest = layout::manifest(&paths, &id);
    fs::write(&manifest, b"not valid json").expect("corrupt manifest");
    let problems = inspect(&paths).expect("inspect");
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("manifest") && problem.contains("could not be read")),
        "{problems:?}"
    );
}

#[test]
fn host_integration_entries_are_checked() {
    let (_work, paths, id) = fixture();
    let live = paths.under_path(Path::new("/usr/local/bin/app-host"));
    fs::create_dir_all(live.parent().unwrap()).expect("host dir");
    fs::write(&live, b"host launcher").expect("host launcher");
    fs::set_permissions(&live, fs::Permissions::from_mode(0o755)).expect("host mode");
    let sha = crate::util::sha256_file(&live).expect("host digest");
    let mut manifest = layout::read_manifest(&paths, &id).expect("manifest");
    manifest
        .host_integration
        .push(layout::HostIntegrationEntry {
            path: "/usr/local/bin/app-host".into(),
            mode: 0o755,
            kind: PlanEntryKind::File { sha256: sha },
        });
    layout::write_manifest(&paths, &id, &manifest).expect("manifest write");
    assert_eq!(verify(&paths).expect("verify"), 0);
    fs::write(&live, b"tampered launcher").expect("tamper host launcher");
    assert!(verify(&paths).expect("verify") >= 1);
}

#[test]
fn a_changed_file_is_reported() {
    let (_work, paths, id) = fixture();
    fs::write(layout::root(&paths, &id).join("usr/bin/app"), b"changed").expect("tamper");
    assert!(verify(&paths).expect("verify") >= 1);
}

#[test]
fn a_missing_file_is_reported() {
    let (_work, paths, id) = fixture();
    fs::remove_file(layout::root(&paths, &id).join("usr/bin/app")).expect("remove");
    assert!(verify(&paths).expect("verify") >= 1);
}

#[test]
fn a_mode_change_is_reported() {
    let (_work, paths, id) = fixture();
    fs::set_permissions(
        layout::root(&paths, &id).join("usr/bin/app"),
        fs::Permissions::from_mode(0o644),
    )
    .expect("chmod");
    assert!(verify(&paths).expect("verify") >= 1);
}

#[test]
fn a_changed_symlink_target_is_reported() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    fs::remove_file(root.join("usr/bin/app-link")).expect("remove link");
    std::os::unix::fs::symlink("other", root.join("usr/bin/app-link")).expect("relink");
    assert!(verify(&paths).expect("verify") >= 1);
}

#[test]
fn an_unrecorded_file_outside_runtime_paths_is_reported() {
    let (_work, paths, id) = fixture();
    fs::write(
        layout::root(&paths, &id).join("usr/bin/backdoor"),
        b"unexpected",
    )
    .expect("extra");
    assert!(verify(&paths).expect("verify") >= 1);
}

#[test]
fn an_unrecorded_directory_is_reported() {
    let (_work, paths, id) = fixture();
    fs::create_dir(layout::root(&paths, &id).join("usr/bin/extra")).expect("extra dir");
    assert!(verify(&paths).expect("verify") >= 1);
}

#[test]
fn an_unrecorded_etc_file_is_reported() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    fs::create_dir_all(root.join("etc")).expect("etc");
    fs::write(root.join("etc/ld.so.preload"), b"/tmp/evil.so\n").expect("extra");
    assert!(verify(&paths).expect("verify") >= 1);
}

#[test]
fn the_os_release_placeholder_is_not_reported() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    fs::create_dir_all(root.join("etc")).expect("etc");
    fs::write(root.join("etc/os-release"), b"NAME=test\n").expect("os-release");
    assert_eq!(verify(&paths).expect("verify"), 0);
}

#[test]
fn runtime_data_is_not_reported_as_tampering() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    fs::create_dir_all(root.join("var/cache")).expect("runtime directory");
    fs::write(root.join("var/cache/data"), b"runtime").expect("runtime data");
    fs::create_dir_all(root.join("tmp")).expect("tmp directory");
    fs::write(root.join("tmp/socket"), b"runtime").expect("runtime socket data");
    assert_eq!(verify(&paths).expect("verify"), 0);
}
#[test]
fn detects_hardlink_and_metadata_mismatches() {
    use std::os::unix::fs::MetadataExt;
    let work = tempfile::tempdir().expect("tempdir");
    let paths = Paths::at(work.path());
    paths.ensure_layout().expect("layout");
    let archive_sha256 = "b".repeat(64);
    let id = layout::store_id("app", "1", &archive_sha256);
    let root = layout::stores(&paths)
        .join("app")
        .join(layout::directory_name("app", "1", &id));
    fs::create_dir_all(root.join("usr/bin")).expect("root");
    for dir in [root.clone(), root.join("usr"), root.join("usr/bin")] {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).expect("mode");
    }
    let app = root.join("usr/bin/app");
    fs::write(&app, b"payload").expect("payload");
    fs::set_permissions(&app, fs::Permissions::from_mode(0o755)).expect("app mode");
    fs::hard_link(&app, root.join("usr/bin/app-alias")).expect("hardlink");
    let metadata = fs::symlink_metadata(&app).unwrap();
    let owners = std::collections::BTreeMap::from([
        (
            "/usr/bin/app".to_string(),
            (metadata.uid(), metadata.gid(), metadata.mtime() as u32),
        ),
        (
            "/usr/bin/app-alias".to_string(),
            (metadata.uid(), metadata.gid(), metadata.mtime() as u32),
        ),
    ]);
    let hardlinks = std::collections::BTreeMap::from([(
        "/usr/bin/app-alias".to_string(),
        "/usr/bin/app".to_string(),
    )]);
    let sha256 = crate::util::sha256_file(&app).expect("digest");
    assert_eq!(seed_cas(&paths, b"payload"), sha256);
    let entries = vec![
        PlanEntry {
            source: PathBuf::new(),
            target: "/usr".into(),
            host_path: None,
            package: None,
            original_mode: None,
            original_capability: None,
            identity: None,
            mode: 0o755,
            kind: PlanEntryKind::Directory,
            origin: PlanEntryOrigin::Package,
        },
        PlanEntry {
            source: PathBuf::new(),
            target: "/usr/bin".into(),
            host_path: None,
            package: None,
            original_mode: None,
            original_capability: None,
            identity: None,
            mode: 0o755,
            kind: PlanEntryKind::Directory,
            origin: PlanEntryOrigin::Package,
        },
        PlanEntry {
            source: PathBuf::new(),
            target: "/usr/bin/app".into(),
            host_path: None,
            package: None,
            original_mode: None,
            original_capability: None,
            identity: None,
            mode: 0o755,
            kind: PlanEntryKind::File {
                sha256: sha256.clone(),
            },
            origin: PlanEntryOrigin::Package,
        },
        PlanEntry {
            source: PathBuf::new(),
            target: "/usr/bin/app-alias".into(),
            host_path: None,
            package: None,
            original_mode: None,
            original_capability: None,
            identity: None,
            mode: 0o755,
            kind: PlanEntryKind::File { sha256 },
            origin: PlanEntryOrigin::Package,
        },
    ];
    let write = |owners: std::collections::BTreeMap<String, (u32, u32, u32)>| {
        let plan = StorePlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: entries.clone(),
            missing: Vec::new(),
            package_lifecycle: Vec::new(),
            owners,
            hardlinks: hardlinks.clone(),
        };
        layout::write_manifest_at_with_host_active(
            &root.join("manifest.json"),
            &id,
            archive_sha256.clone(),
            Some("/usr/bin/app".into()),
            None,
            &plan,
            false,
        )
        .expect("manifest");
    };
    write(owners.clone());
    assert!(inspect(&paths).unwrap().is_empty());
    let alias = root.join("usr/bin/app-alias");
    fs::remove_file(&alias).unwrap();
    fs::copy(&app, &alias).unwrap();
    fs::set_permissions(&alias, fs::Permissions::from_mode(0o755)).unwrap();
    let problems = inspect(&paths).unwrap();
    assert!(problems.iter().any(|problem| problem.contains("hardlink")));
    let mut wrong = owners;
    if let Some(value) = wrong.get_mut("/usr/bin/app") {
        value.2 = value.2.wrapping_add(1);
    }
    write(wrong);
    let problems = inspect(&paths).unwrap();
    assert!(problems.iter().any(|problem| problem.contains("mtime")));
}

#[test]
fn archived_host_integration_residuals_are_reported_but_missing_links_are_normal() {
    let (work, paths, id) = fixture();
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
    assert!(inspect(&paths).unwrap().is_empty());
    let source = archived.join("usr/lib/systemd/system/app.service");
    fs::create_dir_all(source.parent().unwrap()).expect("unit dir");
    fs::write(&source, b"[Service]\n").expect("unit");
    let link = paths.under_path(Path::new("/usr/local/lib/systemd/system/app.service"));
    fs::create_dir_all(link.parent().unwrap()).expect("host dir");
    std::os::unix::fs::symlink(&source, &link).expect("residual link");
    let problems = inspect(&paths).unwrap();
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("archived host integration")),
        "{problems:?}"
    );
    fs::remove_file(&link).unwrap();
    fs::write(&link, b"[Service]\n# user file\n").expect("user file");
    assert!(!inspect(&paths)
        .unwrap()
        .iter()
        .any(|problem| problem.contains("archived host integration")));
    let _ = work;
}

#[test]
fn verify_reports_privileged_manifest_modes_and_mode_changes() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    let mut manifest = layout::read_manifest(&paths, &id).expect("manifest");
    for entry in &mut manifest.plan.entries {
        entry.package = Some("app".into());
    }
    manifest.plan.entries[2].mode = 0o4755;
    layout::write_manifest(&paths, &id, &manifest).expect("write manifest");
    let problems = inspect(&paths).unwrap();
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("privileged mode")),
        "{problems:?}"
    );
    manifest.plan.entries[2].mode = 0o755;
    manifest.plan.entries[2].original_mode = Some(0o4755);
    layout::write_manifest(&paths, &id, &manifest).expect("write manifest");
    assert!(inspect(&paths).unwrap().is_empty());
    let app = root.join("usr/bin/app");
    fs::set_permissions(&app, fs::Permissions::from_mode(0o2755)).unwrap();
    let problems = inspect(&paths).unwrap();
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("mode") || problem.contains("permission")),
        "{problems:?}"
    );
}

fn set_test_security_capability(path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
    let mut value = [0u8; 20];
    value[..4].copy_from_slice(&0x0200_0001u32.to_le_bytes());
    let name = CString::new("security.capability").unwrap();
    let path_c = CString::new(path.to_str().unwrap()).unwrap();
    unsafe {
        libc::setxattr(
            path_c.as_ptr(),
            name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        ) == 0
    }
}

fn set_test_user_xattr(path: &Path) -> bool {
    use std::ffi::CString;
    let name = CString::new("user.portalis_verify").unwrap();
    let path_c = CString::new(path.to_str().unwrap()).unwrap();
    unsafe { libc::setxattr(path_c.as_ptr(), name.as_ptr(), b"v".as_ptr().cast(), 1, 0) == 0 }
}

#[test]
fn manifest_file_capability_is_reported() {
    let (_work, paths, id) = fixture();
    let path = layout::root(&paths, &id).join("usr/bin/app");
    if !set_test_security_capability(&path) {
        return;
    }
    let problems = inspect(&paths).unwrap();
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("security.capability") && problem.contains("app")),
        "{problems:?}"
    );
}

#[test]
fn runtime_unrecorded_file_capability_is_reported() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    let var_file = root.join("var/lib/evil");
    fs::create_dir_all(var_file.parent().unwrap()).unwrap();
    fs::write(&var_file, b"evil").unwrap();
    let tmp_file = root.join("tmp/tmp-evil");
    fs::create_dir_all(tmp_file.parent().unwrap()).unwrap();
    fs::write(&tmp_file, b"evil").unwrap();
    if !set_test_security_capability(&var_file) || !set_test_security_capability(&tmp_file) {
        return;
    }
    let problems = inspect(&paths).unwrap();
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("/var/lib/evil")
                && problem.contains("security.capability")),
        "{problems:?}"
    );
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("/tmp/tmp-evil")
                && problem.contains("security.capability")),
        "{problems:?}"
    );
}

#[test]
fn ordinary_xattr_is_not_reported_as_capability() {
    let (_work, paths, id) = fixture();
    let path = layout::root(&paths, &id).join("usr/bin/app");
    if !set_test_user_xattr(&path) {
        return;
    }
    let problems = inspect(&paths).unwrap();
    assert!(
        !problems
            .iter()
            .any(|problem| problem.contains("security.capability")),
        "{problems:?}"
    );
}

#[test]
fn virtual_paths_are_not_recursed_as_capability() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    let proc_file = root.join("proc/evil");
    fs::create_dir_all(proc_file.parent().unwrap()).unwrap();
    fs::write(&proc_file, b"evil").unwrap();
    if !set_test_security_capability(&proc_file) {
        return;
    }
    let problems = inspect(&paths).unwrap();
    assert!(
        !problems
            .iter()
            .any(|problem| problem.contains("/proc/evil")),
        "{problems:?}"
    );
}

#[test]
fn confined_verification_does_not_follow_absolute_symlink_to_host() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    fs::create_dir_all(root.join("usr/bin")).unwrap();
    std::os::unix::fs::symlink("/etc", root.join("usr/bin/escape")).unwrap();
    let mut manifest = layout::read_manifest(&paths, &id).unwrap();
    let mut entry = manifest
        .plan
        .entries
        .iter()
        .find(|entry| entry.target == "/usr/bin/app")
        .cloned()
        .unwrap();
    entry.target = "/usr/bin/escape/passwd".into();
    entry.mode = 0o644;
    entry.kind = PlanEntryKind::File {
        sha256: "0".repeat(64),
    };
    manifest.plan.entries.push(entry);
    layout::write_manifest(&paths, &id, &manifest).unwrap();
    let problems = inspect(&paths).unwrap();
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("/usr/bin/escape/passwd")
                && (problem.contains("does not exist") || problem.contains("missing"))),
        "{problems:?}"
    );
}

#[test]
fn symlink_store_root_is_rejected() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    let relocated = root.with_file_name(format!(
        "{}-relocated",
        root.file_name().unwrap().to_string_lossy()
    ));
    fs::rename(&root, &relocated).unwrap();
    std::os::unix::fs::symlink(&relocated, &root).unwrap();
    let problems = inspect(&paths).unwrap();
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("store root") && problem.contains("symbolic link")),
        "{problems:?}"
    );
}

#[test]
fn absolute_internal_symlink_entry_is_accepted() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    let link = root.join("usr/bin/app-abs-link");
    std::os::unix::fs::symlink("/usr/bin/app", &link).unwrap();
    let mut manifest = layout::read_manifest(&paths, &id).unwrap();
    let mut entry = manifest
        .plan
        .entries
        .iter()
        .find(|entry| entry.target == "/usr/bin/app-link")
        .cloned()
        .unwrap();
    entry.target = "/usr/bin/app-abs-link".into();
    entry.kind = PlanEntryKind::Symlink {
        target: "/usr/bin/app".into(),
    };
    manifest.plan.entries.push(entry);
    layout::write_manifest(&paths, &id, &manifest).unwrap();
    let problems = inspect(&paths).unwrap();
    assert!(
        !problems
            .iter()
            .any(|problem| problem.contains("app-abs-link")),
        "{problems:?}"
    );
}

#[test]
fn root_directory_entries_do_not_use_regular_file_metadata_lookup() {
    use std::os::unix::fs::MetadataExt;
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    let metadata = fs::metadata(&root).unwrap();
    let mut manifest = layout::read_manifest(&paths, &id).unwrap();
    manifest.plan.entries.push(PlanEntry {
        source: PathBuf::new(),
        target: "/".into(),
        host_path: None,
        package: Some("app".into()),
        original_mode: None,
        original_capability: None,
        identity: None,
        mode: 0o755,
        kind: PlanEntryKind::Directory,
        origin: PlanEntryOrigin::Package,
    });
    manifest.plan.owners.insert(
        "/".into(),
        (metadata.uid(), metadata.gid(), metadata.mtime() as u32),
    );
    layout::write_manifest(&paths, &id, &manifest).unwrap();
    let problems = inspect(&paths).unwrap();
    assert!(
        problems
            .iter()
            .all(|problem| !problem.contains("could not be inspected securely")),
        "{problems:?}"
    );
}

#[test]
fn inspect_reports_manifest_symlink_targets_that_escape_the_store_root() {
    let (_work, paths, id) = fixture();
    let root = layout::root(&paths, &id);
    let mut manifest = layout::read_manifest(&paths, &id).unwrap();
    let entry = manifest
        .plan
        .entries
        .iter_mut()
        .find(|entry| entry.target == "/usr/bin/app-link")
        .unwrap();
    entry.kind = PlanEntryKind::Symlink {
        target: "../../../../etc".into(),
    };
    layout::write_manifest(&paths, &id, &manifest).unwrap();
    let link = root.join("usr/bin/app-link");
    fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink("../../../../etc", &link).unwrap();
    let problems = inspect(&paths).unwrap();
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("unsafe symlink target")),
        "{problems:?}"
    );
}
