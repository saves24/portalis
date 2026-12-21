use super::*;
use std::os::unix::fs::PermissionsExt;

#[test]
fn reads_setuid_owner_and_capability_metadata() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let work = tempfile::tempdir().unwrap();
    std::fs::set_permissions(work.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let root = work.path().join("store");
    std::fs::create_dir_all(root.join("usr/bin")).unwrap();
    let manifest = r#"{
        "plan": {
            "entries": [
                {
                    "target": "/usr/bin/at",
                    "original_mode": 3565,
                    "original_capability": "0100000200200000000000000000000000000000",
                    "mode": 755
                }
            ],
            "owners": { "/usr/bin/at": [1, 2, 1700000000] }
        }
    }"#;
    std::fs::write(root.join("manifest.json"), manifest).unwrap();
    let metadata = execution_metadata(&root, "/usr/bin/at").unwrap().unwrap();
    assert!(metadata.setuid);
    assert!(metadata.setgid);
    assert_eq!(metadata.uid, 1);
    assert_eq!(metadata.gid, 2);
    let caps = metadata.capabilities.expect("capabilities");
    assert!(caps.effective);
    assert_eq!(caps.permitted, [1 << 13, 0]);
    assert_eq!(caps.rootid, 0);

    let missing = execution_metadata(&root, "/usr/bin/other").unwrap();
    assert!(missing.is_none());
}

#[test]
fn keeps_ineffective_capability_declaration_for_native_execution() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let work = store_with_manifest(
        r#"{"plan":{"entries":[{"target":"/usr/bin/app","original_mode":755,"original_capability":"0000000200200000000000000000000000000000","mode":755}],"owners":{"/usr/bin/app":[0,0,0]}}}"#,
    );
    let metadata = execution_metadata(&work.path().join("store"), "/usr/bin/app")
        .unwrap()
        .unwrap();
    let capabilities = metadata.capabilities.expect("capabilities");
    assert!(!capabilities.effective);
    assert_eq!(metadata.capability_raw.expect("raw").len(), 20);
}

fn store_with_manifest(manifest: &str) -> tempfile::TempDir {
    let work = tempfile::tempdir().unwrap();
    std::fs::set_permissions(work.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let root = work.path().join("store");
    std::fs::create_dir_all(root.join("usr/bin")).unwrap();
    std::fs::write(root.join("manifest.json"), manifest).unwrap();
    work
}

#[test]
fn rejects_invalid_or_incomplete_privilege_declarations() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let cases = [
        r#"{"plan":{"entries":[{"target":"/usr/bin/app","original_mode":2541,"mode":755}],"owners":{}}}"#,
        r#"{"plan":{"entries":[{"target":"/usr/bin/app","original_mode":2541,"mode":755}],"owners":{"/usr/bin/app":[4294967295,0,0]}}}"#,
        r#"{"plan":{"entries":[{"target":"/usr/bin/app","original_mode":755,"original_capability":"zz","mode":755}],"owners":{"/usr/bin/app":[0,0,0]}}}"#,
        r#"{"plan":{"entries":[{"target":"/usr/bin/app","mode":755},{"target":"/usr/bin/app","mode":755}],"owners":{}}}"#,
    ];
    for manifest in cases {
        let work = store_with_manifest(manifest);
        let root = work.path().join("store");
        assert!(
            execution_metadata(&root, "/usr/bin/app").is_err(),
            "manifest must be rejected: {manifest}"
        );
    }
}

#[test]
fn rejects_manifest_symlink_and_writable_root() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let work = store_with_manifest(r#"{"plan":{"entries":[],"owners":{}}}"#);
    let root = work.path().join("store");
    let target = work.path().join("manifest-real.json");
    std::fs::rename(root.join("manifest.json"), &target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::os::unix::fs::symlink(&target, root.join("manifest.json")).unwrap();
    assert!(execution_metadata(&root, "/usr/bin/app").is_err());

    let work = store_with_manifest(r#"{"plan":{"entries":[],"owners":{}}}"#);
    let root = work.path().join("store");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(execution_metadata(&root, "/usr/bin/app").is_err());
}
