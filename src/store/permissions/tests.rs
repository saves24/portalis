use super::*;
use crate::store::plan::{PackageMetadata, PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan};
use std::collections::BTreeMap;

fn entry(target: &str, mode: u32, kind: PlanEntryKind) -> PlanEntry {
    PlanEntry {
        source: std::path::PathBuf::new(),
        target: target.into(),
        host_path: None,
        package: None,
        original_mode: None,
        original_capability: None,
        identity: None,
        mode,
        kind,
        origin: PlanEntryOrigin::Package,
    }
}

fn plan(entries: Vec<PlanEntry>, owners: &[(&str, u32, u32)]) -> StorePlan {
    let mut map = BTreeMap::new();
    for (target, uid, _gid) in owners {
        map.insert((*target).to_string(), (*uid, *_gid, 1_700_000_000));
    }
    StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries,
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: map,
        hardlinks: BTreeMap::new(),
    }
}

fn file(target: &str, mode: u32) -> PlanEntry {
    entry(
        target,
        mode,
        PlanEntryKind::File {
            sha256: "0".repeat(64),
        },
    )
}

#[test]
fn rejects_writable_or_nonroot_critical_code() {
    let ok = plan(
        vec![
            entry("/usr", 0o755, PlanEntryKind::Directory),
            entry("/usr/bin", 0o755, PlanEntryKind::Directory),
            file("/usr/bin/tool", 0o755),
        ],
        &[("/usr", 0, 0), ("/usr/bin", 0, 0), ("/usr/bin/tool", 0, 0)],
    );
    validate_plan_permissions(&ok).unwrap();

    let writable = plan(
        vec![
            entry("/usr", 0o755, PlanEntryKind::Directory),
            entry("/usr/bin", 0o755, PlanEntryKind::Directory),
            file("/usr/bin/tool", 0o777),
        ],
        &[],
    );
    assert!(validate_plan_permissions(&writable).is_err());

    let nonroot = plan(
        vec![
            entry("/usr", 0o755, PlanEntryKind::Directory),
            entry("/usr/bin", 0o755, PlanEntryKind::Directory),
            file("/usr/bin/tool", 0o755),
        ],
        &[("/usr/bin/tool", 1000, 1000)],
    );
    validate_plan_permissions(&nonroot).unwrap();
}

#[test]
fn service_data_and_config_keep_semantics_but_reject_world_write() {
    let service = plan(
        vec![
            entry("/var", 0o755, PlanEntryKind::Directory),
            entry("/var/lib", 0o755, PlanEntryKind::Directory),
            entry("/var/lib/app", 0o750, PlanEntryKind::Directory),
            file("/var/lib/app/data", 0o600),
            entry("/etc", 0o755, PlanEntryKind::Directory),
            entry("/etc/app", 0o755, PlanEntryKind::Directory),
            file("/etc/app/app.conf", 0o640),
        ],
        &[
            ("/var/lib/app", 1000, 1000),
            ("/var/lib/app/data", 1000, 1000),
            ("/etc/app/app.conf", 1000, 1000),
        ],
    );
    validate_plan_permissions(&service).unwrap();

    let world = plan(
        vec![
            entry("/etc", 0o755, PlanEntryKind::Directory),
            file("/etc/app.conf", 0o666),
        ],
        &[],
    );
    assert!(validate_plan_permissions(&world).is_err());

    let writable_service = plan(
        vec![
            entry("/var", 0o755, PlanEntryKind::Directory),
            entry("/var/lib", 0o755, PlanEntryKind::Directory),
            entry("/var/lib/app", 0o777, PlanEntryKind::Directory),
        ],
        &[("/var/lib/app", 1000, 1000)],
    );
    assert!(validate_plan_permissions(&writable_service).is_err());
}

#[test]
fn symlink_and_usrmerge_are_not_treated_as_regular_code() {
    let usrmerge = plan(
        vec![
            entry("/usr", 0o755, PlanEntryKind::Directory),
            entry("/usr/bin", 0o755, PlanEntryKind::Directory),
            entry(
                "/bin",
                0o777,
                PlanEntryKind::Symlink {
                    target: "usr/bin".into(),
                },
            ),
        ],
        &[],
    );
    validate_plan_permissions(&usrmerge).unwrap();
}

#[test]
fn opt_code_requires_root_ancestors() {
    let ok = plan(
        vec![
            entry("/opt", 0o755, PlanEntryKind::Directory),
            entry("/opt/app", 0o755, PlanEntryKind::Directory),
            entry("/opt/app/bin", 0o755, PlanEntryKind::Directory),
            file("/opt/app/bin/tool", 0o755),
        ],
        &[],
    );
    validate_plan_permissions(&ok).unwrap();

    let nonroot = plan(
        vec![
            entry("/opt", 0o755, PlanEntryKind::Directory),
            entry("/opt/app", 0o755, PlanEntryKind::Directory),
            entry("/opt/app/bin", 0o755, PlanEntryKind::Directory),
            file("/opt/app/bin/tool", 0o755),
        ],
        &[("/opt/app", 1000, 1000)],
    );
    validate_plan_permissions(&nonroot).unwrap();
}

#[test]
fn root_dot_directory_is_ignored_without_metadata_lookup() {
    let mut plan = plan(vec![], &[]);
    plan.entries.push(PlanEntry {
        source: std::path::PathBuf::new(),
        target: "/.".into(),
        host_path: None,
        package: Some("app".into()),
        original_mode: None,
        original_capability: None,
        identity: None,
        mode: 0o755,
        kind: PlanEntryKind::Directory,
        origin: PlanEntryOrigin::Package,
    });
    assert!(validate_plan_permissions(&plan).is_ok());
    let work = tempfile::tempdir().unwrap();
    assert!(validate_assembled_permissions(&plan, work.path()).is_ok());
}

#[test]
fn assembled_policy_validates_implicit_critical_ancestors() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let work = tempfile::tempdir().unwrap();
    let root = work.path().join("root");
    std::fs::create_dir_all(root.join("usr/bin")).unwrap();
    let tool = root.join("usr/bin/tool");
    std::fs::write(&tool, b"payload").unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
    let only_file = plan(
        vec![file("/usr/bin/tool", 0o755)],
        &[("/usr/bin/tool", 0, 0)],
    );
    std::fs::set_permissions(root.join("usr"), std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(validate_assembled_permissions(&only_file, &root).is_err());
    std::fs::set_permissions(root.join("usr"), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(root.join("usr/bin"), std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(validate_assembled_permissions(&only_file, &root).is_err());
    std::fs::set_permissions(root.join("usr/bin"), std::fs::Permissions::from_mode(0o755)).unwrap();
    validate_assembled_permissions(&only_file, &root).unwrap();
}

#[test]
fn daemon_owned_special_executable_metadata_is_accepted() {
    use crate::store::plan::{
        PackageMetadata, PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan,
    };
    for mode in [0o6755, 0o755] {
        let plan = StorePlan {
            metadata: PackageMetadata {
                name: "at".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: vec![PlanEntry {
                source: std::path::PathBuf::new(),
                target: "/usr/bin/at".into(),
                host_path: None,
                package: Some("at".into()),
                original_mode: Some(0o6755),
                original_capability: None,
                identity: None,
                mode,
                kind: PlanEntryKind::File {
                    sha256: "0".repeat(64),
                },
                origin: PlanEntryOrigin::Package,
            }],
            missing: Vec::new(),
            package_lifecycle: Vec::new(),
            owners: {
                let mut owners = std::collections::BTreeMap::new();
                owners.insert("/usr/bin/at".to_string(), (1, 1, 1_700_000_000));
                owners
            },
            hardlinks: std::collections::BTreeMap::new(),
        };
        validate_plan_permissions(&plan).unwrap();
    }
}

#[test]
fn capability_metadata_is_validated_and_requires_a_regular_file() {
    let mut raw = vec![0u8; 20];
    raw[..4].copy_from_slice(&0x0200_0001u32.to_le_bytes());
    raw[4..8].copy_from_slice(&(1u32 << 13).to_le_bytes());
    let encoded = crate::file_capability::encode_capability_hex(&raw);

    let mut good = plan(
        vec![file("/usr/bin/tool", 0o755)],
        &[("/usr/bin/tool", 0, 0)],
    );
    good.entries[0].original_capability = Some(encoded.clone());
    validate_plan_permissions(&good).unwrap();

    let mut invalid = good.clone();
    invalid.entries[0].original_capability = Some("zz".into());
    assert!(validate_plan_permissions(&invalid).is_err());

    let mut directory = plan(
        vec![entry("/usr/bin/tool", 0o755, PlanEntryKind::Directory)],
        &[("/usr/bin/tool", 0, 0)],
    );
    directory.entries[0].original_capability = Some(encoded);
    assert!(validate_plan_permissions(&directory).is_err());
}
