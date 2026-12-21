use super::*;
use crate::paths::Paths;
use crate::store::plan::{PackageMetadata, StorePlan};

#[test]
fn debian_scripts_run_in_sandbox_and_reconcile_generated_config() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    std::fs::create_dir_all(paths.state_dir()).unwrap();
    let stage = work.path().join("stage");
    std::fs::create_dir_all(stage.join("etc")).unwrap();
    let lifecycle = PackageLifecycle {
            format: PackageFormat::Debian,
            name: "demo".into(),
            version: "1".into(),
            scripts: vec![
                LifecycleScript {
                    name: "postinst".into(),
                    interpreter: Some("#!/bin/sh".into()),
                    body: "#!/bin/sh\nmkdir -p /var/lib/demo\nprintf '%s\\n' \"$1\" > /var/lib/demo/configured\nln -s /etc/demo.conf /etc/demo-link\n".into(),
                },
            ],
            triggers: Vec::new(),
            config_files: Vec::new(),
            intercepted_services: Vec::new(),
        };
    let mut plan = StorePlan {
        metadata: PackageMetadata {
            name: "demo".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: Vec::new(),
        missing: Vec::new(),
        package_lifecycle: vec![lifecycle],
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    execute_install(&paths, &mut plan, &stage, &LifecycleMode::Install).unwrap();
    assert_eq!(
        std::fs::read_to_string(stage.join("var/lib/demo/configured")).unwrap(),
        "configure\n"
    );
    assert!(stage
        .join("etc/demo-link")
        .symlink_metadata()
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(plan
        .entries
        .iter()
        .any(|entry| entry.target == "/etc/demo-link"));
    let cas_root = crate::store::layout::cas(&paths);
    assert!(
        std::fs::read_dir(&cas_root)
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| entry.file_name().to_string_lossy().len() == 64),
        "maintenance scripts should materialize host runtime files through CAS"
    );
}

#[test]
fn debian_scripts_are_executable_for_debconf_reexec() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    std::fs::create_dir_all(paths.state_dir()).unwrap();
    let stage = work.path().join("stage");
    std::fs::create_dir_all(stage.join("etc")).unwrap();
    let lifecycle = PackageLifecycle {
            format: PackageFormat::Debian,
            name: "demo".into(),
            version: "1".into(),
            scripts: vec![LifecycleScript {
                name: "postinst".into(),
                interpreter: Some("#!/bin/sh".into()),
                body: "#!/bin/sh\nif [ \"${1:-}\" != \"re-exec\" ]; then exec \"$0\" re-exec; fi\nmkdir -p /var/lib/demo\nprintf '%s\\n' \"$1\" > /var/lib/demo/reexec\n".into(),
            }],
            triggers: Vec::new(),
            config_files: Vec::new(),
            intercepted_services: Vec::new(),
        };
    let mut plan = StorePlan {
        metadata: PackageMetadata {
            name: "demo".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: Vec::new(),
        missing: Vec::new(),
        package_lifecycle: vec![lifecycle],
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    execute_install(&paths, &mut plan, &stage, &LifecycleMode::Install).unwrap();
    assert_eq!(
        std::fs::read_to_string(stage.join("var/lib/demo/reexec")).unwrap(),
        "re-exec\n"
    );
}

#[test]
fn lifecycle_resolves_ownership_with_host_identity_database_fallback() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    std::fs::create_dir_all(paths.state_dir()).unwrap();
    let stage = work.path().join("stage");
    std::fs::create_dir_all(stage.join("var")).unwrap();
    let lifecycle = PackageLifecycle {
        format: PackageFormat::Debian,
        name: "demo".into(),
        version: "1".into(),
        scripts: vec![LifecycleScript {
            name: "postinst".into(),
            interpreter: Some("#!/bin/sh".into()),
            body: "#!/bin/sh\nmkdir -p /var/lib/demo\nchown root:root /var/lib/demo\n".into(),
        }],
        triggers: Vec::new(),
        config_files: Vec::new(),
        intercepted_services: Vec::new(),
    };
    let mut plan = StorePlan {
        metadata: PackageMetadata {
            name: "demo".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: Vec::new(),
        missing: Vec::new(),
        package_lifecycle: vec![lifecycle],
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    execute_install(&paths, &mut plan, &stage, &LifecycleMode::Install).unwrap();
    let metadata = std::fs::symlink_metadata(stage.join("var/lib/demo")).unwrap();
    use std::os::unix::fs::MetadataExt;
    assert_eq!((metadata.uid(), metadata.gid()), (0, 0));
}

fn reconcile_plan_fixture() -> (tempfile::TempDir, crate::store::plan::StorePlan) {
    let work = tempfile::tempdir().unwrap();
    let plan = crate::store::plan::StorePlan {
        metadata: crate::store::plan::PackageMetadata {
            name: "demo".into(),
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
    (work, plan)
}

#[test]
fn lifecycle_rejects_fifo_socket_and_escaping_symlinks() {
    let (work, mut plan) = reconcile_plan_fixture();
    let stage = work.path().join("stage");
    std::fs::create_dir_all(stage.join("usr/bin")).unwrap();
    let fifo = stage.join("usr/bin/fifo");
    let fifo_c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
    let error = reconcile_plan(&mut plan, &stage, None).unwrap_err();
    assert!(
        format!("{error:#}").contains("unsupported special file"),
        "{error:#}"
    );
    std::fs::remove_file(&fifo).unwrap();

    let socket = stage.join("usr/bin/socket");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let error = reconcile_plan(&mut plan, &stage, None).unwrap_err();
    assert!(
        format!("{error:#}").contains("unsupported special file"),
        "{error:#}"
    );
    drop(listener);
    std::fs::remove_file(&socket).unwrap();

    std::os::unix::fs::symlink("../../../../etc", stage.join("usr/bin/escape")).unwrap();
    let error = reconcile_plan(&mut plan, &stage, None).unwrap_err();
    assert!(format!("{error:#}").contains("climbs out"), "{error:#}");
    std::fs::remove_file(stage.join("usr/bin/escape")).unwrap();
    reconcile_plan(&mut plan, &stage, None).unwrap();
}

#[test]
fn lifecycle_rejects_replacing_a_plan_entry_with_a_special_file() {
    let (work, mut plan) = reconcile_plan_fixture();
    let stage = work.path().join("stage");
    std::fs::create_dir_all(stage.join("usr/bin")).unwrap();
    let target = stage.join("usr/bin/app");
    let fifo_c = std::ffi::CString::new(target.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o700) }, 0);
    plan.entries.push(crate::store::plan::PlanEntry {
        source: std::path::PathBuf::new(),
        target: "/usr/bin/app".into(),
        host_path: None,
        package: Some("demo".into()),
        original_mode: None,
        original_capability: None,
        identity: None,
        mode: 0o755,
        kind: crate::store::plan::PlanEntryKind::File {
            sha256: "0".repeat(64),
        },
        origin: crate::store::plan::PlanEntryOrigin::Package,
    });
    let error = reconcile_plan(&mut plan, &stage, None).unwrap_err();
    assert!(
        format!("{error:#}").contains("unsupported special file"),
        "{error:#}"
    );
}
#[test]
fn reconcile_plan_stores_non_mutable_outputs_in_cas() {
    use crate::paths::Paths;
    use crate::store::plan::{PackageMetadata, PlanEntryKind};
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    let stage = work.path().join("stage");
    std::fs::create_dir_all(stage.join("usr/bin")).unwrap();
    std::fs::create_dir_all(stage.join("etc")).unwrap();
    std::fs::write(stage.join("usr/bin/tool"), b"tool").unwrap();
    std::fs::write(stage.join("etc/config"), b"config").unwrap();
    let mut plan = crate::store::plan::StorePlan {
        metadata: PackageMetadata {
            name: "demo".into(),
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
    let cas_root = crate::store::layout::cas(&paths);
    reconcile_plan(&mut plan, &stage, Some(&cas_root)).unwrap();
    let hash_for = |target: &str| {
        plan.entries
            .iter()
            .find(|entry| entry.target == target)
            .and_then(|entry| match &entry.kind {
                PlanEntryKind::File { sha256 } => Some(sha256.clone()),
                _ => None,
            })
            .unwrap()
    };
    assert!(cas_root.join(hash_for("/usr/bin/tool")).is_file());
    assert!(!cas_root.join(hash_for("/etc/config")).exists());
}

#[test]
fn package_command_host_paths_get_temporary_sandbox_links() {
    use crate::store::plan::{PlanEntry, PlanEntryKind, PlanEntryOrigin};
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "smartmontools".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![
            PlanEntry {
                source: std::path::PathBuf::new(),
                target: "/usr/bin/smartctl".into(),
                host_path: Some("/usr/sbin/smartctl".into()),
                package: Some("smartmontools".into()),
                original_mode: None,
                original_capability: None,
                identity: None,
                mode: 0o755,
                kind: PlanEntryKind::File {
                    sha256: "0".repeat(64),
                },
                origin: PlanEntryOrigin::Package,
            },
            PlanEntry {
                source: std::path::PathBuf::new(),
                target: "/usr/bin/data".into(),
                host_path: Some("/usr/sbin/data".into()),
                package: Some("smartmontools".into()),
                original_mode: None,
                original_capability: None,
                identity: None,
                mode: 0o644,
                kind: PlanEntryKind::File {
                    sha256: "0".repeat(64),
                },
                origin: PlanEntryOrigin::Package,
            },
        ],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    assert_eq!(
        command_compat_links(&plan),
        vec![(
            "usr/sbin/smartctl".to_string(),
            "/usr/bin/smartctl".to_string()
        )]
    );
    let work = tempfile::tempdir().unwrap();
    let stage = work.path().join("stage");
    std::fs::create_dir_all(stage.join("usr/bin")).unwrap();
    let mut links = Vec::new();
    let mut dirs = Vec::new();
    add_host_tool_link(
        &stage,
        "usr/sbin/smartctl",
        "/usr/bin/smartctl",
        &mut links,
        &mut dirs,
    )
    .unwrap();
    assert_eq!(
        std::fs::read_link(stage.join("usr/sbin/smartctl")).unwrap(),
        std::path::PathBuf::from("/usr/bin/smartctl")
    );
}

#[test]
fn scripts_can_call_packaged_commands_at_their_original_host_paths() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    use crate::store::plan::{PlanEntry, PlanEntryKind, PlanEntryOrigin};
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    std::fs::create_dir_all(paths.state_dir()).unwrap();
    let stage = work.path().join("stage");
    std::fs::create_dir_all(stage.join("usr/bin")).unwrap();
    std::fs::create_dir_all(stage.join("etc")).unwrap();
    std::fs::create_dir_all(stage.join("var")).unwrap();
    let tool = stage.join("usr/bin/tool");
    std::fs::write(
        &tool,
        b"#!/bin/sh\nmkdir -p /var/lib/demo\necho ok > /var/lib/demo/original-path\n",
    )
    .unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
    let lifecycle = PackageLifecycle {
        format: PackageFormat::Debian,
        name: "demo".into(),
        version: "1".into(),
        scripts: vec![LifecycleScript {
            name: "postinst".into(),
            interpreter: Some("#!/bin/sh".into()),
            body: "#!/bin/sh\n/usr/sbin/tool\n".into(),
        }],
        triggers: Vec::new(),
        config_files: Vec::new(),
        intercepted_services: Vec::new(),
    };
    let mut plan = StorePlan {
        metadata: PackageMetadata {
            name: "demo".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![PlanEntry {
            source: std::path::PathBuf::new(),
            target: "/usr/bin/tool".into(),
            host_path: Some("/usr/sbin/tool".into()),
            package: Some("demo".into()),
            original_mode: None,
            original_capability: None,
            identity: None,
            mode: 0o755,
            kind: PlanEntryKind::File {
                sha256: "0".repeat(64),
            },
            origin: PlanEntryOrigin::Package,
        }],
        missing: Vec::new(),
        package_lifecycle: vec![lifecycle],
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    execute_install(&paths, &mut plan, &stage, &LifecycleMode::Install).unwrap();
    assert_eq!(
        std::fs::read_to_string(stage.join("var/lib/demo/original-path")).unwrap(),
        "ok\n"
    );
    assert!(!stage.join("usr/sbin/tool").exists());
}

#[test]
fn reconcile_plan_preserves_privileged_mode_metadata_and_sanitizes_store() {
    let (work, mut plan) = reconcile_plan_fixture();
    let stage = work.path().join("stage");
    std::fs::create_dir_all(stage.join("usr/bin")).unwrap();
    let tool = stage.join("usr/bin/tool");
    std::fs::write(&tool, b"payload").unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o6755)).unwrap();
    reconcile_plan(&mut plan, &stage, None).unwrap();
    let entry = plan
        .entries
        .iter()
        .find(|entry| entry.target == "/usr/bin/tool")
        .unwrap();
    assert_eq!(entry.mode, 0o755);
    assert_eq!(entry.original_mode, Some(0o6755));
    let disk = fs::metadata(&tool).unwrap().permissions().mode() & 0o7777;
    assert_eq!(disk, 0o755);
}
