use super::*;
use crate::store::plan::{PackageMetadata, PlanEntry, PlanEntryOrigin, StorePlan};
use std::io::Write;

fn entry(target: &str, mode: u32, kind: PlanEntryKind) -> PlanEntry {
    PlanEntry {
        source: PathBuf::from("/nonexistent"),
        target: target.into(),
        host_path: None,
        package: None,
        original_mode: None,
        original_capability: None,
        identity: None,
        mode,
        kind,
        origin: PlanEntryOrigin::Host,
    }
}

#[test]
fn assembles_files_directories_and_symlinks() {
    let work = tempfile::tempdir().unwrap();
    let cas = CasStore::new(work.path().join("cas"));
    let source = work.path().join("source");
    let mut handle = fs::File::create(&source).unwrap();
    handle.write_all(b"payload").unwrap();
    let hash = cas.add_file(&source).unwrap();
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![
            entry("/usr", 0o755, PlanEntryKind::Directory),
            entry("/usr/bin", 0o755, PlanEntryKind::Directory),
            entry("/usr/bin/app", 0o755, PlanEntryKind::File { sha256: hash }),
            entry(
                "/usr/bin/alias",
                0o777,
                PlanEntryKind::Symlink {
                    target: "app".into(),
                },
            ),
        ],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    let root = work.path().join("root");
    assemble(&plan, &cas, &root).unwrap();
    assert_eq!(fs::read(root.join("usr/bin/app")).unwrap(), b"payload");
    assert_eq!(
        fs::read_link(root.join("usr/bin/alias")).unwrap(),
        PathBuf::from("app")
    );
    assert!(root.join("usr/bin").is_dir());
}

#[test]
fn applies_owner_and_mtime_metadata() {
    use std::os::unix::fs::MetadataExt;
    let work = tempfile::tempdir().unwrap();
    let cas = CasStore::new(work.path().join("cas"));
    let source = work.path().join("source");
    let mut handle = fs::File::create(&source).unwrap();
    handle.write_all(b"payload").unwrap();
    let hash = cas.add_file(&source).unwrap();
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    let mut owners = std::collections::BTreeMap::new();
    owners.insert("/usr/bin/app".to_string(), (uid, gid, 1_700_000_000));
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![
            entry("/usr", 0o755, PlanEntryKind::Directory),
            entry("/usr/bin", 0o755, PlanEntryKind::Directory),
            entry("/usr/bin/app", 0o755, PlanEntryKind::File { sha256: hash }),
        ],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners,
        hardlinks: std::collections::BTreeMap::new(),
    };
    let root = work.path().join("root");
    assemble(&plan, &cas, &root).unwrap();
    let metadata = fs::metadata(root.join("usr/bin/app")).unwrap();
    assert_eq!(metadata.uid(), uid);
    assert_eq!(metadata.gid(), gid);
    assert_eq!(metadata.mtime(), 1_700_000_000);
}

#[test]
fn skips_root_directory_entry() {
    let work = tempfile::tempdir().unwrap();
    let cas = CasStore::new(work.path().join("cas"));
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![entry("/", 0o755, PlanEntryKind::Directory)],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    let root = work.path().join("root");
    assemble(&plan, &cas, &root).expect("root entry");
    assert!(root.is_dir());
}

#[test]
fn rejects_a_parent_component() {
    let work = tempfile::tempdir().unwrap();
    let cas = CasStore::new(work.path().join("cas"));
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![entry("../escape", 0o755, PlanEntryKind::Directory)],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    let root = work.path().join("root");
    assert!(assemble(&plan, &cas, &root).is_err());
}

#[test]
fn refuses_symlinked_root_ancestors() {
    let work = tempfile::tempdir().unwrap();
    let outside = work.path().join("outside");
    fs::create_dir(&outside).unwrap();
    let link = work.path().join("linked");
    symlink(&outside, &link).unwrap();
    let root = link.join("store-root");
    let plan = crate::store::plan::empty_test_plan();
    let cas = CasStore::new(work.path().join("cas"));
    assert!(assemble(&plan, &cas, &root).is_err());
    assert!(!outside.join("store-root").exists());
}

#[test]
fn refuses_a_top_level_system_symlink() {
    let work = tempfile::tempdir().unwrap();
    let cas = CasStore::new(work.path().join("cas"));
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![entry(
            "/etc",
            0o777,
            PlanEntryKind::Symlink {
                target: "/etc".into(),
            },
        )],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    let error = assemble(&plan, &cas, &work.path().join("root")).unwrap_err();
    assert!(format!("{error:#}").contains("system directory"));
}

#[test]
fn refuses_a_symlink_target_that_climbs_out() {
    let work = tempfile::tempdir().unwrap();
    let cas = CasStore::new(work.path().join("cas"));
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![entry(
            "/usr/bin/foo",
            0o777,
            PlanEntryKind::Symlink {
                target: "../../../../etc".into(),
            },
        )],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    let error = assemble(&plan, &cas, &work.path().join("root")).unwrap_err();
    assert!(format!("{error:#}").contains("climbs out"), "{error:#}");
}

#[test]
fn assemble_rejects_any_remaining_privileged_mode() {
    let work = tempfile::tempdir().unwrap();
    let cas = CasStore::new(work.path().join("cas"));
    let source = work.path().join("source");
    fs::write(&source, b"payload").unwrap();
    let hash = cas.add_file(&source).unwrap();
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![entry(
            "/usr/bin/app",
            0o4755,
            PlanEntryKind::File { sha256: hash },
        )],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    let error = assemble(&plan, &cas, &work.path().join("root")).unwrap_err();
    assert!(
        format!("{error:#}").contains("privileged mode"),
        "{error:#}"
    );
}

#[test]
fn staging_tree_rejects_special_files_and_escaping_symlinks() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path().join("tree");
    fs::create_dir_all(root.join("usr/bin")).unwrap();
    let fifo = root.join("usr/bin/fifo");
    let fifo_c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
    let error = validate_store_tree(&root).unwrap_err();
    assert!(
        format!("{error:#}").contains("unsupported special file"),
        "{error:#}"
    );
    fs::remove_file(&fifo).unwrap();

    let socket = root.join("usr/bin/socket");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let error = validate_store_tree(&root).unwrap_err();
    assert!(
        format!("{error:#}").contains("unsupported special file"),
        "{error:#}"
    );
    drop(_listener);
    fs::remove_file(&socket).unwrap();

    std::os::unix::fs::symlink("../../../../etc", root.join("usr/bin/escape")).unwrap();
    let error = validate_store_tree(&root).unwrap_err();
    assert!(format!("{error:#}").contains("climbs out"), "{error:#}");
    fs::remove_file(root.join("usr/bin/escape")).unwrap();
    std::os::unix::fs::symlink("app", root.join("usr/bin/valid")).unwrap();
    validate_store_tree(&root).unwrap();
}

#[test]
fn implicit_directories_ignore_process_umask() {
    use std::os::unix::fs::PermissionsExt;
    struct Umask(u32);
    impl Drop for Umask {
        fn drop(&mut self) {
            unsafe {
                libc::umask(self.0);
            }
        }
    }
    let work = tempfile::tempdir().unwrap();
    for mask in [0u32, 0o022, 0o077] {
        let _guard = Umask(unsafe { libc::umask(mask) });
        let root = work.path().join(format!("root-{mask:o}"));
        fs::create_dir(&root).unwrap();
        ensure_directory_tree(&root.join("usr/bin")).unwrap();
        let meta = fs::symlink_metadata(root.join("usr/bin")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o755);
        let meta = fs::symlink_metadata(root.join("usr")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o755);
    }
}

#[test]
#[ignore = "benchmark"]
fn directory_validation_benchmark_repeated_vs_cached() {
    use std::time::Instant;
    let work = tempfile::tempdir().unwrap();
    let parent = work.path().join("a/b/c/d/e/f");
    fs::create_dir_all(&parent).unwrap();
    let started = Instant::now();
    for _ in 0..5000 {
        ensure_directory_tree(&parent).unwrap();
    }
    let repeated = started.elapsed();
    let mut verified = std::collections::HashSet::new();
    let started = Instant::now();
    for _ in 0..5000 {
        ensure_directory_tree_cached(&parent, &mut verified).unwrap();
    }
    let cached = started.elapsed();
    println!("repeated={repeated:?} cached={cached:?}");
}
