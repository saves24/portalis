use super::*;
use crate::store::depends::{parse_depends, VersionConstraint};
use std::path::PathBuf;

struct Fake {
    packages: BTreeMap<String, HostPackage>,
}

impl Fake {
    fn new(packages: &[(&str, &str, &str)]) -> Self {
        let mut map = BTreeMap::new();
        for (name, version, depends) in packages {
            map.insert(
                (*name).to_string(),
                HostPackage {
                    root: None,
                    name: (*name).to_string(),
                    version: (*version).to_string(),
                    depends: parse_depends(depends).unwrap(),
                    files: vec![PathBuf::from(format!("/usr/lib/{name}"))],
                },
            );
        }
        Self { packages: map }
    }
}

impl HostIndex for Fake {
    fn package(
        &self,
        name: &str,
        _constraint: Option<&VersionConstraint>,
    ) -> Result<Option<HostPackage>> {
        let base = name.split(':').next().unwrap_or(name);
        Ok(self.packages.get(base).cloned())
    }
}

fn root(depends: &str) -> PackageMetadata {
    PackageMetadata {
        name: "app".into(),
        version: "1".into(),
        depends: parse_depends(depends).unwrap(),
    }
}

#[test]
fn host_identity_files_are_not_taken_from_packages() {
    for target in [
        "/etc/passwd",
        "/etc/group",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/nsswitch.conf",
        "/etc/hosts",
        "/etc/hostname",
        "/etc/resolv.conf",
    ] {
        assert!(is_host_identity_target(target), "{target}");
    }
    assert!(!is_host_identity_target("/etc/nginx/nginx.conf"));
    assert!(!is_host_identity_target("/etc/portalis/config"));
}

#[test]
fn resolves_a_transitive_closure() {
    let host = Fake::new(&[("libtinfo6", "6.4", ""), ("less", "590", "libtinfo6")]);
    let resolution = resolve(&root("less"), &host).unwrap();
    assert!(resolution.is_complete());
    assert_eq!(
        resolution
            .packages
            .iter()
            .map(|package| package.name.as_str())
            .collect::<Vec<_>>(),
        vec!["less", "libtinfo6"]
    );
}

#[test]
fn reports_a_missing_dependency() {
    let host = Fake::new(&[]);
    let resolution = resolve(&root("less"), &host).unwrap();
    assert!(!resolution.is_complete());
    assert_eq!(resolution.missing.len(), 1);
    assert_eq!(resolution.missing[0].required_by, "app");
    assert_eq!(resolution.missing[0].package, "less");
}

#[test]
fn chooses_an_installed_alternative() {
    let host = Fake::new(&[("mail-transport-agent", "1", "")]);
    let resolution = resolve(&root("default-mta | mail-transport-agent"), &host).unwrap();
    assert!(resolution.is_complete());
    assert_eq!(resolution.packages[0].name, "mail-transport-agent");
}

#[test]
fn handles_a_dependency_cycle() {
    let host = Fake::new(&[("a", "1", "b"), ("b", "1", "a")]);
    let resolution = resolve(&root("a"), &host).unwrap();
    assert!(resolution.is_complete());
    assert_eq!(resolution.packages.len(), 2);
}

#[test]
fn maps_store_dependency_files_to_absolute_package_targets() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path().join("dependency-root");
    let file = root.join("etc/app.conf");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(&file, b"config").unwrap();
    let cas = CasStore::new(work.path().join("cas"));
    let entry = plan_entry(&file, Some(&root), true, &cas)
        .unwrap()
        .expect("mapped entry");
    assert_eq!(entry.target, "/etc/app.conf");
    assert_eq!(entry.origin, PlanEntryOrigin::Package);
    assert!(plan_entry(&root, Some(&root), true, &cas)
        .unwrap()
        .is_none());
}

#[test]
fn builds_entries_and_fills_the_cas() {
    use std::io::Write;
    let work = tempfile::tempdir().unwrap();
    let file = work.path().join("libfoo.so.1");
    let mut handle = fs::File::create(&file).unwrap();
    handle.write_all(b"library").unwrap();
    let mut packages = BTreeMap::new();
    packages.insert(
        "libfoo6".to_string(),
        HostPackage {
            root: None,
            name: "libfoo6".into(),
            version: "1".into(),
            depends: Vec::new(),
            files: vec![file.clone()],
        },
    );
    let host = Fake { packages };
    let cas = CasStore::new(work.path().join("cas"));
    let plan = build_plan(&root("libfoo6"), &host, &cas).unwrap();
    assert!(plan.is_complete());
    assert_eq!(plan.entries.len(), 1);
    let entry = &plan.entries[0];
    assert_eq!(entry.target.as_str(), file.to_string_lossy().as_ref());
    match &entry.kind {
        PlanEntryKind::File { sha256 } => {
            assert!(cas.root().join(sha256).is_file());
        }
        other => panic!("unexpected entry: {other:?}"),
    }
}

#[test]
fn a_missing_dependency_keeps_the_plan_empty() {
    let work = tempfile::tempdir().unwrap();
    let host = Fake::new(&[]);
    let cas = CasStore::new(work.path().join("cas"));
    let plan = build_plan(&root("less"), &host, &cas).unwrap();
    assert!(!plan.is_complete());
    assert!(plan.entries.is_empty());
}

#[test]
fn retains_only_the_elf_closure() {
    let exe = crate::elf::dynamic_elf_for_tests();
    let info = crate::elf::elf_info(&exe).unwrap();
    let mut entries = vec![PlanEntry {
        source: exe.clone(),
        target: exe.to_string_lossy().to_string(),
        host_path: None,
        package: None,
        original_mode: None,
        original_capability: None,
        identity: None,
        mode: 0,
        kind: PlanEntryKind::File {
            sha256: "root".into(),
        },
        origin: PlanEntryOrigin::Host,
    }];
    for needed in &info.needed {
        let name = Path::new(needed).file_name().unwrap().to_string_lossy();
        entries.push(PlanEntry {
            source: PathBuf::from("/nonexistent"),
            target: format!("/usr/lib/{name}"),
            host_path: None,
            package: None,
            original_mode: None,
            original_capability: None,
            identity: None,
            mode: 0,
            kind: PlanEntryKind::File {
                sha256: "provider".into(),
            },
            origin: PlanEntryOrigin::Host,
        });
    }
    if let Some(interpreter) = &info.interpreter {
        let name = Path::new(interpreter)
            .file_name()
            .unwrap()
            .to_string_lossy();
        entries.push(PlanEntry {
            source: PathBuf::from("/nonexistent"),
            target: format!("/lib/{name}"),
            host_path: None,
            package: None,
            original_mode: None,
            original_capability: None,
            identity: None,
            mode: 0,
            kind: PlanEntryKind::File {
                sha256: "interpreter".into(),
            },
            origin: PlanEntryOrigin::Host,
        });
    }
    let mut plan = StorePlan {
        metadata: root(""),
        packages: Vec::new(),
        entries,
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    let missing = plan.retain_elf_closure(std::slice::from_ref(&exe)).unwrap();
    assert!(missing.is_empty(), "{missing:?}");
    assert!(plan.entries.len() > 1);
}

#[test]
fn identically_moded_directories_can_merge() {
    let mut plan = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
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
    let host = PlanEntry {
        source: PathBuf::from("/etc"),
        target: "/etc".into(),
        host_path: None,
        package: None,
        original_mode: None,
        original_capability: None,
        identity: None,
        mode: 0o755,
        kind: PlanEntryKind::Directory,
        origin: PlanEntryOrigin::Host,
    };
    let payload = PlanEntry {
        source: PathBuf::from("/tmp/payload/etc"),
        target: "/etc".into(),
        host_path: None,
        package: None,
        original_mode: None,
        original_capability: None,
        identity: None,
        mode: 0o755,
        kind: PlanEntryKind::Directory,
        origin: PlanEntryOrigin::Package,
    };
    plan.insert_entry(host).unwrap();
    plan.insert_entry(payload).unwrap();
    assert_eq!(plan.entries.len(), 1);
}

#[test]
fn collects_host_dependency_owner_time_and_hardlinks() {
    let work = tempfile::tempdir().unwrap();
    let first = work.path().join("libfoo.so.1");
    let second = work.path().join("libfoo.so.1.alias");
    fs::write(&first, b"library").unwrap();
    fs::hard_link(&first, &second).unwrap();
    crate::archive::apply_metadata(&first, 1, 2, 1_700_000_000, false).unwrap();
    let mut packages = BTreeMap::new();
    packages.insert(
        "libfoo6".to_string(),
        HostPackage {
            root: None,
            name: "libfoo6".into(),
            version: "1".into(),
            depends: Vec::new(),
            files: vec![file_target(&first), file_target(&second)],
        },
    );
    let host = Fake { packages };
    let cas = CasStore::new(work.path().join("cas"));
    let plan = build_plan(&root("libfoo6"), &host, &cas).unwrap();
    let meta = fs::symlink_metadata(&first).unwrap();
    for entry in &plan.entries {
        let owner = plan.owners.get(&entry.target).expect("owner metadata");
        assert_eq!(owner.0, meta.uid());
        assert_eq!(owner.1, meta.gid());
        assert_eq!(owner.2, 1_700_000_000);
    }
    assert_eq!(plan.hardlinks.len(), 1);
    assert!(plan
        .hardlinks
        .contains_key(second.to_string_lossy().as_ref()));
}

fn file_target(path: &std::path::Path) -> PathBuf {
    path.to_path_buf()
}

fn test_plan(entries: Vec<PlanEntry>) -> StorePlan {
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
        owners: BTreeMap::new(),
        hardlinks: BTreeMap::new(),
    }
}

fn file_entry(
    target: &str,
    source: &std::path::Path,
    mode: u32,
    package: Option<&str>,
) -> PlanEntry {
    let metadata = fs::symlink_metadata(source).unwrap();
    PlanEntry {
        source: source.to_path_buf(),
        target: target.into(),
        host_path: None,
        package: package.map(str::to_string),
        original_mode: None,
        original_capability: None,
        identity: Some((metadata.dev(), metadata.ino())),
        mode,
        kind: PlanEntryKind::File {
            sha256: crate::util::sha256_file(source).unwrap(),
        },
        origin: PlanEntryOrigin::Package,
    }
}

fn symlink_entry(
    target: &str,
    source: &std::path::Path,
    link_target: &str,
    mode: u32,
    package: Option<&str>,
) -> PlanEntry {
    PlanEntry {
        source: source.to_path_buf(),
        target: target.into(),
        host_path: None,
        package: package.map(str::to_string),
        original_mode: None,
        original_capability: None,
        identity: fs::metadata(source)
            .ok()
            .map(|metadata| (metadata.dev(), metadata.ino())),
        mode,
        kind: PlanEntryKind::Symlink {
            target: link_target.into(),
        },
        origin: PlanEntryOrigin::Package,
    }
}

#[test]
fn unifies_command_symlink_aliases_to_the_same_target() {
    let work = tempfile::tempdir().unwrap();
    let kmod = work.path().join("kmod");
    fs::write(&kmod, b"kmod").unwrap();
    let bin = work.path().join("bin");
    let sbin = work.path().join("sbin");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&sbin).unwrap();
    let bin_lsmod = bin.join("lsmod");
    let sbin_lsmod = sbin.join("lsmod");
    std::os::unix::fs::symlink(&kmod, &bin_lsmod).unwrap();
    std::os::unix::fs::symlink(&kmod, &sbin_lsmod).unwrap();
    let mut plan = test_plan(vec![
        symlink_entry("/usr/bin/lsmod", &bin_lsmod, "kmod", 0o777, Some("kmod")),
        symlink_entry(
            "/usr/sbin/lsmod",
            &sbin_lsmod,
            "../bin/kmod",
            0o777,
            Some("kmod"),
        ),
    ]);
    plan.unify_commands().unwrap();
    assert_eq!(plan.entries.len(), 1);
    assert_eq!(plan.entries[0].target, "/usr/bin/lsmod");
    assert_eq!(plan.entries[0].host_path.as_deref(), Some("/usr/bin/lsmod"));
    assert_eq!(
        plan.entries[0].kind,
        PlanEntryKind::Symlink {
            target: "/usr/bin/kmod".into()
        }
    );
}

#[test]
fn merges_hardlinked_command_paths_by_file_identity() {
    let work = tempfile::tempdir().unwrap();
    let first = work.path().join("first");
    let second = work.path().join("second");
    fs::write(&first, b"same file").unwrap();
    fs::hard_link(&first, &second).unwrap();
    let mut plan = test_plan(vec![
        file_entry("/usr/bin/tool", &first, 0o755, Some("app")),
        file_entry("/usr/sbin/tool", &second, 0o755, Some("app")),
    ]);
    let metadata = fs::symlink_metadata(&first).unwrap();
    plan.owners.insert(
        "/usr/bin/tool".into(),
        (metadata.uid(), metadata.gid(), 1700000000),
    );
    plan.owners.insert(
        "/usr/sbin/tool".into(),
        (metadata.uid(), metadata.gid(), 1700000000),
    );
    plan.hardlinks
        .insert("/usr/sbin/tool".into(), "/usr/bin/tool".into());
    plan.unify_commands().unwrap();
    assert_eq!(plan.entries.len(), 1);
    assert_eq!(plan.entries[0].target, "/usr/bin/tool");
    assert!(plan.owners.contains_key("/usr/bin/tool"));
    assert!(!plan.hardlinks.contains_key("/usr/bin/tool"));
}

#[test]
fn rejects_different_files_with_the_same_content_when_targets_collide() {
    let work = tempfile::tempdir().unwrap();
    let first = work.path().join("first");
    let second = work.path().join("second");
    fs::write(&first, b"identical content").unwrap();
    fs::write(&second, b"identical content").unwrap();
    let mut plan = test_plan(vec![
        file_entry("/usr/bin/tool", &first, 0o755, Some("pkg-a")),
        file_entry("/usr/sbin/tool", &second, 0o755, Some("pkg-b")),
    ]);
    let error = plan.unify_commands().unwrap_err();
    assert!(
        format!("{error:#}").contains("two command files would both become /usr/bin/tool"),
        "{error:#}"
    );
}

#[test]
fn rejects_different_files_with_different_content_when_targets_collide() {
    let work = tempfile::tempdir().unwrap();
    let first = work.path().join("first");
    let second = work.path().join("second");
    fs::write(&first, b"one").unwrap();
    fs::write(&second, b"two").unwrap();
    let mut plan = test_plan(vec![
        file_entry("/usr/bin/tool", &first, 0o755, Some("pkg-a")),
        file_entry("/usr/sbin/tool", &second, 0o755, Some("pkg-b")),
    ]);
    assert!(plan.unify_commands().is_err());
}

#[test]
fn preserves_symlink_targets_outside_command_directories() {
    let work = tempfile::tempdir().unwrap();
    let target = work.path().join("target");
    fs::write(&target, b"target").unwrap();
    let source = work.path().join("source");
    std::os::unix::fs::symlink(&target, &source).unwrap();
    let mut plan = test_plan(vec![
        symlink_entry(
            "/usr/local/sbin/tool",
            &source,
            "../../../usr/lib/tool",
            0o777,
            Some("app"),
        ),
        symlink_entry(
            "/usr/bin/second",
            &source,
            "/etc/second.conf",
            0o777,
            Some("app"),
        ),
    ]);
    plan.unify_commands().unwrap();
    let tool = plan
        .entries
        .iter()
        .find(|entry| entry.target == "/usr/bin/tool")
        .unwrap();
    assert_eq!(
        tool.kind,
        PlanEntryKind::Symlink {
            target: "../lib/tool".into()
        }
    );
    let second = plan
        .entries
        .iter()
        .find(|entry| entry.target == "/usr/bin/second")
        .unwrap();
    assert_eq!(
        second.kind,
        PlanEntryKind::Symlink {
            target: "/etc/second.conf".into()
        }
    );
}

#[test]
fn handles_usrmerge_command_directories_and_primary_selection() {
    let work = tempfile::tempdir().unwrap();
    let app = work.path().join("app");
    let helper = work.path().join("helper");
    fs::write(&app, b"app").unwrap();
    fs::write(&helper, b"helper").unwrap();
    let mut plan = test_plan(vec![
        file_entry("/sbin/app", &app, 0o755, Some("app")),
        file_entry("/bin/helper", &helper, 0o755, Some("app")),
    ]);
    let primary = plan.unify_commands().unwrap();
    assert_eq!(primary, Some(("/sbin/app".into(), "/usr/bin/app".into())));
    assert!(plan
        .entries
        .iter()
        .any(|entry| entry.target == "/usr/bin/helper"
            && entry.host_path.as_deref() == Some("/bin/helper")));
}

#[test]
fn normalize_privileges_strips_only_known_dependency_entries() {
    let work = tempfile::tempdir().unwrap();
    let file = work.path().join("file");
    let directory = work.path().join("directory");
    fs::write(&file, b"x").unwrap();
    fs::create_dir(&directory).unwrap();
    let mut plan = test_plan(vec![
        file_entry("/usr/bin/root-normal", &file, 0o755, Some("app")),
        file_entry("/usr/bin/root-644", &file, 0o644, Some("app")),
        file_entry("/usr/bin/chage", &file, 0o4755, Some("passwd")),
        file_entry("/usr/bin/su", &file, 0o4755, Some("passwd")),
        file_entry("/usr/bin/newgrp", &file, 0o2755, Some("passwd")),
        file_entry("/usr/bin/passwd", &file, 0o6755, Some("passwd")),
        file_entry("/etc/shadow-tool", &file, 0o4644, Some("passwd")),
        PlanEntry {
            source: directory.clone(),
            target: "/usr/lib/private".into(),
            host_path: None,
            package: Some("passwd".into()),
            original_mode: None,
            original_capability: None,
            identity: None,
            mode: 0o2775,
            kind: PlanEntryKind::Directory,
            origin: PlanEntryOrigin::Package,
        },
    ]);
    plan.normalize_privileges().unwrap();
    let by_target = |target: &str| {
        plan.entries
            .iter()
            .find(|entry| entry.target == target)
            .unwrap()
    };
    assert_eq!(by_target("/usr/bin/root-normal").mode, 0o755);
    assert_eq!(by_target("/usr/bin/root-normal").original_mode, None);
    assert_eq!(by_target("/usr/bin/root-644").mode, 0o644);
    assert_eq!(by_target("/usr/bin/chage").mode, 0o755);
    assert_eq!(by_target("/usr/bin/chage").original_mode, Some(0o4755));
    assert_eq!(by_target("/usr/bin/su").mode, 0o755);
    assert_eq!(by_target("/usr/bin/su").original_mode, Some(0o4755));
    assert_eq!(by_target("/usr/bin/newgrp").mode, 0o755);
    assert_eq!(by_target("/usr/bin/newgrp").original_mode, Some(0o2755));
    assert_eq!(by_target("/usr/bin/passwd").mode, 0o755);
    assert_eq!(by_target("/usr/bin/passwd").original_mode, Some(0o6755));
    assert_eq!(by_target("/etc/shadow-tool").mode, 0o644);
    assert_eq!(by_target("/etc/shadow-tool").original_mode, Some(0o4644));
    assert_eq!(by_target("/usr/lib/private").mode, 0o775);
    assert_eq!(by_target("/usr/lib/private").original_mode, Some(0o2775));
}

#[test]
fn normalize_privileges_preserves_executable_privileges_for_root_and_unknown_packages() {
    let work = tempfile::tempdir().unwrap();
    let file = work.path().join("file");
    fs::write(&file, b"x").unwrap();
    for (package, mode) in [
        (Some("app"), 0o4755),
        (Some("app"), 0o2755),
        (Some("app"), 0o6755),
        (None, 0o4755),
    ] {
        let mut plan = test_plan(vec![file_entry("/usr/bin/tool", &file, mode, package)]);
        plan.normalize_privileges().unwrap();
        assert_eq!(plan.entries[0].mode, mode & !0o6000);
        assert_eq!(plan.entries[0].original_mode, Some(mode));
    }
}

#[test]
fn normalize_privileges_clears_special_bits_on_directories_and_nonexecutables() {
    let work = tempfile::tempdir().unwrap();
    let file = work.path().join("file");
    fs::write(&file, b"data").unwrap();
    let mut plan = test_plan(vec![
        file_entry("/etc/app.conf", &file, 0o4644, Some("app")),
        PlanEntry {
            source: file.clone(),
            target: "/var/lib/app".into(),
            host_path: None,
            package: Some("app".into()),
            original_mode: None,
            original_capability: None,
            identity: None,
            mode: 0o2775,
            kind: PlanEntryKind::Directory,
            origin: PlanEntryOrigin::Package,
        },
    ]);
    plan.normalize_privileges().unwrap();
    assert_eq!(plan.entries[0].mode, 0o644);
    assert_eq!(plan.entries[0].original_mode, Some(0o4644));
    assert_eq!(plan.entries[1].mode, 0o775);
    assert_eq!(plan.entries[1].original_mode, Some(0o2775));
}
#[test]
fn host_usrmerge_links_cover_canonical_usr_paths() {
    if !Path::new("/lib64").is_symlink() {
        return;
    }
    let mut plan = StorePlan {
        metadata: root(""),
        packages: Vec::new(),
        entries: vec![PlanEntry {
            source: PathBuf::from("/usr/bin/app"),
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
        owners: BTreeMap::new(),
        hardlinks: BTreeMap::new(),
    };
    add_usrmerge_host_links(&mut plan).unwrap();
    let link = plan
        .entries
        .iter()
        .find(|entry| entry.target == "/lib64")
        .expect("missing /lib64 usrmerge link");
    let expected = fs::read_link("/lib64")
        .unwrap()
        .to_string_lossy()
        .to_string();
    assert!(matches!(
        &link.kind,
        PlanEntryKind::Symlink { target } if target == &expected
    ));
    plan.entries.clear();
    add_usrmerge_host_links(&mut plan).unwrap();
    assert!(plan.entries.is_empty());

    let mut package_lib_plan = StorePlan {
        metadata: root(""),
        packages: Vec::new(),
        entries: vec![
            PlanEntry {
                source: PathBuf::from("/usr/bin/app"),
                target: "/usr/bin/app".into(),
                host_path: None,
                package: None,
                original_mode: None,
                original_capability: None,
                identity: None,
                mode: 0o755,
                kind: PlanEntryKind::File {
                    sha256: "a".repeat(64),
                },
                origin: PlanEntryOrigin::Package,
            },
            PlanEntry {
                source: PathBuf::from("/lib/tool"),
                target: "/lib/tool".into(),
                host_path: None,
                package: None,
                original_mode: None,
                original_capability: None,
                identity: None,
                mode: 0o755,
                kind: PlanEntryKind::File {
                    sha256: "b".repeat(64),
                },
                origin: PlanEntryOrigin::Package,
            },
        ],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: BTreeMap::new(),
        hardlinks: BTreeMap::new(),
    };
    add_usrmerge_host_links(&mut package_lib_plan).unwrap();
    assert!(
        !package_lib_plan
            .entries
            .iter()
            .any(|entry| entry.target == "/lib"),
        "a package-owned /lib tree must not be replaced by a host usrmerge link"
    );
    assert!(
        package_lib_plan
            .entries
            .iter()
            .any(|entry| entry.target == "/lib64")
            || !Path::new("/lib64").is_symlink()
    );
}

#[test]
fn unifies_a_games_directory_command() {
    use crate::store::plan::{
        PackageMetadata, PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan,
    };
    let mut plan = StorePlan {
        metadata: PackageMetadata {
            name: "cowsay".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![PlanEntry {
            source: std::path::PathBuf::from("/nonexistent"),
            target: "/usr/games/cowsay".into(),
            host_path: None,
            package: Some("cowsay".into()),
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
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    plan.unify_commands().unwrap();
    assert_eq!(plan.entries[0].target, "/usr/bin/cowsay");
    assert_eq!(
        plan.entries[0].host_path.as_deref(),
        Some("/usr/games/cowsay")
    );
}

#[test]
fn target_privilege_check_follows_command_symlinks() {
    let work = tempfile::tempdir().unwrap();
    let file = work.path().join("file");
    fs::write(&file, b"x").unwrap();
    let plan = test_plan(vec![
        PlanEntry {
            source: file.clone(),
            target: "/usr/bin/at".into(),
            host_path: None,
            package: Some("app".into()),
            original_mode: Some(0o6755),
            original_capability: None,
            identity: None,
            mode: 0o755,
            kind: PlanEntryKind::File {
                sha256: "0".repeat(64),
            },
            origin: PlanEntryOrigin::Package,
        },
        PlanEntry {
            source: file.clone(),
            target: "/usr/bin/atq".into(),
            host_path: None,
            package: Some("app".into()),
            original_mode: None,
            original_capability: None,
            identity: None,
            mode: 0o777,
            kind: PlanEntryKind::Symlink {
                target: "at".into(),
            },
            origin: PlanEntryOrigin::Package,
        },
    ]);
    assert!(plan.target_requires_privileged_runtime("/usr/bin/at"));
    assert!(plan.target_requires_privileged_runtime("/usr/bin/atq"));
    let normal = test_plan(vec![file_entry("/usr/bin/tool", &file, 0o755, Some("app"))]);
    assert!(!normal.target_requires_privileged_runtime("/usr/bin/tool"));
}
