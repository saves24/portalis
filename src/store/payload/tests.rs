use super::*;
use crate::store::plan::PackageMetadata;
use std::io::Write;
use std::process::Command;

fn build_deb(work: &Path) -> PathBuf {
    let package = work.join("package");
    fs::create_dir_all(package.join("DEBIAN")).unwrap();
    let mut control = fs::File::create(package.join("DEBIAN/control")).unwrap();
    control
        .write_all(
            b"Package: app\nVersion: 1\nArchitecture: amd64\nMaintainer: test\nDescription: test\n",
        )
        .unwrap();
    fs::create_dir_all(package.join("usr/bin")).unwrap();
    fs::copy(
        std::env::current_exe().unwrap(),
        package.join("usr/bin/app"),
    )
    .unwrap();
    let deb = work.join("app.deb");
    let status = Command::new("dpkg-deb")
        .args([
            "--build",
            package.to_string_lossy().as_ref(),
            deb.to_string_lossy().as_ref(),
        ])
        .status()
        .unwrap();
    assert!(status.success());
    deb
}

#[test]
fn adds_files_and_collects_elf_roots() {
    let work = tempfile::tempdir().unwrap();
    let archive = build_deb(work.path());
    let cas = CasStore::new(work.path().join("cas"));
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
    let roots = add_package_payload(&mut plan, &archive, &cas).unwrap();
    assert!(roots.iter().any(|root| root == Path::new("/usr/bin/app")));
    let entry = plan
        .entries
        .iter()
        .find(|entry| entry.target == "/usr/bin/app")
        .unwrap();
    match &entry.kind {
        PlanEntryKind::File { sha256 } => assert!(cas.root().join(sha256).is_file()),
        other => panic!("unexpected entry: {other:?}"),
    }
}
#[test]
fn preserves_hardlinks_and_metadata_in_plan_and_assembly() {
    use std::os::unix::fs::MetadataExt;
    let work = tempfile::tempdir().unwrap();
    let payload = work.path().join("payload");
    fs::create_dir_all(payload.join("usr/bin")).unwrap();
    let source = payload.join("usr/bin/app");
    let mut file = fs::File::create(&source).unwrap();
    file.write_all(b"hardlink-content").unwrap();
    drop(file);
    fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
    fs::hard_link(&source, payload.join("usr/bin/app-alias")).unwrap();
    fs::create_dir_all(payload.join("etc")).unwrap();
    std::os::unix::fs::symlink("/usr/bin/app", payload.join("etc/app-link")).unwrap();
    let cas = CasStore::new(work.path().join("cas"));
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
    add_payload_root(&mut plan, &payload, &cas).unwrap();
    assert_eq!(plan.hardlinks.len(), 1);
    let (alias, representative) = plan.hardlinks.iter().next().unwrap();
    assert!(
        (alias == "/usr/bin/app" && representative == "/usr/bin/app-alias")
            || (alias == "/usr/bin/app-alias" && representative == "/usr/bin/app")
    );
    let app = plan
        .entries
        .iter()
        .find(|entry| entry.target == "/usr/bin/app")
        .unwrap();
    let alias_entry = plan
        .entries
        .iter()
        .find(|entry| entry.target == "/usr/bin/app-alias")
        .unwrap();
    assert_eq!(app.kind, alias_entry.kind);
    let cas_entries = fs::read_dir(cas.root()).unwrap().count();
    assert_eq!(cas_entries, 1);
    let metadata = fs::symlink_metadata(&source).unwrap();
    assert_eq!(
        plan.owners.get("/usr/bin/app"),
        Some(&(metadata.uid(), metadata.gid(), metadata.mtime() as u32))
    );
    let root = work.path().join("root");
    crate::store::root::assemble(&plan, &cas, &root).unwrap();
    let app = fs::metadata(root.join("usr/bin/app")).unwrap();
    let alias = fs::metadata(root.join("usr/bin/app-alias")).unwrap();
    assert_eq!(app.ino(), alias.ino());
    assert_eq!(app.mode() & 0o777, 0o755);
    assert_eq!(
        fs::read_link(root.join("etc/app-link")).unwrap(),
        PathBuf::from("/usr/bin/app")
    );
}

#[test]
fn apply_declared_metadata_preserves_file_capability_hex() {
    let mut plan = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![crate::store::plan::PlanEntry {
            source: PathBuf::new(),
            target: "/usr/bin/app".into(),
            host_path: None,
            package: Some("app".into()),
            original_mode: None,
            original_capability: None,
            identity: None,
            mode: 0o755,
            kind: PlanEntryKind::File {
                sha256: "0".repeat(64),
            },
            origin: crate::store::plan::PlanEntryOrigin::Package,
        }],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    let mut raw = vec![0u8; 20];
    raw[..4].copy_from_slice(&0x0200_0001u32.to_le_bytes());
    raw[4..8].copy_from_slice(&(1u32 << 13).to_le_bytes());
    let mut metadata = PayloadMetadata::new();
    metadata.insert(
        "/usr/bin/app".into(),
        DeclaredPayloadMetadata {
            mode: 0o755,
            uid: Some(0),
            gid: Some(0),
            mtime: 1,
            capability: Some(raw.clone()),
        },
    );
    apply_declared_metadata(&mut plan, metadata);
    assert_eq!(
        plan.entries[0].original_capability.as_deref(),
        Some(crate::file_capability::encode_capability_hex(&raw).as_str())
    );
}
