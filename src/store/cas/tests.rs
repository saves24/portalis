use super::*;
use std::io::Write;

fn write(path: &Path, body: &[u8]) {
    let mut file = fs::File::create(path).unwrap();
    file.write_all(body).unwrap();
    drop(file);
    fs::set_permissions(path, fs::Permissions::from_mode(0o400)).unwrap();
}

#[test]
fn deduplicates_identical_files() {
    let work = tempfile::tempdir().unwrap();
    let source = work.path().join("source");
    let store = CasStore::new(work.path().join("cas"));
    write(&source, b"same bytes");
    let first = store.add_file(&source).unwrap();
    let second = store.add_file(&source).unwrap();
    assert_eq!(first, second);
    assert!(store.root().join(&first).is_file());
    assert_eq!(fs::read_dir(store.root()).unwrap().count(), 1);
}

#[test]
fn stores_different_files_under_different_hashes() {
    let work = tempfile::tempdir().unwrap();
    let one = work.path().join("one");
    let two = work.path().join("two");
    let store = CasStore::new(work.path().join("cas"));
    write(&one, b"one");
    write(&two, b"two");
    let first = store.add_file(&one).unwrap();
    let second = store.add_file(&two).unwrap();
    assert_ne!(first, second);
    assert_eq!(fs::read_dir(store.root()).unwrap().count(), 2);
}

#[test]
fn rejects_a_symlink_source() {
    let work = tempfile::tempdir().unwrap();
    let source = work.path().join("source");
    let link = work.path().join("link");
    let store = CasStore::new(work.path().join("cas"));
    write(&source, b"content");
    std::os::unix::fs::symlink(&source, &link).unwrap();
    assert!(store.add_file(&link).is_err());
}

#[test]
fn verifies_an_existing_entry_instead_of_trusting_its_name() {
    let work = tempfile::tempdir().unwrap();
    let source = work.path().join("source");
    let store = CasStore::new(work.path().join("cas"));
    write(&source, b"expected");
    let hash = crate::util::sha256_file(&source).unwrap();
    fs::create_dir_all(store.root()).unwrap();
    write(&store.root().join(hash), b"corrupt");
    assert!(store.add_file(&source).is_err());
}

#[test]
fn cleanup_removes_only_its_temporary_files() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path().join("cas");
    fs::create_dir_all(&root).unwrap();
    let temporary = root.join(format!(".{}.0.tmp", std::process::id()));
    let finished = root.join("deadbeef");
    let unrelated = root.join("notes.tmp");
    write(&temporary, b"partial");
    write(&finished, b"complete");
    write(&unrelated, b"notes");

    cleanup_temporaries(&root).unwrap();

    assert!(!temporary.exists());
    assert!(finished.is_file());
    assert!(unrelated.is_file());
}

#[test]
fn garbage_collection_keeps_referenced_entries() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path().join("cas");
    fs::create_dir_all(&root).unwrap();
    let referenced = "a".repeat(64);
    let orphan = "b".repeat(64);
    write(&root.join(&referenced), b"keep");
    write(&root.join(&orphan), b"drop");
    let mut keep = std::collections::HashSet::new();
    keep.insert(referenced.clone());
    let store = CasStore::new(root.clone());

    assert_eq!(store.gc(&keep).unwrap(), 1);

    assert!(root.join(referenced).is_file());
    assert!(!root.join(orphan).exists());
}

#[test]
fn garbage_collection_refuses_unreadable_store_manifests() {
    use crate::store::layout;
    use crate::store::plan::{
        PackageMetadata, PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan,
    };
    let work = tempfile::tempdir().unwrap();
    let paths = crate::paths::Paths::at(work.path());
    paths.ensure_layout().unwrap();
    let cas_root = layout::cas(&paths);
    fs::create_dir_all(&cas_root).unwrap();
    let referenced = "c".repeat(64);
    let orphan = "d".repeat(64);
    write(&cas_root.join(&referenced), b"referenced");
    write(&cas_root.join(&orphan), b"orphan");

    let archive_sha = "a".repeat(64);
    let id = layout::store_id("app", "1", &archive_sha);
    let directory =
        layout::active_store_path(&paths, "app", &layout::directory_name("app", "1", &id));
    fs::create_dir_all(&directory).unwrap();
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![PlanEntry {
            source: PathBuf::new(),
            target: "/usr/bin/app".into(),
            host_path: None,
            package: None,
            original_mode: None,
            original_capability: None,
            identity: None,
            mode: 0o755,
            kind: PlanEntryKind::File {
                sha256: referenced.clone(),
            },
            origin: PlanEntryOrigin::Package,
        }],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    layout::write_manifest_at(
        &directory.join("manifest.json"),
        &id,
        archive_sha,
        None,
        &plan,
    )
    .unwrap();
    fs::write(directory.join("manifest.json"), b"corrupt").unwrap();

    let error = gc(&paths).unwrap_err();
    assert!(format!("{error:#}").contains("manifest"), "{error:#}");
    assert!(cas_root.join(referenced).is_file());
    assert!(cas_root.join(orphan).is_file());
}
