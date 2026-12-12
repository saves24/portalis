use super::{
    activation_blocked, recovery::recover_before_write, relink_after_failed_remove, Previous,
};
use crate::db::{Db, PendingFile};
use crate::install::activate::{apply_pending_file, restore_created};
use crate::install::hooks::{hook_line, is_icon_theme_dir};
use crate::links::safe_symlink;
use crate::paths::Paths;
use crate::proc::is_critical_path;
use std::fs;
use std::path::{Path, PathBuf};

#[test]
fn a_finished_recovery_clears_the_activation_marker() {
    let dir = tempfile::tempdir().expect("temp dir");
    let paths = Paths::at(dir.path());
    paths.ensure_layout().expect("layout");
    let db = Db::open(&paths, crate::db::Access::Write).expect("db");
    let marker = paths.activation_marker();
    fs::write(&marker, b"pkg 1.0\n").expect("marker");
    recover_before_write(&paths, &db, false).expect("recover");
    assert!(!marker.exists(), "the activation marker was left behind");
}

#[test]
fn a_missing_manifest_is_recovered_from_a_retained_generation() {
    use crate::recipe::{BuildManifest, ManifestFile};

    let dir = tempfile::tempdir().expect("temp dir");
    let paths = Paths::at(dir.path());
    paths.ensure_layout().expect("layout");
    let store = paths.store().join("pkg-1.0-abc");
    fs::create_dir_all(store.join("usr/bin")).expect("store tree");
    let file = store.join("usr/bin/app");
    fs::write(&file, b"original\n").expect("store file");
    let original_sha = crate::util::sha256_file(&file).expect("sha");

    let manifest = BuildManifest {
        patches: Vec::new(),
        name: "pkg".into(),
        version: "1.0".into(),
        recipe_sha256: "a".repeat(64),
        source_sha256: "b".repeat(64),
        archive_sha256: "c".repeat(64),
        cflags: String::new(),
        rustflags: String::new(),
        rpath: Vec::new(),
        network: false,
        writable: Vec::new(),
        read: Vec::new(),
        confinement: "none".into(),
        check_command: None,
        check_timeout: None,
        check_required: None,
        files: vec![ManifestFile {
            path: "/usr/bin/app".into(),
            sha256: original_sha.clone(),
            mode: 0o755,
            link: None,
        }],
        dirs: Vec::new(),
    };
    let canonical =
        String::from_utf8(manifest.canonical_bytes().expect("canonical")).expect("utf-8 manifest");
    let digest = crate::util::sha256_bytes(canonical.as_bytes());

    let db = Db::open(&paths, crate::db::Access::Write).expect("db");
    db.conn
        .execute(
            "INSERT INTO packages (name, version, store_path, recipe_sha256, manifest_digest, \
             installed_at, build_log) VALUES ('pkg', '1.0', ?1, ?2, ?3, 'now', 'log')",
            rusqlite::params![
                store.to_string_lossy().to_string(),
                "a".repeat(64),
                digest.clone()
            ],
        )
        .expect("package row");
    db.insert_recovered_manifest("pkg", &canonical)
        .expect("manifest row");
    db.insert_file(
        "pkg",
        &manifest.files[0],
        store.join("usr/bin/app").to_str().expect("utf-8"),
    )
    .expect("file row");
    db.snapshot("before losing the manifest").expect("snapshot");
    db.conn
        .execute("DELETE FROM manifests", [])
        .expect("drop manifest row");
    db.conn
        .execute("DELETE FROM files", [])
        .expect("drop file ledger");
    fs::write(&file, b"changed after the loss\n").expect("tampered store file");

    recover_before_write(&paths, &db, false).expect("recover");

    let recovered = db
        .manifest_of("pkg")
        .expect("manifest query")
        .expect("manifest");
    assert_eq!(recovered, canonical);
    let files = db.files_of("pkg").expect("file query");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].1, original_sha);

    db.conn
        .execute("DELETE FROM files", [])
        .expect("drop file ledger again");
    recover_before_write(&paths, &db, false).expect("recover files");
    let files = db.files_of("pkg").expect("file query");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].1, original_sha);
}

#[test]
fn an_operation_journal_uses_the_common_header() {
    use super::operations::OperationJournal;

    let dir = tempfile::tempdir().expect("temp dir");
    let paths = Paths::at(dir.path());
    paths.ensure_layout().expect("layout");
    let journal = OperationJournal::begin(&paths, "remove of tool", &["/store/tool".to_string()])
        .expect("operation journal");
    drop(journal);
    let path = paths.operation_journal("remove-of-tool");
    let text = fs::read_to_string(&path).expect("journal");
    assert!(
        text.starts_with("# journal operation remove of tool\n# store /store/tool\n"),
        "the operation journal did not use the common header:\n{text}"
    );
    fs::remove_file(path).expect("clean journal");
}

#[test]
fn a_path_whose_backup_is_missing_is_left_alone() {
    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path();
    std::fs::create_dir_all(root.join("usr/bin")).expect("bin");
    let live = root.join("usr/bin/tool");
    std::fs::write(&live, b"user data").expect("user file");

    let created = vec![(
        "usr/bin/tool".to_string(),
        Previous::Displaced {
            backup: root.join("backup/usr/bin/tool").display().to_string(),
        },
    )];
    restore_created(root, &created);

    assert_eq!(
        std::fs::read(&live).expect("the user file was removed"),
        b"user data"
    );
}

#[test]
fn a_link_and_a_new_path_are_restored() {
    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path();
    std::fs::create_dir_all(root.join("usr/bin")).expect("bin");
    std::fs::write(root.join("usr/bin/new"), b"x").expect("file");

    let created = vec![
        ("usr/bin/new".to_string(), Previous::Missing),
        (
            "usr/bin/old".to_string(),
            Previous::Symlink {
                target: "/store/x".to_string(),
            },
        ),
    ];
    restore_created(root, &created);

    assert!(
        !root.join("usr/bin/new").exists(),
        "a new path was left behind"
    );
    let target = std::fs::read_link(root.join("usr/bin/old")).expect("link");
    assert_eq!(target, PathBuf::from("/store/x"));
}

#[test]
fn a_failed_link_puts_the_adopted_file_back() {
    use crate::db::{Access, PackageRow, PackageState};
    use crate::recipe::{Hooks, ManifestFile};

    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path();
    let paths = Paths::at(root);
    paths.ensure_layout().expect("layout");
    std::fs::create_dir_all(root.join("usr/bin")).expect("bin");
    let live = root.join("usr/bin/tool");
    std::fs::write(&live, b"user data").expect("user file");
    let store = root.join("store/pkg/tool");
    std::fs::create_dir_all(store.parent().expect("store dir")).expect("store dir");
    std::fs::write(&store, b"binary").expect("store file");

    let db = Db::open(&paths, Access::Write).expect("db");
    let file = ManifestFile {
        path: "/usr/bin/tool".into(),
        sha256: crate::util::sha256_file(&store).expect("sha"),
        mode: 0,
        link: None,
    };
    db.stage_file("pkg", &file, store.to_str().expect("utf8"), "file")
        .expect("stage");

    let pkg = PackageRow {
        name: "pkg".into(),
        version: "1.0".into(),
        store_path: "store/pkg".into(),
        recipe_sha256: String::new(),
        manifest_digest: String::new(),
        installed_at: String::new(),
        build_log: String::new(),
        signature: None,
        rpath: Vec::new(),
        hooks: Hooks::default(),
        state: PackageState::StagedForced,
    };

    crate::links::FAIL_NEXT_LINK.with(|flag| flag.set(true));
    let mut kept = 0usize;
    let entry = PendingFile {
        path: "/usr/bin/tool".to_string(),
        sha256: file.sha256.clone(),
        link_target: store.to_str().expect("utf8").to_string(),
        mode: 0u32,
        kind: "file".to_string(),
    };
    let result = apply_pending_file(&db, &pkg, &paths, root, entry, &mut kept);
    assert!(result.is_err(), "the injected link failure was swallowed");
    assert_eq!(
        std::fs::read(&live).expect("the user file is gone"),
        b"user data"
    );
    assert!(
        !paths.backup_root().join("usr/bin/tool").exists(),
        "the backup was left behind"
    );
}

#[test]
fn an_old_pending_link_to_a_shared_directory_is_refused() {
    use crate::db::{Access, PackageRow, PackageState};
    use crate::recipe::Hooks;

    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path();
    let paths = Paths::at(root);
    paths.ensure_layout().expect("layout");
    let db = Db::open(&paths, Access::Write).expect("db");
    let pkg = PackageRow {
        name: "pkg".into(),
        version: "1.0".into(),
        store_path: root.join("store/pkg").to_string_lossy().into_owned(),
        recipe_sha256: String::new(),
        manifest_digest: String::new(),
        installed_at: String::new(),
        build_log: String::new(),
        signature: None,
        rpath: Vec::new(),
        hooks: Hooks::default(),
        state: PackageState::Staged,
    };
    let mut kept = 0usize;
    let entry = PendingFile {
        path: "/usr/bin/old".to_string(),
        sha256: String::new(),
        link_target: "/tmp/evil".to_string(),
        mode: 0u32,
        kind: "symlink".to_string(),
    };
    let error = apply_pending_file(&db, &pkg, &paths, root, entry, &mut kept)
        .expect_err("the old pending link was accepted");
    assert!(
        format!("{error}").contains("link target") || format!("{error}").contains("writable"),
        "{error:#}"
    );
    assert!(!root.join("usr/bin/old").exists());
}

#[test]
fn a_staged_package_does_not_replace_an_unowned_symlink() {
    use crate::db::{Access, PackageRow, PackageState};
    use crate::recipe::Hooks;

    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path();
    let paths = Paths::at(root);
    paths.ensure_layout().expect("layout");
    std::fs::create_dir_all(root.join("usr/bin")).expect("bin");
    let live = root.join("usr/bin/tool");
    std::os::unix::fs::symlink("/tmp/elsewhere", &live).expect("existing link");
    let store = root.join("store/pkg/tool");
    std::fs::create_dir_all(store.parent().expect("store dir")).expect("store dir");
    std::fs::write(&store, b"binary").expect("store file");

    let db = Db::open(&paths, Access::Write).expect("db");
    let pkg = PackageRow {
        name: "pkg".into(),
        version: "1.0".into(),
        store_path: root.join("store/pkg").to_string_lossy().into_owned(),
        recipe_sha256: String::new(),
        manifest_digest: String::new(),
        installed_at: String::new(),
        build_log: String::new(),
        signature: None,
        rpath: Vec::new(),
        hooks: Hooks::default(),
        state: PackageState::Staged,
    };
    let mut kept = 0usize;
    let entry = PendingFile {
        path: "/usr/bin/tool".to_string(),
        sha256: crate::util::sha256_file(&store).expect("sha"),
        link_target: store.to_string_lossy().into_owned(),
        mode: 0u32,
        kind: "file".to_string(),
    };
    let error = apply_pending_file(&db, &pkg, &paths, root, entry, &mut kept)
        .expect_err("the unowned link was replaced");
    assert!(format!("{error}").contains("unowned"), "{error:#}");
    assert_eq!(
        std::fs::read_link(&live).expect("the existing link was removed"),
        PathBuf::from("/tmp/elsewhere")
    );
}

#[test]
fn a_hook_that_succeeds_reports_nothing() {
    let result = std::process::Command::new("true").status();
    assert!(hook_line("true", result).is_none());
}

#[test]
fn a_hook_that_fails_is_reported_with_its_status() {
    let result = std::process::Command::new("false").status();
    let line = hook_line("ldconfig in /tmp/x", result).expect("the failure was swallowed");
    assert!(
        line.contains("ldconfig in /tmp/x"),
        "unexpected text: {line}"
    );
    assert!(line.contains("exited"), "no exit status: {line}");
}

#[test]
fn a_hook_that_cannot_start_is_reported() {
    let result = std::process::Command::new("definitely-not-a-command").status();
    let line = hook_line("icon cache", result).expect("the failure was swallowed");
    assert!(line.contains("could not run"), "unexpected text: {line}");
}

#[test]
fn a_backup_path_never_escapes_the_backup_directory() {
    let backup_root = Path::new("/var/portalis/backup");
    for path in ["/etc/rpc", "etc/rpc", "/usr/lib/libc.so.6"] {
        let backup = backup_root.join(path.trim_start_matches('/'));
        assert!(
            backup.starts_with("/var/portalis/backup/"),
            "{path} produced {backup:?}"
        );
    }
}

#[test]
fn elf_info_reads_the_running_binary() {
    let exe = std::env::current_exe().expect("current executable");
    let info = crate::elf::elf_info(&exe).expect("parses as ELF");
    // A static test runner has no NEEDED/interpreter of its own. The parser
    // still must handle a real dynamic ELF, so check both shapes explicitly.
    if info.needed.is_empty() {
        assert!(info.interpreter.is_none(), "static ELF has an interpreter");
    } else {
        assert!(info.interpreter.is_some(), "dynamic ELF has no interpreter");
    }
    let dynamic = crate::elf::dynamic_elf_for_tests();
    let dynamic_info = crate::elf::elf_info(&dynamic).expect("parses dynamic fixture as ELF");
    assert!(
        !dynamic_info.needed.is_empty(),
        "dynamic fixture has no NEEDED entries"
    );
    assert!(
        dynamic_info.interpreter.is_some(),
        "dynamic fixture has no interpreter"
    );
}

#[test]
fn runpath_entries_reaching_host_library_dirs_are_not_isolated() {
    let store = PathBuf::from("/usr/portalis/packages/pkg-1.0-abcdef123456");
    let host = vec![PathBuf::from("/usr/lib"), PathBuf::from("/usr/lib64")];
    assert!(crate::elf::runpath_is_isolated(
        &store,
        "/usr/portalis/packages/pkg-1.0-abcdef123456/usr/lib",
        &host
    ));
    assert!(!crate::elf::runpath_is_isolated(
        &store,
        "$ORIGIN/../lib",
        &host
    ));
    assert!(crate::elf::runpath_is_isolated(
        &store,
        "/opt/vendor/lib",
        &host
    ));
    assert!(!crate::elf::runpath_is_isolated(&store, "/usr/lib", &host));
    assert!(!crate::elf::runpath_is_isolated(
        &store,
        "/usr/lib64",
        &host
    ));
    assert!(!crate::elf::runpath_is_isolated(&store, "lib", &host));
    assert!(!crate::elf::runpath_is_isolated(
        &store,
        "/opt/vendor/lib",
        &[]
    ));
    assert!(!crate::elf::runpath_is_isolated(&store, "$LIB", &host));
}

#[test]
fn live_paths_are_derived_from_store_locations() {
    let paths = Paths::new();
    assert_eq!(
        crate::proc::live_from_store(
            &paths,
            "/usr/portalis/packages/systemd-261.2-abc/usr/lib/systemd/systemd"
        ),
        Some("/usr/lib/systemd/systemd".into())
    );
    assert_eq!(
        crate::proc::live_from_store(&paths, "/usr/bin/firefox"),
        None
    );
}

#[test]
fn criticality_follows_actual_use_plus_boot_artifacts() {
    let mut used = std::collections::HashSet::new();
    used.insert("/usr/lib/libc.so.6".to_string());
    assert!(is_critical_path("/usr/lib/libc.so.6", &used));
    assert!(is_critical_path("/boot/vmlinuz", &used));
    assert!(!is_critical_path("/usr/bin/firefox", &used));
}

#[test]
fn safe_symlink_rejects_parent_components() {
    let root = std::env::temp_dir().join(format!("portalis-link-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let error = safe_symlink(&root, "../escape", "target").unwrap_err();
    assert!(
        format!("{error:#}").contains("parent component"),
        "unexpected error: {error:#}"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_failed_remove_recreates_the_links_it_deleted() {
    let root = std::env::temp_dir().join(format!("portalis-relink-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let files = vec![(
        "usr/bin/x".to_string(),
        "0".repeat(64),
        "store/x/bin".to_string(),
        0o755u32,
    )];
    let (relinked, skipped) = relink_after_failed_remove(&root, &files);
    assert_eq!(
        (relinked, skipped),
        (1, 0),
        "the missing link was not recreated"
    );
    assert_eq!(
        fs::read_link(root.join("usr/bin/x")).unwrap(),
        PathBuf::from("store/x/bin")
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_restored_original_survives_a_failed_remove() {
    let root = std::env::temp_dir().join(format!("portalis-relink-own-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::write(root.join("etc/conf"), "original\n").unwrap();
    let files = vec![(
        "etc/conf".to_string(),
        "0".repeat(64),
        "store/conf".to_string(),
        0o644u32,
    )];
    let (relinked, skipped) = relink_after_failed_remove(&root, &files);
    assert_eq!(
        (relinked, skipped),
        (0, 1),
        "a restored file was overwritten"
    );
    assert_eq!(
        fs::read_to_string(root.join("etc/conf")).unwrap(),
        "original\n"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn safe_symlink_creates_nested_link() {
    let root = std::env::temp_dir().join(format!("portalis-link-ok-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    safe_symlink(&root, "usr/lib/libx.so.1", "store/libx.so.1").unwrap();
    let link = root.join("usr/lib/libx.so.1");
    assert_eq!(
        fs::read_link(&link).unwrap(),
        PathBuf::from("store/libx.so.1")
    );
    let _ = fs::remove_dir_all(&root);
}
#[test]
fn boot_artifacts_always_defer_activation() {
    let files = vec![crate::recipe::ManifestFile {
        path: "/boot/vmlinuz".into(),
        sha256: String::new(),
        mode: 0o644,
        link: None,
    }];
    assert!(activation_blocked(&Paths::at("/"), &files).unwrap());
}

#[test]
fn only_theme_directories_under_share_are_accepted() {
    assert!(is_icon_theme_dir("/usr/share/icons/hicolor"));
    assert!(is_icon_theme_dir("/usr/share/pixmaps"));
    assert!(!is_icon_theme_dir("/etc"));
    assert!(!is_icon_theme_dir("/usr/share/icons/../../etc"));
    assert!(!is_icon_theme_dir("usr/share/icons/hicolor"));
    assert!(!is_icon_theme_dir("/usr/share/pixmaps-evil"));
}

#[test]
fn a_link_that_cannot_be_read_makes_the_scan_inconclusive() {
    let store = Path::new("/usr/portalis/packages");
    let link = Path::new("/usr/bin/tool");
    for kind in [
        std::io::ErrorKind::PermissionDenied,
        std::io::ErrorKind::NotFound,
    ] {
        assert_eq!(
            super::classify_link(link, Err(std::io::Error::from(kind)), store),
            Err(()),
            "an unreadable link ({kind:?}) was treated as a definite non-reference"
        );
    }
}

#[test]
fn a_dangling_link_into_the_store_stays_a_reference() {
    let dir = tempfile::tempdir().expect("temp dir");
    let store = dir.path().join("packages");
    let target = store.join("tool-1.0-abc/bin/tool");
    let link = dir.path().join("usr/bin/tool");
    assert_eq!(
        super::classify_link(&link, Ok(target), &store),
        Ok(Some("tool-1.0-abc".to_string())),
        "the lexical fallback lost a dangling link into the store"
    );
}

#[test]
fn a_dangling_link_outside_the_store_is_not_a_reference() {
    let dir = tempfile::tempdir().expect("temp dir");
    let store = dir.path().join("packages");
    let target = dir.path().join("elsewhere/tool");
    let link = dir.path().join("usr/bin/tool");
    assert_eq!(
        super::classify_link(&link, Ok(target), &store),
        Ok(None),
        "a dangling link outside the store was reported as a reference"
    );
}

#[test]
fn an_unresolvable_store_root_is_not_assumed_empty() {
    let dir = tempfile::tempdir().expect("temp dir");
    let paths = Paths::at(dir.path());
    paths.ensure_layout().expect("layout");
    let store = paths.store();
    fs::remove_dir(&store).expect("empty store");
    std::os::unix::fs::symlink(&store, &store).expect("store loop");
    let db = Db::open(&paths, crate::db::Access::Write).expect("db");

    let error = super::referenced_stores(&paths, &db)
        .expect_err("an unresolvable store root has to fail closed");
    assert!(
        format!("{error:#}").contains("store root"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn a_complete_scan_reports_an_unreferenced_store_as_reclaimable() {
    let dir = tempfile::tempdir().expect("temp dir");
    let paths = Paths::at(dir.path());
    paths.ensure_layout().expect("layout");
    let db = Db::open(&paths, crate::db::Access::Write).expect("db");
    let store = paths.store().join("orphan-1.0-abc");
    fs::create_dir_all(&store).expect("store");
    fs::write(store.join("payload"), b"x").expect("payload");

    let (used, unknown) = super::referenced_stores(&paths, &db).expect("scan");
    assert_eq!(unknown, 0, "a clean tree has no unknown reference source");
    assert!(
        !used.contains("orphan-1.0-abc"),
        "an unreferenced store was reported as used: {used:?}"
    );

    if crate::util::is_root() {
        crate::commands::clean_cmd(&paths, &db, false, true, false, true).expect("clean");
        assert!(!store.exists(), "an unreferenced store was not reclaimed");
    }
}

#[test]
fn an_unreadable_directory_counts_as_an_unknown_reference() {
    if crate::util::is_root() {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let paths = Paths::at(dir.path());
    paths.ensure_layout().expect("layout");
    let locked = paths.store().parent().expect("store parent").join("locked");
    fs::create_dir_all(&locked).expect("locked dir");
    let mut locked_mode = fs::metadata(&locked).expect("meta").permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut locked_mode, 0o000);
    fs::set_permissions(&locked, locked_mode).expect("lock");

    let scanned = super::linked_store_names_with_denied(&paths);

    let mut restored = fs::metadata(&locked).expect("meta").permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut restored, 0o700);
    fs::set_permissions(&locked, restored).expect("restore");
    let (_names, denied) = scanned.expect("scan");
    assert!(denied >= 1, "an unreadable directory was not counted");
}

#[test]
fn a_recorded_symlink_target_keeps_its_store_out_of_reclaim() {
    let dir = tempfile::tempdir().expect("temp dir");
    let paths = Paths::at(dir.path());
    paths.ensure_layout().expect("layout");
    let db = Db::open(&paths, crate::db::Access::Write).expect("db");
    let target = paths.store().join("dep-1.0-abc/usr/lib/libx.so");
    db.conn
        .execute(
            "INSERT INTO files (pkg, path, sha256, link_target, mode) \
             VALUES ('app', '/usr/bin/app', '', ?1, 0)",
            rusqlite::params![target.to_string_lossy().to_string()],
        )
        .expect("record symlink");

    // The link itself need not exist: the ledger still names the store.
    let (used, unknown) = super::referenced_stores(&paths, &db).expect("scan");
    assert_eq!(unknown, 0);
    assert!(
        used.contains("dep-1.0-abc"),
        "a recorded symlink target was not kept: {used:?}"
    );
}

#[test]
fn a_recorded_regular_file_keeps_its_store_out_of_reclaim() {
    let dir = tempfile::tempdir().expect("temp dir");
    let paths = Paths::at(dir.path());
    paths.ensure_layout().expect("layout");
    let db = Db::open(&paths, crate::db::Access::Write).expect("db");
    let target = paths.store().join("app-1.0-abc/usr/bin/app");
    db.conn
        .execute(
            "INSERT INTO files (pkg, path, sha256, link_target, mode) \
             VALUES ('app', '/usr/bin/app', ?1, ?2, 0)",
            rusqlite::params!["a".repeat(64), target.to_string_lossy().to_string(),],
        )
        .expect("record regular file");

    // The file itself need not exist: a regular file row names its own store.
    let (used, unknown) = super::referenced_stores(&paths, &db).expect("scan");
    assert_eq!(unknown, 0);
    assert!(
        used.contains("app-1.0-abc"),
        "a recorded regular file target was not kept: {used:?}"
    );
}

#[test]
fn a_generation_symlink_target_keeps_its_store_out_of_reclaim() {
    let dir = tempfile::tempdir().expect("temp dir");
    let paths = Paths::at(dir.path());
    paths.ensure_layout().expect("layout");
    let db = Db::open(&paths, crate::db::Access::Write).expect("db");
    let target = paths.store().join("dep-1.0-abc/usr/lib/libx.so");
    db.conn
        .execute(
            "INSERT INTO files (pkg, path, sha256, link_target, mode) \
             VALUES ('app', '/usr/bin/app', '', ?1, 0)",
            rusqlite::params![target.to_string_lossy().to_string()],
        )
        .expect("record symlink");
    db.snapshot("recorded").expect("snapshot");
    db.conn
        .execute("DELETE FROM files", [])
        .expect("drop live row");

    let (used, unknown) = super::referenced_stores(&paths, &db).expect("scan");
    assert_eq!(unknown, 0);
    assert!(
        used.contains("dep-1.0-abc"),
        "a generation symlink target was not kept: {used:?}"
    );
}

#[test]
fn a_generation_regular_file_keeps_its_store_out_of_reclaim() {
    let dir = tempfile::tempdir().expect("temp dir");
    let paths = Paths::at(dir.path());
    paths.ensure_layout().expect("layout");
    let db = Db::open(&paths, crate::db::Access::Write).expect("db");
    let target = paths.store().join("app-1.0-abc/usr/bin/app");
    db.conn
        .execute(
            "INSERT INTO files (pkg, path, sha256, link_target, mode) \
             VALUES ('app', '/usr/bin/app', ?1, ?2, 0)",
            rusqlite::params!["a".repeat(64), target.to_string_lossy().to_string(),],
        )
        .expect("record regular file");
    db.snapshot("recorded").expect("snapshot");
    db.conn
        .execute("DELETE FROM files", [])
        .expect("drop live row");

    let (used, unknown) = super::referenced_stores(&paths, &db).expect("scan");
    assert_eq!(unknown, 0);
    assert!(
        used.contains("app-1.0-abc"),
        "a generation regular file target was not kept: {used:?}"
    );
}

#[test]
fn a_dangling_store_root_is_not_assumed_empty() {
    let dir = tempfile::tempdir().expect("temp dir");
    let paths = Paths::at(dir.path());
    paths.ensure_layout().expect("layout");
    let store = paths.store();
    fs::remove_dir(&store).expect("empty store");
    std::os::unix::fs::symlink(dir.path().join("missing-store"), &store)
        .expect("dangling store link");
    let db = Db::open(&paths, crate::db::Access::Write).expect("db");

    let error = super::referenced_stores(&paths, &db)
        .expect_err("a dangling store root has to fail closed");
    assert!(
        format!("{error:#}").contains("dangling"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn an_absent_store_root_is_vacuously_complete() {
    let dir = tempfile::tempdir().expect("temp dir");
    let paths = Paths::at(dir.path());
    paths.ensure_layout().expect("layout");
    fs::remove_dir(paths.store()).expect("empty store");
    let db = Db::open(&paths, crate::db::Access::Write).expect("db");

    let (used, unknown) = super::referenced_stores(&paths, &db).expect("scan");
    assert!(used.is_empty());
    assert_eq!(unknown, 0);
}

#[test]
fn an_absent_store_root_still_classifies_recorded_names() {
    let dir = tempfile::tempdir().expect("temp dir");
    let paths = Paths::at(dir.path());
    paths.ensure_layout().expect("layout");
    fs::remove_dir(paths.store()).expect("empty store");
    let db = Db::open(&paths, crate::db::Access::Write).expect("db");
    let target = paths.store().join("dep-1.0-abc/usr/lib/libx.so");
    db.conn
        .execute(
            "INSERT INTO files (pkg, path, sha256, link_target, mode) \
             VALUES ('app', '/usr/bin/app', '', ?1, 0)",
            rusqlite::params![target.to_string_lossy().to_string()],
        )
        .expect("record symlink");

    let (used, unknown) = super::referenced_stores(&paths, &db).expect("scan");
    assert_eq!(unknown, 0);
    assert!(
        used.contains("dep-1.0-abc"),
        "an absent store dropped a recorded reference: {used:?}"
    );
}

#[test]
fn a_recorded_target_that_cannot_be_resolved_counts_as_unknown() {
    let dir = tempfile::tempdir().expect("temp dir");
    let paths = Paths::at(dir.path());
    paths.ensure_layout().expect("layout");
    let db = Db::open(&paths, crate::db::Access::Write).expect("db");
    // Keep the loop outside the target root so only the recorded target, not
    // the physical scan, can discover it.
    let outside = tempfile::tempdir().expect("outside dir");
    let loop_path = outside.path().join("loop");
    std::os::unix::fs::symlink(&loop_path, &loop_path).expect("target loop");
    db.conn
        .execute(
            "INSERT INTO files (pkg, path, sha256, link_target, mode) \
             VALUES ('app', '/usr/bin/app', '', ?1, 0)",
            rusqlite::params![loop_path.to_string_lossy().to_string()],
        )
        .expect("record symlink");

    let (used, unknown) = super::referenced_stores(&paths, &db).expect("scan");
    assert!(used.is_empty());
    assert!(
        unknown >= 1,
        "a recorded target that could not be resolved was not counted"
    );
}

#[test]
fn links_inside_container_roots_are_not_scanned() {
    let dir = tempfile::tempdir().expect("temp dir");
    let paths = Paths::at(dir.path());
    paths.ensure_layout().expect("layout");
    let target = paths.store().join("dep-1.0-abc");
    fs::create_dir_all(&target).expect("store entry");
    let container_bin = crate::container::layout::containers(&paths).join("app/root/usr/bin");
    fs::create_dir_all(&container_bin).expect("container root");
    std::os::unix::fs::symlink(&target, container_bin.join("tool")).expect("container link");

    let (names, denied) = super::linked_store_names_with_denied(&paths).expect("scan");
    assert_eq!(denied, 0);
    assert!(
        !names.contains("dep-1.0-abc"),
        "a link inside a container root was scanned: {names:?}"
    );
}
