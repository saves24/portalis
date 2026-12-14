use super::*;
use std::fs;

fn scratch_db(_tag: &str) -> (tempfile::TempDir, Paths, Db) {
    let root = tempfile::tempdir().expect("database tempdir");
    fs::create_dir_all(root.path().join("portalis/db")).unwrap();
    let paths = Paths::at(root.path().to_path_buf());
    let db = Db::open(&paths, Access::Write).unwrap();
    (root, paths, db)
}

fn insert_package(db: &Db, name: &str, store: &str) {
    db.conn
        .execute(
            "INSERT INTO packages (name, version, store_path, recipe_sha256, \
             manifest_digest, installed_at, build_log) \
             VALUES (?1, '1.0', ?2, 'x', 'y', 'now', 'log')",
            params![name, store],
        )
        .unwrap();
}

#[test]
fn a_staged_package_keeps_its_protected_scope() {
    let (_root, _paths, db) = scratch_db("pending-scope");
    db.set_protected_scope("alpha", true).unwrap();
    db.set_protected_scope("beta", true).unwrap();
    db.conn
        .execute(
            "INSERT INTO pending_packages \
             (name, version, store_path, recipe_sha256, manifest_digest, installed_at, build_log) \
             VALUES ('alpha', '1.0', '/portalis/store/alpha-1.0-x', 'x', 'y', 'now', 'log')",
            [],
        )
        .unwrap();
    assert_eq!(db.clear_protected_scopes().unwrap(), 1);
    assert!(
        db.protected_scope("alpha").unwrap(),
        "a staged package lost its protected scope"
    );
    assert!(!db.protected_scope("beta").unwrap());
}

#[test]
fn stale_protected_scopes_from_two_crashed_imports_are_cleared() {
    let (_root, _paths, db) = scratch_db("protected-scopes");
    db.set_protected_scope("alpha", true).unwrap();
    db.set_protected_scope("beta", true).unwrap();
    assert_eq!(db.clear_protected_scopes().unwrap(), 2);
    assert!(!db.protected_scope("alpha").unwrap());
    assert!(!db.protected_scope("beta").unwrap());
}

#[test]
fn a_generation_carries_the_adoptions_it_took_over() {
    let (_root, _paths, mut db) = scratch_db("adopted");
    insert_package(&db, "foo", "/portalis/store/foo-1.0-aaa");
    db.set_adopted("foo", "/usr/bin/tool", "/portalis/archive/configs/usr/bin/tool")
        .unwrap();
    let id = db.snapshot("adopt foo").unwrap();
    db.clear_adopted_path("foo", "/usr/bin/tool").unwrap();
    assert!(db.adopted_of("foo").unwrap().is_empty(), "adoption stayed");

    let state = db.state_of(id).unwrap().expect("the generation exists");
    db.replace_state(&state).unwrap();
    let restored = db.adopted_of("foo").unwrap();
    assert_eq!(
        restored,
        vec![(
            "/usr/bin/tool".to_string(),
            "/portalis/archive/configs/usr/bin/tool".to_string()
        )],
        "the adoption did not come back with the generation"
    );
}

#[test]
fn a_rolled_back_state_drops_the_staged_copy() {
    let (_root, _paths, mut db) = scratch_db("pendingrollback");
    insert_package(&db, "foo", "/portalis/store/foo-1.0-aaa");
    let id = db.snapshot("before staging").unwrap();
    db.conn
        .execute(
            "INSERT INTO pending_packages (name, version, store_path, recipe_sha256, \
             manifest_digest, installed_at, build_log, force) \
             VALUES ('next', '2.0', '/portalis/store/next-2.0-bbb', 'x', 'y', 'now', 'log', 0)",
            [],
        )
        .unwrap();
    db.conn
        .execute(
            "INSERT INTO pending_files (pkg, path, sha256, link_target, kind, mode) \
             VALUES ('next', '/usr/bin/next', 'abc', '', 'file', 493)",
            [],
        )
        .unwrap();
    assert_eq!(
        db.pending_packages().unwrap().len(),
        1,
        "staging did not take"
    );

    let state = db.state_of(id).unwrap().expect("the generation exists");
    db.replace_state(&state).unwrap();
    assert!(
        db.pending_packages().unwrap().is_empty(),
        "a staged copy survived the rollback and would be applied at the next shutdown"
    );
}

#[test]
fn clean_store_refuses_when_a_generation_cannot_be_read() {
    let (_root, paths, db) = scratch_db("corruptgen");
    db.conn
        .execute(
            "INSERT INTO generations (created_at, note, manifest) VALUES ('now', 'x', 'not json')",
            [],
        )
        .unwrap();

    let error = crate::commands::clean_cmd(&paths, &db, false, true, false, true)
        .expect_err("an unreadable generation must stop store reclamation");

    assert!(
        format!("{error}").contains("could not be read"),
        "unexpected error: {error}"
    );
}

#[test]
fn a_runpath_reference_keeps_its_store_out_of_reclaim() {
    let (_root, paths, db) = scratch_db("runpath");
    insert_package(
        &db,
        "appa",
        &paths.store().join("appa-1.0-aaa").to_string_lossy(),
    );
    let dep_entry = paths
        .store()
        .join("zlib-1.0-bbb/usr/lib")
        .to_string_lossy()
        .to_string();
    db.conn
        .execute(
            "UPDATE packages SET rpath = ?1 WHERE name = 'appa'",
            params![serde_json::to_string(&vec![dep_entry]).unwrap()],
        )
        .unwrap();

    let (used, unreadable) = crate::install::referenced_stores(&paths, &db).unwrap();
    assert_eq!(
        unreadable, 0,
        "a readable database has no unreadable manifest"
    );

    assert!(
        used.contains("zlib-1.0-bbb"),
        "a store named only by a RUNPATH was reported as reclaimable: {used:?}"
    );
}

#[test]
fn sync_depends_keeps_edges_whose_recipe_is_gone() {
    let (_root, paths, db) = scratch_db("sync");
    insert_package(&db, "app", "/portalis/store/app-1.0-abc");
    db.set_depends("app", &["lib".to_string()]).unwrap();

    crate::install::sync_depends(&db, &paths).unwrap();

    assert_eq!(
        db.depends_of("app").unwrap(),
        vec!["lib".to_string()],
        "an unreadable recipe must not drop the recorded edges"
    );
}

#[test]
fn records_whose_owner_is_gone_are_found() {
    let (_root, _paths, db) = scratch_db("orphanrows");
    insert_package(&db, "app", "/portalis/store/app-1.0-abc");
    db.conn
        .execute(
            "INSERT INTO files (pkg, path, sha256, link_target, mode) \
             VALUES ('app', '/usr/share/app/a', 'aa', '/x/a', 420)",
            [],
        )
        .unwrap();
    assert!(db.owners_without_package().unwrap().is_empty());

    db.conn
        .execute("DELETE FROM packages WHERE name = 'app'", [])
        .unwrap();
    assert_eq!(
        db.owners_without_package().unwrap(),
        vec!["app".to_string()]
    );

    db.conn
        .execute(
            "INSERT INTO pending_files (pkg, path, sha256, link_target, mode, kind) \
             VALUES ('app', '/usr/share/app/b', 'bb', '/x/b', 420, 'link')",
            [],
        )
        .unwrap();
    assert_eq!(
        db.staged_without_pending().unwrap(),
        vec!["app".to_string()]
    );
}

#[test]
fn index_state_follows_the_marker() {
    let (_root, _paths, db) = scratch_db("marker");
    assert!(!db.edges_indexed(), "a fresh database is not indexed");
    db.mark_indexed().unwrap();
    assert!(db.edges_indexed());
}

#[test]
fn removing_a_package_drops_its_edges() {
    let (_root, _paths, db) = scratch_db("edges");
    insert_package(&db, "app", "/portalis/store/app-1.0-abc");
    insert_package(&db, "lib", "/portalis/store/lib-1.0-def");
    db.set_depends("app", &["lib".to_string()]).unwrap();
    db.set_sonames("lib", &[("libfoo.so.1".to_string(), 64)])
        .unwrap();
    db.set_needs("app", &[("lib".to_string(), "libfoo.so.1".to_string(), 64)])
        .unwrap();

    db.delete_package("lib").unwrap();

    assert!(
        db.depends_of("app").unwrap().is_empty(),
        "declared edge survived"
    );
    assert!(db.soname_owner("libfoo.so.1", 64).unwrap().is_none());
    assert!(db.needs_of("app").unwrap().is_empty());
}

#[test]
fn two_providers_of_one_soname_stay_separate() {
    let (_root, _paths, db) = scratch_db("sonames");
    db.set_sonames("lib-1", &[("libfoo.so.1".to_string(), 64)])
        .unwrap();
    db.set_sonames("lib-2", &[("libfoo.so.1".to_string(), 64)])
        .unwrap();
    let owners: i64 = db
        .conn
        .query_row(
            "SELECT COUNT(*) FROM sonames WHERE soname = 'libfoo.so.1'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(owners, 2, "the second provider overwrote the first");
}

#[test]
fn reading_an_old_database_asks_for_a_root_run() {
    let (_root, paths, db) = scratch_db("read-old");
    db.conn.execute_batch("DROP TABLE manifests;").unwrap();
    drop(db);

    let text = match Db::open(&paths, Access::Read) {
        Ok(_) => panic!("an old database was opened for reading"),
        Err(error) => format!("{error:#}"),
    };
    assert!(
        text.contains("run a command as root once"),
        "the refusal did not explain how to migrate: {text}"
    );
}

#[test]
fn legacy_link_tables_are_rebuilt() {
    let (_root, paths, db) = scratch_db("migrate");
    db.conn
        .execute_batch(
            "PRAGMA user_version = 1;
             DROP TABLE IF EXISTS sonames;
             CREATE TABLE sonames (soname TEXT PRIMARY KEY, pkg TEXT NOT NULL);",
        )
        .unwrap();
    drop(db);

    let db = Db::open(&paths, Access::Write).unwrap();
    let columns: i64 = db
        .conn
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('sonames') WHERE name = 'bits'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(columns, 1, "the old table survived the upgrade");
}

#[test]
fn prune_keeps_boot_and_recovery_anchors() {
    let root = tempfile::tempdir().expect("prune database tempdir");
    fs::create_dir_all(root.path().join("portalis/db")).unwrap();
    let paths = Paths::at(root.path().to_path_buf());
    let db = Db::open(&paths, Access::Write).unwrap();
    for _ in 0..8 {
        db.snapshot("test").unwrap();
    }
    let ids: Vec<i64> = db
        .generations()
        .unwrap()
        .into_iter()
        .map(|row| row.0)
        .collect();
    let protected = vec![ids[0], ids[1]];
    let removed = db.prune_generations(2, &protected).unwrap();
    let left: Vec<i64> = db
        .generations()
        .unwrap()
        .into_iter()
        .map(|row| row.0)
        .collect();
    assert!(left.contains(&ids[0]), "oldest anchor was pruned");
    assert!(left.contains(&ids[1]), "second anchor was pruned");
    assert_eq!(left.len(), 4);
    assert_eq!(removed, ids.len() - left.len());
}
