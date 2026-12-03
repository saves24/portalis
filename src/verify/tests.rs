use super::overlap::leftover_problems;

use crate::db::{Access, Db};
use crate::paths::Paths;
use std::fs;

fn scratch(tag: &str) -> (std::path::PathBuf, Paths, Db) {
    let root = std::env::temp_dir().join(format!("portalis-verify-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("var/db/portalis")).unwrap();
    let paths = Paths::at(root.clone());
    fs::create_dir_all(paths.state_dir()).unwrap();
    let db = Db::open(&paths, Access::Write).unwrap();
    (root, paths, db)
}

#[test]
fn leftovers_without_an_owner_are_reported() {
    let (root, paths, db) = scratch("leftover");
    db.conn()
        .execute(
            "INSERT INTO files (pkg, path, sha256, link_target, mode) \
             VALUES ('gone', '/usr/share/gone/a', 'aa', '/x/a', 420)",
            [],
        )
        .unwrap();
    fs::write(paths.state_dir().join("activating"), "gone 1.0\n").unwrap();

    let found = leftover_problems(&db, &paths).unwrap();
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found[0].contains("never finished"), "{found:?}");
    assert!(found[1].contains("no package row"), "{found:?}");

    fs::remove_file(paths.state_dir().join("activating")).unwrap();
    assert!(leftover_problems(&db, &paths).unwrap().len() == 1);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn a_package_without_a_manifest_or_files_is_not_clean() {
    let (root, paths, db) = scratch("unverified");
    db.conn()
        .execute(
            "INSERT INTO packages \
             (name, version, store_path, recipe_sha256, manifest_digest, installed_at, build_log) \
             VALUES ('fake', '1.0', '/tmp/fake', 'aa', 'deadbeef', 'now', 'log')",
            [],
        )
        .unwrap();
    let pkg = db.package("fake").unwrap().expect("package row");
    let problems = super::manifest::manifest_problems(&db, &paths, &pkg).unwrap();
    assert_eq!(problems, 1, "an empty package was reported clean");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn a_package_with_files_but_no_manifest_is_not_clean() {
    let (root, paths, db) = scratch("manifestless-files");
    db.conn()
        .execute(
            "INSERT INTO packages \
             (name, version, store_path, recipe_sha256, manifest_digest, installed_at, build_log) \
             VALUES ('fake', '1.0', '/tmp/fake', 'aa', 'deadbeef', 'now', 'log')",
            [],
        )
        .unwrap();
    db.conn()
        .execute(
            "INSERT INTO files (pkg, path, sha256, link_target, mode) \
             VALUES ('fake', '/usr/bin/fake', 'aa', '/tmp/fake/usr/bin/fake', 420)",
            [],
        )
        .unwrap();
    let pkg = db.package("fake").unwrap().expect("package row");
    let problems = super::manifest::manifest_problems(&db, &paths, &pkg).unwrap();
    assert_eq!(
        problems, 1,
        "a manifestless package with files was reported clean"
    );
    let _ = fs::remove_dir_all(root);
}
