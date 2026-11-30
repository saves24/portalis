use super::*;

fn alcove_root(sb: &Sandbox, name: &str) -> PathBuf {
    sb.root.join("var/lib/portalis/alcoves").join(name)
}

fn make_alcove(sb: &Sandbox, name: &str) {
    let root = alcove_root(sb, name);
    fs::create_dir_all(&root).expect("alcove directory");
    fs::write(root.join(".complete"), b"").expect("alcove marker");
}

fn count(db: &Path, sql: &str) -> i64 {
    let conn = rusqlite::Connection::open(db).expect("open database");
    conn.query_row(sql, [], |row| row.get(0)).expect("query")
}

fn installed(root: &Path, name: &str) -> bool {
    let path = root.join("usr/bin").join(name);
    path.is_symlink() || path.is_file()
}

#[test]
fn one_package_installs_in_the_host_and_two_alcoves_independently() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    make_alcove(&sb, "alpha");
    make_alcove(&sb, "beta");
    let archive = fixture(
        &sb,
        "shared-pkg",
        "1.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/bin && cp payload.txt $DESTDIR$PREFIX/bin/shared-pkg",
    );

    sb.ok(&["install", archive.to_str().unwrap()]);
    sb.ok(&["install", "alpha", archive.to_str().unwrap()]);
    sb.ok(&["install", "beta", archive.to_str().unwrap()]);

    assert!(
        installed(&sb.root, "shared-pkg"),
        "the host copy is missing"
    );
    assert!(
        installed(&alcove_root(&sb, "alpha"), "shared-pkg"),
        "the alpha copy is missing"
    );
    assert!(
        installed(&alcove_root(&sb, "beta"), "shared-pkg"),
        "the beta copy is missing"
    );

    let host_db = sb.root.join("var/db/portalis/db.sqlite");
    let alpha_db = alcove_root(&sb, "alpha").join("var/db/portalis/db.sqlite");
    let beta_db = alcove_root(&sb, "beta").join("var/db/portalis/db.sqlite");
    assert_eq!(count(&host_db, "SELECT count(*) FROM packages"), 1);
    assert_eq!(count(&alpha_db, "SELECT count(*) FROM packages"), 1);
    assert_eq!(count(&beta_db, "SELECT count(*) FROM packages"), 1);

    let verify = sb.ok(&["--alcove", "alpha", "--verify"]);
    assert!(
        verify.contains("verified 1 packages") && verify.contains("clean"),
        "the alpha verify did not report one clean package: {verify}"
    );
    sb.ok(&["--alcove", "alpha", "rollback", "1"]);
    assert!(
        !installed(&alcove_root(&sb, "alpha"), "shared-pkg"),
        "rollback 1 left the alpha copy in place"
    );
    let verify = sb.ok(&["--alcove", "alpha", "--verify"]);
    assert!(
        verify.contains("verified 0 packages"),
        "the alpha verify still sees a package after rollback: {verify}"
    );
    sb.ok(&["--alcove", "alpha", "rollback", "2"]);
    assert!(
        installed(&alcove_root(&sb, "alpha"), "shared-pkg"),
        "rollback 2 did not restore the alpha copy"
    );
    assert!(
        installed(&sb.root, "shared-pkg"),
        "an alcove rollback touched the host copy"
    );

    sb.ok(&["remove", "shared-pkg", "--purge"]);
    assert!(
        !installed(&sb.root, "shared-pkg"),
        "the host copy survived removal"
    );
    assert!(
        installed(&alcove_root(&sb, "alpha"), "shared-pkg"),
        "removing the host copy touched alpha"
    );
    assert!(
        installed(&alcove_root(&sb, "beta"), "shared-pkg"),
        "removing the host copy touched beta"
    );
    assert_eq!(count(&alpha_db, "SELECT count(*) FROM packages"), 1);

    sb.ok(&["remove", "alpha", "shared-pkg", "--purge"]);
    assert!(
        !installed(&alcove_root(&sb, "alpha"), "shared-pkg"),
        "the alpha copy survived removal"
    );
    assert!(
        installed(&alcove_root(&sb, "beta"), "shared-pkg"),
        "removing alpha touched beta"
    );

    sb.ok(&["remove", "beta", "shared-pkg", "--purge"]);
    assert!(
        !installed(&alcove_root(&sb, "beta"), "shared-pkg"),
        "the beta copy survived removal"
    );
    let verify = sb.ok(&["--verify"]);
    assert!(
        verify.contains("clean"),
        "the host is not clean after removal: {verify}"
    );
}

#[test]
fn installing_the_same_package_twice_keeps_one_record_and_one_link() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = fixture(
        &sb,
        "twice-pkg",
        "1.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/bin && cp payload.txt $DESTDIR$PREFIX/bin/twice-pkg",
    );
    sb.ok(&["install", archive.to_str().unwrap()]);
    let db = sb.root.join("var/db/portalis/db.sqlite");
    let packages = count(&db, "SELECT count(*) FROM packages");
    let files = count(&db, "SELECT count(*) FROM files");

    let out = sb.run(&["install", archive.to_str().unwrap()]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        count(&db, "SELECT count(*) FROM packages"),
        packages,
        "a repeated install duplicated the package record:\n{text}"
    );
    assert_eq!(
        count(&db, "SELECT count(*) FROM files"),
        files,
        "a repeated install duplicated the file records:\n{text}"
    );
    assert!(
        installed(&sb.root, "twice-pkg"),
        "the live link is missing after a repeated install:\n{text}"
    );
}

#[test]
fn a_link_into_the_store_without_a_ledger_row_is_reported() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = fixture(
        &sb,
        "extra-link",
        "1.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/bin && cp payload.txt $DESTDIR$PREFIX/bin/extra-link",
    );
    sb.ok(&["install", archive.to_str().unwrap()]);
    let store_root = sb.root.join("usr/portalis/packages");
    let store = fs::read_dir(&store_root)
        .expect("store directory")
        .next()
        .expect("one store")
        .expect("store entry")
        .path();
    fs::create_dir_all(sb.root.join("usr/bin")).expect("live directory");
    std::os::unix::fs::symlink(
        store.join("usr/bin/extra-link"),
        sb.root.join("usr/bin/extra"),
    )
    .expect("extra link");

    let out = sb.run(&["--verify"]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !out.status.success(),
        "a link with no ledger row went unreported:\n{text}"
    );
    assert!(
        text.contains("EXTRA"),
        "the verify did not name the unrecorded link:\n{text}"
    );
}

#[test]
fn a_symlink_to_an_existing_store_file_installs() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = fixture(
        &sb,
        "store-link",
        "1.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/lib && cp payload.txt $DESTDIR$PREFIX/lib/real          && ln -s real $DESTDIR$PREFIX/lib/alias",
    );
    sb.ok(&["install", archive.to_str().unwrap()]);
    let verify = sb.ok(&["--verify"]);
    assert!(
        verify.contains("clean"),
        "a link to an existing store file failed verification: {verify}"
    );
    assert!(
        sb.root.join("usr/lib/alias").is_symlink(),
        "the live link is missing"
    );
}

#[test]
fn a_package_reinstalls_after_a_purge() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = fixture(
        &sb,
        "reinstall-pkg",
        "1.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/bin && cp payload.txt $DESTDIR$PREFIX/bin/reinstall-pkg",
    );
    sb.ok(&["install", archive.to_str().unwrap()]);
    sb.ok(&["remove", "reinstall-pkg", "--purge"]);
    assert!(!sb.root.join("usr/bin/reinstall-pkg").exists());
    sb.ok(&["install", archive.to_str().unwrap()]);
    assert!(
        sb.root.join("usr/bin/reinstall-pkg").exists(),
        "the package did not come back after a purge"
    );
}
