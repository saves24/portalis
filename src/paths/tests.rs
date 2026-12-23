use super::*;

#[test]
fn data_paths_share_the_new_root() {
    let dir = tempfile::tempdir().expect("tempdir");
    let paths = Paths::at(dir.path());
    paths.ensure_layout().expect("layout");
    let root = dir.path().join("portalis");
    for path in [
        paths.data_root(),
        paths.db_dir(),
        paths.state_dir(),
        paths.archive_root(),
        paths.archive_software(),
        paths.archive_configs(),
        paths.stores_dir(),
        paths.runtime_dir(),
        paths.archive_stores(),
        paths.host_deps_dir(),
        paths.journals_dir(),
        paths.logs(),
    ] {
        assert!(
            path.starts_with(&root),
            "{} is outside {}",
            path.display(),
            root.display()
        );
        assert!(path.is_dir(), "{} was not created", path.display());
    }
    assert!(!dir.path().join("var/lib/portalis").exists());
    assert!(!dir.path().join("var/db/portalis").exists());
    assert!(!dir.path().join("var/log/portalis").exists());
}

#[test]
fn user_scope_lives_under_the_single_user_root() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).expect("home");
    let paths = Paths::user_with_home(&home);
    assert!(paths.is_user());

    let user_root = home.join(".portalis");
    assert_eq!(paths.data_root(), user_root);
    assert_eq!(paths.etc(), user_root.join("config"));
    assert_eq!(paths.state_dir(), user_root.join("state"));
    assert_eq!(paths.db_dir(), user_root.join("db"));
    assert_eq!(paths.db_file(), user_root.join("db/db.sqlite"));
    assert_eq!(paths.store_etc(), user_root.join("db/store-etc"));
    assert_eq!(paths.host_deps_dir(), user_root.join("db/host-deps"));
    assert_eq!(paths.logs(), user_root.join("db/builds"));
    assert_eq!(paths.journals_dir(), user_root.join("state/recovery"));
    assert_eq!(paths.archive_root(), user_root.join("archive"));
    assert_eq!(paths.stores_dir(), user_root.join("stores"));
    assert_eq!(paths.runtime_dir(), user_root.join("runtime"));
    assert_eq!(paths.pstratum(), user_root.join("runtime/pstratum"));
    assert_eq!(paths.user_bin_root, Some(home.join(".local/bin")));
    assert_eq!(
        paths.pstratum_root_override(),
        Some(home.clone()),
        "pstratum sees the user root's parent as PORTALIS_ROOT"
    );

    // under_path maps logical locations into the unified user root.
    assert_eq!(paths.under_path(Path::new("/")), home);
    assert_eq!(paths.under_path(Path::new("/portalis")), user_root);
    assert_eq!(paths.under_path(Path::new("/etc/portalis")), user_root.join("config"));
    assert_eq!(
        paths.under_path(Path::new("/portalis/db/state")),
        user_root.join("state")
    );
    assert_eq!(
        paths.under_path(Path::new("/portalis/db/state/recovery")),
        user_root.join("state/recovery")
    );
    assert_eq!(paths.under_path(Path::new("/usr/local/bin")), home.join(".local/bin"));
    assert_eq!(
        paths.under_path(Path::new("/usr/bin/moirse")),
        home.join(".local/bin/moirse")
    );
    assert_eq!(
        paths.under_path(Path::new("/usr/local/lib/portalis/launchers/moirse")),
        user_root.join("lib/portalis/launchers/moirse")
    );
    assert_eq!(
        paths.under_path(Path::new("/usr/local/lib/portalis/group-launchers/moirse.group")),
        user_root.join("lib/portalis/group-launchers/moirse.group")
    );

    // logical_path maps back; state/config/bin are checked before the data root.
    assert_eq!(
        paths.logical_path(&user_root.join("state/lock")),
        "/portalis/db/state/lock"
    );
    assert_eq!(
        paths.logical_path(&user_root.join("config/config.port")),
        "/etc/portalis/config.port"
    );
    assert_eq!(
        paths.logical_path(&home.join(".local/bin/moirse")),
        "/usr/local/bin/moirse"
    );
    assert_eq!(
        paths.logical_path(&user_root.join("db/db.sqlite")),
        "/portalis/db/db.sqlite"
    );

    paths.initialize_user_scope().expect("user layout init");
    for dir in [
        user_root.clone(),
        user_root.join("config"),
        user_root.join("state"),
        user_root.join("db"),
        user_root.join("db/store-etc"),
        user_root.join("db/host-deps"),
        user_root.join("db/builds"),
        user_root.join("state/recovery"),
        user_root.join("archive"),
        user_root.join("stores"),
        user_root.join("runtime"),
        user_root.join("store"),
        home.join(".local/bin"),
    ] {
        assert!(
            dir.is_dir(),
            "{} was not created under the user root",
            dir.display()
        );
    }
    assert!(paths.is_initialized());
}

#[test]
fn an_empty_root_setting_means_the_real_root() {
    assert_eq!(root_from(None), PathBuf::from("/"));
    assert_eq!(root_from(Some("".into())), PathBuf::from("/"));
    assert_eq!(
        root_from(Some("/tmp/sandbox".into())),
        PathBuf::from("/tmp/sandbox")
    );
}

#[test]
fn a_symlinked_layout_directory_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    std::fs::create_dir_all(&root).expect("root");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&outside).expect("outside");
    std::os::unix::fs::symlink(&outside, root.join("etc")).expect("etc link");
    let paths = Paths::at(&root);
    let error = paths
        .ensure_layout()
        .expect_err("symlinked layout accepted");
    assert!(format!("{error}").contains("symlink"), "{error:#}");
}

#[test]
fn alias_paths_have_the_same_location_identity() {
    let dir = tempfile::tempdir().expect("tempdir");
    let real = dir.path().join("real");
    std::fs::create_dir_all(&real).expect("real");
    let file = real.join("file");
    std::fs::write(&file, b"x").expect("file");
    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink(&real, &alias).expect("alias");
    assert_eq!(
        location_id(&real.join("file")),
        location_id(&alias.join("file"))
    );
}
