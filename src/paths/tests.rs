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
