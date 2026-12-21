use super::dep_lib_dirs;

#[test]
fn a_dependency_reports_every_library_directory_it_installed() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(dir.path().join("usr/lib64")).expect("lib64");
    std::fs::write(dir.path().join("usr/lib64/libexample.so"), b"").expect("library");
    let found = dep_lib_dirs(dir.path());
    assert_eq!(found, vec![dir.path().join("usr/lib64")]);
}

#[test]
fn a_dependency_library_directory_is_found_below_any_prefix() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(dir.path().join("opt/thing/lib")).expect("lib");
    std::fs::write(dir.path().join("opt/thing/lib/libthing.so"), b"").expect("library");
    let found = dep_lib_dirs(dir.path());
    assert_eq!(found, vec![dir.path().join("opt/thing/lib")]);
}

#[test]
fn a_dependency_library_directory_is_found_below_a_deep_prefix() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(dir.path().join("opt/vendor/product/lib")).expect("lib");
    std::fs::write(dir.path().join("opt/vendor/product/lib/libproduct.so"), b"").expect("library");
    let found = dep_lib_dirs(dir.path());
    assert_eq!(found, vec![dir.path().join("opt/vendor/product/lib")]);
}

#[test]
fn a_dependency_without_a_library_directory_falls_back_to_usr_lib() {
    let dir = tempfile::tempdir().expect("tempdir");
    assert_eq!(dep_lib_dirs(dir.path()), vec![dir.path().join("usr/lib")]);
}
