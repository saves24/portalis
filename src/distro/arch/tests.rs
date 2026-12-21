use super::*;

#[test]
fn recognizes_arch_suffixes() {
    assert!(is_package(Path::new("app-1.0-1-x86_64.pkg.tar.zst")));
    assert!(is_package(Path::new("app.pkg.tar")));
    assert!(!is_package(Path::new("app.deb")));
    assert!(!is_package(Path::new("app.tar.gz")));
}

#[test]
fn parses_pkginfo_dependencies() {
    let metadata = parse_pkginfo(
        "# generated\npkgname = app\npkgver = 1.2-3\ndepend = glibc\ndepend = libfoo>=2\n",
    )
    .unwrap();
    assert_eq!(metadata.name, "app");
    assert_eq!(metadata.version, "1.2-3");
    assert_eq!(metadata.depends.len(), 2);
    assert_eq!(
        metadata.depends[1].alternatives[0]
            .constraint
            .as_ref()
            .unwrap()
            .version,
        "2"
    );
}

#[test]
fn rejects_missing_fields() {
    assert!(parse_pkginfo("pkgver = 1\n").is_err());
    assert!(parse_pkginfo("pkgname = app\n").is_err());
}
