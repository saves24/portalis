use super::*;

#[test]
fn recognizes_apk_suffix() {
    assert!(is_package(Path::new("hello-1.0-r0.apk")));
    assert!(!is_package(Path::new("hello.pkg.tar.zst")));
}

#[test]
fn parses_pkginfo_dependencies() {
    let metadata = parse_pkginfo(
            "# generated\npkgname = hello\npkgver = 1.0-r0\ndepend = so:libc.musl-x86_64.so.1\ndepend = busybox\n",
        )
        .unwrap();
    assert_eq!(metadata.name, "hello");
    assert_eq!(metadata.version, "1.0-r0");
    assert_eq!(metadata.depends.len(), 2);
    assert_eq!(
        metadata.depends[0].alternatives[0].package,
        "so:libc.musl-x86_64.so.1"
    );
    assert_eq!(metadata.depends[1].alternatives[0].package, "busybox");
}

#[test]
fn rejects_missing_pkginfo_fields() {
    assert!(parse_pkginfo("pkgver = 1\n").is_err());
    assert!(parse_pkginfo("pkgname = app\n").is_err());
}

#[test]
fn parses_installed_records() {
    let packages = parse_installed(
        "P:app\nV:1.2-r0\nD:so:libc.musl-x86_64.so.1 busybox cmd:sh\nF:usr/bin\nR:app\n\n",
    )
    .unwrap();
    assert_eq!(packages.len(), 1);
    assert_eq!(packages[0].name, "app");
    assert_eq!(packages[0].version, "1.2-r0");
    assert_eq!(packages[0].depends.len(), 2);
    assert_eq!(
        packages[0].depends[0].alternatives[0].package,
        "so:libc.musl-x86_64.so.1"
    );
    assert_eq!(packages[0].depends[1].alternatives[0].package, "busybox");
    assert_eq!(packages[0].files, vec![PathBuf::from("/usr/bin/app")]);
}

#[test]
fn parses_version_constraints() {
    let dependency = parse_dependency("libfoo>=2").unwrap();
    assert_eq!(
        dependency.alternatives[0].constraint.as_ref().unwrap().op,
        VersionOp::AfterOrEqual
    );
}

#[test]
fn ignores_unknown_provider_prefixes() {
    assert_eq!(
        parse_dependency("so:libssl.so.3").unwrap().alternatives[0].package,
        "so:libssl.so.3"
    );
    assert!(parse_dependency("busybox").is_some());
}
