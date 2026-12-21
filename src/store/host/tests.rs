use super::*;

#[test]
fn resolves_dependency_from_installed_store() {
    let work = tempfile::tempdir().expect("tempdir");
    let paths = Paths::at(work.path());
    let id = layout::store_id("demo-dep", "1.0", &"a".repeat(64));
    let directory = layout::directory_name("demo-dep", "1.0", &id);
    let root = layout::active_store_path(&paths, "demo-dep", &directory);
    std::fs::create_dir_all(root.join("etc")).expect("etc");
    std::fs::write(root.join("etc/app.conf"), b"config").expect("config");
    let plan = crate::store::plan::StorePlan {
        metadata: crate::store::plan::PackageMetadata {
            name: "demo-dep".into(),
            version: "1.0".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![crate::store::plan::PlanEntry {
            source: root.join("etc/app.conf"),
            target: "/etc/app.conf".into(),
            host_path: None,
            package: None,
            original_mode: None,
            original_capability: None,
            identity: None,
            mode: 0o644,
            kind: crate::store::plan::PlanEntryKind::File {
                sha256: "0".repeat(64),
            },
            origin: crate::store::plan::PlanEntryOrigin::Package,
        }],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    layout::write_manifest_at(
        &root.join("manifest.json"),
        &id,
        "a".repeat(64),
        None,
        &plan,
    )
    .expect("manifest");
    if crate::util::trusted_program("dpkg-query").is_none()
        || !Path::new("/var/lib/dpkg/status").is_file()
    {
        return;
    }
    let host = StoreDebHost::new(&paths);
    let package = host
        .package("demo-dep", None)
        .expect("resolve")
        .expect("installed store dependency");
    assert_eq!(package.version, "1.0");
    assert_eq!(package.root.as_deref(), Some(root.as_path()));
    assert_eq!(package.files, vec![root.join("etc/app.conf")]);
}

#[test]
fn cached_archive_matches_virtual_package_provides() {
    let provides = vec![Dependency {
        alternatives: vec![crate::store::depends::Alternative {
            package: "mail-transport-agent".into(),
            constraint: None,
            architectures: Vec::new(),
            profiles: Vec::new(),
        }],
    }];
    let cache = DownloadCache {
        archives: vec![DownloadedArchive {
            name: "postfix".into(),
            version: "1".into(),
            provides,
            path: PathBuf::from("/nonexistent/postfix.rpm"),
        }],
        ..DownloadCache::default()
    };
    assert!(cached_archive(&cache, "mail-transport-agent", None).is_some());
    let constraint = VersionConstraint {
        op: VersionOp::AfterOrEqual,
        version: "1".into(),
    };
    assert!(cached_archive(&cache, "mail-transport-agent", Some(&constraint)).is_none());
}

#[test]
fn cached_archive_checks_versioned_virtual_provides() {
    let provides = vec![Dependency {
        alternatives: vec![crate::store::depends::Alternative {
            package: "libfoo".into(),
            constraint: Some(VersionConstraint {
                op: VersionOp::Exactly,
                version: "2".into(),
            }),
            architectures: Vec::new(),
            profiles: Vec::new(),
        }],
    }];
    let cache = DownloadCache {
        archives: vec![DownloadedArchive {
            name: "provider".into(),
            version: "1".into(),
            provides,
            path: PathBuf::from("/nonexistent/provider.rpm"),
        }],
        ..DownloadCache::default()
    };
    let at_least_one = VersionConstraint {
        op: VersionOp::AfterOrEqual,
        version: "1".into(),
    };
    let at_least_three = VersionConstraint {
        op: VersionOp::AfterOrEqual,
        version: "3".into(),
    };
    assert!(cached_archive(&cache, "libfoo", Some(&at_least_one)).is_some());
    assert!(cached_archive(&cache, "libfoo", Some(&at_least_three)).is_none());
}

#[test]
fn multiarch_query_output_selects_requested_or_native_architecture() {
    let output = concat!(
        "libfoo:i386\ti386\tinstall ok installed\t1.2-1\n",
        "libfoo:amd64\tamd64\tinstall ok installed\t1.3-1\n",
        "unconfigured\tamd64\tunpack ok unpacked\t2\n",
    );
    assert_eq!(
        select_installed(output, None, "amd64"),
        Some(("libfoo:amd64".into(), "amd64".into(), "1.3-1".into()))
    );
    assert_eq!(
        select_installed(output, Some("i386"), "amd64"),
        Some(("libfoo:i386".into(), "i386".into(), "1.2-1".into()))
    );
    assert_eq!(select_installed(output, Some("arm64"), "amd64"), None);
}

#[test]
fn parses_tab_indented_control_field_continuations() {
    assert_eq!(
        DpkgHost::control_field("Depends: foo,\n\tbar\nDescription: demo\n", "Depends").as_deref(),
        Some("foo, bar")
    );
}

#[test]
fn rejects_option_like_debian_versions() {
    assert!(validate_debian_version("--help").is_err());
    assert!(validate_debian_version("1.2-3").is_ok());
}
