use super::*;

#[test]
fn reads_package_version_and_dependencies() {
    let metadata = metadata_from_control(
        "Package: less\nVersion: 590-2\nDepends: libc6 (>= 2.34), libtinfo6\n",
    )
    .unwrap();
    assert_eq!(metadata.name, "less");
    assert_eq!(metadata.version, "590-2");
    assert_eq!(metadata.depends.len(), 2);
}

#[test]
fn joins_continuation_lines() {
    let metadata =
        metadata_from_control("Package: app\nVersion: 1\nDepends: libc6,\n libtinfo6\n").unwrap();
    assert_eq!(metadata.depends.len(), 2);
    assert_eq!(metadata.depends[1].alternatives[0].package, "libtinfo6");
}

#[test]
fn rejects_missing_required_fields() {
    assert!(metadata_from_control("Version: 1\n").is_err());
    assert!(metadata_from_control("Package: app\n").is_err());
}

#[test]
fn rejects_duplicate_fields() {
    assert!(metadata_from_control("Package: app\nPackage: other\nVersion: 1\n").is_err());
}
