use super::protocol::PROTOCOL;
use super::*;

#[test]
fn absolute_paths_reject_parent_components() {
    assert!(absolute("/portalis/stores/x", "root").is_ok());
    assert!(absolute("/portalis/../etc", "root").is_err());
    assert!(absolute("relative", "root").is_err());
}

#[test]
fn resolve_link_confines_intermediate_symlinks_to_the_store_root() {
    let work = tempfile::tempdir().expect("tempdir");
    let root = work.path();
    std::fs::create_dir_all(root.join("usr/bin")).expect("usr/bin");
    std::fs::write(root.join("usr/bin/id"), b"inside").expect("file");
    std::os::unix::fs::symlink("/usr", root.join("usr/local")).expect("usr link");
    std::os::unix::fs::symlink("/usr/local/bin/id", root.join("usr/bin/app")).expect("app link");
    let resolved = resolve_link(root, &root.join("usr/bin/app")).expect("resolve");
    assert_eq!(resolved, root.join("usr/bin/id"));
}

#[test]
fn resolve_link_rejects_a_symlink_escape() {
    let work = tempfile::tempdir().expect("tempdir");
    let root = work.path();
    std::fs::create_dir_all(root.join("usr/bin")).expect("usr/bin");
    std::os::unix::fs::symlink("../../../../etc/passwd", root.join("usr/bin/app"))
        .expect("app link");
    assert!(resolve_link(root, &root.join("usr/bin/app")).is_err());
}

#[test]
fn config_protocol_is_versioned() {
    let config = PstratumConfig {
        protocol: PROTOCOL,
        root: "/portalis/stores/x".into(),
        target: "/usr/bin/x".into(),
    };
    let text = serde_json::to_string(&config).expect("serialize");
    let decoded: PstratumConfig = serde_json::from_str(&text).expect("deserialize");
    assert_eq!(decoded.protocol, PROTOCOL);
}
