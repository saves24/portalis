use super::looks_like_prebuilt;
use crate::archive::MemberMode;

fn member(path: &str, mode: u32) -> MemberMode {
    MemberMode {
        uid: None,
        mtime: 0,
        capability: None,
        path: path.to_string(),
        mode,
        gid: None,
        gname: None,
    }
}

#[test]
fn top_level_release_files_do_not_hide_a_prebuilt_layout() {
    let members = [
        member("usr/bin/tool", 0o100755),
        member("install.sh", 0o100755),
        member("tool.sha256", 0o100644),
    ];
    assert!(looks_like_prebuilt(&members));
}

#[test]
fn a_wrapper_ignores_its_top_level_release_files() {
    let members = [
        member("tool-1.0/usr/bin/tool", 0o100755),
        member("tool-1.0/install.sh", 0o100755),
        member("tool-1.0/tool.sha256", 0o100644),
    ];
    assert!(looks_like_prebuilt(&members));
}

#[test]
fn a_source_tree_is_not_mistaken_for_a_prebuilt_layout() {
    let members = [
        member("tool-1.0/src/main.c", 0o100644),
        member("tool-1.0/README.md", 0o100644),
    ];
    assert!(!looks_like_prebuilt(&members));
}

#[test]
fn a_flat_binary_release_is_a_prebuilt_layout() {
    let members = [
        member("tool", 0o100755),
        member("tool-helper", 0o100755),
        member("README.md", 0o100644),
    ];
    assert!(looks_like_prebuilt(&members));
}

#[test]
fn a_wrapper_with_flat_binaries_is_a_prebuilt_layout() {
    let members = [
        member("tool-1.0/tool", 0o100755),
        member("tool-1.0/deploy/tool.service", 0o100644),
        member("tool-1.0/README.md", 0o100644),
    ];
    assert!(looks_like_prebuilt(&members));
}

#[test]
fn a_flat_release_with_only_a_deploy_directory_is_prebuilt() {
    let members = [
        member("tool", 0o100755),
        member("deploy/tool.service", 0o100644),
    ];
    assert!(looks_like_prebuilt(&members));
}
