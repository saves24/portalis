use super::{cargo_declares_a_binary, install_accepts, install_arguments};

#[test]
fn a_bin_section_is_recognised() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"x\"\n\n[[bin]]\nname = \"x\"\npath = \"src/x.rs\"\n",
    )
    .expect("manifest");
    assert!(cargo_declares_a_binary(dir.path()));
}

#[test]
fn a_file_in_src_bin_counts_as_a_binary() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(dir.path().join("src/bin")).expect("src/bin");
    std::fs::write(dir.path().join("src/bin/tool.rs"), "fn main() {}\n").expect("tool");
    assert!(cargo_declares_a_binary(dir.path()));
}

#[test]
fn a_build_only_flag_is_not_passed_to_install() {
    assert!(install_accepts("--features=extra"));
    assert!(install_accepts("--offline"));
    assert!(!install_accepts("--target-dir=/tmp/x"));
    assert!(!install_accepts("--release"));
    assert!(!install_accepts("--locked"));
}

#[test]
fn install_tracks_nothing_and_carries_one_locked() {
    let (args, skipped) = install_arguments("/tmp/root", &["--locked".to_string()]);
    assert_eq!(args.iter().filter(|a| *a == "--locked").count(), 1);
    assert!(args.iter().any(|a| a == "--no-track"));
    assert_eq!(skipped, vec!["--locked".to_string()]);
}

#[test]
fn repeated_feature_flags_are_kept() {
    let (args, skipped) = install_arguments(
        "/tmp/root",
        &["--features=a".to_string(), "--features=b".to_string()],
    );
    assert_eq!(
        args.iter().filter(|a| a.starts_with("--features=")).count(),
        2,
        "cargo merges repeated feature flags, both must survive: {args:?}"
    );
    assert!(skipped.is_empty());
}

#[test]
fn a_recipe_feature_flag_reaches_install() {
    let (args, skipped) = install_arguments("/tmp/root", &["--features=extra".to_string()]);
    assert!(args.iter().any(|a| a == "--features=extra"));
    assert!(skipped.is_empty());
}

#[test]
fn a_library_without_bins_is_not() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("Cargo.toml"), "[package]\nname = \"x\"\n").expect("manifest");
    assert!(!cargo_declares_a_binary(dir.path()));
}
