use super::store::{marker_digest_for, marker_tree_for, store_exists};

#[test]
fn a_store_path_symlink_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outside = dir.path().join("outside");
    std::fs::create_dir(&outside).expect("outside");
    let link = dir.path().join("store");
    std::os::unix::fs::symlink(&outside, &link).expect("link");
    let error = store_exists(&link).expect_err("a symlink store was accepted");
    assert!(
        error.to_string().contains("symlink"),
        "unexpected error: {error}"
    );
}

#[test]
fn a_marker_decides_reuse_only_with_a_well_formed_digest_for_this_recipe() {
    let sha = "a".repeat(64);
    let digest = "b".repeat(64);
    let full = crate::archive::marker_text(&sha, &digest, &digest);
    assert_eq!(marker_digest_for(&full, &sha), Some(digest.clone()));
    assert_eq!(marker_tree_for(&full, &sha), Some(digest.clone()));

    let no_digest = format!("recipe {sha}\n");
    assert!(
        marker_digest_for(&no_digest, &sha).is_none(),
        "a marker without a digest was accepted"
    );
    let short = crate::archive::marker_text(&sha, "abc", &digest);
    assert!(
        marker_digest_for(&short, &sha).is_none(),
        "a digest that is not 64 characters was accepted"
    );
    let not_hex = crate::archive::marker_text(&sha, &"z".repeat(64), &digest);
    assert!(
        marker_digest_for(&not_hex, &sha).is_none(),
        "a digest that is not hexadecimal was accepted"
    );
    assert!(
        marker_digest_for(&full, &"c".repeat(64)).is_none(),
        "a marker written for another recipe was accepted"
    );
}
