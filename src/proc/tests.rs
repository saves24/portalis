use super::{clean, maps_path, under};
use crate::paths::Paths;

#[test]
fn a_file_the_store_has_not_taken_over_counts_as_in_use() {
    use std::collections::HashSet;
    let root = std::env::temp_dir().join(format!("portalis-proc-{}", std::process::id()));
    let paths = Paths::at(root);
    let store = paths.store().to_string_lossy().to_string();
    let mut used = HashSet::new();
    // a base-system library a process mapped: recorded as it is
    super::record("/usr/lib/libc.so.6", &store, &paths, &mut used);
    assert!(used.contains("/usr/lib/libc.so.6"));
    // Records one path a process holds, reduced to its live path under the store.
    let owned = format!("{store}/libfoo-1.0-abc/usr/lib/libfoo.so.1");
    super::record(&owned, &store, &paths, &mut used);
    assert!(used.contains("/usr/lib/libfoo.so.1"), "{used:?}");
}

#[test]
fn a_proc_root_that_cannot_be_read_is_an_error() {
    let base = std::env::temp_dir().join(format!("portalis-proc-missing-{}", std::process::id()));
    let paths = Paths::at(&base);
    let missing = base.join("no-such-proc");
    let error = crate::proc::store_in_use_in(&missing, &paths.store())
        .expect_err("a proc root that cannot be read was treated as free");
    assert!(
        format!("{error:#}").contains("reading"),
        "the error does not say what could not be read: {error:#}"
    );
}

#[test]
fn a_prefix_matches_on_a_path_boundary() {
    assert!(under("/usr/lib/x", "/usr/lib"));
    assert!(under("/usr/lib", "/usr/lib"));
    assert!(!under("/usr/lib64/x", "/usr/lib"));
    assert!(!under("/usr/libx", "/usr/lib"));
}

#[test]
fn a_replaced_file_loses_its_suffix() {
    assert_eq!(clean("/usr/bin/foo (deleted)"), "/usr/bin/foo");
}

#[test]
fn an_escaped_space_is_decoded() {
    assert_eq!(clean("/home/a b/lib.so"), "/home/a b/lib.so");
    assert_eq!(clean("/home/a\\040b/lib.so"), "/home/a b/lib.so");
}

#[test]
fn only_named_mappings_have_a_path() {
    assert_eq!(
        maps_path("7f00-7f01 r-xp 00000000 08:01 1234 /usr/lib/libc.so.6"),
        Some("/usr/lib/libc.so.6")
    );
    assert_eq!(maps_path("7f00-7f01 rw-p 00000000 00:00 0"), None);
    assert_eq!(maps_path("7f00-7f01 rw-p 00000000 00:00 0 [heap]"), None);
}
