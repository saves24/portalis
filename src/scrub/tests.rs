use super::{apply_mappings, binary_hint, mentions_path, scrub_stage};

#[test]
fn a_build_that_still_names_its_builder_is_refused() {
    let clean = super::ScrubReport {
        leaked: 0,
        unreadable: 0,
    };
    super::check_leaks(&clean).expect("no leak passes");
    let leaky = super::ScrubReport {
        leaked: 3,
        unreadable: 0,
    };
    super::check_leaks(&leaky).expect("leaks are warnings");
    super::check_leaks(&leaky).expect("leaks are warnings without switches");
}

#[test]
fn binary_leaks_point_at_build_metadata() {
    assert!(binary_hint(b"compiler: gcc -ffile-prefix-map=/build=/build").contains("metadata"));
    assert!(binary_hint(b"source /build/src/main.c").contains("prefix map"));
}

#[test]
fn a_non_text_file_is_not_rewritten() {
    let dir = tempfile::Builder::new()
        .prefix("scrub-pdf")
        .tempdir()
        .expect("temp dir");
    let stage = dir.path().join("stage");
    std::fs::create_dir_all(stage.join("usr/share")).expect("stage");
    let path = stage.join("usr/share/chart.pdf");
    let original = format!("%PDF-1.7\n{}\n", dir.path().display());
    std::fs::write(&path, original.as_bytes()).expect("pdf");
    let mappings = vec![(
        dir.path().to_string_lossy().to_string(),
        "/build".to_string(),
    )];

    let report = scrub_stage(&stage, &mappings).expect("scrub");

    assert_eq!(report.leaked, 1, "the binary leak was not reported");
    assert_eq!(
        std::fs::read(&path).expect("pdf"),
        original.as_bytes(),
        "a non-text file was rewritten"
    );
}

#[test]
fn a_file_larger_than_the_read_limit_is_still_checked() {
    use std::io::{Seek, SeekFrom, Write};
    let dir = tempfile::Builder::new()
        .prefix("scrub-big")
        .tempdir()
        .expect("temp dir");
    let path = dir.path().join("big.bin");
    let mut file = std::fs::File::create(&path).expect("create");
    write!(file, "/build/secret/").expect("write the path");
    file.set_len(super::MAX_SCRUB_BYTES + 4096).expect("grow");
    file.seek(SeekFrom::Start(0)).expect("seek");
    let mappings = vec![("/build".to_string(), "/x".to_string())];
    let report = super::scrub_stage(dir.path(), &mappings).expect("scrub");
    assert_eq!(
        report.leaked, 1,
        "a file past the read limit was reported as clean"
    );
    assert_eq!(report.unreadable, 0);
}

#[test]
fn a_path_word_is_not_a_leaked_builder_path() {
    // the release binary carries these as its own directory names
    assert!(!super::mentions_path(
        b"\x7fELF ... /portalis/db/state ...",
        "/portalis/db/state"
    ));
    assert!(!super::mentions_path(
        b"... sbin:/bin/root LC_ALL ...",
        "/root"
    ));
    // a real leak is a prefix of a longer path
    assert!(super::mentions_path(
        b"... /portalis/db/state/build-abc/src/main.rs ...",
        "/portalis/db/state/build-abc"
    ));
    let parent = std::env::temp_dir().join(format!("portalis-parent-{}", std::process::id()));
    let nested = parent.join("nested/registry");
    let text = format!("... {} ...", nested.display());
    let parent = parent.to_string_lossy().to_string();
    assert!(super::mentions_path(text.as_bytes(), &parent));
}

#[test]
fn a_link_into_the_stage_is_not_rewritten_through() {
    let root = std::env::temp_dir().join(format!("portalis-scrub-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("scratch directory");
    let outside = root.join("outside.txt");
    std::fs::write(&outside, "keeps /build/path in it\n").expect("outside file");
    let stage = root.join("stage");
    std::fs::create_dir_all(&stage).expect("stage directory");
    std::os::unix::fs::symlink(&outside, stage.join("link.txt")).expect("symlink");

    let mappings = vec![("/build/path".to_string(), "/usr".to_string())];
    scrub_stage(&stage, &mappings).expect("scrubbing the stage");

    assert_eq!(
        std::fs::read_to_string(&outside).expect("outside file is still there"),
        "keeps /build/path in it\n",
        "scrubbing followed a link and rewrote a file outside the stage"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_path_that_ends_the_file_counts_as_a_leak() {
    let data = b"prefix=/portalis/db/state/build-abc";
    assert!(
        mentions_path(data, "/portalis/db/state"),
        "a leaked path at the end of the file went unnoticed"
    );
    assert!(mentions_path(
        b"cd /portalis/db/state/x",
        "/portalis/db/state"
    ));
    assert!(!mentions_path(
        b"/portalis/db/state2/x",
        "/portalis/db/state"
    ));
}

#[test]
fn a_short_mapping_does_not_eat_the_neighbouring_name() {
    let data = b"/opt/portalis/data and /opt/p/bin".to_vec();
    let out = apply_mappings(data, &[("/opt/p".to_string(), String::new())]);
    assert_eq!(
        String::from_utf8(out).expect("utf8"),
        "/opt/portalis/data and /bin",
        "a mapping rewrote a path that merely started with it"
    );
}
