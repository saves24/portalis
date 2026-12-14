use super::naming::{
    one_line, raw_binary_identity, source_name, split_deb_name, split_name, strip_epoch, suffix_of,
};
use crate::distro::deb::member_name;

#[test]
fn reads_a_name_and_version_from_a_bare_program_name() {
    assert_eq!(
        raw_binary_identity("hysteria-linux-arm64"),
        Some(("hysteria".to_string(), None))
    );
    assert_eq!(
        raw_binary_identity("hysteria-2.14.0-linux-amd64"),
        Some(("hysteria".to_string(), Some("2.14.0".to_string())))
    );
    assert_eq!(
        raw_binary_identity("tool-x86_64-unknown-linux-gnu"),
        Some(("tool".to_string(), None))
    );
    assert_eq!(
        raw_binary_identity("thing-1.2.0"),
        Some(("thing".to_string(), Some("1.2.0".to_string())))
    );
    assert_eq!(
        raw_binary_identity("thing"),
        Some(("thing".to_string(), None))
    );
    assert_eq!(raw_binary_identity(""), None);
}

#[test]
fn a_member_name_may_not_climb_out_of_the_work_directory() {
    assert_eq!(
        member_name(b"data.tar.xz/      ").expect("valid"),
        Some("data.tar.xz".to_string())
    );
    assert_eq!(
        member_name(b"control.tar       ").expect("valid"),
        Some("control.tar".to_string())
    );
    assert_eq!(member_name(b"/               ").expect("table"), None);
    assert_eq!(member_name(b"//              ").expect("table"), None);
    for bad in [
        b"../../etc/passwd ".as_slice(),
        b"a/b              ".as_slice(),
        b"..               ".as_slice(),
        b"                 ".as_slice(),
        b"bad\x00name       ".as_slice(),
    ] {
        assert!(
            member_name(bad).is_err(),
            "accepted a member name: {:?}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn a_value_that_spans_two_lines_is_refused() {
    assert!(one_line("the name", "thing").is_ok());
    let error =
        one_line("the name", "thing\npackage.hold = true").expect_err("a newline was accepted");
    assert!(
        format!("{error}").contains("control character"),
        "unexpected error: {error}"
    );
}

#[test]
fn splits_a_name_a_version_and_an_architecture() {
    assert_eq!(
        split_name("thing-1.2.0-x86_64"),
        Some(("thing".to_string(), "1.2.0".to_string()))
    );
    assert_eq!(
        split_name("nvidia-prime-1.0-any"),
        Some(("nvidia-prime".to_string(), "1.0".to_string()))
    );
    assert_eq!(
        split_name("thing-1.0-armv7h"),
        Some(("thing".to_string(), "1.0".to_string()))
    );
    assert_eq!(
        split_name("thing-1.0-loongarch64"),
        Some(("thing".to_string(), "1.0".to_string()))
    );
    assert_eq!(
        split_name("firefox-140.0"),
        Some(("firefox".to_string(), "140.0".to_string()))
    );
}

#[test]
fn keeps_a_release_number_with_the_version() {
    assert_eq!(
        split_name("thing-1.2.0-1-x86_64"),
        Some(("thing".to_string(), "1.2.0-1".to_string()))
    );
}

#[test]
fn splits_a_dpkg_name() {
    assert_eq!(
        split_deb_name("google-chrome-stable_140.0.7339.80_amd64"),
        Some((
            "google-chrome-stable".to_string(),
            "140.0.7339.80".to_string()
        ))
    );
    assert_eq!(
        split_deb_name("code_1.104.0"),
        Some(("code".to_string(), "1.104.0".to_string()))
    );
    assert_eq!(split_deb_name("code"), None);
}

#[test]
fn drops_a_dpkg_epoch() {
    assert_eq!(strip_epoch("1:1.0.0.87"), "1.0.0.87");
    assert_eq!(strip_epoch("2:3.4"), "3.4");
    assert_eq!(strip_epoch("1.0.0"), "1.0.0");
}

#[test]
fn a_branch_archive_name_becomes_a_source_name() {
    assert_eq!(source_name("thing-main"), Some("thing".to_string()));
    assert_eq!(source_name("thing-master"), Some("thing".to_string()));
    assert_eq!(source_name("thing"), Some("thing".to_string()));
    assert_eq!(source_name("thing-extra"), Some("thing-extra".to_string()));
}

#[test]
fn refuses_a_name_without_a_version() {
    assert_eq!(split_name("thing"), None);
    assert_eq!(split_name("1.2.3"), None);
    assert_eq!(split_name("thing-extra"), None);
}

#[test]
fn recognises_the_suffix() {
    assert_eq!(suffix_of("a-1.0.tar.zst"), Some(".tar.zst"));
    assert_eq!(suffix_of("a-1.0.deb"), Some(".deb"));
    assert_eq!(suffix_of("a-1.0.rpm"), None);
    assert_eq!(suffix_of("a-1.0.run"), None);
}
