use super::*;
use std::fs;

fn snapshot(group: &str, members: &str) -> String {
    format!(
        r#"{{"schema":1,"group":"{group}","generation":1,"content_sha256":"sha","resolver_version":1,"created":"now","members":[{members}]}}"#
    )
}

fn member(software: &str, required: bool, missing: bool) -> String {
    format!(
        r#"{{"role":"support","required":{required},"software":"{software}","store_id":"","directory":"","manifest_fingerprint":"","units":[],"missing":{missing}}}"#
    )
}

#[test]
fn missing_required_ignores_optional_and_present_members() {
    let temp = tempfile::tempdir().unwrap();
    let paths = Paths::at(temp.path());
    let group = temp.path().join("portalis/app_groups/demo");
    fs::create_dir_all(group.join("snapshots/1")).unwrap();
    fs::write(
        group.join("group.json"),
        r#"{"schema":1,"name":"demo","main_software":"main","created":"now"}"#,
    )
    .unwrap();
    fs::write(group.join("current"), "1 sha\n").unwrap();
    let members = [
        member("main", true, false),
        member("lib", true, true),
        member("opt", false, true),
        member("present", false, false),
    ]
    .join(",");
    fs::write(
        group.join("snapshots/1/snapshot.json"),
        snapshot("demo", &members),
    )
    .unwrap();
    assert_eq!(missing_required(&paths).unwrap(), vec!["lib"]);
}

#[test]
fn missing_required_is_empty_without_groups() {
    let temp = tempfile::tempdir().unwrap();
    let paths = Paths::at(temp.path());
    assert!(missing_required(&paths).unwrap().is_empty());
    // an unreadable current pointer is ignored rather than failing
    let group = temp.path().join("portalis/app_groups/broken");
    fs::create_dir_all(&group).unwrap();
    fs::write(group.join("current"), "not-a-generation\n").unwrap();
    assert!(missing_required(&paths).unwrap().is_empty());
}
