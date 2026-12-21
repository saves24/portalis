use super::*;

#[test]
fn reports_corrupt_snapshots_and_stale_runtime_without_stopping_other_groups() {
    let temp = tempfile::tempdir().unwrap();
    let paths = Paths::at(temp.path());
    let good = temp.path().join("portalis/app_groups/good");
    std::fs::create_dir_all(good.join("snapshots/1")).unwrap();
    std::fs::write(
        good.join("group.json"),
        r#"{"schema":1,"name":"good","main_software":"x","created":"now"}"#,
    )
    .unwrap();
    std::fs::write(good.join("current"), "1 abc\n").unwrap();
    std::fs::write(
            good.join("snapshots/1/snapshot.json"),
            r#"{"schema":1,"group":"good","generation":1,"content_sha256":"abc","resolver_version":1,"members":[],"created":"now"}"#,
        )
        .unwrap();

    let broken = temp.path().join("portalis/app_groups/broken");
    std::fs::create_dir_all(broken.join("snapshots/2")).unwrap();
    std::fs::write(
        broken.join("group.json"),
        r#"{"schema":1,"name":"broken","main_software":"y","created":"now"}"#,
    )
    .unwrap();
    std::fs::write(broken.join("current"), "2 deadbeef\n").unwrap();
    std::fs::write(broken.join("snapshots/2/snapshot.json"), "{not json").unwrap();
    // stale runtime state from another boot with a dead broker
    let run = temp.path().join("run/portalis-groups/broken");
    std::fs::create_dir_all(&run).unwrap();
    std::fs::write(
            run.join("state"),
            "version=1\nbud=another-boot\ngroup=broken\nphase=active\npid=999999\nstarttime=1\nmnt_inode=1\n",
        )
        .unwrap();

    let problems = integrity_problems(&paths);
    assert!(
        problems
            .iter()
            .any(|p| p.contains("group good: snapshot 1 content hash does not match")),
        "{problems:?}"
    );
    assert!(
        problems
            .iter()
            .any(|p| p.contains("group broken: snapshot generation 2 is unreadable")),
        "{problems:?}"
    );
    assert!(
        problems.iter().any(|p| p.contains("another boot")),
        "{problems:?}"
    );
    assert!(
        problems.iter().any(|p| p.contains("stale runtime state")),
        "{problems:?}"
    );
    assert!(
        problems
            .iter()
            .any(|p| p.contains("group /var directory is missing")),
        "{problems:?}"
    );
}

#[test]
fn recover_only_removes_portalis_temp_files_and_dead_workdirs() {
    let temp = tempfile::tempdir().unwrap();
    let paths = Paths::at(temp.path());
    let group = temp.path().join("portalis/app_groups/demo");
    std::fs::create_dir_all(group.join("snapshots/1")).unwrap();
    std::fs::create_dir_all(group.join("var")).unwrap();
    std::fs::write(group.join("var/keep.txt"), "persistent").unwrap();
    std::fs::write(group.join(".snapshot.json.tmp.123"), "junk").unwrap();
    std::fs::write(group.join("snapshots/1/.snapshot.json.tmp.9"), "junk").unwrap();
    std::fs::create_dir_all(group.join(".var-work-999999")).unwrap();
    // foreign files must survive
    std::fs::write(group.join("host-file.txt"), "keep").unwrap();

    let cleaned = recover(&paths).unwrap();
    assert_eq!(cleaned, 3);
    assert!(!group.join(".snapshot.json.tmp.123").exists());
    assert!(!group.join("snapshots/1/.snapshot.json.tmp.9").exists());
    assert!(!group.join(".var-work-999999").exists());
    assert!(group.join("var/keep.txt").is_file());
    assert!(group.join("host-file.txt").is_file());
}
