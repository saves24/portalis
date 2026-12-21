use super::*;

#[test]
fn state_file_roundtrips_members_and_pending() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state");
    let state = State {
        bud: "bud-1".into(),
        group: "demo".into(),
        phase: "active".into(),
        pid: 42,
        starttime: "100".into(),
        mnt_inode: 4026532287,
        generation: 3,
        snapshot: "abc".into(),
        members: vec![RtMember {
            pid: 77,
            starttime: "200".into(),
            unit: "demo.service".into(),
            cgroup: "/system.slice/demo.service".into(),
        }],
        pending: vec![Pending {
            pid: 78,
            starttime: "201".into(),
            unit: "demo-2.service".into(),
        }],
    };
    write_state(&path, &state).unwrap();
    let parsed = parse_state(&path).unwrap();
    assert_eq!(parsed.bud, "bud-1");
    assert_eq!(parsed.phase, "active");
    assert_eq!(parsed.mnt_inode, 4026532287);
    assert_eq!(parsed.generation, 3);
    assert_eq!(parsed.members.len(), 1);
    assert_eq!(parsed.members[0].unit, "demo.service");
    assert_eq!(parsed.pending.len(), 1);
    assert_eq!(parsed.pending[0].pid, 78);
}

#[test]
fn cgroup_unit_matching_requires_service_suffix() {
    assert!(cgroup_matches_unit("/system.slice/demo.service", "demo"));
    assert!(cgroup_matches_unit(
        "/system.slice/demo.service",
        "demo.service"
    ));
    assert!(!cgroup_matches_unit("/system.slice/other.service", "demo"));
    assert!(!cgroup_matches_unit("/user.slice/session-1.scope", "demo"));
    assert!(!cgroup_matches_unit(
        "/system.slice/demo.service",
        "demo.service.service"
    ));
}

#[test]
fn group_and_unit_names_are_validated() {
    assert!(super::super::protocol::validate_group("demo").is_ok());
    assert!(super::super::protocol::validate_group("../demo").is_err());
    assert!(super::super::protocol::validate_unit("demo.service").is_ok());
    assert!(super::super::protocol::validate_unit("demo/service").is_err());
}
