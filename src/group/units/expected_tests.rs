use super::*;

#[test]
fn expected_member_unit_matches_install_output() {
    let text = "[Unit]\nDescription=demo\n[Service]\nExecStart=/usr/bin/demo --x\n";
    let (body, script) = expected_member_unit("grp", "demo.service", text).unwrap();
    assert!(body.starts_with("# portalis-group-unit=grp:demo.service\n"));
    assert!(
        body.contains("ExecStart=/usr/local/lib/portalis/group-launchers/grp/demo.service --x\n")
    );
    assert!(script.contains("/portalis/runtime/pstratum join grp demo.service /usr/bin/demo"));
    assert!(
        expected_member_unit("grp", "demo.service", "[Service]\nExecStart=relative\n").is_err()
    );
}
