use super::*;

#[test]
fn rewrites_exec_start_and_adds_group_dependencies() {
    let text = "[Unit]\nDescription=demo\n[Service]\nExecStart=/usr/bin/demo --flag value\n";
    let rewritten = rewrite_unit(
        "demo",
        "demo.service",
        text,
        "/usr/local/lib/portalis/group-launchers/demo/demo.service",
    )
    .unwrap();
    assert!(rewritten.starts_with("# portalis-group-unit=demo:demo.service\n"));
    assert!(rewritten.contains("Wants=portalis-group-demo.service\n"));
    assert!(rewritten.contains("After=portalis-group-demo.service\n"));
    assert!(rewritten.contains(
        "ExecStart=/usr/local/lib/portalis/group-launchers/demo/demo.service --flag value\n"
    ));
    assert_eq!(exec_start_commands(text).unwrap(), vec!["/usr/bin/demo"]);
    let script = group_launcher_script("demo", "demo.service", "/usr/bin/demo");
    assert!(script.contains("/portalis/runtime/pstratum join demo demo.service /usr/bin/demo"));
    assert!(!script.contains("pgroup"));
    let broker = broker_unit_body("demo");
    assert!(broker.contains("/portalis/runtime/pstratum broker demo"));
    assert!(!broker.contains("/usr/lib/portalis/pgroup"));
}

#[test]
fn identifies_owned_units() {
    let body = b"# portalis-group-unit=demo:demo.service\n[Service]\n";
    assert_eq!(
        owner_of_body(body),
        Some(Owner::Group {
            group: "demo".into(),
            name: "demo.service".into()
        })
    );
    let store = b"# portalis-store-id=abc\n[Service]\n";
    assert_eq!(owner_of_body(store), Some(Owner::Store("abc".into())));
    assert_eq!(owner_of_body(b"[Service]\n"), Some(Owner::Foreign));
}
