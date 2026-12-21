use super::control_field;

#[test]
fn joins_multiline_dependency_fields() {
    let control = "Package: app\nVersion: 1.0\nDepends: libc6 (>= 2.34),\n libtinfo6\n";
    assert_eq!(
        control_field(control, "Depends").as_deref(),
        Some("libc6 (>= 2.34), libtinfo6")
    );
}

#[test]
fn ignores_continuations_of_other_fields() {
    let control = "Package: app\nVersion: 1.0\nDescription: first\n second\n";
    assert_eq!(control_field(control, "Version").as_deref(), Some("1.0"));
    assert_eq!(control_field(control, "Depends"), None);
}
