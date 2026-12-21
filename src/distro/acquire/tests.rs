use super::*;

#[test]
fn apt_exact_constraint_pins_the_package_version() {
    let constraint = VersionConstraint {
        op: VersionOp::Exactly,
        version: "1.2-3".into(),
    };
    assert_eq!(apt_spec("demo", Some(&constraint)), "demo=1.2-3");
    assert_eq!(apt_spec("demo", None), "demo");
}
