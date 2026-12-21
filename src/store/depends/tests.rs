use super::*;

#[test]
fn parses_an_empty_field() {
    assert_eq!(parse_depends("  ").unwrap(), Vec::new());
}

#[test]
fn parses_plain_and_versioned_dependencies() {
    let deps = parse_depends("libc6 (>= 2.34), zlib1g").unwrap();
    assert_eq!(deps.len(), 2);
    assert_eq!(deps[0].alternatives[0].package, "libc6");
    assert_eq!(
        deps[0].alternatives[0].constraint,
        Some(VersionConstraint {
            op: VersionOp::AfterOrEqual,
            version: "2.34".into()
        })
    );
    assert_eq!(deps[1].alternatives[0].package, "zlib1g");
    assert_eq!(deps[1].alternatives[0].constraint, None);
}

#[test]
fn parses_alternatives() {
    let deps = parse_depends("default-mta | mail-transport-agent").unwrap();
    assert_eq!(deps.len(), 1);
    assert_eq!(
        deps[0]
            .alternatives
            .iter()
            .map(|item| item.package.as_str())
            .collect::<Vec<_>>(),
        vec!["default-mta", "mail-transport-agent"]
    );
}

#[test]
fn keeps_architecture_qualifiers_and_restrictions() {
    let deps = parse_depends("python3:any [amd64 !i386]").unwrap();
    let alternative = &deps[0].alternatives[0];
    assert_eq!(alternative.package, "python3:any");
    assert_eq!(alternative.architectures, vec!["amd64", "!i386"]);
}

#[test]
fn parses_build_profiles() {
    let deps = parse_depends("libssl-dev <!nocheck>").unwrap();
    assert_eq!(deps[0].alternatives[0].profiles, vec!["!nocheck"]);
}

#[test]
fn parses_all_version_operators() {
    for (text, op) in [
        ("a (<< 1)", VersionOp::StrictlyBefore),
        ("a (<= 1)", VersionOp::BeforeOrEqual),
        ("a (= 1)", VersionOp::Exactly),
        ("a (>= 1)", VersionOp::AfterOrEqual),
        ("a (>> 1)", VersionOp::StrictlyAfter),
    ] {
        let parsed = parse_depends(text).unwrap();
        let constraint = parsed[0].alternatives[0].constraint.clone().unwrap();
        assert_eq!(constraint.op, op);
    }
}

#[test]
fn rejects_missing_names_and_unbalanced_text() {
    assert!(parse_depends(" (>= 1)").is_err());
    assert!(parse_depends("foo (>= 1").is_err());
    assert!(parse_depends("foo,,bar").is_err());
    assert!(parse_depends("foo || bar").is_err());
}

#[test]
fn rejects_invalid_package_names() {
    assert!(parse_depends("-bad").is_err());
    assert!(parse_depends("bad/name").is_err());
    assert!(parse_depends("bad:").is_err());
}

#[test]
fn applies_architecture_and_build_profile_restrictions() {
    let parsed = parse_depends("foo [amd64 !i386] <!nocheck>").unwrap();
    let alternative = &parsed[0].alternatives[0];
    let profiles = std::collections::BTreeSet::new();
    assert!(applies_to(alternative, "amd64", &profiles));
    assert!(!applies_to(alternative, "i386", &profiles));
    let profiles = ["nocheck".to_string()].into_iter().collect();
    assert!(!applies_to(alternative, "amd64", &profiles));
}
