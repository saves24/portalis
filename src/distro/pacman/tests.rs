use super::*;

#[test]
fn reads_provides_sections() {
    let text = "%NAME%\nncurses\n\n%PROVIDES%\nlibncursesw.so=6-64\n\n";
    assert_eq!(
        description_field(text, "%NAME%").as_deref(),
        Some("ncurses")
    );
    assert_eq!(
        description_field(text, "%PROVIDES%").as_deref(),
        Some("libncursesw.so=6-64")
    );
}

#[test]
fn parses_depends_with_versions() {
    let dependencies = parse_dependencies(
        "Name            : app\nDepends On      : glibc  libfoo>=2\nOptional Deps   : bar\n",
    );
    assert_eq!(dependencies.len(), 2);
    assert_eq!(dependencies[0].alternatives[0].package, "glibc");
    let constraint = dependencies[1].alternatives[0].constraint.as_ref().unwrap();
    assert_eq!(constraint.op, VersionOp::AfterOrEqual);
    assert_eq!(constraint.version, "2");
}

#[test]
fn ignores_none_and_unknown_names() {
    let dependencies = parse_dependencies("Depends On      : None\n");
    assert!(dependencies.is_empty());
    assert!(parse_dependency("pkg-config>=1").is_some());
    assert!(parse_dependency("coreutils").is_some());
}

#[test]
fn accepts_versioned_dependency_text() {
    let (package, operator, version) = split_version("libfoo>=1.2-3");
    assert_eq!(
        (package, operator, version),
        ("libfoo", Some(">="), Some("1.2-3"))
    );
}
