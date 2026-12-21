use super::*;

#[test]
fn parses_a_minimal_main_declaration() {
    let declaration = parse(
            "schema = 1\nname = \"demo\"\nrole = \"main\"\nrequired = \"app-core libs\"\noptional = \"docs\"\nunits = \"demo.service\"\n",
        )
        .unwrap();
    assert_eq!(declaration.name, "demo");
    assert_eq!(declaration.role, Role::Main);
    assert_eq!(declaration.required, vec!["app-core", "libs"]);
    assert_eq!(declaration.optional, vec!["docs"]);
    assert_eq!(declaration.units, vec!["demo.service"]);
}

#[test]
fn rejects_unknown_keys_and_double_role_entries() {
    assert!(parse("schema = 1\nname = \"demo\"\nrole = \"main\"\nbogus = 1\n").is_err());
    assert!(parse(
        "schema = 1\nname = \"demo\"\nrole = \"main\"\nrequired = \"a\"\noptional = \"a\"\n"
    )
    .is_err());
    assert!(parse("schema = 1\nname = \"demo\"\nrole = \"support\"\nrequired = \"a\"\n").is_err());
    assert!(parse("schema = 1\nname = \"demo\"\nrole = \"main\"\n").is_err());
}

#[test]
fn rejects_unsafe_group_names() {
    assert!(parse("schema = 1\nname = \"../demo\"\nrole = \"main\"\nrequired = \"a\"\n").is_err());
    assert!(parse("schema = 1\nname = \"Demo\"\nrole = \"main\"\nrequired = \"a\"\n").is_err());
}
