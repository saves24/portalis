use super::has_parent_component;

#[test]
fn a_double_dot_inside_a_name_is_not_a_parent_component() {
    assert!(!has_parent_component("foo..bar"));
    assert!(has_parent_component(".."));
    assert!(has_parent_component("dir/../file"));
    assert!(has_parent_component("/usr/../etc"));
}
