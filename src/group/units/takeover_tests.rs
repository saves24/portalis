use super::*;
use std::collections::BTreeSet;

#[test]
fn group_can_take_over_a_member_store_unit_only() {
    let temp = tempfile::tempdir().unwrap();
    let paths = Paths::at(temp.path());
    let dir = paths.under_path(Path::new(UNIT_DIR));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("demo.service"),
        "# portalis-store-id=abc123\n[Service]\n",
    )
    .unwrap();
    assert!(check_unit_slot(&paths, "g", "demo.service").is_err());
    let allowed: BTreeSet<String> = ["abc123".to_string()].into();
    assert!(check_unit_slot_with(&paths, "g", "demo.service", &allowed).is_ok());
    let other: BTreeSet<String> = ["other".to_string()].into();
    assert!(check_unit_slot_with(&paths, "g", "demo.service", &other).is_err());
}
