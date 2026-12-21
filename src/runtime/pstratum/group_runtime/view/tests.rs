use super::*;

#[test]
fn unmount_removes_only_its_own_workdir() {
    let temp = tempfile::tempdir().unwrap();
    let workdir = temp.path().join(".var-work-1234");
    std::fs::create_dir_all(workdir.join("work")).unwrap();
    let mounts = ViewMounts {
        dirs: Vec::new(),
        var: false,
        var_work: Some(workdir.clone()),
    };
    unmount_group_view(&mounts);
    assert!(!workdir.exists());
    assert!(temp.path().is_dir());
}
