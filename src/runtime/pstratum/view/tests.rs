use super::*;

#[test]
fn work_base_prefers_runtime_directory() {
    let work = tempfile::tempdir().expect("tempdir");
    let root = work.path().join("portalis/stores/app/v1");
    std::fs::create_dir_all(&root).expect("root");
    let runtime = work.path().join("portalis/runtime");
    std::fs::create_dir_all(&runtime).expect("runtime");
    assert_eq!(work_base(&root).expect("base"), runtime);
}

#[test]
fn work_base_falls_back_to_store_group() {
    let work = tempfile::tempdir().expect("tempdir");
    let root = work.path().join("portalis/stores/app/v1");
    std::fs::create_dir_all(&root).expect("root");
    assert_eq!(
        work_base(&root).expect("base"),
        work.path().join("portalis/stores/app")
    );
}
