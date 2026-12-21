use super::*;

#[test]
fn the_workspace_is_mounted_at_a_stable_root() {
    let root = tempfile::tempdir().expect("tempdir");
    let work = root.path().join("work");
    let source = work.join("src");
    std::fs::create_dir_all(&source).expect("source dir");
    let policy = SandboxPolicy {
        network: false,
        writable: vec![work.to_string_lossy().into_owned()],
        read: Vec::new(),
        deps: Vec::new(),
        workspace: Some(work.clone()),
    };
    let arguments = workspace_arguments(&source, Some(&policy), None).expect("arguments");
    let work_text = work.to_string_lossy().to_string();
    assert!(
        arguments.iter().any(|value| value == &work_text),
        "{arguments:?}"
    );
    assert!(
        arguments.iter().any(|value| value == "/build"),
        "{arguments:?}"
    );
    assert!(
        arguments.iter().any(|value| value == "/build/src"),
        "{arguments:?}"
    );
}
