use super::*;
use std::os::unix::fs::PermissionsExt;

fn executable(path: &Path, body: &[u8]) {
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn accepts_a_host_elf_executable_and_script() {
    assert!(validate_group_target("/bin/sh").is_ok());
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("script");
    executable(&script, b"#!/bin/sh\nexit 0\n");
    assert!(validate_group_target(script.to_str().unwrap()).is_ok());
}

#[test]
fn rejects_non_elf_files_missing_interpreters_and_abnormal_paths() {
    let dir = tempfile::tempdir().unwrap();
    let garbage = dir.path().join("garbage");
    executable(&garbage, b"not an executable file\n");
    let error = validate_group_target(garbage.to_str().unwrap()).unwrap_err();
    assert!(
        format!("{error:#}").contains("not an executable ELF"),
        "{error:#}"
    );
    let missing = dir.path().join("missing-interp");
    executable(&missing, b"#!/nonexistent/interpreter-xyz\n");
    assert!(validate_group_target(missing.to_str().unwrap()).is_err());
    assert!(validate_group_target("bin/sh").is_err());
    assert!(validate_group_target("/usr/../bin/sh").is_err());
    assert!(validate_group_target("/nonexistent/tool").is_err());
}
