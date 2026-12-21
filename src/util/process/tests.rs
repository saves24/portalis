use super::run::capture_unprivileged;
use super::sandbox::prepare_workspace_dir;
use super::trusted_program_in;

#[test]
fn a_package_symlink_is_not_a_trusted_program() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().expect("tempdir");
    let link = dir.path().join("true");
    symlink("/usr/bin/true", &link).expect("symlink");
    assert!(
        trusted_program_in(&[dir.path()], "true").is_none(),
        "a symlink shim was accepted as a trusted helper"
    );
}

#[test]
fn a_workspace_link_is_refused_before_permissions_change() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = std::env::temp_dir().join(format!(
        "portalis-workspace-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("scratch directory");
    let target = dir.join("target");
    std::fs::create_dir(&target).expect("target");
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).expect("target mode");
    let link = dir.join(".tmp");
    symlink(&target, &link).expect("link");

    assert!(
        prepare_workspace_dir(&link, None).is_err(),
        "a workspace symlink was accepted"
    );
    let mode = std::fs::symlink_metadata(&target)
        .expect("target metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o755, "the target permissions changed");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_step_that_writes_past_the_pipe_buffer_still_finishes() {
    let dir = std::env::temp_dir().join(format!("portalis-capture-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch directory");
    let args = vec![
        "-c".to_string(),
        "i=0; while [ $i -lt 20000 ]; do echo line-$i; i=$((i+1)); done".to_string(),
    ];
    let output = capture_unprivileged("/bin/sh", &args, &dir, None).expect("the step finished");
    assert!(output.status.success(), "the step failed");
    assert!(
        output.stdout.len() > 128 * 1024,
        "output was truncated: {} bytes",
        output.stdout.len()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn jobs_scale_with_cores_and_available_memory_headroom() {
    use super::jobs_for;
    const GIB: u64 = 1024 * 1024 * 1024;
    assert_eq!(jobs_for(4, Some(6 * GIB)), 4);
    assert_eq!(jobs_for(8, Some(2 * GIB)), 3);
    assert_eq!(jobs_for(4, Some(400 * 1024 * 1024)), 1);
    assert_eq!(jobs_for(4, None), 2);
    assert_eq!(jobs_for(0, Some(6 * GIB)), 1);
}

#[test]
fn jobs_formula_avoids_u64_saturation_error() {
    use super::jobs_for;
    let core_bound = jobs_for(4, Some(u64::MAX));
    assert_eq!(core_bound, 4);
    let boundary = 512 * 1024 * 1024u64;
    assert_eq!(jobs_for(8, Some(boundary)), 1);
    assert_eq!(jobs_for(8, Some(boundary * 2)), 1);
    assert_eq!(jobs_for(8, Some(boundary * 3)), 2);
}

#[test]
fn cgroup_v2_memory_cpu_and_cpuset_inputs_are_read_correctly() {
    use super::{cpu_limit_from_dirs, cpuset_limit_from_dirs, memory_limit_from_dirs};
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("memory.max"), "1073741824\n").unwrap();
    std::fs::write(dir.path().join("memory.current"), "268435456\n").unwrap();
    std::fs::write(dir.path().join("cpu.max"), "250000 100000\n").unwrap();
    std::fs::write(dir.path().join("cpuset.cpus.effective"), "0-1,3\n").unwrap();
    let dirs = vec![dir.path().to_path_buf()];
    assert_eq!(
        memory_limit_from_dirs(&dirs, true),
        Some(1024 * 1024 * 1024 - 256 * 1024 * 1024)
    );
    assert_eq!(cpu_limit_from_dirs(&dirs, true), Some(2));
    assert_eq!(cpuset_limit_from_dirs(&dirs, true), Some(3));
    std::fs::write(dir.path().join("cpu.max"), "max 100000\n").unwrap();
    assert_eq!(cpu_limit_from_dirs(&dirs, true), None);
}

#[test]
fn cgroup_v1_memory_and_cpu_inputs_are_read_correctly() {
    use super::{cpu_limit_from_dirs, memory_limit_from_dirs};
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("memory.limit_in_bytes"), "536870912\n").unwrap();
    std::fs::write(dir.path().join("memory.usage_in_bytes"), "134217728\n").unwrap();
    std::fs::write(dir.path().join("cpu.cfs_quota_us"), "150000\n").unwrap();
    std::fs::write(dir.path().join("cpu.cfs_period_us"), "100000\n").unwrap();
    let dirs = vec![dir.path().to_path_buf()];
    assert_eq!(
        memory_limit_from_dirs(&dirs, false),
        Some(512 * 1024 * 1024 - 128 * 1024 * 1024)
    );
    assert_eq!(cpu_limit_from_dirs(&dirs, false), Some(1));
    std::fs::write(dir.path().join("cpu.cfs_quota_us"), "-1\n").unwrap();
    assert_eq!(cpu_limit_from_dirs(&dirs, false), None);
}

#[test]
fn cpu_list_parser_handles_ranges_and_lists() {
    use super::parse_cpu_list;
    assert_eq!(parse_cpu_list("0-3"), Some(4));
    assert_eq!(parse_cpu_list("0-1,3,8-9"), Some(5));
    assert_eq!(parse_cpu_list(""), None);
    assert_eq!(parse_cpu_list("3-1"), None);
}
