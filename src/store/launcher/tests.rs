use super::*;

#[test]
fn pstratum_launcher_uses_host_view_configuration() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(dir.path().join("usr")).expect("usr");
    let config = pstratum_config(dir.path(), "/usr/bin/tool");
    assert_eq!(config.protocol, PSTRATUM_PROTOCOL);
    assert_eq!(config.root, dir.path().to_string_lossy().to_string());
    assert_eq!(config.target, "/usr/bin/tool");
    let selection = RuntimeSelection {
        path: std::path::PathBuf::from("/portalis/runtime/pstratum"),
        version: Some("test".into()),
        root_override: None,
    };
    let text =
        pstratum_script(&selection, "work", "tool", dir.path(), "/usr/bin/tool").expect("script");
    assert!(text.contains("PORTALIS_PSTRATUM_CONFIG"), "{text}");
    assert!(text.contains("\"protocol\": 1"), "{text}");
    assert!(
        text.contains("pstratum reads one structured config"),
        "{text}"
    );
    assert!(!text.contains("exec </dev/null"), "{text}");
    assert!(!text.contains("mounts"), "{text}");
    assert!(!text.contains("namespace"), "{text}");
}

#[test]
fn shell_literals_escape_single_quotes_in_custom_paths() {
    assert_eq!(shell_quote("/tmp/a'b"), "'/tmp/a'\\''b'");
}

#[test]
fn refuses_a_symlinked_system_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(dir.path().join("usr")).expect("usr");
    std::os::unix::fs::symlink("/", dir.path().join("etc")).expect("etc");
    let error = validate_root_layout(dir.path()).expect_err("a symlinked /etc was accepted");
    assert!(format!("{error:#}").contains("symlinked /etc"));
}
