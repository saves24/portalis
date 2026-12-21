use super::*;

#[test]
fn matches_whitelisted_directories_by_path_component() {
    for directory in COMMAND_DIRECTORIES {
        assert!(is_command_path(&format!("{directory}/tool")));
        assert!(!is_command_path(&format!("{directory}2/tool")));
        assert!(!is_command_path(directory));
    }
    assert!(is_command_path("/usr/bin/nested/tool"));
    assert!(is_command_path("/usr/games/cowsay"));
    assert!(is_command_path("/usr/libexec/tool"));
    assert!(is_command_path("/opt/bin/tool"));
    assert!(!is_command_path("/usr/lib/tool"));
    assert!(!is_command_path("usr/bin/tool"));
}

#[test]
fn keeps_the_expected_whitelist() {
    assert_eq!(
        COMMAND_DIRECTORIES,
        [
            "/usr/bin",
            "/usr/sbin",
            "/usr/local/bin",
            "/usr/local/sbin",
            "/usr/libexec",
            "/usr/local/libexec",
            "/usr/games",
            "/opt",
            "/bin",
            "/sbin",
        ]
    );
}
