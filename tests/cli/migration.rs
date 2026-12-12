use super::*;

#[test]
fn a_read_only_command_refuses_to_migrate_a_split_root() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = fixture(
        &sb,
        "migrated",
        "1.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/bin && cp payload.txt $DESTDIR$PREFIX/bin/migrated",
    );
    sb.ok(&["install", archive.to_str().expect("archive path")]);

    let new_root = sb.root.join("var/portalis");
    let old_state = sb.root.join("var/lib/portalis");
    let old_db = sb.root.join("var/db/portalis");
    let old_logs = sb.root.join("var/log/portalis/builds");
    fs::create_dir_all(sb.root.join("var/db")).expect("legacy database parent");
    fs::create_dir_all(sb.root.join("var/lib")).expect("legacy state parent");
    fs::create_dir_all(sb.root.join("var/log/portalis")).expect("legacy log parent");
    fs::rename(new_root.join("db"), &old_db).expect("move database");
    fs::rename(new_root.join("state"), &old_state).expect("move state");
    for directory in ["backup", "containers", "host-deps"] {
        fs::rename(new_root.join(directory), old_state.join(directory)).expect("move state child");
    }
    for entry in fs::read_dir(new_root.join("journals")).expect("journals") {
        let entry = entry.expect("journal entry");
        fs::rename(entry.path(), old_state.join(entry.file_name())).expect("move journal");
    }
    fs::remove_dir(new_root.join("journals")).expect("remove empty journals directory");
    fs::rename(new_root.join("builds"), &old_logs).expect("move build logs");
    fs::remove_dir_all(&new_root).expect("remove new root");

    let out = sb.run(&["ls"]);
    assert!(
        !out.status.success(),
        "a read-only command migrated the legacy layout\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("legacy Portalis data must be migrated"),
        "the refusal did not explain the required write command: {stderr}"
    );
    assert!(
        old_state.exists() && old_db.exists() && old_logs.exists(),
        "a read-only command moved legacy data"
    );
    assert!(
        !new_root.exists(),
        "a read-only command recreated the new layout"
    );
}
