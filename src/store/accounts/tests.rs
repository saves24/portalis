use super::*;
use crate::paths::Paths;
use std::os::unix::fs::PermissionsExt;

fn fake_host_root() -> tempfile::TempDir {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path();
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("usr")).unwrap();
    fs::write(root.join("etc/passwd"), "root:x:0:0:root:/root:/bin/bash\n").unwrap();
    fs::write(root.join("etc/group"), "root:x:0:\n").unwrap();
    fs::write(root.join("etc/shadow"), "root:!:20000::::::\n").unwrap();
    fs::write(root.join("etc/gshadow"), "root:*::\n").unwrap();
    let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o755));
    temp
}

fn write_store_file(root: &Path, target: &str, content: &str) {
    let path = root.join(target.trim_start_matches('/'));
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&path, content).unwrap();
}

fn require_sysusers() {
    assert!(
        unsafe { libc::geteuid() } == 0,
        "account persistence tests require root"
    );
    assert!(
        sysusers_binary().is_ok(),
        "account persistence tests require systemd-sysusers"
    );
}

#[test]
fn sysusers_accounts_survive_purge_and_restore_runtime_directory() {
    require_sysusers();
    let host = fake_host_root();
    let paths = Paths::at(host.path());
    let store = tempfile::tempdir().unwrap();
    write_store_file(
        store.path(),
        "/usr/lib/sysusers.d/demo.conf",
        "g demo 710 -\nu demo 710:710 \"Demo Service\" /run/demo /usr/sbin/nologin\n",
    );
    let detected = RuntimeCapability {
        sysusers: vec!["/usr/lib/sysusers.d/demo.conf".into()],
        ..RuntimeCapability::default()
    };
    let prepared = prepare_store_accounts(&paths, "demo-1-abc", store.path(), &detected).unwrap();
    assert_eq!(prepared.users[0].uid, 710);
    assert_eq!(prepared.users[0].gid, 710);
    assert_eq!(prepared.groups[0].gid, 710);
    apply_store_accounts(&paths, &prepared).unwrap();

    let passwd = read_passwd(&host_file(&paths, "/etc/passwd")).unwrap();
    let user = passwd.iter().find(|row| row.name == "demo").unwrap();
    assert_eq!((user.uid, user.gid), (710, 710));
    let group = read_group(&host_file(&paths, "/etc/group"))
        .unwrap()
        .into_iter()
        .find(|row| row.name == "demo")
        .unwrap();
    assert_eq!(group.gid, 710);
    let config = fs::read_to_string(sysusers_path(&paths)).unwrap();
    assert!(config.contains("u demo 710:710"));
    assert!(config.contains("g demo 710 -"));
    assert!(host
        .path()
        .join("usr/local/lib/systemd/system/systemd-sysusers.service.d/portalis.conf")
        .is_file());

    // Simulate package purge deleting the account, then boot-time sysusers recovery.
    for (file, root_line) in [
        ("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n"),
        ("/etc/group", "root:x:0:\n"),
        ("/etc/shadow", "root:!:20000::::::\n"),
        ("/etc/gshadow", "root:*::\n"),
    ] {
        fs::write(host_file(&paths, file), root_line).unwrap();
    }
    run_sysusers(&paths).unwrap();
    let passwd = read_passwd(&host_file(&paths, "/etc/passwd")).unwrap();
    let user = passwd.iter().find(|row| row.name == "demo").unwrap();
    assert_eq!((user.uid, user.gid), (710, 710));

    let tmpfiles_dir = host.path().join("usr/local/lib/tmpfiles.d");
    fs::create_dir_all(&tmpfiles_dir).unwrap();
    fs::write(
        tmpfiles_dir.join("demo.conf"),
        "d /run/demo 0750 demo demo -\n",
    )
    .unwrap();
    let status = Command::new("systemd-tmpfiles")
        .arg(format!("--root={}", host.path().display()))
        .arg("--create")
        .arg("demo.conf")
        .status()
        .expect("systemd-tmpfiles");
    assert!(status.success());
    let metadata = fs::symlink_metadata(host.path().join("run/demo")).unwrap();
    assert_eq!(metadata.uid(), 710);
    assert_eq!(metadata.gid(), 710);
    assert_eq!(metadata.permissions().mode() & 0o777, 0o750);
}

#[test]
fn postinst_accounts_avoid_uid_conflict_rewrite_store_and_share_refs() {
    require_sysusers();
    let host = fake_host_root();
    let paths = Paths::at(host.path());
    fs::write(
        host_file(&paths, "/etc/passwd"),
        "root:x:0:0:root:/root:/bin/bash\nother:x:100:100::/:/bin/false\n",
    )
    .unwrap();
    fs::write(host_file(&paths, "/etc/group"), "root:x:0:\nother:x:100:\n").unwrap();

    let store = tempfile::tempdir().unwrap();
    write_store_file(
        store.path(),
        "/etc/passwd",
        "tinyproxy:!:100:100:Tinyproxy daemon:/run/tinyproxy:/bin/false\n",
    );
    write_store_file(store.path(), "/etc/group", "tinyproxy:x:100:\n");
    let daemon = store.path().join("usr/bin/tinyproxy");
    fs::create_dir_all(daemon.parent().unwrap()).unwrap();
    fs::write(&daemon, b"daemon").unwrap();
    std::os::unix::fs::chown(&daemon, Some(100), Some(100)).unwrap();

    let detected = RuntimeCapability::default();
    let prepared =
        prepare_store_accounts(&paths, "tinyproxy-1-aaa", store.path(), &detected).unwrap();
    let user = &prepared.users[0];
    assert_eq!(user.name, "tinyproxy");
    assert_ne!(user.uid, 100);
    assert_ne!(user.gid, 100);
    let store_passwd = fs::read_to_string(store.path().join("etc/passwd")).unwrap();
    assert!(store_passwd.contains(&format!("tinyproxy:!:{}:{}:", user.uid, user.gid)));
    let daemon_meta = fs::symlink_metadata(&daemon).unwrap();
    assert_eq!((daemon_meta.uid(), daemon_meta.gid()), (user.uid, user.gid));
    apply_store_accounts(&paths, &prepared).unwrap();

    let host_passwd = read_passwd(&host_file(&paths, "/etc/passwd")).unwrap();
    assert_eq!(
        host_passwd
            .iter()
            .find(|row| row.name == "other")
            .unwrap()
            .uid,
        100
    );
    let created = host_passwd
        .iter()
        .find(|row| row.name == "tinyproxy")
        .unwrap();
    assert_eq!((created.uid, created.gid), (user.uid, user.gid));

    // A second store shares the same account without UID drift.
    let store2 = tempfile::tempdir().unwrap();
    write_store_file(
        store2.path(),
        "/etc/passwd",
        "tinyproxy:!:100:100:Tinyproxy daemon:/run/tinyproxy:/bin/false\n",
    );
    write_store_file(store2.path(), "/etc/group", "tinyproxy:x:100:\n");
    let prepared2 =
        prepare_store_accounts(&paths, "tinyproxy-2-bbb", store2.path(), &detected).unwrap();
    assert_eq!(prepared2.users[0].uid, created.uid);
    apply_store_accounts(&paths, &prepared2).unwrap();

    release_store_accounts(&paths, "tinyproxy-1-aaa").unwrap();
    assert!(sysusers_path(&paths).exists());
    assert!(read_passwd(&host_file(&paths, "/etc/passwd"))
        .unwrap()
        .iter()
        .any(|row| row.name == "tinyproxy"));
    release_store_accounts(&paths, "tinyproxy-2-bbb").unwrap();
    assert!(!sysusers_path(&paths).exists());
    assert!(!host
        .path()
        .join("usr/local/lib/systemd/system/systemd-sysusers.service.d/portalis.conf")
        .exists());
    assert!(read_passwd(&host_file(&paths, "/etc/passwd"))
        .unwrap()
        .iter()
        .any(|row| row.name == "tinyproxy"));
}

#[test]
fn unit_user_and_group_are_integrated_from_systemd_service() {
    require_sysusers();
    let host = fake_host_root();
    let paths = Paths::at(host.path());
    let store = tempfile::tempdir().unwrap();
    let unit =
        "[Unit]\nDescription=Demo\n[Service]\nUser=demo\nGroup=demo\nExecStart=/usr/bin/demo\n";
    write_store_file(store.path(), "/usr/lib/systemd/system/demo.service", unit);
    let detected = RuntimeCapability {
        services: vec!["/usr/lib/systemd/system/demo.service".into()],
        ..RuntimeCapability::default()
    };
    let prepared = prepare_store_accounts(&paths, "demo-1-unit", store.path(), &detected).unwrap();
    assert_eq!(prepared.users.len(), 1);
    assert_eq!(prepared.groups.len(), 1);
    assert_eq!(prepared.users[0].name, "demo");
    assert_eq!(prepared.groups[0].name, "demo");
    apply_store_accounts(&paths, &prepared).unwrap();
    let passwd = read_passwd(&host_file(&paths, "/etc/passwd")).unwrap();
    let user = passwd.iter().find(|row| row.name == "demo").unwrap();
    assert_eq!(user.gid, prepared.groups[0].gid);
    assert_eq!(
        fs::read_to_string(store.path().join("usr/lib/systemd/system/demo.service")).unwrap(),
        unit
    );
}

#[test]
fn dynamic_user_unit_does_not_create_persistent_account() {
    let host = fake_host_root();
    let paths = Paths::at(host.path());
    let store = tempfile::tempdir().unwrap();
    write_store_file(
        store.path(),
        "/usr/lib/systemd/system/demo.service",
        "[Service]\nDynamicUser=yes\nUser=demo\n",
    );
    let detected = RuntimeCapability {
        services: vec!["/usr/lib/systemd/system/demo.service".into()],
        ..RuntimeCapability::default()
    };
    let prepared = prepare_store_accounts(&paths, "demo-1-dyn", store.path(), &detected).unwrap();
    assert!(prepared.is_empty());
}
