use super::*;
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn shared_view_is_idempotent_and_releases_mounts() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let work = tempfile::tempdir().unwrap();
    fs::set_permissions(work.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let root = work.path().join("portalis/stores/app/app-1@abc");
    fs::create_dir_all(root.join("usr/bin")).unwrap();
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("var/lib")).unwrap();
    fs::create_dir_all(work.path().join("portalis/runtime")).unwrap();
    let previous = std::env::var_os("PORTALIS_ROOT");
    std::env::set_var("PORTALIS_ROOT", work.path());
    ensure_shared(&root).unwrap();
    let dir = crate::protocol::store_view_dir(&root);
    assert!(is_mountpoint(&dir.join("usr")));
    assert!(is_mountpoint(&dir.join("etc")));
    assert!(is_mountpoint(&dir.join("var")));
    ensure_shared(&root).unwrap();
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let root = root.clone();
            std::thread::spawn(move || ensure_shared(&root))
        })
        .collect();
    for handle in handles {
        handle.join().unwrap().unwrap();
    }
    let state_file = dir.join(VIEW_STATE_FILE);
    fs::remove_file(&state_file).unwrap();
    ensure_shared(&root).unwrap();
    assert!(state_file.exists());
    let error = verify_prepared(&root).unwrap_err().to_string();
    assert!(
        error.contains("not mounted") || error.contains("does not reference"),
        "{error}"
    );
    release_shared(&root).unwrap();
    assert!(!is_mountpoint(&dir.join("usr")));
    assert!(!dir.exists());
    match previous {
        Some(value) => std::env::set_var("PORTALIS_ROOT", value),
        None => std::env::remove_var("PORTALIS_ROOT"),
    }
}

#[test]
fn dependency_layers_are_merged_read_only_with_app_precedence() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let work = tempfile::tempdir().unwrap();
    fs::set_permissions(work.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let app = work.path().join("portalis/stores/app/app-1-test");
    let dep = work.path().join("portalis/stores/dep/dep-1-test");
    fs::create_dir_all(app.join("usr/bin")).unwrap();
    fs::create_dir_all(app.join("etc")).unwrap();
    fs::create_dir_all(dep.join("usr/bin")).unwrap();
    fs::create_dir_all(dep.join("usr/lib")).unwrap();
    fs::write(app.join("usr/bin/app"), b"app").unwrap();
    fs::write(dep.join("usr/bin/app"), b"dep").unwrap();
    fs::write(dep.join("usr/lib/libdep.so"), b"dep-lib").unwrap();
    fs::write(
        app.join("manifest.json"),
        br#"{"id":"app-1-test","dependency_layers":[{"store_id":"dep-1-test"}]}"#,
    )
    .unwrap();
    fs::write(dep.join("manifest.json"), br#"{"id":"dep-1-test"}"#).unwrap();
    let previous = std::env::var_os("PORTALIS_ROOT");
    std::env::set_var("PORTALIS_ROOT", work.path());
    let result = (|| -> Result<()> {
        ensure_shared(&app)?;
        let dir = crate::protocol::store_view_dir(&app);
        assert_eq!(fs::read(dir.join("usr/bin/app")).unwrap(), b"app");
        assert_eq!(fs::read(dir.join("usr/lib/libdep.so")).unwrap(), b"dep-lib");
        assert!(fs::write(dir.join("usr/lib/libdep.so"), b"write").is_err());
        let state = fs::read_to_string(dir.join(VIEW_STATE_FILE)).unwrap();
        assert!(state.contains("dep-1-test"));
        release_shared(&app)?;
        Ok(())
    })();
    match previous {
        Some(value) => std::env::set_var("PORTALIS_ROOT", value),
        None => std::env::remove_var("PORTALIS_ROOT"),
    }
    result.unwrap();
}

#[test]
fn undeclared_dependency_conflict_fails_closed() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let work = tempfile::tempdir().unwrap();
    fs::set_permissions(work.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let app = work.path().join("portalis/stores/app/app-1-conflict");
    let dep1 = work.path().join("portalis/stores/dep1/dep1-1");
    let dep2 = work.path().join("portalis/stores/dep2/dep2-1");
    for dir in [&app, &dep1, &dep2] {
        fs::create_dir_all(dir.join("usr/lib")).unwrap();
    }
    fs::write(dep1.join("usr/lib/libx.so"), b"one").unwrap();
    fs::write(dep2.join("usr/lib/libx.so"), b"two").unwrap();
    fs::write(
        app.join("manifest.json"),
        br#"{"id":"app-1-conflict","plan":{"entries":[]},"dependency_layers":[{"store_id":"dep1-1"},{"store_id":"dep2-1"}]}"#,
    )
    .unwrap();
    fs::write(
        dep1.join("manifest.json"),
        br#"{"id":"dep1-1","plan":{"entries":[{"target":"/usr/lib/libx.so","mode":420,"kind":{"File":{"sha256":"x"}}}]}}"#,
    )
    .unwrap();
    fs::write(
        dep2.join("manifest.json"),
        br#"{"id":"dep2-1","plan":{"entries":[{"target":"/usr/lib/libx.so","mode":420,"kind":{"File":{"sha256":"y"}}}]}}"#,
    )
    .unwrap();
    let previous = std::env::var_os("PORTALIS_ROOT");
    std::env::set_var("PORTALIS_ROOT", work.path());
    let error = ensure_shared(&app).unwrap_err().to_string();
    match previous {
        Some(value) => std::env::set_var("PORTALIS_ROOT", value),
        None => std::env::remove_var("PORTALIS_ROOT"),
    }
    assert!(error.contains("conflict"), "{error}");
}

#[test]
fn dependency_var_is_read_only_and_upperdir_stays_in_application_store() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let work = tempfile::tempdir().unwrap();
    fs::set_permissions(work.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let app = work.path().join("portalis/stores/app/app-var-test");
    let dep = work.path().join("portalis/stores/dep/dep-var-test");
    fs::create_dir_all(app.join("var/lib/app")).unwrap();
    fs::create_dir_all(dep.join("var/lib/dep")).unwrap();
    fs::write(app.join("var/lib/app/keep"), b"app-data").unwrap();
    fs::write(dep.join("var/lib/dep/file"), b"dep-data").unwrap();
    fs::write(
        app.join("manifest.json"),
        br#"{"id":"app-var-test","plan":{"entries":[]},"dependency_layers":[{"store_id":"dep-var-test"}]}"#,
    )
    .unwrap();
    fs::write(dep.join("manifest.json"), br#"{"id":"dep-var-test"}"#).unwrap();
    let previous = std::env::var_os("PORTALIS_ROOT");
    std::env::set_var("PORTALIS_ROOT", work.path());
    let result = (|| -> Result<()> {
        ensure_shared(&app)?;
        let dir = crate::protocol::store_view_dir(&app);
        assert_eq!(fs::read(dir.join("var/lib/app/keep")).unwrap(), b"app-data");
        assert_eq!(fs::read(dir.join("var/lib/dep/file")).unwrap(), b"dep-data");
        fs::write(dir.join("var/lib/dep/file"), b"app-override").unwrap();
        fs::write(dir.join("var/lib/app/new"), b"new-data").unwrap();
        assert_eq!(fs::read(dep.join("var/lib/dep/file")).unwrap(), b"dep-data");
        assert_eq!(
            fs::read(app.join("var/lib/dep/file")).unwrap(),
            b"app-override"
        );
        assert_eq!(fs::read(app.join("var/lib/app/new")).unwrap(), b"new-data");
        release_shared(&app)?;
        assert!(!dir.exists());
        Ok(())
    })();
    match previous {
        Some(value) => std::env::set_var("PORTALIS_ROOT", value),
        None => std::env::remove_var("PORTALIS_ROOT"),
    }
    result.unwrap();
}

#[test]
fn overlay_option_limit_is_fail_closed() {
    let exact = format!("lowerdir={}", "a".repeat(3800 - "lowerdir=".len()));
    assert!(super::overlay_option_bytes(&exact).is_ok());
    let too_long = format!("lowerdir={}", "a".repeat(3801 - "lowerdir=".len()));
    assert!(super::overlay_option_bytes(&too_long).is_err());
}
