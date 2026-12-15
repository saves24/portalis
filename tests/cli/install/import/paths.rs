use super::*;

#[test]
fn an_imported_link_into_the_live_root_keeps_its_form() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    // the target lives in the target root, supplied by another package
    fs::create_dir_all(sb.root.join("usr/lib")).expect("live lib");
    fs::write(sb.root.join("usr/lib/libx.so.6"), "elf\n").expect("soname in the live root");
    let src = sb.root.join("fixtures/linker");
    fs::create_dir_all(src.join("usr/lib")).expect("lib");
    std::os::unix::fs::symlink("/usr/lib/libx.so.6", src.join("usr/lib/libx.so")).expect("link");
    fs::write(src.join("usr/lib/libx.so.7"), "elf\n").expect("a file of this package");
    let archive = sb.root.join("fixtures/linker-1.0.tar");
    assert!(
        Command::new("tar")
            .arg("-cf")
            .arg(&archive)
            .arg("-C")
            .arg(&src)
            .arg("usr")
            .status()
            .expect("tar")
            .success(),
        "tar failed"
    );
    write_unverified_recipe(&sb, "linker", "1.0", &archive);

    sb.ok(&["install", archive.to_str().unwrap()]);

    let store = fs::read_dir(sb.root.join("portalis/store"))
        .expect("store")
        .flatten()
        .map(|entry| entry.path())
        .find(|path| path.is_dir())
        .expect("a store directory");
    let target = fs::read_link(store.join("usr/lib/libx.so")).expect("store link");
    assert_eq!(
        target,
        Path::new("/usr/lib/libx.so.6"),
        "a link into the target root was rewritten: {}",
        target.display()
    );
}

#[test]
fn a_link_to_a_shared_temporary_directory_is_refused() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let source = sb.root.join("fixtures/link-target");
    fs::create_dir_all(source.join("usr/bin")).expect("link source");
    let target = format!("/tmp/portalis-shared-{}", std::process::id());
    std::os::unix::fs::symlink(&target, source.join("usr/bin/evil")).expect("link");
    let archive = sb.root.join("fixtures/link-target-1.0.tar");
    assert!(
        Command::new("tar")
            .arg("-cf")
            .arg(&archive)
            .arg("-C")
            .arg(&source)
            .arg("usr")
            .status()
            .expect("tar")
            .success(),
        "tar failed"
    );
    fs::write(
        sb.recipe_dir().join("link-target.port"),
        format!(
            "package.name = link-target\npackage.version = 1.0\n\
             package.allow_unverified = true\n\
         source.kind = binary\nsource.file = link-target-1.0.tar\n\
             source.sha256 = {}\ninstall.prefix = /\n",
            sha256_file(&archive)
        ),
    )
    .expect("recipe");

    let out = sb.run(&["install", archive.to_str().unwrap()]);
    assert!(
        !out.status.success(),
        "an unsafe link was installed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !sb.root.join("usr/bin/evil").exists(),
        "the unsafe link reached the live tree"
    );
}

#[test]
fn a_link_to_a_host_configuration_file_is_refused() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let source = sb.root.join("fixtures/host-config");
    fs::create_dir_all(source.join("usr/bin")).expect("link source");
    std::os::unix::fs::symlink("/etc/hosts", source.join("usr/bin/hosts-link")).expect("link");
    let archive = sb.root.join("fixtures/host-config-1.0.tar");
    assert!(
        Command::new("tar")
            .arg("-cf")
            .arg(&archive)
            .arg("-C")
            .arg(&source)
            .arg("usr")
            .status()
            .expect("tar")
            .success(),
        "tar failed"
    );
    fs::write(
        sb.recipe_dir().join("host-config.port"),
        format!(
            "package.name = host-config\npackage.version = 1.0\n\
             package.allow_unverified = true\n\
         source.kind = binary\nsource.file = host-config-1.0.tar\n\
             source.sha256 = {}\ninstall.prefix = /\n",
            sha256_file(&archive)
        ),
    )
    .expect("recipe");

    let out = sb.run(&["install", archive.to_str().unwrap()]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !out.status.success(),
        "a link to a host configuration file was installed:\n{text}"
    );
    assert!(
        !sb.root.join("usr/bin/hosts-link").exists(),
        "the host link reached the live tree"
    );
    assert!(
        text.contains("protected host path")
            || text.contains("host-sensitive")
            || text.contains("reserved for the host or manager"),
        "the refusal did not name the protected target:\n{text}"
    );
}

#[test]
fn a_rejected_local_import_leaves_no_temporary_directory() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let temp = sb.root.join("tmp");
    fs::create_dir_all(&temp).expect("temp dir");
    let archive = raw_deb(
        &sb,
        "localrefused_1.0_amd64.deb",
        &[("usr/bin/x", b"binary\n".as_slice(), 0o755)],
    );
    let before = fs::read_dir(&temp).expect("list").count();
    let out = {
        let mut command = sb.command();
        command.env("TMPDIR", &temp);
        command.env("PORTALIS_LOCAL", "1");
        command
            .args(["install", archive.to_str().unwrap()])
            .output()
            .expect("running portalis")
    };
    assert!(
        !out.status.success(),
        "--local on a prebuilt package was accepted"
    );
    let after = fs::read_dir(&temp).expect("list").count();
    assert_eq!(
        before,
        after,
        "the refused import left {} temporary entries behind",
        after - before
    );
}

#[test]
fn an_import_with_a_privileged_file_is_refused_without_a_flag() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = raw_deb(
        &sb,
        "privileged_1.0_amd64.deb",
        &[("usr/bin/helper", b"binary\n".as_slice(), 0o4755)],
    );
    let out = sb.run(&["install", archive.to_str().unwrap()]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !out.status.success(),
        "an import carrying a privileged bit was accepted:\n{text}"
    );
    assert!(
        text.contains("privileged files"),
        "the refusal did not explain the privileged file:\n{text}"
    );
    assert!(
        !sb.root.join("usr/bin/helper").exists(),
        "the refused import left a privileged file behind"
    );
}

#[test]
fn an_import_leaves_no_temporary_file_behind() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let temp = sb.root.join("tmp");
    fs::create_dir_all(&temp).expect("temp dir");
    let archive = raw_deb(
        &sb,
        "cleanly_1.0_amd64.deb",
        &[("usr/bin/clean", b"binary\n".as_slice(), 0o755)],
    );
    write_unverified_recipe(&sb, "cleanly", "1.0", &archive);
    let before = fs::read_dir(&temp).expect("list").count();
    sb.ok_env(
        &["install", archive.to_str().unwrap()],
        &[("TMPDIR", temp.to_str().unwrap())],
    );
    let after = fs::read_dir(&temp).expect("list").count();
    assert_eq!(
        before,
        after,
        "the import left {} file(s) in {}",
        after - before,
        temp.display()
    );
}
