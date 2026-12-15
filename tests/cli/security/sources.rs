use super::*;

#[test]
fn an_archive_without_a_recipe_is_imported() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = raw_archive(
        &sb,
        "thing-1.2.0-x86_64.tar",
        &[
            ("usr/bin/thing", b"#!/bin/sh\necho thing\n"),
            ("usr/share/thing/data.txt", b"data\n"),
        ],
    );
    let _ = sb.ok(&["install", archive.to_str().unwrap()]);
    assert!(
        sb.root.join("usr/bin/thing").exists(),
        "the imported archive did not install its payload"
    );
}

#[test]
fn a_source_archive_without_a_recipe_is_imported_and_installed() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let top = "auto-1.0";
    let src = sb.root.join("fixtures").join(top);
    fs::create_dir_all(&src).expect("fixture source");
    fs::write(src.join("configure"), "#!/bin/sh\n:\n").expect("configure");
    use std::os::unix::fs::PermissionsExt;
    let mut mode = fs::metadata(src.join("configure"))
        .expect("configure metadata")
        .permissions();
    mode.set_mode(0o755);
    fs::set_permissions(src.join("configure"), mode).expect("configure mode");
    fs::write(
        src.join("Makefile"),
        "all:\n\t@true\ninstall:\n\tmkdir -p $(DESTDIR)/usr/bin\n\tcp payload.txt $(DESTDIR)/usr/bin/auto\n",
    )
    .expect("makefile");
    fs::write(src.join("payload.txt"), "hello\n").expect("payload");
    let archive = sb.root.join("fixtures").join(format!("{top}.tar.gz"));
    assert!(
        Command::new("tar")
            .arg("-czf")
            .arg(&archive)
            .arg("-C")
            .arg(sb.root.join("fixtures"))
            .arg(top)
            .status()
            .expect("tar")
            .success(),
        "tar failed"
    );
    let archive_sha = sha256_file(&archive);

    let out = sb.ok(&["install", archive.to_str().unwrap()]);
    assert!(
        out.contains("applied"),
        "the automatically imported source package was not applied:\n{out}"
    );
    assert!(
        sb.root.join("usr/bin/auto").exists(),
        "the automatically imported source package wrote no live file"
    );

    let recipe = fs::read_to_string(sb.recipe_dir().join("auto.port"))
        .expect("the generated recipe was not saved");
    assert!(
        recipe.contains("source.kind = source"),
        "the generated recipe is not a source recipe:\n{recipe}"
    );
    assert!(
        recipe.contains("build.system = autotools"),
        "the generated recipe did not detect autotools:\n{recipe}"
    );
    assert!(
        recipe.contains(&format!("source.sha256 = {archive_sha}")),
        "the generated recipe does not pin the archive sha256:\n{recipe}"
    );
}

#[test]
fn a_prebuilt_zip_without_a_recipe_is_imported() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = raw_zip_modes(
        &sb,
        "ziptool-1.0.zip",
        &[(
            "usr/bin/ziptool",
            b"#!/bin/sh\necho zip\n".as_slice(),
            0o100755,
        )],
    );

    let out = sb.ok(&["install", archive.to_str().unwrap()]);
    assert!(
        out.contains("applied"),
        "the prebuilt ZIP was not applied:\n{out}"
    );
    assert!(
        sb.root.join("usr/bin/ziptool").exists(),
        "the prebuilt ZIP wrote no live file"
    );
    let recipe = fs::read_to_string(sb.recipe_dir().join("ziptool.port"))
        .expect("the generated recipe was not saved");
    assert!(
        recipe.contains("source.kind = binary"),
        "the ZIP was not imported as a prebuilt package:\n{recipe}"
    );
}

#[test]
fn a_prebuilt_tar_with_release_files_is_imported() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = sb.root.join("fixtures/tool-1.0.tar");
    fs::create_dir_all(archive.parent().unwrap()).expect("fixture directory");
    fs::write(
        &archive,
        raw_tar_full(&[
            (
                "usr/bin/tool",
                b"#!/bin/sh\necho tool\n".as_slice(),
                0o755,
                0,
            ),
            ("install.sh", b"#!/bin/sh\n".as_slice(), 0o755, 0),
            ("tool.sha256", b"checksum\n".as_slice(), 0o644, 0),
        ]),
    )
    .expect("write tar");

    let out = sb.ok(&["install", archive.to_str().unwrap()]);
    assert!(
        out.contains("applied"),
        "the prebuilt tar was not applied:\n{out}"
    );
    assert!(
        sb.root.join("usr/bin/tool").exists(),
        "the prebuilt tar wrote no live file"
    );
}

#[test]
fn an_unknown_source_zip_is_not_installed_as_prebuilt() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = raw_zip(
        &sb,
        "unknownsource-1.0.zip",
        &[
            ("unknownsource-1.0/README.md", b"docs\n".as_slice()),
            (
                "unknownsource-1.0/src/main.c",
                b"int main(void) {}\n".as_slice(),
            ),
        ],
    );

    let out = sb.run(&["install", archive.to_str().unwrap()]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !out.status.success(),
        "an unknown source archive was installed as prebuilt:\n{text}"
    );
    assert!(
        text.contains("no supported build marker")
            && text.contains("prebuilt package")
            && text.contains("Cargo.toml"),
        "the refusal did not explain the missing marker and options:\n{text}"
    );
    assert!(
        !sb.recipe_dir().join("unknownsource.port").exists(),
        "a refused unknown source left a generated recipe"
    );
    assert!(
        !sb.root.join("usr/bin").exists(),
        "a refused archive wrote a live file"
    );
}

#[test]
fn an_archive_that_does_not_match_the_pin_is_refused_until_it_is_repinned() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let fixtures = sb.root.join("fixtures");
    fs::create_dir_all(&fixtures).expect("fixtures");
    let archive = fixtures.join("pinned-1.0.tar");
    fs::write(
        &archive,
        raw_tar_full(&[("usr/bin/pinned", b"binary\n".as_slice(), 0o755, 0)]),
    )
    .expect("write archive");
    let recipe = sb.recipe_dir().join("pinned.port");
    fs::write(
        &recipe,
        "package.name = pinned\n\
         package.version = 1.0\n\
         package.allow_unverified = true\n\
         source.kind = binary\n\
         source.file = pinned-1.0.tar\n\
         source.sha256 = 1111111111111111111111111111111111111111111111111111111111111111\n\
         install.prefix = /\n",
    )
    .expect("write recipe");

    let out = sb.run(&["install", archive.to_str().unwrap()]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !out.status.success(),
        "an archive with a foreign hash was accepted:\n{text}"
    );
    assert!(
        text.contains("does not match the hash pinned"),
        "the refusal does not explain the pin:\n{text}"
    );
    assert!(
        text.contains("11111111111111"),
        "the refusal does not show the pinned hash:\n{text}"
    );
    assert!(!sb.root.join("usr/bin/pinned").exists());
    assert_failed_install_left_nothing(&sb, &["usr/bin/pinned"]);

    let out = sb.ok_env(
        &["install", archive.to_str().unwrap()],
        &[("PORTALIS_UPDATE_PIN", "1")],
    );
    assert!(
        out.contains("recipe   updated"),
        "the repin did not report the rewrite:\n{out}"
    );
    let written = fs::read_to_string(&recipe).expect("read recipe");
    assert!(
        !written.contains("11111111111111"),
        "the recipe still holds the old pin:\n{written}"
    );
    assert!(
        sb.root.join("usr/bin/pinned").exists(),
        "the repinned archive was not installed"
    );
}

#[test]
fn an_existing_source_recipe_keeps_its_pin_when_the_archive_changes() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = fixture(
        &sb,
        "sourcepin",
        "1.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/bin && cp payload.txt $DESTDIR$PREFIX/bin/sourcepin",
    );
    let recipe_path = sb.recipe_dir().join("sourcepin.port");
    let original = fs::read_to_string(&recipe_path).expect("read recipe");
    let pinned = fs::read_to_string(&recipe_path)
        .expect("read recipe")
        .split("source.sha256 = ")
        .nth(1)
        .and_then(|rest| rest.lines().next())
        .expect("pinned sha")
        .to_string();
    fs::write(
        &recipe_path,
        original.replace(
            &format!("source.sha256 = {pinned}"),
            &format!("source.sha256 = {}", "0".repeat(64)),
        ),
    )
    .expect("rewrite recipe");
    let before = fs::read_to_string(&recipe_path).expect("read rewritten recipe");

    let out = sb.run(&["install", archive.to_str().unwrap()]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !out.status.success(),
        "an existing source recipe accepted a different pin:\n{text}"
    );
    assert!(
        text.contains("does not match the hash pinned"),
        "the refusal does not explain the pin:\n{text}"
    );
    assert_eq!(
        fs::read_to_string(&recipe_path).expect("read recipe after refusal"),
        before,
        "the refused install rewrote the existing recipe"
    );
    assert!(!sb.root.join("usr/bin/sourcepin").exists());
}

#[test]
fn an_imported_link_to_another_package_is_left_absolute() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let src = sb.root.join("fixtures/escape");
    fs::create_dir_all(src.join("usr/lib")).expect("lib");
    fs::write(src.join("usr/lib/liby.so.1"), "elf\n").expect("file");
    std::os::unix::fs::symlink("/nope/nowhere", src.join("usr/lib/liby.so")).expect("link");
    let archive = sb.root.join("fixtures/escape-1.0.tar");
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
    write_unverified_recipe(&sb, "escape", "1.0", &archive);

    sb.ok(&["install", archive.to_str().unwrap()]);
    let store = fs::read_dir(sb.root.join("portalis/store"))
        .expect("store")
        .flatten()
        .map(|entry| entry.path())
        .find(|path| path.is_dir())
        .expect("a store directory");
    let target = fs::read_link(store.join("usr/lib/liby.so")).expect("store link");
    assert_eq!(
        target,
        Path::new("/nope/nowhere"),
        "a link to an uninstalled package was rewritten: {}",
        target.display()
    );
}

#[test]
fn an_archive_wrapped_in_a_directory_is_installed() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = raw_archive(
        &sb,
        "wrapped-1.0-x86_64.tar",
        &[("wrapped-1.0/usr/bin/inner", b"x\n")],
    );
    write_unverified_recipe(&sb, "wrapped", "1.0", &archive);
    let _ = sb.ok(&["install", archive.to_str().unwrap()]);
    let store = fs::read_dir(sb.root.join("portalis/store"))
        .expect("store")
        .flatten()
        .map(|entry| entry.path())
        .find(|path| path.is_dir())
        .expect("a store directory");
    assert!(
        store.join("usr/bin/inner").exists(),
        "the wrapper directory was not removed from the installed tree"
    );
}

#[test]
fn an_archive_whose_name_has_no_version_is_refused() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = raw_archive(&sb, "nameless.tar", &[("usr/bin/nameless", b"x\n")]);
    let out = sb.run(&["install", archive.to_str().unwrap()]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !out.status.success(),
        "an unparsable name was accepted:\n{text}"
    );
    assert!(
        text.contains("cannot read a package name and version")
            && text.contains("recipe")
            && text.contains("source.file"),
        "the refusal did not explain how to provide a recipe:\n{text}"
    );
}

#[test]
fn the_portalis_release_bundle_is_not_imported_as_a_package() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = raw_archive(
        &sb,
        "portalis-0.1.3-x86_64.tar.gz",
        &[
            ("portalis", b"\x7fELF"),
            ("install.sh", b"#!/bin/sh\nexit 0\n"),
            ("LICENSE", b"MIT\n"),
            ("release.pub", b"public key\n"),
        ],
    );
    let out = sb.run(&["install", archive.to_str().unwrap()]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !out.status.success(),
        "the release bundle was accepted as a package:\n{text}"
    );
    assert!(
        text.contains("release bundle") && text.contains("install.sh"),
        "the refusal did not explain the correct entry point:\n{text}"
    );
}

#[test]
fn a_setgid_file_keeps_the_group_the_archive_names() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let mut out = Vec::new();
    out.extend_from_slice(b"!<arch>\n");
    ar_write(
        &mut out,
        "control.tar",
        &raw_tar(&[("control", b"Package: grouped\nVersion: 2.0\n")]),
    );
    // tty is gid 5 on Debian and Ubuntu
    ar_write(
        &mut out,
        "data.tar",
        &raw_tar_full(&[("usr/bin/grouped", b"binary\n".as_slice(), 0o2755, 5)]),
    );
    let archive = sb.root.join("fixtures/grouped_2.0_amd64.deb");
    fs::create_dir_all(archive.parent().unwrap()).expect("fixtures");
    fs::write(&archive, out).expect("write deb");
    write_unverified_recipe_with(
        &sb,
        "grouped",
        "2.0",
        &archive,
        "install.setgid = usr/bin/grouped:5\n",
    );

    sb.ok_env(
        &["install", archive.to_str().unwrap()],
        &[("PORTALIS_KEEP_PRIVILEGED", "1")],
    );
    let live = sb.root.join("usr/bin/grouped");
    let meta = fs::metadata(&live).expect("live file");
    let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o7777;
    assert!(mode & 0o2000 != 0, "the setgid bit was dropped: {mode:04o}");
    use std::os::unix::fs::MetadataExt;
    assert_eq!(
        meta.gid(),
        5,
        "the file runs with group {} instead of the group the archive named",
        meta.gid()
    );
}

#[test]
fn a_group_name_is_resolved_in_the_target_root() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    // a group that only exists inside the tree being installed into
    let etc = sb.root.join("etc");
    fs::write(etc.join("group"), "root:x:0:\ncustom:x:4321:\n").expect("write group file");
    let fixtures = sb.root.join("fixtures");
    fs::create_dir_all(&fixtures).expect("fixtures");
    let archive = fixtures.join("offline-1.0.tar");
    fs::write(
        &archive,
        raw_tar_full(&[("usr/bin/offline", b"binary\n".as_slice(), 0o2755, 0)]),
    )
    .expect("write archive");
    let recipe = format!(
        "package.name = offline\n\
         package.version = 1.0\n\
         package.allow_unverified = true\n\
         source.kind = binary\n\
         source.file = {}\n\
         source.sha256 = {}\n\
         install.prefix = /\n\
         install.setgid = usr/bin/offline:custom\n",
        archive.file_name().unwrap().to_string_lossy(),
        sha256_file(&archive)
    );
    fs::write(sb.recipe_dir().join("offline.port"), recipe).expect("write recipe");

    sb.ok(&["install", archive.to_str().unwrap()]);
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(sb.root.join("usr/bin/offline")).expect("live file");
    assert_eq!(
        meta.gid(),
        4321,
        "the group was resolved outside the target root"
    );
}
