use super::*;

#[test]
fn a_new_version_of_the_same_recipe_needs_the_pin() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let fixtures = sb.root.join("fixtures");
    fs::create_dir_all(&fixtures).expect("fixtures");
    let archive = fixtures.join("bumped-1.1.tar");
    fs::write(
        &archive,
        raw_tar_full(&[("usr/bin/bumped", b"binary\n".as_slice(), 0o755, 0)]),
    )
    .expect("write archive");
    let recipe = sb.recipe_dir().join("bumped.port");
    fs::write(
        &recipe,
        "package.name = bumped\n\
         package.version = 1.0\n\
         package.allow_unverified = true\n\
         source.kind = binary\n\
         source.file = bumped-1.0.tar\n\
         source.sha256 = 2222222222222222222222222222222222222222222222222222222222222222\n\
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
        "a bumped archive was accepted without the pin:\n{text}"
    );
    assert!(
        text.contains("the recipe pins version 1.0"),
        "the refusal does not name the version:\n{text}"
    );
    assert!(
        text.contains("PORTALIS_UPDATE_PIN"),
        "the refusal does not name the switch:\n{text}"
    );

    sb.ok_env(
        &["install", archive.to_str().unwrap()],
        &[("PORTALIS_UPDATE_PIN", "1")],
    );
    let written = fs::read_to_string(&recipe).expect("read recipe");
    assert!(
        written.contains("package.version = 1.1"),
        "the recipe version was not bumped:\n{written}"
    );
    assert!(
        written.contains("bumped-1.1.tar"),
        "the recipe still names the old archive:\n{written}"
    );
}

#[test]
fn an_import_works_without_a_recipe_directory() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    fs::remove_dir_all(sb.recipe_dir()).expect("remove the recipe directory");
    let archive = raw_archive(
        &sb,
        "norecipes-1.0-x86_64.tar",
        &[("usr/bin/norecipes", b"#!/bin/sh\n")],
    );
    let _ = sb.ok(&["install", archive.to_str().unwrap()]);
    assert!(
        sb.root.join("usr/bin/norecipes").exists(),
        "the imported archive did not install its payload"
    );
    assert!(
        sb.recipe_dir().join("norecipes.port").exists(),
        "the imported archive did not leave a declaration for upgrades"
    );
}

#[test]
fn a_broken_recipe_stops_the_install_instead_of_importing() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let fixtures = sb.root.join("fixtures");
    fs::create_dir_all(&fixtures).expect("fixtures");
    let archive = fixtures.join("broken-1.0-x86_64.tar");
    fs::write(
        &archive,
        raw_tar_full(&[("usr/bin/broken", b"binary\n".as_slice(), 0o2755, 0)]),
    )
    .expect("write archive");
    // the recipe names no group
    fs::write(
        sb.recipe_dir().join("broken.port"),
        "package.name = broken\n\
         package.version = 1.0\n\
         package.allow_unverified = true\n\
         source.kind = binary\n\
         source.file = broken-1.0-x86_64.tar\n\
         source.sha256 = 0000000000000000000000000000000000000000000000000000000000000000\n\
         install.prefix = /\n\
         install.setgid = usr/bin/broken\n",
    )
    .expect("write recipe");

    let out = sb.run_env(
        &["install", archive.to_str().unwrap()],
        &[("PORTALIS_KEEP_PRIVILEGED", "1")],
    );
    assert!(
        !out.status.success(),
        "a broken recipe was ignored and the archive imported instead"
    );
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains("does not load"),
        "the refusal does not name the broken recipe: {text}"
    );
    assert_failed_install_left_nothing(&sb, &["usr/bin/broken"]);
}

#[test]
fn a_config_set_declaration_can_carry_a_privileged_file() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = raw_deb_with_control(
        &sb,
        "privileged_1.0_amd64.deb",
        b"Package: privileged\nVersion: 1.0\nArchitecture: amd64\nMaintainer: test\nDescription: test\n",
        &[("usr/bin/helper", b"binary\n".as_slice(), 0o4755)],
    );
    let declaration = sb.run(&["config", "set", archive.to_str().unwrap()]);
    assert!(
        declaration.status.success(),
        "config set failed:\n{}{}",
        String::from_utf8_lossy(&declaration.stdout),
        String::from_utf8_lossy(&declaration.stderr)
    );
    let recipe = archive
        .parent()
        .expect("archive parent")
        .join("privileged.port");
    let mut text = fs::read_to_string(&recipe).expect("read declaration");
    text.push_str("package.allow_unverified = true\n");
    fs::write(&recipe, text).expect("allow the declaration");
    let out = sb.run(&["install", archive.to_str().unwrap()]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "declared import failed:\n{text}");
    use std::os::unix::fs::PermissionsExt;
    let installed = sb.root.join("usr/bin/helper");
    let mode = fs::metadata(&installed)
        .expect("installed helper")
        .permissions()
        .mode();
    assert_eq!(
        mode & 0o7777,
        0o4755,
        "the declared mode was not kept: {mode:o}"
    );
}

#[test]
fn a_held_recipe_is_not_removed_without_force() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = fixture(
        &sb,
        "held",
        "1.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/share/held && cp payload.txt $DESTDIR$PREFIX/share/held/",
    );
    // the fixture recipe is rewritten with the hold flag
    let recipe_path = sb.recipe_dir().join("held.port");
    let mut recipe = fs::read_to_string(&recipe_path).expect("recipe");
    recipe.push_str("package.hold = true\n");
    fs::write(&recipe_path, recipe).expect("write recipe");
    sb.ok(&["install", archive.to_str().unwrap()]);

    let out = sb.run(&["remove", "held"]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "a held package was removed:\n{text}");
    assert!(
        text.contains("marks it held"),
        "the refusal did not mention the recipe:\n{text}"
    );
    assert!(sb.root.join("usr/share/held/payload.txt").exists());

    let out = sb.run(&["remove", "held", "--force"]);
    assert!(
        out.status.success(),
        "the forced removal failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
