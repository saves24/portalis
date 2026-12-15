use super::*;

#[test]
fn a_failed_group_lookup_leaves_no_store_behind() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let fixtures = sb.root.join("fixtures");
    fs::create_dir_all(&fixtures).expect("fixtures");
    let archive = fixtures.join("nogroup-1.0.tar");
    fs::write(
        &archive,
        raw_tar_full(&[("usr/bin/x", b"binary\n".as_slice(), 0o755, 0)]),
    )
    .expect("write archive");
    let recipe = format!(
        "package.name = nogroup\n\
         package.version = 1.0\n\
         package.allow_unverified = true\n\
         source.kind = binary\n\
         source.file = {}\n\
         source.sha256 = {}\n\
         install.prefix = /\n\
         install.setgid = usr/bin/x:no-such-group\n",
        archive.file_name().unwrap().to_string_lossy(),
        sha256_file(&archive)
    );
    fs::write(sb.recipe_dir().join("nogroup.port"), recipe).expect("write recipe");

    let out = sb.run(&["install", archive.to_str().unwrap()]);
    assert!(!out.status.success(), "the install should have failed");
    let stores = sb.root.join("portalis/store");
    let left = match fs::read_dir(&stores) {
        Ok(entries) => entries.count(),
        Err(_) => 0,
    };
    assert_eq!(left, 0, "a failed install left {left} store director(ies)");
}

#[test]
fn a_group_name_the_recipe_cannot_carry_is_refused() {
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
        &raw_tar(&[("control", b"Package: spaced\nVersion: 1.0\n")]),
    );
    ar_write(
        &mut out,
        "data.tar",
        &raw_tar_gname(&[(
            "usr/bin/spaced",
            b"binary\n".as_slice(),
            0o2755,
            0,
            "bad group",
        )]),
    );
    let archive = sb.root.join("fixtures/spaced_1.0_amd64.deb");
    fs::create_dir_all(archive.parent().unwrap()).expect("fixtures");
    fs::write(&archive, out).expect("write deb");

    let result = sb.run_env(
        &["install", archive.to_str().unwrap()],
        &[("PORTALIS_KEEP_PRIVILEGED", "1")],
    );
    assert!(
        !result.status.success(),
        "a group name with a space was accepted"
    );
    let text = String::from_utf8_lossy(&result.stderr);
    assert!(
        text.contains("cannot carry"),
        "the refusal does not explain the group name: {text}"
    );
}

#[test]
fn a_setgid_member_follows_its_group_name() {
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
        &raw_tar(&[("control", b"Package: named\nVersion: 1.0\n")]),
    );
    // tty is gid 5; the numeric gid points somewhere else on purpose
    ar_write(
        &mut out,
        "data.tar",
        &raw_tar_gname(&[("usr/bin/named", b"binary\n".as_slice(), 0o2755, 9999, "tty")]),
    );
    let archive = sb.root.join("fixtures/named_1.0_amd64.deb");
    fs::create_dir_all(archive.parent().unwrap()).expect("fixtures");
    fs::write(&archive, out).expect("write deb");
    write_unverified_recipe_with(
        &sb,
        "named",
        "1.0",
        &archive,
        "install.setgid = usr/bin/named:tty\n",
    );

    sb.ok_env(
        &["install", archive.to_str().unwrap()],
        &[("PORTALIS_KEEP_PRIVILEGED", "1")],
    );
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(sb.root.join("usr/bin/named")).expect("live file");
    assert_eq!(
        meta.gid(),
        5,
        "the group name was ignored and gid {} was used",
        meta.gid()
    );
}

#[test]
fn an_unknown_group_name_is_refused_at_install() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let fixtures = sb.root.join("fixtures");
    fs::create_dir_all(&fixtures).expect("fixtures");
    let archive = fixtures.join("groupname-1.0.tar");
    fs::write(
        &archive,
        raw_tar_full(&[("usr/bin/x", b"binary\n".as_slice(), 0o755, 0)]),
    )
    .expect("write archive");
    let recipe = format!(
        "package.name = groupname\n\
         package.version = 1.0\n\
         package.allow_unverified = true\n\
         source.kind = binary\n\
         source.file = {}\n\
         source.sha256 = {}\n\
         install.prefix = /\n\
         install.setgid = usr/bin/x:no-such-group\n",
        archive.file_name().unwrap().to_string_lossy(),
        sha256_file(&archive)
    );
    fs::write(sb.recipe_dir().join("groupname.port"), recipe).expect("write recipe");

    let out = sb.run(&["install", archive.to_str().unwrap()]);
    assert!(
        !out.status.success(),
        "a package naming a group the system does not have was installed"
    );
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains("no group named no-such-group"),
        "the refusal does not name the missing group: {text}"
    );
}

#[test]
fn a_base256_group_id_is_read_not_treated_as_root() {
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
        &raw_tar(&[("control", b"Package: basegid\nVersion: 1.0\n")]),
    );
    ar_write(
        &mut out,
        "data.tar",
        &raw_tar_base256_gid(&[("usr/bin/basegid", b"binary\n".as_slice(), 0o2755, 5)]),
    );
    let archive = sb.root.join("fixtures/basegid_1.0_amd64.deb");
    fs::create_dir_all(archive.parent().unwrap()).expect("fixtures");
    fs::write(&archive, out).expect("write deb");
    write_unverified_recipe_with(
        &sb,
        "basegid",
        "1.0",
        &archive,
        "install.setgid = usr/bin/basegid:5\n",
    );

    sb.ok_env(
        &["install", archive.to_str().unwrap()],
        &[("PORTALIS_KEEP_PRIVILEGED", "1")],
    );
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(sb.root.join("usr/bin/basegid")).expect("live file");
    let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o7777;
    assert!(mode & 0o2000 != 0, "the setgid bit was dropped: {mode:04o}");
    assert_eq!(
        meta.gid(),
        5,
        "a base-256 group id was read as {}",
        meta.gid()
    );
}

#[test]
fn a_recipe_may_name_a_setgid_path_with_a_dot_slash() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let fixtures = sb.root.join("fixtures");
    fs::create_dir_all(&fixtures).expect("fixtures");
    let archive = fixtures.join("slashed-3.0.tar");
    fs::write(
        &archive,
        raw_tar_full(&[("usr/bin/slashed", b"binary\n".as_slice(), 0o2755, 5)]),
    )
    .expect("write archive");

    let recipe = format!(
        "package.name = slashed\n\
         package.version = 3.0\n\
         package.allow_unverified = true\n\
         source.kind = binary\n\
         source.file = {}\n\
         source.sha256 = {}\n\
         install.prefix = /\n\
         install.setgid = ./usr/bin/slashed:5\n",
        archive.file_name().unwrap().to_string_lossy(),
        sha256_file(&archive)
    );
    fs::write(sb.recipe_dir().join("slashed.port"), recipe).expect("write recipe");

    sb.ok(&["install", archive.to_str().unwrap()]);
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(sb.root.join("usr/bin/slashed")).expect("live file");
    let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o7777;
    assert!(
        mode & 0o2000 != 0,
        "a setgid path written with ./ was ignored: mode {mode:04o}"
    );
    assert_eq!(meta.gid(), 5, "the declared group was not applied");
}

#[test]
fn a_setgid_member_named_with_a_colon_is_refused() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = raw_deb(
        &sb,
        "colon_1.0_amd64.deb",
        &[("usr/bin/a:b", b"binary\n".as_slice(), 0o2755)],
    );
    let out = sb.run_env(
        &["install", archive.to_str().unwrap()],
        &[("PORTALIS_KEEP_PRIVILEGED", "1")],
    );
    assert!(
        !out.status.success(),
        "a setgid member whose name holds a colon was accepted"
    );
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains("cannot express"),
        "the refusal does not explain the colon: {text}"
    );
}

#[test]
fn a_setgid_file_keeps_the_setgid_bit_only() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = raw_deb(
        &sb,
        "grouped_1.0_amd64.deb",
        &[("usr/bin/grouped", b"binary\n".as_slice(), 0o2755)],
    );
    write_unverified_recipe_with(
        &sb,
        "grouped",
        "1.0",
        &archive,
        "install.setgid = usr/bin/grouped:0\n",
    );
    sb.ok_env(
        &["install", archive.to_str().unwrap()],
        &[("PORTALIS_KEEP_PRIVILEGED", "1")],
    );
    let live = sb.root.join("usr/bin/grouped");
    let permissions = fs::metadata(&live).expect("live file").permissions();
    let mode = std::os::unix::fs::PermissionsExt::mode(&permissions) & 0o7777;
    assert!(
        mode & 0o2000 != 0,
        "the setgid bit was dropped: mode {mode:04o}"
    );
    assert!(
        mode & 0o4000 == 0,
        "a setgid file came back setuid: mode {mode:04o}"
    );
}
