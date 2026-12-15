use super::*;

#[test]
fn a_deb_installs_standard_systemd_units_and_reports_them() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = raw_deb_with_control(
        &sb,
        "units_1.0_amd64.deb",
        b"Package: units\nVersion: 1.0\nArchitecture: amd64\n",
        &[
            (
                "usr/lib/systemd/system/units.service",
                b"[Service]\nExecStart=/usr/bin/units\n".as_slice(),
                0o644,
            ),
            (
                "usr/lib/systemd/system/units.timer",
                b"[Timer]\nOnCalendar=daily\n".as_slice(),
                0o644,
            ),
            (
                "usr/lib/systemd/system/units.socket",
                b"[Socket]\nListenStream=1234\n".as_slice(),
                0o644,
            ),
            (
                "usr/lib/systemd/system/units.target",
                b"[Unit]\nDescription=units\n".as_slice(),
                0o644,
            ),
            ("usr/bin/units", b"#!/bin/sh\n".as_slice(), 0o755),
        ],
    );
    write_unverified_recipe(&sb, "units", "1.0", &archive);
    let out = sb.ok(&["install", archive.to_str().unwrap()]);
    assert!(out.contains("Installed systemd units:"), "{out}");
    for unit in ["units.service", "units.timer", "units.socket", "units.target"] {
        assert!(out.contains(unit), "{unit} was not reported:\n{out}");
        assert!(
            sb.root.join("usr/lib/systemd/system").join(unit).exists(),
            "{unit} was not installed"
        );
    }
    assert!(
        !out.contains("systemctl") && !out.contains("enable") && !out.contains("start"),
        "the install reported service operations:\n{out}"
    );
    assert!(
        !out.contains("package is incomplete"),
        "a complete unit package was marked incomplete:\n{out}"
    );
    assert!(sb.ok(&["--verify"]).contains("clean"));
}

#[test]
fn a_deb_upgrade_updates_a_changed_systemd_unit() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let first = raw_deb_with_control(
        &sb,
        "unitup_1.0_amd64.deb",
        b"Package: unitup\nVersion: 1.0\nArchitecture: amd64\n",
        &[(
            "usr/lib/systemd/system/unitup.service",
            b"[Service]\nExecStart=/bin/one\n".as_slice(),
            0o644,
        )],
    );
    sb.ok(&["install", first.to_str().unwrap()]);
    let second = raw_deb_with_control(
        &sb,
        "unitup_2.0_amd64.deb",
        b"Package: unitup\nVersion: 2.0\nArchitecture: amd64\n",
        &[(
            "usr/lib/systemd/system/unitup.service",
            b"[Service]\nExecStart=/bin/two\n".as_slice(),
            0o644,
        )],
    );
    write_unverified_recipe(&sb, "unitup", "1.0", &first);
    write_unverified_recipe(&sb, "unitup", "2.0", &second);
    sb.ok_env(
        &["upgrade", second.to_str().unwrap()],
        &[("PORTALIS_UPDATE_PIN", "1")],
    );
    let unit = sb.root.join("usr/lib/systemd/system/unitup.service");
    assert!(
        fs::read_to_string(&unit).expect("unit").contains("/bin/two"),
        "the developer's new unit was not installed"
    );
    assert!(sb.ok(&["--verify"]).contains("clean"));
}

#[test]
fn a_user_modified_systemd_unit_is_preserved_during_upgrade() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let first = raw_deb_with_control(
        &sb,
        "unituser_1.0_amd64.deb",
        b"Package: unituser\nVersion: 1.0\nArchitecture: amd64\n",
        &[
            (
                "usr/lib/systemd/system/unituser.service",
                b"[Service]\nExecStart=/bin/old\n".as_slice(),
                0o644,
            ),
            ("usr/share/unituser", b"one\n".as_slice(), 0o644),
        ],
    );
    sb.ok(&["install", first.to_str().unwrap()]);
    let unit = sb.root.join("usr/lib/systemd/system/unituser.service");
    fs::write(&unit, b"[Service]\nExecStart=/bin/user\n").expect("user edit");
    let second = raw_deb_with_control(
        &sb,
        "unituser_2.0_amd64.deb",
        b"Package: unituser\nVersion: 2.0\nArchitecture: amd64\n",
        &[
            (
                "usr/lib/systemd/system/unituser.service",
                b"[Service]\nExecStart=/bin/new\n".as_slice(),
                0o644,
            ),
            ("usr/share/unituser", b"two\n".as_slice(), 0o644),
        ],
    );
    write_unverified_recipe(&sb, "unituser", "1.0", &first);
    write_unverified_recipe(&sb, "unituser", "2.0", &second);
    let out = sb.run_env(
        &["upgrade", second.to_str().unwrap()],
        &[("PORTALIS_UPDATE_PIN", "1")],
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "the upgrade failed:\n{text}");
    assert!(
        text.contains("may have been modified") && text.contains("unituser.service"),
        "the uncertain unit was not reported:\n{text}"
    );
    assert!(
        fs::read_to_string(&unit).expect("unit").contains("/bin/user"),
        "the user's unit was overwritten"
    );
    assert!(
        fs::read_to_string(sb.root.join("usr/share/unituser"))
            .expect("payload")
            .contains("two"),
        "an unrelated file was blocked by the unit conflict"
    );
    assert!(
        text.contains("applied"),
        "the package was not activated with the unaffected files:\n{text}"
    );
    assert!(
        !text.contains("Installed systemd units:"),
        "a skipped unit was reported as installed:\n{text}"
    );
    assert!(
        text.contains("package is incomplete"),
        "the skipped unit did not mark the package incomplete:\n{text}"
    );
    assert!(
        sb.ok(&["--verify"]).contains("clean"),
        "the partially installed package did not verify"
    );
    sb.ok(&["rollback", "unituser", "1.0"]);
    assert!(
        fs::read_to_string(&unit).expect("unit").contains("/bin/user"),
        "rollback overwrote the user's modified unit"
    );
    assert!(
        fs::read_to_string(sb.root.join("usr/share/unituser"))
            .expect("payload")
            .contains("one"),
        "rollback did not restore the older payload"
    );
    // The user's edited unit is intentionally outside the restored manifest;
    // verify must report it rather than silently treating it as package content.
    let verify = sb.run(&["--verify"]);
    let verify_text = format!(
        "{}{}",
        String::from_utf8_lossy(&verify.stdout),
        String::from_utf8_lossy(&verify.stderr)
    );
    assert!(
        !verify.status.success() && verify_text.contains("REPLACED"),
        "verify did not report the preserved user unit:\n{verify_text}"
    );
    sb.ok(&["remove", "unituser"]);
    assert!(
        unit.exists(),
        "remove deleted the user's modified unit"
    );
    assert!(
        !sb.root.join("usr/share/unituser").exists(),
        "remove kept the package payload"
    );
    assert!(sb.ok(&["--verify"]).contains("clean"));
}

#[test]
fn another_packages_systemd_unit_wins_without_blocking_the_rest() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let first = raw_deb_with_control(
        &sb,
        "unitowner_1.0_amd64.deb",
        b"Package: unitowner\nVersion: 1.0\nArchitecture: amd64\n",
        &[(
            "usr/lib/systemd/system/shared.service",
            b"[Service]\nExecStart=/bin/owner\n".as_slice(),
            0o644,
        )],
    );
    write_unverified_recipe(&sb, "unitowner", "1.0", &first);
    sb.ok(&["install", first.to_str().unwrap()]);
    let second = raw_deb_with_control(
        &sb,
        "unitother_1.0_amd64.deb",
        b"Package: unitother\nVersion: 1.0\nArchitecture: amd64\n",
        &[
            (
                "usr/lib/systemd/system/shared.service",
                b"[Service]\nExecStart=/bin/other\n".as_slice(),
                0o644,
            ),
            ("usr/share/unitother", b"other\n".as_slice(), 0o644),
        ],
    );
    write_unverified_recipe(&sb, "unitother", "1.0", &second);
    let out = sb.run(&["install", second.to_str().unwrap()]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "the second package failed:\n{text}");
    assert!(
        text.contains("owned by unitowner") && text.contains("shared.service"),
        "the owner conflict was not reported:\n{text}"
    );
    assert!(
        fs::read_to_string(sb.root.join("usr/lib/systemd/system/shared.service"))
            .expect("unit")
            .contains("/bin/owner"),
        "another package's unit was overwritten"
    );
    assert!(
        sb.root.join("usr/share/unitother").exists(),
        "the unaffected package file was not installed"
    );
    assert!(sb.ok(&["--verify"]).contains("clean"));
}

#[test]
fn a_removed_systemd_unit_keeps_a_user_edit() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let first = raw_deb_with_control(
        &sb,
        "unitdrop_1.0_amd64.deb",
        b"Package: unitdrop\nVersion: 1.0\nArchitecture: amd64\n",
        &[
            (
                "usr/lib/systemd/system/unitdrop.service",
                b"[Service]\nExecStart=/bin/old\n".as_slice(),
                0o644,
            ),
            ("usr/share/unitdrop", b"one\n".as_slice(), 0o644),
        ],
    );
    sb.ok(&["install", first.to_str().unwrap()]);
    let unit = sb.root.join("usr/lib/systemd/system/unitdrop.service");
    fs::write(&unit, b"[Service]\nExecStart=/bin/user\n").expect("user edit");
    let second = raw_deb_with_control(
        &sb,
        "unitdrop_2.0_amd64.deb",
        b"Package: unitdrop\nVersion: 2.0\nArchitecture: amd64\n",
        &[("usr/share/unitdrop", b"two\n".as_slice(), 0o644)],
    );
    write_unverified_recipe(&sb, "unitdrop", "1.0", &first);
    write_unverified_recipe(&sb, "unitdrop", "2.0", &second);
    let out = sb.run_env(
        &["upgrade", second.to_str().unwrap()],
        &[("PORTALIS_UPDATE_PIN", "1")],
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "the upgrade failed:\n{text}");
    assert!(
        text.contains("may have been modified") && text.contains("unitdrop.service"),
        "the removed user unit was not reported:\n{text}"
    );
    assert!(
        fs::read_to_string(&unit).expect("unit").contains("/bin/user"),
        "the removed user unit was deleted or overwritten"
    );
    assert!(
        fs::read_to_string(sb.root.join("usr/share/unitdrop"))
            .expect("payload")
            .contains("two"),
        "the package payload was not upgraded"
    );
    assert!(sb.ok(&["--verify"]).contains("clean"));
}

#[test]
fn a_rollback_to_another_generation_keeps_a_user_edit() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let first = raw_deb_with_control(
        &sb,
        "unitrb_1.0_amd64.deb",
        b"Package: unitrb\nVersion: 1.0\nArchitecture: amd64\n",
        &[
            (
                "usr/lib/systemd/system/unitrb.service",
                b"[Service]\nExecStart=/bin/one\n".as_slice(),
                0o644,
            ),
            ("usr/share/unitrb", b"one\n".as_slice(), 0o644),
        ],
    );
    write_unverified_recipe(&sb, "unitrb", "1.0", &first);
    sb.ok(&["install", first.to_str().unwrap()]);
    let second = raw_deb_with_control(
        &sb,
        "unitrb_2.0_amd64.deb",
        b"Package: unitrb\nVersion: 2.0\nArchitecture: amd64\n",
        &[
            (
                "usr/lib/systemd/system/unitrb.service",
                b"[Service]\nExecStart=/bin/two\n".as_slice(),
                0o644,
            ),
            ("usr/share/unitrb", b"two\n".as_slice(), 0o644),
        ],
    );
    write_unverified_recipe(&sb, "unitrb", "2.0", &second);
    sb.ok_env(
        &["upgrade", second.to_str().unwrap()],
        &[("PORTALIS_UPDATE_PIN", "1")],
    );
    let unit = sb.root.join("usr/lib/systemd/system/unitrb.service");
    fs::write(&unit, b"[Service]\nExecStart=/bin/user\n").expect("user edit");
    let out = sb.run(&["rollback", "unitrb", "1.0"]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "the rollback failed:\n{text}");
    assert!(
        text.contains("systemd unit may have been modified"),
        "the rollback did not report the user unit:\n{text}"
    );
    assert!(
        fs::read_to_string(&unit).expect("unit").contains("/bin/user"),
        "the rollback overwrote the user unit"
    );
    assert!(
        fs::read_to_string(sb.root.join("usr/share/unitrb"))
            .expect("payload")
            .contains("one"),
        "the rollback did not restore the old payload"
    );
}

#[test]
fn removing_a_package_keeps_a_user_modified_unit() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = raw_deb_with_control(
        &sb,
        "unitrm_1.0_amd64.deb",
        b"Package: unitrm\nVersion: 1.0\nArchitecture: amd64\n",
        &[
            (
                "usr/lib/systemd/system/unitrm.service",
                b"[Service]\nExecStart=/bin/package\n".as_slice(),
                0o644,
            ),
            ("usr/share/unitrm", b"payload\n".as_slice(), 0o644),
        ],
    );
    write_unverified_recipe(&sb, "unitrm", "1.0", &archive);
    sb.ok(&["install", archive.to_str().unwrap()]);
    let unit = sb.root.join("usr/lib/systemd/system/unitrm.service");
    fs::write(&unit, b"[Service]\nExecStart=/bin/user\n").expect("user edit");
    sb.ok(&["remove", "unitrm"]);
    assert!(
        fs::read_to_string(&unit).expect("unit").contains("/bin/user"),
        "remove deleted or overwrote the user unit"
    );
    assert!(
        !sb.root.join("usr/share/unitrm").exists(),
        "remove kept the package payload"
    );
    assert!(sb.ok(&["--verify"]).contains("clean"));
}

#[test]
fn a_pristine_systemd_unit_is_removed_normally() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = raw_deb_with_control(
        &sb,
        "unitplain_1.0_amd64.deb",
        b"Package: unitplain\nVersion: 1.0\nArchitecture: amd64\n",
        &[
            (
                "usr/lib/systemd/system/unitplain.service",
                b"[Service]\nExecStart=/bin/plain\n".as_slice(),
                0o644,
            ),
            ("usr/share/unitplain", b"payload\n".as_slice(), 0o644),
        ],
    );
    write_unverified_recipe(&sb, "unitplain", "1.0", &archive);
    sb.ok(&["install", archive.to_str().unwrap()]);
    assert!(sb.root.join("usr/lib/systemd/system/unitplain.service").exists());
    sb.ok(&["remove", "unitplain"]);
    assert!(
        !sb.root.join("usr/lib/systemd/system/unitplain.service").exists(),
        "a pristine unit survived normal removal"
    );
    assert!(!sb.root.join("usr/share/unitplain").exists());
    assert!(sb.ok(&["--verify"]).contains("clean"));
}

#[test]
fn an_unowned_systemd_unit_is_left_in_place_and_the_rest_installs() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let unit = sb.root.join("usr/lib/systemd/system/local.service");
    fs::create_dir_all(unit.parent().expect("unit parent")).expect("unit directory");
    fs::write(&unit, b"[Service]\nExecStart=/bin/local\n").expect("local unit");
    let archive = raw_deb_with_control(
        &sb,
        "unitlocal_1.0_amd64.deb",
        b"Package: unitlocal\nVersion: 1.0\nArchitecture: amd64\n",
        &[
            (
                "usr/lib/systemd/system/local.service",
                b"[Service]\nExecStart=/bin/package\n".as_slice(),
                0o644,
            ),
            ("usr/share/unitlocal", b"payload\n".as_slice(), 0o644),
        ],
    );
    write_unverified_recipe(&sb, "unitlocal", "1.0", &archive);
    let out = sb.run(&["install", archive.to_str().unwrap()]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "the install failed:\n{text}");
    assert!(
        text.contains("local.service") && text.contains("not owned by Portalis"),
        "the unowned unit was not reported:\n{text}"
    );
    assert!(
        fs::read_to_string(&unit).expect("unit").contains("/bin/local"),
        "the unowned unit was overwritten"
    );
    assert!(
        sb.root.join("usr/share/unitlocal").exists(),
        "the unrelated package file was not installed"
    );
    assert!(sb.ok(&["--verify"]).contains("clean"));
}

#[test]
fn an_unreadable_unit_baseline_is_reported_as_uncertain() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let first = raw_deb_with_control(
        &sb,
        "unitunknown_1.0_amd64.deb",
        b"Package: unitunknown\nVersion: 1.0\nArchitecture: amd64\n",
        &[
            (
                "usr/lib/systemd/system/unitunknown.service",
                b"[Service]\nExecStart=/bin/old\n".as_slice(),
                0o644,
            ),
            ("usr/share/unitunknown", b"one\n".as_slice(), 0o644),
        ],
    );
    sb.ok(&["install", first.to_str().unwrap()]);
    let unit = sb.root.join("usr/lib/systemd/system/unitunknown.service");
    let target = fs::read_link(&unit).expect("unit link");
    fs::remove_file(&target).expect("remove old store file");
    fs::create_dir(&target).expect("replace old baseline with a directory");
    let second = raw_deb_with_control(
        &sb,
        "unitunknown_2.0_amd64.deb",
        b"Package: unitunknown\nVersion: 2.0\nArchitecture: amd64\n",
        &[
            (
                "usr/lib/systemd/system/unitunknown.service",
                b"[Service]\nExecStart=/bin/new\n".as_slice(),
                0o644,
            ),
            ("usr/share/unitunknown", b"two\n".as_slice(), 0o644),
        ],
    );
    write_unverified_recipe(&sb, "unitunknown", "1.0", &first);
    write_unverified_recipe(&sb, "unitunknown", "2.0", &second);
    let out = sb.run_env(
        &["upgrade", second.to_str().unwrap()],
        &[("PORTALIS_UPDATE_PIN", "1")],
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "the upgrade failed:\n{text}");
    assert!(
        text.contains("cannot determine whether")
            && text.contains("unitunknown.service")
            && text.contains("leaving it in place"),
        "the uncertain baseline was not reported:\n{text}"
    );
    assert!(
        fs::read_to_string(sb.root.join("usr/share/unitunknown"))
            .expect("payload")
            .contains("two"),
        "the unrelated file was blocked"
    );
}
