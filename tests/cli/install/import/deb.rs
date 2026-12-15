use super::*;

#[test]
fn the_control_file_names_the_package_not_the_file_name() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = raw_deb_with_control(
        &sb,
        "whatever_9.9_amd64.deb",
        b"Package: real-name\nVersion: 1.2.3\n",
        &[("usr/bin/thing", b"#!/bin/sh\n".as_slice(), 0o755)],
    );
    write_unverified_recipe(&sb, "real-name", "1.2.3", &archive);
    let out = sb.ok(&["install", archive.to_str().unwrap()]);
    assert!(
        out.contains("real-name 1.2.3"),
        "the control fields were not used:\n{out}"
    );
    assert!(sb.ok(&["--file", "/usr/bin/thing"]).contains("real-name"));
}

#[test]
fn a_deb_package_is_imported() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = raw_deb(
        &sb,
        "thing_1.2.0_amd64.deb",
        &[
            (
                "usr/bin/thing",
                b"#!/bin/sh\necho thing\n".as_slice(),
                0o755,
            ),
            ("usr/share/thing/data.txt", b"data\n".as_slice(), 0o644),
        ],
    );
    write_unverified_recipe(&sb, "thing", "1.2.0", &archive);
    let out = sb.ok(&["install", archive.to_str().unwrap()]);
    assert!(
        out.contains("applied") || out.contains("staged"),
        "the package was not applied:\n{out}"
    );
    assert!(sb.root.join("usr/bin/thing").exists());
    assert!(sb.root.join("usr/share/thing/data.txt").exists());
    sb.ok(&["--verify"]);
    sb.ok(&["remove", "thing"]);
    assert!(!sb.root.join("usr/bin/thing").exists());
}

#[test]
fn a_deb_without_a_recipe_or_allow_unverified_is_imported() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = raw_deb_with_control(
        &sb,
        "plain_1.0_amd64.deb",
        b"Package: plain\nVersion: 1.0\nArchitecture: amd64\n",
        &[(
            "usr/bin/plain",
            b"#!/bin/sh\necho plain\n".as_slice(),
            0o755,
        )],
    );
    let out = sb.ok(&["install", archive.to_str().unwrap()]);
    assert!(
        out.contains("applied") || out.contains("staged"),
        "the package was not applied:\n{out}"
    );
    assert!(sb.root.join("usr/bin/plain").exists());
    assert!(
        !out.contains("Installed systemd units:"),
        "a package without units reported a unit list:\n{out}"
    );
    sb.ok(&["--verify"]);
}

#[test]
fn a_deb_reports_unapplied_dependencies_and_maintainer_scripts() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let mut out = Vec::new();
    out.extend_from_slice(b"!<arch>\n");
    ar_write(&mut out, "debian-binary", b"2.0\n");
    ar_write(
        &mut out,
        "control.tar",
        &raw_tar(&[
            (
                "control",
                b"Package: warned\nVersion: 1.0\nArchitecture: amd64\n\
                  Depends: libfoo (>= 1), libbar\nPre-Depends: libbaz\n"
                    .as_slice(),
            ),
            ("postinst", b"#!/bin/sh\n".as_slice()),
        ]),
    );
    ar_write(
        &mut out,
        "data.tar",
        &raw_tar(&[("usr/bin/warned", b"#!/bin/sh\n".as_slice())]),
    );
    let archive = sb.root.join("fixtures/warned_1.0_amd64.deb");
    fs::create_dir_all(archive.parent().unwrap()).expect("fixtures");
    fs::write(&archive, out).expect("write deb");

    let result = sb.run(&["install", archive.to_str().unwrap()]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        result.status.success(),
        "the compatibility warning blocked the install:\n{text}"
    );
    assert!(
        text.contains("libfoo") && text.contains("libbar") && text.contains("libbaz"),
        "the dependency warning did not list the Debian fields:\n{text}"
    );
    assert!(
        text.contains("postinst"),
        "the maintainer-script warning did not list postinst:\n{text}"
    );
    assert!(
        text.contains("not installed automatically") && text.contains("not executed"),
        "the warning did not explain what Portalis does not do:\n{text}"
    );
    assert!(
        sb.root.join("usr/bin/warned").exists(),
        "the warned package was not installed"
    );
}

#[test]
fn a_deb_with_a_correct_sidecar_is_imported() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = raw_deb_with_control(
        &sb,
        "signedside_1.0_amd64.deb",
        b"Package: signedside\nVersion: 1.0\nArchitecture: amd64\n",
        &[(
            "usr/bin/signedside",
            b"#!/bin/sh\necho signedside\n".as_slice(),
            0o755,
        )],
    );
    fs::write(
        archive.with_extension("deb.sha256"),
        format!("{}  signedside_1.0_amd64.deb\n", sha256_file(&archive)),
    )
    .expect("sidecar");
    let out = sb.ok(&["install", archive.to_str().unwrap()]);
    assert!(out.contains("applied") || out.contains("staged"));
    assert!(sb.root.join("usr/bin/signedside").exists());
}

#[test]
fn a_deb_with_a_wrong_sidecar_is_refused() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = raw_deb_with_control(
        &sb,
        "badsaid_1.0_amd64.deb",
        b"Package: badsaid\nVersion: 1.0\nArchitecture: amd64\n",
        &[(
            "usr/bin/badsaid",
            b"#!/bin/sh\necho badsaid\n".as_slice(),
            0o755,
        )],
    );
    fs::write(archive.with_extension("deb.sha256"), "0".repeat(64)).expect("sidecar");
    let out = sb.run(&["install", archive.to_str().unwrap()]);
    assert!(!out.status.success(), "a wrong sidecar was accepted");
    assert!(!sb.root.join("usr/bin/badsaid").exists());
}

#[test]
fn a_deb_shipping_a_setuid_file_keeps_the_bit() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = raw_deb(
        &sb,
        "sandboxed_1.0_amd64.deb",
        &[("usr/bin/helper", b"binary\n".as_slice(), 0o4755)],
    );
    write_unverified_recipe_with(
        &sb,
        "sandboxed",
        "1.0",
        &archive,
        "install.setuid = usr/bin/helper\n",
    );
    sb.ok_env(
        &["install", archive.to_str().unwrap()],
        &[("PORTALIS_KEEP_PRIVILEGED", "1")],
    );
    let live = sb.root.join("usr/bin/helper");
    let permissions = fs::metadata(&live).expect("live file").permissions();
    let mode = std::os::unix::fs::PermissionsExt::mode(&permissions) & 0o7777;
    assert!(
        mode & 0o4000 != 0,
        "the setuid bit was dropped: mode {mode:04o}"
    );
}

#[test]
fn an_unknown_trusted_key_rejects_the_package() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = fixture(
        &sb,
        "signed",
        "1.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/bin && cp payload.txt $DESTDIR$PREFIX/bin/signed",
    );

    let signing = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let foreign = ed25519_dalek::SigningKey::from_bytes(&[8u8; 32]);
    let private = sb.root.join("etc/portalis/signing.key");
    fs::write(&private, signing.to_bytes()).expect("signing key");
    let mut permissions = fs::metadata(&private).expect("key metadata").permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o600);
    fs::set_permissions(&private, permissions).expect("key mode");
    let keys = sb.root.join("etc/portalis/trusted-keys");
    fs::create_dir_all(&keys).expect("trusted key directory");
    fs::write(
        keys.join("someone-else.pub"),
        foreign.verifying_key().to_bytes(),
    )
    .expect("foreign key");

    let out = sb.run(&["install", archive.to_str().unwrap()]);
    assert!(
        !out.status.success(),
        "a package signed by this machine was accepted while only a foreign key was trusted"
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        text.contains("signature") || text.contains("key"),
        "the rejection did not mention the signature: {text}"
    );
    assert!(
        !sb.root.join("usr/bin/signed").exists(),
        "a rejected package was installed anyway"
    );
}

#[test]
fn installs_a_prebuilt_binary_package() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();

    // a binary package ships its files at the archive root, with no build step
    let top = "tool-2.0";
    let src = sb.root.join("fixtures").join(top).join("usr/bin");
    fs::create_dir_all(&src).expect("fixture source");
    fs::write(src.join("tool"), b"#!/bin/sh\necho tool\n").expect("fixture payload");
    let fixtures = sb.root.join("fixtures");
    let archive = fixtures.join(format!("{top}.tar.gz"));
    let status = Command::new("tar")
        .arg("-czf")
        .arg(&archive)
        .arg("-C")
        .arg(fixtures.join(top))
        .arg("usr")
        .status()
        .expect("tar available");
    assert!(status.success(), "tar failed");

    let recipe = format!(
        "package.name = tool\n\
         package.version = 2.0\n\
         package.allow_unverified = true\n\
         source.kind = binary\n\
         source.file = {}\n\
         source.sha256 = {}\n\
         install.prefix = /\n",
        archive.file_name().unwrap().to_string_lossy(),
        sha256_file(&archive)
    );
    fs::write(sb.recipe_dir().join("tool.port"), recipe).expect("write recipe");

    let out = sb.ok(&["install", archive.to_str().unwrap()]);
    assert!(
        out.contains("applied"),
        "binary package was not applied:\n{out}"
    );
    assert!(
        sb.root.join("usr/bin/tool").exists(),
        "binary payload missing"
    );
    assert!(sb.ok(&["--verify"]).contains("clean"));

    sb.ok(&["remove", "tool"]);
    assert!(!sb.root.join("usr/bin/tool").exists());
}
