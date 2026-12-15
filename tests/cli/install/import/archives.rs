use super::*;

#[test]
fn a_member_whose_name_only_looks_like_the_payload_is_not_used() {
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
        &raw_tar(&[("control", b"Package: near\nVersion: 1.0\n")]),
    );
    // the payload member name is a prefix of another member
    ar_write(
        &mut out,
        "data.tarfoo",
        &raw_tar(&[("usr/bin/x", b"binary\n")]),
    );
    let archive = sb.root.join("fixtures/near_1.0_amd64.deb");
    fs::create_dir_all(archive.parent().unwrap()).expect("fixtures");
    fs::write(&archive, out).expect("write deb");

    let result = sb.run(&["install", archive.to_str().unwrap()]);
    assert!(
        !result.status.success(),
        "a member named data.tarfoo was accepted as the payload"
    );
    let text = String::from_utf8_lossy(&result.stderr);
    assert!(
        text.contains("data.tar"),
        "the refusal does not say what is missing: {text}"
    );
    assert!(
        !sb.root.join("usr/bin/x").exists(),
        "the payload was unpacked anyway"
    );
}

#[test]
fn a_cargo_package_installs_without_crates_tracking_files() {
    if !require_root() {
        return;
    }
    // the build step resolves programs from a fixed PATH
    let cargo_missing = Command::new("sh")
        .args(["-c", "PATH=/usr/local/bin:/usr/bin:/bin command -v cargo"])
        .output()
        .map(|out| !out.status.success())
        .unwrap_or(true);
    if cargo_missing && allow_skip("cargo is not reachable from the build PATH") {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = cargo_fixture(&sb, "carbin", "0.1.0");

    let out = sb.ok(&["install", archive.to_str().unwrap()]);
    assert!(
        out.contains("applied"),
        "the crate was not installed:\n{out}"
    );

    let mut binary: Option<PathBuf> = None;
    let mut tracking = Vec::new();
    let store = sb.root.join("portalis/store");
    let mut stack = vec![store];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "carbin" {
                binary = Some(path.clone());
            }
            if name == ".crates.toml" || name == ".crates2.json" {
                tracking.push(path);
            }
        }
    }

    let binary = binary.expect("the installed crate has no binary in the store");
    assert!(
        binary.ends_with("usr/bin/carbin"),
        "the binary did not land in usr/bin: {}",
        binary.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&binary)
            .expect("metadata")
            .permissions()
            .mode();
        assert!(mode & 0o111 != 0, "the binary is not executable: {mode:o}");
    }
    assert!(
        tracking.is_empty(),
        "cargo left its tracking files in the package: {tracking:?}"
    );
}

#[test]
fn a_member_climbing_out_of_the_tree_is_rejected() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = fixture_from_raw_tar(
        &sb,
        "climb",
        &[
            ("climb-1.0/payload.txt", b"hello\n"),
            ("climb-1.0/../../../escape.txt", b"escaped\n"),
        ],
    );

    let out = sb.run(&["install", archive.to_str().unwrap()]);
    assert!(
        !out.status.success(),
        "an archive whose member climbs out of the tree was accepted"
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        text.contains("parent") || text.contains("escape") || text.contains("climb"),
        "the rejection did not name the problem: {text}"
    );
    let mut stack = vec![sb.root.clone()];
    let mut escaped = Vec::new();
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.file_name().and_then(|name| name.to_str()) == Some("escape.txt") {
                escaped.push(path.clone());
            }
            if entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
                stack.push(path);
            }
        }
    }
    assert!(
        escaped.is_empty(),
        "a member escaped the build tree: {escaped:?}"
    );
}

#[test]
fn a_binary_package_with_an_escaping_link_is_rejected() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();

    // a binary payload may carry absolute links, but a relative one that climbs
    // out of the package is still refused
    let top = "evil-1.0";
    let src = sb.root.join("fixtures").join(top).join("usr/share/evil");
    fs::create_dir_all(&src).expect("fixture source");
    std::os::unix::fs::symlink("../../../../../etc/passwd", src.join("link")).expect("symlink");
    let fixtures = sb.root.join("fixtures");
    let archive = fixtures.join(format!("{top}.tar.gz"));
    let status = Command::new("tar")
        .arg("-czf")
        .arg(&archive)
        .arg("-C")
        .arg(fixtures)
        .arg(top)
        .status()
        .expect("tar available");
    assert!(status.success(), "tar failed");

    let recipe = format!(
        "package.name = evil\n\
         package.version = 1.0\n\
         package.allow_unverified = true\n\
         source.kind = binary\n\
         source.file = {}\n\
         source.sha256 = {}\n\
         install.prefix = /\n",
        archive.file_name().unwrap().to_string_lossy(),
        sha256_file(&archive)
    );
    fs::write(sb.recipe_dir().join("evil.port"), recipe).expect("write recipe");

    let out = sb.run(&["install", archive.to_str().unwrap()]);
    assert!(
        !out.status.success(),
        "a binary package with an escaping link was accepted"
    );
    assert!(
        !sb.root.join("usr/share/evil/link").exists(),
        "the escaping link reached the live tree"
    );
}
