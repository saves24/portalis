use super::*;

fn sidecar(archive: &Path) -> PathBuf {
    PathBuf::from(format!("{}.sha256", archive.display()))
}

fn container_archives(sb: &Sandbox) -> Vec<String> {
    let containers = sb.root.join("portalis/containers");
    let _entries = match fs::read_dir(&containers) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(error) => panic!("reading containers: {error}"),
    };
    let mut digests = Vec::new();
    fn visit(dir: &Path, digests: &mut Vec<String>) {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => panic!("reading {}: {error}", dir.display()),
        };
        for entry in entries {
            let entry = entry.expect("container entry");
            if !entry.file_type().expect("container type").is_dir() {
                continue;
            }
            let manifest = entry.path().join("manifest.json");
            if manifest.is_file() {
                let body = fs::read_to_string(&manifest).expect("container manifest");
                let value: serde_json::Value = serde_json::from_str(&body).expect("container JSON");
                digests.push(
                    value
                        .get("archive_sha256")
                        .and_then(|value| value.as_str())
                        .expect("container archive digest")
                        .to_string(),
                );
            } else {
                visit(&entry.path(), digests);
            }
        }
    }
    visit(&containers, &mut digests);
    visit(&sb.root.join("portalis/archive/containers"), &mut digests);
    digests.sort();
    digests
}

#[test]
fn a_source_upgrade_records_each_archive_and_rollback_restores_the_old_one() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let first = fixture(
        &sb,
        "upsrc",
        "1.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/share/upsrc && cp payload.txt $DESTDIR$PREFIX/share/upsrc/v1.txt",
    );
    let first_sha = sha256_file(&first);
    sb.ok(&["install", first.to_str().unwrap()]);

    let second = fixture(
        &sb,
        "upsrc",
        "2.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/share/upsrc && cp payload.txt $DESTDIR$PREFIX/share/upsrc/v2.txt",
    );
    let second_sha = sha256_file(&second);
    assert_ne!(first_sha, second_sha, "the upgrade fixtures are identical");
    sb.ok(&["install", second.to_str().unwrap()]);

    assert!(
        sb.root.join("usr/share/upsrc/v2.txt").exists(),
        "the 2.0 payload was not installed"
    );
    let manifest = manifest_json(&sb, "upsrc");
    assert_eq!(manifest["archive_sha256"], second_sha);
    assert_ne!(manifest["archive_sha256"], first_sha);
    let generations = generation_archives(&sb, "upsrc");
    assert!(
        generations.iter().any(|digest| digest == &first_sha),
        "the 1.0 archive digest was not kept in a generation: {generations:?}"
    );
    assert!(
        generations.iter().any(|digest| digest == &second_sha),
        "the 2.0 archive digest was not recorded: {generations:?}"
    );
    assert!(sb.ok(&["--verify"]).contains("clean"));

    sb.ok(&["rollback", "upsrc", "1.0"]);
    assert!(
        sb.root.join("usr/share/upsrc/v1.txt").exists(),
        "the 1.0 payload was not restored"
    );
    assert!(
        !sb.root.join("usr/share/upsrc/v2.txt").exists(),
        "the 2.0 payload survived the rollback"
    );
    assert_eq!(manifest_json(&sb, "upsrc")["archive_sha256"], first_sha);
    assert!(sb.ok(&["--verify"]).contains("clean"));
}

#[test]
fn a_source_upgrade_can_drop_the_sidecar_without_reusing_the_old_digest() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let first = fixture(
        &sb,
        "upsided",
        "1.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/share/upsided && cp payload.txt $DESTDIR$PREFIX/share/upsided/v1.txt",
    );
    let first_sha = sha256_file(&first);
    fs::write(
        sidecar(&first),
        format!(
            "{first_sha}  {}\n",
            first.file_name().unwrap().to_string_lossy()
        ),
    )
    .expect("1.0 sidecar");
    sb.ok(&["install", first.to_str().unwrap()]);

    let second = fixture(
        &sb,
        "upsided",
        "2.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/share/upsided && cp payload.txt $DESTDIR$PREFIX/share/upsided/v2.txt",
    );
    let second_sha = sha256_file(&second);
    assert_ne!(first_sha, second_sha);
    sb.ok(&["install", second.to_str().unwrap()]);

    assert_eq!(manifest_json(&sb, "upsided")["archive_sha256"], second_sha);
    assert!(sb.ok(&["--verify"]).contains("clean"));
}

#[test]
fn a_source_upgrade_uses_the_new_correct_sidecar() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let first = fixture(
        &sb,
        "upnewside",
        "1.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/share/upnewside && cp payload.txt $DESTDIR$PREFIX/share/upnewside/v1.txt",
    );
    sb.ok(&["install", first.to_str().unwrap()]);

    let second = fixture(
        &sb,
        "upnewside",
        "2.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/share/upnewside && cp payload.txt $DESTDIR$PREFIX/share/upnewside/v2.txt",
    );
    let second_sha = sha256_file(&second);
    fs::write(
        sidecar(&second),
        format!(
            "{second_sha}  {}\n",
            second.file_name().unwrap().to_string_lossy()
        ),
    )
    .expect("2.0 sidecar");
    sb.ok(&["install", second.to_str().unwrap()]);

    assert_eq!(
        manifest_json(&sb, "upnewside")["archive_sha256"],
        second_sha
    );
    assert!(sb.ok(&["--verify"]).contains("clean"));
}

#[test]
fn a_source_upgrade_with_a_wrong_sidecar_keeps_the_old_version_intact() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let first = fixture(
        &sb,
        "upbadside",
        "1.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/share/upbadside && cp payload.txt $DESTDIR$PREFIX/share/upbadside/v1.txt",
    );
    let first_sha = sha256_file(&first);
    sb.ok(&["install", first.to_str().unwrap()]);

    let second = fixture(
        &sb,
        "upbadside",
        "2.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/share/upbadside && cp payload.txt $DESTDIR$PREFIX/share/upbadside/v2.txt",
    );
    fs::write(sidecar(&second), "0".repeat(64)).expect("wrong sidecar");
    let out = sb.run(&["install", second.to_str().unwrap()]);
    assert!(!out.status.success(), "the wrong 2.0 sidecar was accepted");
    assert!(
        sb.root.join("usr/share/upbadside/v1.txt").exists(),
        "the old live file disappeared after a rejected upgrade"
    );
    assert!(
        !sb.root.join("usr/share/upbadside/v2.txt").exists(),
        "the rejected 2.0 payload reached the live tree"
    );
    assert_eq!(manifest_json(&sb, "upbadside")["archive_sha256"], first_sha);
    assert!(sb.ok(&["--verify"]).contains("clean"));
}

#[test]
fn a_deb_upgrade_recomputes_the_second_archive() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let first = raw_deb_with_control(
        &sb,
        "debup_1.0_amd64.deb",
        b"Package: debup\nVersion: 1.0\nArchitecture: amd64\n",
        &[("usr/bin/debup", b"#!/bin/sh\necho one\n".as_slice(), 0o755)],
    );
    let first_sha = sha256_file(&first);
    sb.ok(&["install", first.to_str().unwrap()]);

    let second = raw_deb_with_control(
        &sb,
        "debup_2.0_amd64.deb",
        b"Package: debup\nVersion: 2.0\nArchitecture: amd64\n",
        &[("usr/bin/debup", b"#!/bin/sh\necho two\n".as_slice(), 0o755)],
    );
    let second_sha = sha256_file(&second);
    assert_ne!(first_sha, second_sha);
    sb.ok_env(
        &["upgrade", second.to_str().unwrap()],
        &[("PORTALIS_UPDATE_PIN", "1")],
    );

    assert!(
        fs::read_to_string(sb.root.join("usr/bin/debup"))
            .expect("live deb payload")
            .contains("two"),
        "the 2.0 DEB payload was not installed"
    );
    assert_eq!(manifest_json(&sb, "debup")["archive_sha256"], second_sha);
    assert!(
        generation_archives(&sb, "debup")
            .iter()
            .any(|digest| digest == &first_sha),
        "the 1.0 DEB archive digest was not retained"
    );
    let recipe =
        fs::read_to_string(sb.recipe_dir().join("debup.port")).expect("generated DEB recipe");
    assert!(recipe.contains(&second_sha), "the recipe kept the old pin");
    assert!(sb.ok(&["--verify"]).contains("clean"));
}

#[test]
fn install_retains_update_behavior_and_accepts_multiple_archives() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let first_a = fixture(
        &sb,
        "multi-a",
        "1.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/share/multi-a && cp payload.txt $DESTDIR$PREFIX/share/multi-a/v1.txt",
    );
    let first_b = fixture(
        &sb,
        "multi-b",
        "1.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/share/multi-b && cp payload.txt $DESTDIR$PREFIX/share/multi-b/v1.txt",
    );
    sb.ok(&[
        "install",
        first_a.to_str().unwrap(),
        first_b.to_str().unwrap(),
    ]);
    assert!(sb.root.join("usr/share/multi-a/v1.txt").exists());
    assert!(sb.root.join("usr/share/multi-b/v1.txt").exists());

    // install keeps its historical update behavior.
    let second_a = fixture(
        &sb,
        "multi-a",
        "2.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/share/multi-a && cp payload.txt $DESTDIR$PREFIX/share/multi-a/v2.txt",
    );
    sb.ok(&["install", second_a.to_str().unwrap()]);
    assert!(sb.root.join("usr/share/multi-a/v2.txt").exists());
    assert!(!sb.root.join("usr/share/multi-a/v1.txt").exists());
    assert!(sb.ok(&["--verify"]).contains("clean"));
}

#[test]
fn upgrade_requires_an_installed_package_and_accepts_a_relative_path() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let missing = fixture(&sb, "upmissing", "1.0", "/usr", "true");
    let out = sb.run(&["upgrade", missing.to_str().unwrap()]);
    assert!(!out.status.success(), "upgrade installed a missing package");
    assert!(
        !sb.root.join("usr/share/upmissing").exists(),
        "a failed upgrade changed the live tree"
    );

    let first = fixture(
        &sb,
        "uprelative",
        "1.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/share/uprelative && cp payload.txt $DESTDIR$PREFIX/share/uprelative/v1.txt",
    );
    sb.ok(&["install", first.to_str().unwrap()]);
    let second = fixture(
        &sb,
        "uprelative",
        "2.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/share/uprelative && cp payload.txt $DESTDIR$PREFIX/share/uprelative/v2.txt",
    );
    let relative = format!(
        "fixtures/{}",
        second.file_name().expect("archive name").to_string_lossy()
    );
    sb.ok_in_dir(&sb.root, &["upgrade", relative.as_str()]);
    assert!(sb.root.join("usr/share/uprelative/v2.txt").exists());
    assert!(!sb.root.join("usr/share/uprelative/v1.txt").exists());
    assert!(sb.ok(&["--verify"]).contains("clean"));
}

#[test]
fn upgrade_handles_multiple_packages_and_isolates_a_failure() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let first_a = fixture(
        &sb,
        "batch-a",
        "1.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/share/batch-a && cp payload.txt $DESTDIR$PREFIX/share/batch-a/v1.txt",
    );
    let first_b = fixture(
        &sb,
        "batch-b",
        "1.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/share/batch-b && cp payload.txt $DESTDIR$PREFIX/share/batch-b/v1.txt",
    );
    sb.ok(&[
        "install",
        first_a.to_str().unwrap(),
        first_b.to_str().unwrap(),
    ]);
    let first_a_sha = sha256_file(&first_a);
    let first_b_sha = sha256_file(&first_b);

    let second_a = fixture(
        &sb,
        "batch-a",
        "2.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/share/batch-a && cp payload.txt $DESTDIR$PREFIX/share/batch-a/v2.txt",
    );
    let second_b = fixture(
        &sb,
        "batch-b",
        "2.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/share/batch-b && cp payload.txt $DESTDIR$PREFIX/share/batch-b/v2.txt",
    );
    let second_a_sha = sha256_file(&second_a);
    fs::write(sidecar(&second_b), "0".repeat(64)).expect("bad batch sidecar");

    let out = sb.run(&[
        "upgrade",
        second_a.to_str().unwrap(),
        second_b.to_str().unwrap(),
    ]);
    assert!(!out.status.success(), "a partially failing batch succeeded");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        text.contains("1 of 2"),
        "the batch summary was missing:\n{text}"
    );
    assert!(
        sb.root.join("usr/share/batch-a/v2.txt").exists(),
        "the successful package was not upgraded"
    );
    assert!(
        sb.root.join("usr/share/batch-b/v1.txt").exists(),
        "the failed package lost its old version"
    );
    assert!(
        !sb.root.join("usr/share/batch-b/v2.txt").exists(),
        "the failed package reached the live tree"
    );
    assert_eq!(
        manifest_json(&sb, "batch-a")["archive_sha256"],
        second_a_sha
    );
    assert_eq!(manifest_json(&sb, "batch-b")["archive_sha256"], first_b_sha);
    assert_ne!(second_a_sha, first_a_sha);
    assert!(sb.ok(&["--verify"]).contains("clean"));
    sb.ok(&["rollback", "batch-a", "1.0"]);
    sb.ok(&["rollback", "batch-b", "1.0"]);
}


fn active_container_root(sb: &Sandbox, name: &str) -> PathBuf {
    let group = sb.root.join("portalis/containers").join(name);
    let mut versions: Vec<_> = fs::read_dir(&group)
        .unwrap_or_else(|error| panic!("reading {}: {error}", group.display()))
        .map(|entry| entry.expect("version entry").path())
        .collect();
    versions.sort();
    versions
        .into_iter()
        .find(|path| path.join("manifest.json").is_file())
        .unwrap_or_else(|| panic!("no active container for {name}"))
}

#[test]
fn a_container_upgrade_keeps_independent_archive_digests_and_rolls_back() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let first = raw_deb_with_control(
        &sb,
        "cup_1.0_amd64.deb",
        b"Package: cup\nVersion: 1.0\nArchitecture: amd64\n",
        &[("usr/bin/cup", b"#!/bin/sh\necho one\n".as_slice(), 0o755)],
    );
    let first_sha = sha256_file(&first);
    sb.ok(&["install", "--container", first.to_str().unwrap()]);
    assert_eq!(container_archives(&sb), vec![first_sha.clone()]);

    let second = raw_deb_with_control(
        &sb,
        "cup_2.0_amd64.deb",
        b"Package: cup\nVersion: 2.0\nArchitecture: amd64\n",
        &[("usr/bin/cup", b"#!/bin/sh\necho two\n".as_slice(), 0o755)],
    );
    let second_sha = sha256_file(&second);
    assert_ne!(first_sha, second_sha);
    sb.ok(&["upgrade", "--container", second.to_str().unwrap()]);
    let archives = container_archives(&sb);
    assert!(archives.contains(&first_sha));
    assert!(archives.contains(&second_sha));
    assert!(sb.ok(&["--verify"]).contains("clean"));

    sb.ok(&["rollback", "--container", "cup", "1.0"]);
    assert!(sb.ok(&["which", "--container", "cup"]).contains("1.0"));
    assert!(sb.ok(&["--verify"]).contains("clean"));
    let archives = container_archives(&sb);
    assert!(archives.contains(&first_sha));
    assert!(archives.contains(&second_sha));
}

#[test]
fn a_container_upgrade_keeps_modified_configuration_and_persistent_data() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let first = raw_deb_with_control(
        &sb,
        "keepconf_1.0_amd64.deb",
        b"Package: keepconf\nVersion: 1.0\nArchitecture: amd64\n",
        &[
            ("usr/bin/keepconf", b"#!/bin/sh\necho one\n".as_slice(), 0o755),
            ("etc/keepconf.conf", b"default-one\n".as_slice(), 0o644),
            ("var/lib/keepconf/state", b"seed\n".as_slice(), 0o644),
        ],
    );
    sb.ok(&["install", "--container", first.to_str().unwrap()]);
    let first_root = active_container_root(&sb, "keepconf");
    fs::write(first_root.join("etc/keepconf.conf"), b"user-config\n").expect("user config");
    fs::write(first_root.join("var/lib/keepconf/state"), b"persisted-data\n")
        .expect("persistent data");

    let second = raw_deb_with_control(
        &sb,
        "keepconf_2.0_amd64.deb",
        b"Package: keepconf\nVersion: 2.0\nArchitecture: amd64\n",
        &[
            ("usr/bin/keepconf", b"#!/bin/sh\necho two\n".as_slice(), 0o755),
            ("etc/keepconf.conf", b"default-two\n".as_slice(), 0o644),
        ],
    );
    sb.ok(&["upgrade", "--container", second.to_str().unwrap()]);
    let second_root = active_container_root(&sb, "keepconf");
    assert_eq!(
        fs::read(second_root.join("etc/keepconf.conf")).unwrap(),
        b"user-config\n",
        "the modified configuration did not survive the upgrade"
    );
    assert_eq!(
        fs::read(second_root.join("var/lib/keepconf/state")).unwrap(),
        b"persisted-data\n",
        "persistent data did not survive the upgrade"
    );

    sb.ok(&["rollback", "--container", "keepconf", "1.0"]);
    let rolled_back = active_container_root(&sb, "keepconf");
    assert_eq!(
        fs::read(rolled_back.join("etc/keepconf.conf")).unwrap(),
        b"user-config\n",
        "the modified configuration did not survive the rollback"
    );
    assert_eq!(
        fs::read(rolled_back.join("var/lib/keepconf/state")).unwrap(),
        b"persisted-data\n",
        "persistent data did not survive the rollback"
    );
}

#[test]
fn a_container_does_not_overwrite_an_existing_host_program() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let host_program = sb.root.join("usr/bin/conflict");
    fs::create_dir_all(host_program.parent().unwrap()).unwrap();
    fs::write(&host_program, b"host program\n").unwrap();
    let archive = raw_deb_with_control(
        &sb,
        "conflict_1.0_amd64.deb",
        b"Package: conflict\\nVersion: 1.0\\nArchitecture: amd64\\n",
        &[("usr/bin/conflict", b"#!/bin/sh\\necho container\\n".as_slice(), 0o755)],
    );
    let digest = sha256_file(&archive);
    let installed = sb.ok(&["install", "--container", archive.to_str().unwrap()]);
    assert_eq!(
        fs::read(&host_program).unwrap(),
        b"host program\n",
        "container install overwrote the host program"
    );
    let qualified = sb
        .root
        .join("usr/local/bin")
        .join(format!("conflict@{}", &digest[..12]));
    if installed.contains("runtime   unavailable") {
        assert!(
            !qualified.exists(),
            "a runtime-unavailable install created an executable launcher"
        );
    } else {
        assert!(
            qualified.is_file(),
            "the qualified launcher was not created: {}",
            qualified.display()
        );
    }
    sb.ok(&[
        "remove",
        "--container",
        &format!("conflict@{}", &digest[..12]),
    ]);
    assert_eq!(fs::read(&host_program).unwrap(), b"host program\n");
    assert!(!qualified.exists(), "remove left the qualified launcher");
}
