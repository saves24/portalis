use super::*;

#[test]
fn a_source_package_that_targets_boot_is_refused() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = fixture(
        &sb,
        "kernelbit",
        "1.0",
        "/",
        "mkdir -p $DESTDIR/boot && cp payload.txt $DESTDIR/boot/kernelbit",
    );

    let out = sb.run(&["install", archive.to_str().unwrap()]);
    assert!(
        !out.status.success(),
        "a source package targeting /boot was accepted"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("host-sensitive"),
        "the refusal did not name the protected path: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !sb.root.join("boot/kernelbit").exists(),
        "a refused package wrote a boot path"
    );
}

#[test]
fn a_symlink_chain_cannot_escape_the_source_tree() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = fixture_with_source(
        &sb,
        "chain",
        "1.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/share/chain && cp payload.txt $DESTDIR$PREFIX/share/chain/",
        |src| {
            let deep = src.join("deep");
            fs::create_dir_all(&deep).expect("deep directory");
            std::os::unix::fs::symlink("..", deep.join("x")).expect("first link");
            std::os::unix::fs::symlink("x/../etc/passwd", deep.join("a")).expect("second link");
        },
    );

    let out = sb.run(&["install", archive.to_str().unwrap()]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !out.status.success(),
        "the chained links were accepted:\n{text}"
    );
    assert!(
        text.contains("escapes the tree"),
        "the refusal did not name the escape:\n{text}"
    );
}

#[test]
fn a_zip_member_cannot_climb_out_of_the_payload() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = raw_zip(
        &sb,
        "escapezip-1.0.zip",
        &[
            ("usr/bin/ok", b"ok\n".as_slice()),
            ("usr/../../escapezip", b"escaped\n".as_slice()),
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
        "a ZIP member escaped the payload:\n{text}"
    );
    assert!(
        text.contains("climbs out") || text.contains("unpacking failed"),
        "the refusal did not name the unsafe member:\n{text}"
    );
    assert!(
        !sb.root.join("escapezip").exists(),
        "a ZIP member escaped into the sandbox root"
    );
}

#[test]
fn an_absolute_symlink_in_a_source_archive_is_rejected() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    // Source archives reject absolute links; binary packages keep them.
    let archive = fixture_with_source(
        &sb,
        "abs",
        "1.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/bin && cp payload.txt $DESTDIR$PREFIX/bin/abs",
        |source| {
            std::os::unix::fs::symlink("/usr/share/target", source.join("absolute-link"))
                .expect("symlink");
        },
    );

    let out = sb.run(&["install", archive.to_str().unwrap()]);
    assert!(
        !out.status.success(),
        "a source archive carrying an absolute symlink was accepted"
    );
    assert!(
        !sb.root.join("usr/bin/abs").exists(),
        "a rejected archive still produced links"
    );
}

#[test]
fn a_symlink_escaping_the_source_tree_is_rejected() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let archive = fixture_with_source(
        &sb,
        "rel",
        "1.0",
        "/usr",
        "mkdir -p $DESTDIR$PREFIX/bin && cp payload.txt $DESTDIR$PREFIX/bin/rel",
        |source| {
            std::os::unix::fs::symlink("../../../outside", source.join("escapes"))
                .expect("symlink");
        },
    );

    let out = sb.run(&["install", archive.to_str().unwrap()]);
    assert!(
        !out.status.success(),
        "an archive whose symlink leaves the build tree was accepted"
    );
}

#[test]
fn an_absolute_member_is_rejected() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let outside = tempfile::tempdir().expect("outside directory");
    let planted = outside.path().join("planted.port");
    let member = planted.to_string_lossy().to_string();
    let members: [(&str, &[u8]); 2] = [
        ("absolute-1.0/payload.txt", b"hello\n"),
        (member.as_str(), b"package.name = planted\n"),
    ];
    let archive = fixture_from_raw_tar(&sb, "absolute", &members);

    let out = sb.run(&["install", archive.to_str().unwrap()]);
    assert!(
        !out.status.success(),
        "an archive with an absolute member name was accepted"
    );
    assert!(
        !planted.exists(),
        "an absolute member wrote outside the build tree"
    );
    assert!(
        !sb.root.join("etc/portalis/packages/planted.port").exists(),
        "an absolute member wrote into the target tree"
    );
}

#[test]
fn a_device_node_in_the_archive_is_rejected() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();

    // type flag '3' is a character device; unpacking runs as the builder, which
    // has no permission to create one
    let archive = sb.root.join("fixtures/dev-1.0.tar");
    fs::create_dir_all(archive.parent().unwrap()).expect("fixture directory");
    fs::write(
        &archive,
        raw_tar_typed(&[
            ("dev-1.0/payload.txt", b"hello\n", b'0'),
            ("dev-1.0/console", b"", b'3'),
        ]),
    )
    .expect("write raw tar");
    let recipe = format!(
        "package.name = dev\n\
         package.version = 1.0\n\
         source.file = {}\n\
         source.sha256 = {}\n\
         build.system = custom\n\
         build.args = mkdir -p $DESTDIR$PREFIX/share/dev && cp payload.txt $DESTDIR$PREFIX/share/dev/\n\
         install.prefix = /usr\n",
        archive.file_name().unwrap().to_string_lossy(),
        sha256_file(&archive)
    );
    fs::write(sb.recipe_dir().join("dev.port"), recipe).expect("write recipe");

    let out = sb.run(&["install", archive.to_str().unwrap()]);
    assert!(
        !out.status.success(),
        "an archive carrying a device node was accepted:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        text.contains("unsupported type") || text.contains("unsupported member type"),
        "the archive was rejected for the wrong reason: {text}"
    );
    let packages = sb.root.join("portalis/store");
    let stores = fs::read_dir(&packages)
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.file_name().to_string_lossy().to_string())
                .filter(|name| name.starts_with("dev-"))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    assert!(
        stores.is_empty(),
        "a rejected archive still produced a store entry: {stores:?}"
    );
}
