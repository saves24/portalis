use super::*;

#[test]
fn a_compressed_tar_is_imported_through_the_decompressor() {
    if !require_root() || !require_tool("zstd") {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let stage = sb.root.join("stage/usr/bin");
    fs::create_dir_all(&stage).expect("stage");
    fs::write(stage.join("tool"), b"binary\n").expect("member");
    let archive = sb.root.join("fixtures/zst-1.0-x86_64.tar.zst");
    fs::create_dir_all(archive.parent().unwrap()).expect("fixtures");
    let status = std::process::Command::new("tar")
        .arg("-C")
        .arg(sb.root.join("stage"))
        .arg("--zstd")
        .arg("-cf")
        .arg(&archive)
        .arg("usr/bin/tool")
        .status()
        .expect("tar runs");
    assert!(status.success(), "tar could not write the archive");
    write_unverified_recipe(&sb, "tool", "1.0", &archive);
    sb.ok(&["install", archive.to_str().unwrap()]);
    let live = sb.root.join("usr/bin/tool");
    assert!(live.exists(), "the compressed archive was not installed");
    let report = sb.ok(&["--verify"]);
    assert!(
        report.contains("clean"),
        "the imported tree does not verify: {report}"
    );
}

#[test]
fn installs_from_a_compressed_archive() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();

    // xz is the common shape for a source archive; the unpacker has to choose
    // the decompressor from the file's first bytes
    let top = "squeezed-1.0";
    let src = sb.root.join("fixtures").join(top);
    fs::create_dir_all(&src).expect("fixture source");
    fs::write(src.join("payload.txt"), "hello\n").expect("fixture payload");
    let fixtures = sb.root.join("fixtures");
    let archive = fixtures.join(format!("{top}.tar.xz"));
    let status = Command::new("tar")
        .arg("-cJf")
        .arg(&archive)
        .arg("-C")
        .arg(&fixtures)
        .arg(top)
        .status()
        .expect("tar available");
    assert!(status.success(), "tar failed");

    let recipe = format!(
        "package.name = squeezed\n\
         package.version = 1.0\n\
         source.file = {}\n\
         source.sha256 = {}\n\
         build.system = custom\n\
         build.args = mkdir -p $DESTDIR$PREFIX/share/squeezed && cp payload.txt $DESTDIR$PREFIX/share/squeezed/\n\
         install.prefix = /usr\n",
        archive.file_name().unwrap().to_string_lossy(),
        sha256_file(&archive)
    );
    fs::write(sb.recipe_dir().join("squeezed.port"), recipe).expect("write recipe");

    let out = sb.ok(&["install", archive.to_str().unwrap()]);
    assert!(
        out.contains("applied"),
        "the compressed package was not applied:\n{out}"
    );
    assert!(sb.root.join("usr/share/squeezed/payload.txt").exists());
    assert!(sb.ok(&["--verify"]).contains("clean"));
}

#[test]
fn installs_from_a_zstd_archive() {
    if !require_root() {
        return;
    }
    if Command::new("zstd").arg("--version").output().is_err()
        && allow_skip("zstd is not installed")
    {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();

    let top = "pressed-1.0";
    let src = sb.root.join("fixtures").join(top);
    fs::create_dir_all(&src).expect("fixture source");
    fs::write(src.join("payload.txt"), "hello\n").expect("fixture payload");
    let fixtures = sb.root.join("fixtures");
    let archive = fixtures.join(format!("{top}.tar.zst"));
    let script = format!(
        "tar -cf - -C '{}' '{}' | zstd -q -o '{}'",
        fixtures.display(),
        top,
        archive.display()
    );
    let status = Command::new("sh")
        .arg("-c")
        .arg(&script)
        .status()
        .expect("shell available");
    assert!(status.success(), "packing with zstd failed");

    let recipe = format!(
        "package.name = pressed\n\
         package.version = 1.0\n\
         source.file = {}\n\
         source.sha256 = {}\n\
         build.system = custom\n\
         build.args = mkdir -p $DESTDIR$PREFIX/share/pressed && cp payload.txt $DESTDIR$PREFIX/share/pressed/\n\
         install.prefix = /usr\n",
        archive.file_name().unwrap().to_string_lossy(),
        sha256_file(&archive)
    );
    fs::write(sb.recipe_dir().join("pressed.port"), recipe).expect("write recipe");

    let out = sb.ok(&["install", archive.to_str().unwrap()]);
    assert!(
        out.contains("applied"),
        "zstd archive was not applied:\n{out}"
    );
    assert!(sb.root.join("usr/share/pressed/payload.txt").exists());
}

#[test]
fn installs_from_a_bzip2_archive() {
    if !require_root() {
        return;
    }
    if Command::new("bzip2").arg("--help").output().is_err() && allow_skip("bzip2 is not installed")
    {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();

    let top = "buzzed-1.0";
    let src = sb.root.join("fixtures").join(top);
    fs::create_dir_all(&src).expect("fixture source");
    fs::write(src.join("payload.txt"), "hello\n").expect("fixture payload");
    let fixtures = sb.root.join("fixtures");
    let archive = fixtures.join(format!("{top}.tar.bz2"));
    let status = Command::new("tar")
        .arg("-cjf")
        .arg(&archive)
        .arg("-C")
        .arg(&fixtures)
        .arg(top)
        .status()
        .expect("tar available");
    assert!(status.success(), "packing with bzip2 failed");

    let recipe = format!(
        "package.name = buzzed\n\
         package.version = 1.0\n\
         source.file = {}\n\
         source.sha256 = {}\n\
         build.system = custom\n\
         build.args = mkdir -p $DESTDIR$PREFIX/share/buzzed && cp payload.txt $DESTDIR$PREFIX/share/buzzed/\n\
         install.prefix = /usr\n",
        archive.file_name().unwrap().to_string_lossy(),
        sha256_file(&archive)
    );
    fs::write(sb.recipe_dir().join("buzzed.port"), recipe).expect("write recipe");

    let out = sb.ok(&["install", archive.to_str().unwrap()]);
    assert!(
        out.contains("applied"),
        "bzip2 archive was not applied:\n{out}"
    );
    assert!(sb.root.join("usr/share/buzzed/payload.txt").exists());
}

#[test]
fn installs_an_archive_with_trailing_padding() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();

    // tar pads the stream after the end-of-archive marker; a reader that stops
    // there leaves the decompressor blocked on a full pipe
    let top = "padded-1.0";
    let src = sb.root.join("fixtures").join(top);
    fs::create_dir_all(&src).expect("fixture source");
    fs::write(src.join("payload.txt"), "body\n").expect("fixture payload");
    let fixtures = sb.root.join("fixtures");
    let plain = fixtures.join(format!("{top}.tar"));
    let status = Command::new("tar")
        .arg("-cf")
        .arg(&plain)
        .arg("-C")
        .arg(&fixtures)
        .arg(top)
        .status()
        .expect("tar available");
    assert!(status.success(), "tar failed");
    let mut padded = fs::read(&plain).expect("read tar");
    padded.extend(std::iter::repeat_n(0u8, 200 * 1024));
    fs::write(&plain, &padded).expect("pad the archive");

    let gz = Command::new("gzip")
        .arg("-c")
        .arg(&plain)
        .output()
        .expect("gzip");
    let archive = fixtures.join(format!("{top}.tar.gz"));
    fs::write(&archive, gz.stdout).expect("write gzip");

    let recipe = format!(
        "package.name = padded\n\
         package.version = 1.0\n\
         source.file = {}\n\
         source.sha256 = {}\n\
         build.system = custom\n\
         build.args = mkdir -p $DESTDIR$PREFIX/share/padded && cp payload.txt $DESTDIR$PREFIX/share/padded/\n\
         install.prefix = /usr\n",
        archive.file_name().unwrap().to_string_lossy(),
        sha256_file(&archive)
    );
    fs::write(sb.recipe_dir().join("padded.port"), recipe).expect("write recipe");

    // a bounded wait
    let out = sb
        .wrapper("timeout")
        .arg("30")
        .arg(env!("CARGO_BIN_EXE_portalis"))
        .arg("install")
        .arg(&archive)
        .output()
        .expect("running portalis");
    assert!(
        out.status.success(),
        "a padded archive did not install: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(sb.root.join("usr/share/padded/payload.txt").exists());
}
