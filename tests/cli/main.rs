//! End-to-end checks for the unified store-only command surface.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

fn portalis_binary() -> PathBuf {
    std::env::var_os("PORTALIS_TEST_BINARY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_portalis")))
}

struct Sandbox {
    root: PathBuf,
    _tmp: tempfile::TempDir,
}

impl Sandbox {
    fn new() -> Self {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().expect("tempdir");
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755))
            .expect("sandbox parent permissions");
        let root = tmp.path().join("root");
        for dir in [
            "portalis/db/state/recovery",
            "portalis/db/host-deps",
            "portalis/archive/configs",
            "portalis/archive/stores",
            "portalis/stores",
            "portalis/runtime",
            "portalis/store",
        ] {
            fs::create_dir_all(root.join(dir)).expect("sandbox layout");
        }
        fs::write(root.join("portalis/.initialized"), b"1\n").expect("initialization marker");
        Self { root, _tmp: tmp }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(portalis_binary())
            .env_remove("PORTALIS_JSON")
            .env_remove("PORTALIS_ROOT")
            .env("PORTALIS_ROOT", &self.root)
            .args(args)
            .output()
            .expect("running portalis")
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "portalis {args:?} failed\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn fail(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(
            !out.status.success(),
            "portalis {args:?} unexpectedly succeeded\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stderr).into_owned()
    }
}

#[test]
fn unified_cli_exposes_store_commands_only() {
    let sandbox = Sandbox::new();
    let out = sandbox.run(&["--help"]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    for command in [
        "install", "upgrade", "remove", "ls", "rollback", "clean", "which", "doctor", "config",
    ] {
        assert!(text.contains(command), "missing command {command}: {text}");
    }
    assert!(
        !text.contains("config set"),
        "config set is still exposed: {text}"
    );
    assert!(
        !text.contains("Generate package-local declarations"),
        "old config help is still exposed: {text}"
    );
    assert!(!text.contains("switch"), "switch is still exposed: {text}");
    assert!(
        !text.contains("--store"),
        "--store is still exposed: {text}"
    );
    assert!(
        !text.contains("--show"),
        "legacy host query flag is still exposed: {text}"
    );
}

#[test]
fn removed_legacy_flags_are_rejected() {
    let sandbox = Sandbox::new();
    sandbox.fail(&["switch", "--store", "app@deadbeef0000"]);
    sandbox.fail(&["install", "--store", "/nonexistent.deb"]);
    sandbox.fail(&["--show", "app"]);
}

#[test]
fn selectors_are_rejected_for_user_commands() {
    let sandbox = Sandbox::new();
    let which = sandbox.fail(&["which", "app@deadbeef0000"]);
    assert!(which.contains("without a selector"), "{which}");
    let remove = sandbox.fail(&["remove", "app@deadbeef0000"]);
    assert!(remove.contains("without a selector"), "{remove}");
}

#[test]
fn empty_listing_and_missing_software_are_reported() {
    let sandbox = Sandbox::new();
    let out = sandbox.run(&["ls"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("no stores"));
    let error = sandbox.fail(&["which", "missing"]);
    assert!(error.contains("no store for missing"), "{error}");
}

#[test]
fn rollback_requires_a_version() {
    let sandbox = Sandbox::new();
    sandbox.fail(&["rollback", "app"]);
}

fn build_deb(sb: &Sandbox, name: &str, version: &str, files: &[(&str, &str, u32)]) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let work = sb.root.join("deb-build").join(format!("{name}-{version}"));
    fs::create_dir_all(work.join("DEBIAN")).expect("deb control dir");
    fs::write(
        work.join("DEBIAN/control"),
        format!(
            "Package: {name}\nVersion: {version}\nArchitecture: amd64\nMaintainer: test\nDescription: test\n"
        ),
    )
    .expect("deb control");
    for (path, body, mode) in files {
        let target = work.join(path);
        fs::create_dir_all(target.parent().expect("deb file parent")).expect("deb dir");
        fs::write(&target, body).expect("deb file");
        fs::set_permissions(&target, fs::Permissions::from_mode(*mode)).expect("deb mode");
    }
    let archive = sb
        .root
        .join("fixtures")
        .join(format!("{name}_{version}_amd64.deb"));
    fs::create_dir_all(archive.parent().expect("fixtures dir")).expect("fixtures");
    let output = Command::new("dpkg-deb")
        .args(["--build", "--root-owner-group"])
        .arg(&work)
        .arg(&archive)
        .output()
        .expect("running dpkg-deb");
    assert!(
        output.status.success(),
        "dpkg-deb failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    archive
}

#[test]
fn store_install_upgrade_rollback_remove() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let sb = Sandbox::new();
    let first = build_deb(
        &sb,
        "demo",
        "1.0",
        &[("usr/bin/demo", "#!/bin/sh\necho one\n", 0o755)],
    );
    let installed = sb.ok(&["install", first.to_str().unwrap()]);
    assert!(installed.contains("store demo@"), "{installed}");
    let listed = sb.ok(&["ls"]);
    assert!(
        listed.contains("demo") && listed.contains("1.0"),
        "{listed}"
    );
    assert!(!listed.contains('@'), "ls exposed a selector: {listed}");
    let which = sb.ok(&["which", "demo"]);
    assert!(which.contains("demo") && which.contains("1.0"), "{which}");
    assert!(!which.contains('@'), "which exposed a selector: {which}");

    let second = build_deb(
        &sb,
        "demo",
        "2.0",
        &[("usr/bin/demo", "#!/bin/sh\necho two\n", 0o755)],
    );
    sb.ok(&["upgrade", second.to_str().unwrap()]);
    let listed = sb.ok(&["ls"]);
    assert!(listed.contains("2.0"), "{listed}");
    let which = sb.ok(&["which", "demo"]);
    assert!(which.contains("2.0"), "{which}");
    assert!(
        !which.contains("1.0"),
        "old version is still the active entry: {which}"
    );

    sb.ok(&["rollback", "demo", "1.0"]);
    let which = sb.ok(&["which", "demo"]);
    assert!(
        which.contains("1.0"),
        "rollback did not restore 1.0: {which}"
    );

    sb.ok(&["remove", "demo"]);
    assert!(sb.ok(&["ls"]).contains("no stores"));
}

#[test]
fn config_is_read_only_and_rejects_set_subcommand() {
    let sandbox = Sandbox::new();
    let output = sandbox.ok(&["config"]);
    assert!(output.contains("no current unit"), "{output}");
    let error = sandbox.fail(&["config", "set", "demo.deb"]);
    assert!(
        error.contains("unexpected argument") || error.contains("unrecognized subcommand"),
        "{error}"
    );
}

#[test]
fn config_reports_the_installed_unit() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let sb = Sandbox::new();
    let archive = build_deb(
        &sb,
        "demo",
        "1.0",
        &[
            ("usr/bin/demo", "#!/bin/sh\necho one\n", 0o755),
            (
                "usr/lib/systemd/system/demo.service",
                "[Unit]\nDescription=Demo\n[Service]\nExecStart=/usr/bin/demo\n",
                0o644,
            ),
        ],
    );
    sb.ok(&["install", archive.to_str().unwrap()]);
    let output = sb.ok(&["config"]);
    for needle in [
        "Unit",
        "name: demo",
        "version: 1.0",
        "active: yes",
        "archived: no",
        "store state: present",
        "systemd units:",
        "demo.service",
        "enabled: unknown",
        "service: unknown",
        "Software",
        "declared dependencies:",
    ] {
        assert!(output.contains(needle), "missing {needle:?} in:\n{output}");
    }
    assert!(!output.contains("config set"), "{output}");
}

impl Sandbox {
    fn run_source(&self, args: &[&str]) -> Output {
        Command::new(portalis_binary())
            .env_remove("PORTALIS_JSON")
            .env_remove("PORTALIS_ROOT")
            .env("PORTALIS_ROOT", &self.root)
            .env("PORTALIS_ROOT_BUILD", "1")
            .env("PORTALIS_ALLOW_UNTRUSTED_BUILD_TOOLS", "1")
            .args(args)
            .output()
            .expect("running portalis source build")
    }

    fn ok_source(&self, args: &[&str]) -> String {
        let out = self.run_source(args);
        assert!(
            out.status.success(),
            "portalis {args:?} failed\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

fn source_archive(sb: &Sandbox, name: &str, version: &str, files: &[(&str, &str, u32)]) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let directory = format!("{name}-{version}");
    let tree = sb.root.join("source-trees").join(&directory);
    for (path, body, mode) in files {
        let target = tree.join(path);
        fs::create_dir_all(target.parent().expect("source file parent")).expect("source dir");
        fs::write(&target, body).expect("source file");
        fs::set_permissions(&target, fs::Permissions::from_mode(*mode)).expect("source mode");
    }
    let archive = sb.root.join("fixtures").join(format!("{directory}.tar.gz"));
    fs::create_dir_all(archive.parent().expect("fixtures dir")).expect("fixtures");
    let status = Command::new("tar")
        .arg("-czf")
        .arg(&archive)
        .arg("-C")
        .arg(sb.root.join("source-trees"))
        .arg(&directory)
        .status()
        .expect("running tar");
    assert!(status.success(), "tar failed");
    archive
}

fn port_files(root: &std::path::Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            port_files(&path, found);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("port") {
            found.push(path);
        }
    }
}

#[test]
fn makefile_source_build_ignores_external_recipe_files() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let sb = Sandbox::new();
    let archive = source_archive(
        &sb,
        "sample-make",
        "1.0",
        &[(
            "Makefile",
            "all:\n\t@true\ninstall:\n\t@mkdir -p $(DESTDIR)$(PREFIX)/bin\n\t@printf '#!/bin/sh\\necho make-ok\\n' > $(DESTDIR)$(PREFIX)/bin/sample-make\n\t@chmod 755 $(DESTDIR)$(PREFIX)/bin/sample-make\n",
            0o644,
        )],
    );
    let legacy = sb.root.join("etc/portalis/packages");
    fs::create_dir_all(&legacy).expect("legacy recipe dir");
    let planted = legacy.join("sample-make.port");
    fs::write(&planted, b"package.name = hijacked\n").expect("planted recipe");
    let same_dir = sb.root.join("fixtures/sample-make-1.0.port");
    fs::write(&same_dir, b"not a recipe\n").expect("same-dir recipe");
    let before = fs::read(&planted).expect("planted bytes");

    let output = sb.ok_source(&["install", archive.to_str().unwrap()]);
    assert!(output.contains("store sample-make@"), "{output}");
    assert!(!output.contains("hijacked"), "{output}");
    assert!(sb.ok(&["ls"]).contains("sample-make"));

    let mut found = Vec::new();
    port_files(&sb.root, &mut found);
    found.sort();
    let mut expected = vec![planted, same_dir];
    expected.sort();
    assert_eq!(found, expected, "unexpected .port files were generated");
    assert_eq!(fs::read(&expected[0]).expect("planted bytes"), before);
}

#[test]
fn makefile_source_build_supports_upgrade_rollback_remove() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let sb = Sandbox::new();
    let makefile = |message: &str| {
        format!(
            "all:\n\t@true\ninstall:\n\t@mkdir -p $(DESTDIR)$(PREFIX)/bin\n\t@printf '#!/bin/sh\\necho {message}\\n' > $(DESTDIR)$(PREFIX)/bin/sample-life\n\t@chmod 755 $(DESTDIR)$(PREFIX)/bin/sample-life\n"
        )
    };
    let first = source_archive(
        &sb,
        "sample-life",
        "1.0",
        &[("Makefile", &makefile("one"), 0o644)],
    );
    let second = source_archive(
        &sb,
        "sample-life",
        "1.1",
        &[("Makefile", &makefile("two"), 0o644)],
    );
    assert!(sb
        .ok_source(&["install", first.to_str().unwrap()])
        .contains("store sample-life@"));
    assert!(sb
        .ok_source(&["upgrade", second.to_str().unwrap()])
        .contains("store sample-life@"));
    let listed = sb.ok(&["ls"]);
    assert!(
        listed.contains("sample-life") && listed.contains("1.1"),
        "{listed}"
    );
    sb.ok(&["rollback", "sample-life", "1.0"]);
    let which = sb.ok(&["which", "sample-life"]);
    assert!(which.contains("1.0"), "{which}");
    sb.ok(&["remove", "sample-life"]);
    assert!(sb.ok(&["ls"]).contains("no stores"));
}

#[test]
fn autotools_source_build_installs_store() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let sb = Sandbox::new();
    let configure = r#"#!/bin/sh
prefix=/usr
for arg in "$@"; do
  case "$arg" in --prefix=*) prefix=${arg#--prefix=} ;; esac
done
cat > Makefile <<EOF
all:
	@true
install:
	@mkdir -p \$(DESTDIR)$prefix/bin
	@printf '#!/bin/sh\necho auto-ok\n' > \$(DESTDIR)$prefix/bin/sample-auto
	@chmod 755 \$(DESTDIR)$prefix/bin/sample-auto
EOF
"#;
    let archive = source_archive(
        &sb,
        "sample-auto",
        "1.0",
        &[("configure", configure, 0o755)],
    );
    let output = sb.ok_source(&["install", archive.to_str().unwrap()]);
    assert!(output.contains("store sample-auto@"), "{output}");
    assert!(sb.ok(&["ls"]).contains("sample-auto"));
}

#[test]
fn meson_source_build_installs_store() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let sb = Sandbox::new();
    let build = "project('sample-meson', 'c', version: '1.0')\nexecutable('sample-meson', 'main.c', install: true)\n";
    let main = "#include <stdio.h>\nint main(void) { puts(\"meson-ok\"); return 0; }\n";
    let archive = source_archive(
        &sb,
        "sample-meson",
        "1.0",
        &[("meson.build", build, 0o644), ("main.c", main, 0o644)],
    );
    let output = sb.ok_source(&["install", archive.to_str().unwrap()]);
    assert!(output.contains("store sample-meson@"), "{output}");
    assert!(sb.ok(&["ls"]).contains("sample-meson"));
}

#[test]
fn cargo_source_build_installs_store() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let sb = Sandbox::new();
    let manifest = "[package]\nname = \"sample-cargo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n";
    let main = "fn main() { println!(\"cargo-ok\"); }\n";
    let archive = source_archive(
        &sb,
        "sample-cargo",
        "0.1.0",
        &[
            ("Cargo.toml", manifest, 0o644),
            ("src/main.rs", main, 0o644),
        ],
    );
    let output = sb.ok_source(&["install", archive.to_str().unwrap()]);
    assert!(output.contains("store sample-cargo@"), "{output}");
    assert!(sb.ok(&["ls"]).contains("sample-cargo"));
}
