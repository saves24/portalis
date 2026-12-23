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

fn prebuilt_archive(
    sb: &Sandbox,
    name: &str,
    version: &str,
    files: &[(&str, &str, u32)],
) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let tree = sb
        .root
        .join("prebuilt-trees")
        .join(format!("{name}-{version}"));
    for (path, body, mode) in files {
        let target = tree.join(path);
        fs::create_dir_all(target.parent().expect("prebuilt parent")).expect("prebuilt dir");
        fs::write(&target, body).expect("prebuilt file");
        fs::set_permissions(&target, fs::Permissions::from_mode(*mode)).expect("prebuilt mode");
    }
    let archive = sb
        .root
        .join("fixtures")
        .join(format!("{name}-{version}.tar.gz"));
    fs::create_dir_all(archive.parent().expect("fixtures dir")).expect("fixtures");
    let status = Command::new("tar")
        .arg("-czf")
        .arg(&archive)
        .arg("-C")
        .arg(&tree)
        .arg(".")
        .status()
        .expect("running tar");
    assert!(status.success(), "tar failed");
    archive
}

#[test]
fn flat_prebuilt_tar_installs_commands_and_service_unit() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let sb = Sandbox::new();
    let archive = prebuilt_archive(
        &sb,
        "sample-flat",
        "1.0",
        &[
            ("sample-flat", "#!/bin/sh\necho main\n", 0o755),
            ("sample-flat-helper", "#!/bin/sh\necho helper\n", 0o755),
            (
                "deploy/sample-flat.service",
                "[Unit]\nDescription=Sample\n[Service]\nExecStart=/usr/local/bin/sample-flat serve\n",
                0o644,
            ),
            ("etc/sample-flat/config.conf", "enabled=false\n", 0o644),
        ],
    );
    let output = sb.ok(&["install", archive.to_str().unwrap()]);
    assert!(output.contains("store sample-flat@"), "{output}");
    let which = sb.ok(&["which", "sample-flat"]);
    assert!(which.contains("1.0"), "{which}");
    let root = &sb.root;
    let store_roots: Vec<PathBuf> = fs::read_dir(root.join("portalis/stores/sample-flat"))
        .expect("store group")
        .flatten()
        .map(|entry| entry.path())
        .collect();
    assert_eq!(store_roots.len(), 1, "{store_roots:?}");
    let store = &store_roots[0];
    assert!(store.join("usr/bin/sample-flat").is_file());
    assert!(store.join("usr/bin/sample-flat-helper").is_file());
    assert!(store
        .join("usr/lib/systemd/system/sample-flat.service")
        .is_file());
    let unit =
        fs::read_to_string(store.join("usr/lib/systemd/system/sample-flat.service")).unwrap();
    assert!(
        unit.contains("ExecStart=/usr/bin/sample-flat serve"),
        "{unit}"
    );
    assert!(store.join("etc/sample-flat/config.conf").is_file());
}

#[test]
fn flat_tar_uses_service_reference_for_primary_entry() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let sb = Sandbox::new();
    let archive = prebuilt_archive(
        &sb,
        "sample-bundle",
        "1.0",
        &[
            ("alpha", "#!/bin/sh\necho alpha\n", 0o755),
            ("beta", "#!/bin/sh\necho beta\n", 0o755),
            (
                "deploy/beta.service",
                "[Unit]\nDescription=Beta\n[Service]\nExecStart=/usr/local/bin/beta serve\n",
                0o644,
            ),
        ],
    );
    let output = sb.ok(&["install", archive.to_str().unwrap()]);
    assert!(output.contains("store sample-bundle@"), "{output}");
    let stores = fs::read_dir(sb.root.join("portalis/stores/sample-bundle"))
        .expect("store group")
        .flatten()
        .map(|entry| entry.path())
        .collect::<Vec<_>>();
    assert_eq!(stores.len(), 1, "{stores:?}");
    let manifest = fs::read_to_string(stores[0].join("manifest.json")).expect("manifest");
    assert!(
        manifest.contains("\"entry\": \"/usr/bin/beta\""),
        "{manifest}"
    );
}

#[test]
fn flat_tar_rejects_escaping_symlink() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let sb = Sandbox::new();
    let tree = sb.root.join("prebuilt-trees/escape");
    fs::create_dir_all(&tree).expect("escape tree");
    fs::write(tree.join("tool"), "#!/bin/sh\nexit 0\n").expect("tool");
    fs::set_permissions(tree.join("tool"), fs::Permissions::from_mode(0o755)).expect("mode");
    std::os::unix::fs::symlink("../../../../etc/passwd", tree.join("escape")).expect("symlink");
    let archive = sb.root.join("fixtures/escape-1.0.tar.gz");
    fs::create_dir_all(archive.parent().unwrap()).expect("fixtures");
    let status = Command::new("tar")
        .arg("-czf")
        .arg(&archive)
        .arg("-C")
        .arg(&tree)
        .arg(".")
        .status()
        .expect("tar");
    assert!(status.success());
    let error = sb.fail(&["install", archive.to_str().unwrap()]);
    assert!(
        error.contains("symlink") || error.contains("escape") || error.contains("link"),
        "{error}"
    );
    assert!(sb.ok(&["ls"]).contains("no stores"));
}

#[test]
fn flat_tar_does_not_overwrite_existing_host_command() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let sb = Sandbox::new();
    let host = sb.root.join("usr/bin/conflict");
    fs::create_dir_all(host.parent().unwrap()).expect("host bin");
    fs::write(&host, b"#!/bin/sh\necho host\n").expect("host command");
    fs::set_permissions(&host, fs::Permissions::from_mode(0o755)).expect("host mode");
    let before = fs::read(&host).expect("host bytes");
    let archive = prebuilt_archive(
        &sb,
        "conflict",
        "1.0",
        &[("conflict", "#!/bin/sh\necho package\n", 0o755)],
    );
    let output = sb.ok(&["install", archive.to_str().unwrap()]);
    assert!(output.contains("store conflict@"), "{output}");
    assert_eq!(fs::read(&host).expect("host bytes"), before);
}

#[test]
fn flat_tar_skips_unit_with_unresolvable_exec_start() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let sb = Sandbox::new();
    let archive = prebuilt_archive(
        &sb,
        "broken-unit",
        "1.0",
        &[
            ("tool", "#!/bin/sh\nexit 0\n", 0o755),
            (
                "deploy/broken-unit.service",
                "[Unit]\nDescription=Broken\n[Service]\nExecStart=/usr/bin/missing\n",
                0o644,
            ),
        ],
    );
    let output = sb.ok(&["install", archive.to_str().unwrap()]);
    assert!(output.contains("store broken-unit@"), "{output}");
    let host_unit = sb
        .root
        .join("usr/local/lib/systemd/system/broken-unit.service");
    assert!(!host_unit.exists(), "broken unit was copied to the host");
}

#[test]
fn bare_elf_installs_as_a_command() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let sb = Sandbox::new();
    let binary = sb.root.join("bare-tool-1.0");
    fs::copy("/bin/true", &binary).expect("copy bare ELF");
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).expect("bare ELF mode");
    let output = sb.ok(&["install", binary.to_str().unwrap()]);
    assert!(output.contains("store bare-tool@"), "{output}");
    let stores = fs::read_dir(sb.root.join("portalis/stores/bare-tool"))
        .expect("bare-tool store group")
        .flatten()
        .map(|entry| entry.path())
        .collect::<Vec<_>>();
    assert_eq!(stores.len(), 1, "{stores:?}");
    assert!(stores[0].join("usr/bin/bare-tool").is_file());
    let which = sb.ok(&["which", "bare-tool"]);
    assert!(which.contains("1.0"), "{which}");
}

#[test]
fn real_monis_release_archive_installs() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/monis-1.2.0-linux-amd64.tar.gz");
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let sb = Sandbox::new();
    let archive = if fixture.is_file() {
        fixture
    } else {
        let Some(bin_dir) = std::env::var_os("PORTALIS_MONIS_BIN_DIR") else {
            return;
        };
        let tree = sb.root.join("prebuilt-trees/monis-1.2.0");
        fs::create_dir_all(tree.join("deploy")).expect("monis tree");
        for name in ["monis", "monis-relay"] {
            let source = PathBuf::from(&bin_dir).join(name);
            let destination = tree.join(name);
            fs::copy(&source, &destination).expect("copy monis binary");
            fs::set_permissions(&destination, fs::Permissions::from_mode(0o755))
                .expect("monis mode");
        }
        fs::write(
            tree.join("deploy/monis.service"),
            "[Unit]\nDescription=monis node (relay and collector)\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart=/usr/local/bin/monis serve --port 8686\nRestart=always\nRestartSec=5\nNoNewPrivileges=true\n\n[Install]\nWantedBy=multi-user.target\n",
        )
        .expect("monis unit");
        let archive = sb.root.join("fixtures/monis-1.2.0-linux-amd64.tar.gz");
        fs::create_dir_all(archive.parent().unwrap()).expect("fixtures");
        let status = Command::new("tar")
            .arg("-czf")
            .arg(&archive)
            .arg("-C")
            .arg(&tree)
            .arg(".")
            .status()
            .expect("running tar");
        assert!(status.success());
        archive
    };
    let output = sb.ok(&["install", archive.to_str().unwrap()]);
    assert!(output.contains("store monis@"), "{output}");
    let stores = fs::read_dir(sb.root.join("portalis/stores/monis"))
        .expect("monis store group")
        .flatten()
        .map(|entry| entry.path())
        .collect::<Vec<_>>();
    assert_eq!(stores.len(), 1, "{stores:?}");
    let store = &stores[0];
    assert!(store.join("usr/bin/monis").is_file());
    assert!(store.join("usr/bin/monis-relay").is_file());
    assert!(store.join("usr/lib/systemd/system/monis.service").is_file());
    let unit = fs::read_to_string(store.join("usr/lib/systemd/system/monis.service")).unwrap();
    assert!(
        unit.contains("ExecStart=/usr/bin/monis serve --port 8686"),
        "{unit}"
    );
    let which = sb.ok(&["which", "monis"]);
    assert!(which.contains("1.2.0"), "{which}");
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
