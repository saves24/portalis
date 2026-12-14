use super::targets::{
    allow_protected_for_prebuilt, is_protected_link_target, prebuilt_forbidden_path,
};
use super::validate;
use crate::build::BuildOutcome;
use crate::recipe::{BuildManifest, ManifestFile, Recipe};
use std::path::Path;

fn recipe(extra: &str) -> Recipe {
    recipe_named("p", extra)
}

fn recipe_named(name: &str, extra: &str) -> Recipe {
    let text = format!(
        "package.name = {name}\npackage.version = 1\nsource.file = p.tar\nsource.sha256 = {}\nbuild.system = custom\ninstall.prefix = /usr\n{extra}",
        "0".repeat(64)
    );
    Recipe::parse(&text).expect("recipe")
}

fn outcome(file: ManifestFile) -> BuildOutcome {
    BuildOutcome {
        store_path: "/portalis/store/p-1-deadbeef".into(),
        manifest: BuildManifest {
            patches: Vec::new(),
            name: "p".into(),
            version: "1".into(),
            recipe_sha256: "0".repeat(64),
            source_sha256: "0".repeat(64),
            archive_sha256: String::new(),
            cflags: String::new(),
            rustflags: String::new(),
            rpath: Vec::new(),
            network: false,
            writable: Vec::new(),
            read: Vec::new(),
            confinement: "bubblewrap".into(),
            check_command: None,
            check_timeout: None,
            check_required: None,
            files: vec![file],
            dirs: Vec::new(),
        },
        log_path: "/tmp/build.log".into(),
    }
}

fn file(path: &str) -> ManifestFile {
    ManifestFile {
        path: path.into(),
        sha256: "0".repeat(64),
        mode: 0o644,
        link: None,
    }
}

#[test]
fn a_regular_manifest_passes() {
    validate(&recipe(""), &outcome(file("/usr/share/p/file"))).expect("valid");
}

#[test]
fn a_sensitive_regular_path_is_refused() {
    let error = validate(&recipe(""), &outcome(file("/etc/ld.so.preload")))
        .expect_err("sensitive path accepted");
    assert!(format!("{error}").contains("host-sensitive"));
}

#[test]
fn a_manager_owned_path_is_refused() {
    let error = validate(
        &recipe(""),
        &outcome(file("/etc/portalis/trusted-keys/attacker")),
    )
    .expect_err("manager path accepted");
    assert!(format!("{error}").contains("host-sensitive"));
}

#[test]
fn a_reserved_helper_path_is_refused() {
    let error = validate(&recipe(""), &outcome(file("/usr/bin/bwrap")))
        .expect_err("reserved path accepted");
    assert!(format!("{error}").contains("reserved"));
}

#[test]
fn a_relative_link_that_stays_inside_passes() {
    let mut entry = file("/usr/bin/tool");
    entry.link = Some("../lib/p/tool".into());
    validate(&recipe(""), &outcome(entry)).expect("relative link");
}

#[test]
fn an_undeclared_setuid_file_is_refused() {
    let mut entry = file("/usr/bin/p");
    entry.mode = 0o4755;
    let error = validate(&recipe(""), &outcome(entry)).expect_err("setuid accepted");
    assert!(format!("{error}").contains("setuid"));
}

#[test]
fn a_declared_setgid_file_passes() {
    let mut entry = file("/usr/bin/p");
    entry.mode = 0o2755;
    validate(&recipe("install.setgid = usr/bin/p:5\n"), &outcome(entry)).expect("declared setgid");
}

#[test]
fn a_link_to_a_host_sensitive_path_is_refused() {
    let mut entry = file("/usr/share/p/link");
    entry.link = Some("/etc/shadow".into());
    let error = validate(&recipe(""), &outcome(entry)).expect_err("sensitive link accepted");
    assert!(format!("{error}").contains("host-sensitive"));
}

#[test]
fn a_link_to_a_host_configuration_path_is_refused() {
    let mut entry = file("/usr/share/p/link");
    entry.link = Some("/etc/hosts".into());
    let error = validate(&recipe(""), &outcome(entry)).expect_err("host config link accepted");
    assert!(
        format!("{error}").contains("protected host path")
            || format!("{error}").contains("host-sensitive"),
        "{error:#}"
    );
}

#[test]
fn the_package_store_is_not_a_protected_link_target() {
    let store = Path::new("/portalis/store/p-1-deadbeef");
    assert!(!is_protected_link_target(
        "/portalis/store/p-1-deadbeef/usr/lib/p",
        Some(store),
        Path::new("/"),
    ));
    assert!(is_protected_link_target(
        "/root/.ssh/id_rsa",
        None,
        Path::new("/")
    ));
    assert!(!is_protected_link_target(
        "/usr/lib/libc.so.6",
        None,
        Path::new("/")
    ));
}

#[test]
fn a_link_with_a_dot_prefix_is_still_refused() {
    let mut entry = file("/usr/share/p/link");
    entry.link = Some("/./etc/shadow".into());
    let error = validate(&recipe(""), &outcome(entry)).expect_err("sensitive link accepted");
    assert!(format!("{error}").contains("host-sensitive"));
}

#[test]
fn a_link_to_the_live_root_is_refused() {
    let mut entry = file("/usr/share/p/link");
    entry.link = Some("/".into());
    let error = validate(&recipe(""), &outcome(entry)).expect_err("root link accepted");
    assert!(format!("{error}").contains("live root"));
}

#[test]
fn a_normal_absolute_link_passes() {
    let mut entry = file("/usr/bin/p");
    entry.link = Some("/usr/lib/p/p".into());
    validate(&recipe(""), &outcome(entry)).expect("normal link");
}

#[test]
fn a_link_to_a_shared_temporary_directory_is_refused() {
    let mut entry = file("/usr/bin/p");
    entry.link = Some("/tmp/evil".into());
    let error = validate(&recipe(""), &outcome(entry)).expect_err("temporary link accepted");
    assert!(
        format!("{error}").contains("protected host path")
            || format!("{error}").contains("writable")
            || format!("{error}").contains("link target"),
        "{error:#}"
    );
}

#[test]
fn a_relative_link_into_a_shared_directory_is_refused() {
    let mut entry = file("/usr/bin/p");
    entry.link = Some("../../tmp/evil".into());
    let error = validate(&recipe(""), &outcome(entry)).expect_err("temporary link accepted");
    assert!(
        format!("{error}").contains("protected host path")
            || format!("{error}").contains("writable")
            || format!("{error}").contains("link target"),
        "{error:#}"
    );
}

#[test]
fn a_link_to_another_store_is_refused() {
    let mut entry = file("/usr/bin/p");
    entry.link = Some("/portalis/store/other-1.0/usr/lib/p".into());
    let error = validate(&recipe(""), &outcome(entry)).expect_err("other store accepted");
    assert!(format!("{error}").contains("store"), "{error:#}");
}

#[test]
fn a_link_inside_this_store_is_allowed() {
    let mut entry = file("/usr/bin/p");
    entry.link = Some("/portalis/store/p-1-deadbeef/usr/lib/p".into());
    validate(&recipe(""), &outcome(entry)).expect("own store link");
}

#[test]
fn a_climbing_manifest_path_is_refused() {
    let error = validate(&recipe(""), &outcome(file("/usr/../etc/shadow")))
        .expect_err("climbing path accepted");
    assert!(format!("{error}").contains("invalid component"));
}

#[test]
fn an_ssh_client_config_is_not_a_sensitive_path() {
    validate(&recipe(""), &outcome(file("/etc/ssh/ssh_config"))).expect("client config");
}

#[test]
fn an_sshd_config_is_still_refused() {
    let error = validate(&recipe(""), &outcome(file("/etc/ssh/sshd_config")))
        .expect_err("sshd config accepted");
    assert!(format!("{error}").contains("host-sensitive"));
}

#[test]
fn an_init_script_is_protected() {
    let error = validate(&recipe(""), &outcome(file("/etc/init.d/rsync")))
        .expect_err("init script accepted");
    assert!(format!("{error}").contains("host-sensitive"));
}

#[test]
fn a_prebuilt_standard_systemd_unit_is_allowed() {
    let _scope = allow_protected_for_prebuilt();
    for path in [
        "/usr/lib/systemd/system/mihomo.service",
        "/usr/lib/systemd/system/build.timer",
        "/usr/lib/systemd/system/app.socket",
        "/usr/lib/systemd/system/default.target",
        "/lib/systemd/system/legacy.service",
        "/usr/lib/systemd/system/unit@instance.service",
    ] {
        validate(&recipe(""), &outcome(file(path)))
            .unwrap_or_else(|error| panic!("a standard unit was refused {path}: {error:#}"));
    }
}

#[test]
fn a_prebuilt_systemd_unit_directory_is_allowed() {
    let _scope = allow_protected_for_prebuilt();
    for path in [
        "/usr/lib/systemd",
        "/usr/lib/systemd/system",
        "/lib/systemd/system",
    ] {
        assert!(
            !prebuilt_forbidden_path(path, Some("p")),
            "the unit directory {path} was refused"
        );
    }
}

#[test]
fn a_prebuilt_systemd_drop_in_is_still_refused() {
    let _scope = allow_protected_for_prebuilt();
    for path in [
        "/usr/lib/systemd/system/mihomo.service.d/override.conf",
        "/usr/lib/systemd/system/mihomo.service.wants/other.service",
        "/usr/lib/systemd/network/99-default.link",
        "/etc/systemd/system/mihomo.service",
    ] {
        assert!(
            prebuilt_forbidden_path(path, Some("p")),
            "a non-package systemd path was allowed: {path}"
        );
    }
}

#[test]
fn a_prebuilt_systemd_unit_link_target_is_still_protected() {
    let _scope = allow_protected_for_prebuilt();
    let mut entry = file("/usr/share/p/route.service");
    entry.link = Some("/usr/lib/systemd/system/mihomo.service".into());
    let error = validate(&recipe(""), &outcome(entry)).expect_err("unit link accepted");
    assert!(
        format!("{error}").contains("protected host path")
            || format!("{error}").contains("host-sensitive"),
        "{error:#}"
    );
}

#[test]
fn a_prebuilt_systemd_path_cannot_use_a_variant_separator() {
    let _scope = allow_protected_for_prebuilt();
    for path in [
        "/usr/lib//systemd/system/evil.service",
        "/usr/lib/systemd/system/evil.service/",
        "/usr/lib/./systemd/system/evil.service",
    ] {
        assert!(
            prebuilt_forbidden_path(path, Some("p")),
            "a unit path variant was allowed: {path}"
        );
    }
}

#[test]
fn a_prebuilt_systemd_path_cannot_climb_out_of_the_unit_directory() {
    let _scope = allow_protected_for_prebuilt();
    for path in [
        "/usr/lib/systemd/system/../system/evil.service",
        "/usr/lib/systemd/system/unit.service/../../evil.service",
    ] {
        let error = validate(&recipe(""), &outcome(file(path)))
            .expect_err("a climbing unit path was accepted");
        assert!(
            format!("{error}").contains("invalid component"),
            "{path}: {error:#}"
        );
    }
}

#[test]
fn a_prebuilt_systemd_unit_link_is_still_refused() {
    let _scope = allow_protected_for_prebuilt();
    let mut entry = file("/usr/lib/systemd/system/route.service");
    entry.link = Some("/usr/lib/systemd/system/target.service".into());
    let error = validate(&recipe(""), &outcome(entry)).expect_err("unit link accepted");
    assert!(
        format!("{error}").contains("protected host path")
            || format!("{error}").contains("host-sensitive")
            || format!("{error}").contains("reserved"),
        "{error:#}"
    );
}

#[test]
fn a_prebuilt_chrome_package_may_install_its_cron_entry() {
    let _scope = allow_protected_for_prebuilt();
    for (package, path) in [
        ("google-chrome", "/etc/cron.daily/google-chrome"),
        (
            "google-chrome-stable",
            "/etc/cron.daily/google-chrome-stable",
        ),
    ] {
        validate(&recipe_named(package, ""), &outcome(file(path)))
            .unwrap_or_else(|error| panic!("{package} was refused {path}: {error:#}"));
    }
}

#[test]
fn another_prebuilt_package_may_not_use_the_chrome_cron_exception() {
    let _scope = allow_protected_for_prebuilt();
    let error = validate(
        &recipe_named("not-chrome", ""),
        &outcome(file("/etc/cron.daily/google-chrome")),
    )
    .expect_err("a non-Chrome package reached the Chrome cron exception");
    assert!(format!("{error}").contains("reserved"), "{error:#}");
}

#[test]
fn a_non_chrome_link_may_not_target_the_chrome_cron_entry() {
    let _scope = allow_protected_for_prebuilt();
    let mut entry = file("/usr/share/p/chrome-link");
    entry.link = Some("/etc/cron.daily/google-chrome".into());
    let error = validate(&recipe_named("not-chrome", ""), &outcome(entry))
        .expect_err("a non-Chrome package linked to the Chrome cron entry");
    assert!(format!("{error}").contains("reserved"), "{error:#}");
}

#[test]
fn a_manifest_cannot_own_a_host_helper_name() {
    let _scope = allow_protected_for_prebuilt();
    for path in [
        "/usr/bin/apk",
        "/bin/ldconfig",
        "/usr/sbin/dpkg-query",
        "/sbin/systemd-run",
    ] {
        let error =
            validate(&recipe(""), &outcome(file(path))).expect_err("host helper name accepted");
        assert!(
            format!("{error}").contains("reserved host helper"),
            "{path}: {error:#}"
        );
    }
}

#[test]
fn a_prebuilt_package_may_not_write_an_unrelated_cron_file() {
    let _scope = allow_protected_for_prebuilt();
    let error = validate(&recipe(""), &outcome(file("/etc/cron.daily/evil")))
        .expect_err("prebuilt package reached an unrelated cron file");
    assert!(format!("{error}").contains("reserved"), "{error:#}");
}

#[test]
fn a_prebuilt_package_may_not_write_manager_or_loader_paths() {
    let _scope = allow_protected_for_prebuilt();
    for path in [
        "/etc/portalis/trusted-keys/attacker",
        "/etc/ld.so.preload",
        "/etc/systemd/system/evil.service",
        "/etc/passwd",
    ] {
        let error = validate(&recipe(""), &outcome(file(path)))
            .expect_err("prebuilt package reached a reserved path");
        assert!(format!("{error}").contains("reserved"), "{path}: {error:#}");
    }
}

#[test]
fn a_link_into_etc_is_not_a_protected_target() {
    assert!(!is_protected_link_target(
        "/etc/localtime",
        None,
        Path::new("/")
    ));
    assert!(!is_protected_link_target(
        "/etc/ssl/private",
        None,
        Path::new("/")
    ));
}

#[test]
fn a_top_level_system_directory_is_refused() {
    let error =
        validate(&recipe(""), &outcome(file("/etc"))).expect_err("top-level directory accepted");
    assert!(format!("{error}").contains("system directory"));
}

#[test]
fn an_apt_drop_in_is_refused() {
    let error = validate(
        &recipe(""),
        &outcome(file("/etc/apt/apt.conf.d/99evil.conf")),
    )
    .expect_err("apt drop-in accepted");
    assert!(format!("{error}").contains("host-sensitive"));
}

#[test]
fn a_root_crontab_is_refused() {
    let error = validate(&recipe(""), &outcome(file("/var/spool/cron/crontabs/root")))
        .expect_err("root crontab accepted");
    assert!(format!("{error}").contains("host-sensitive"));
}

#[test]
fn a_boot_file_is_refused() {
    let error = validate(&recipe(""), &outcome(file("/boot/vmlinuz")))
        .expect_err("a boot file was accepted");
    assert!(format!("{error}").contains("host-sensitive"));
}

#[test]
fn an_sshd_drop_in_is_refused() {
    let error = validate(
        &recipe(""),
        &outcome(file("/etc/ssh/sshd_config.d/99evil.conf")),
    )
    .expect_err("sshd drop-in accepted");
    assert!(format!("{error}").contains("host-sensitive"));
}
