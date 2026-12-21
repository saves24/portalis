use super::targets::is_forbidden_package_path;
use super::validate;
use crate::build::BuildOutcome;
use crate::recipe::{BuildManifest, ManifestFile, Recipe};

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
            name: "p".into(),
            version: "1".into(),
            recipe_sha256: "0".repeat(64),
            source_sha256: "0".repeat(64),
            archive_sha256: String::new(),
            rpath: Vec::new(),
            confinement: "bubblewrap".into(),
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
fn a_manager_owned_path_is_refused() {
    for path in [
        "/etc/portalis/config",
        "/var/lib/portalis/state",
        "/usr/lib/portalis/runtime",
        "/usr/bin/portalis",
        "/usr/bin/moirse",
    ] {
        let error = validate(&recipe(""), &outcome(file(path))).expect_err("manager path accepted");
        assert!(format!("{error}").contains("reserved"), "{path}: {error:#}");
    }
}

#[test]
fn a_sensitive_host_path_is_still_refused() {
    let error =
        validate(&recipe(""), &outcome(file("/etc/shadow"))).expect_err("sensitive path accepted");
    assert!(format!("{error}").contains("reserved"));
}

#[test]
fn ordinary_package_paths_are_allowed() {
    for path in [
        "/etc/cron.daily/helper",
        "/etc/apt/apt.conf.d/99app.conf",
        "/etc/systemd/system/app.service",
        "/usr/lib/systemd/system/app.service",
        "/etc/profile.d/app.sh",
        "/usr/bin/bash",
        "/usr/bin/ldconfig",
        "/usr/bin/gcc",
        "/var/spool/cron/crontabs/root",
    ] {
        validate(&recipe(""), &outcome(file(path)))
            .unwrap_or_else(|error| panic!("{path} was refused: {error:#}"));
    }
}

#[test]
fn a_prebuilt_standard_unit_and_helper_are_allowed() {
    for path in [
        "/usr/lib/systemd/system/mihomo.service",
        "/usr/lib/systemd/system/mihomo.service.d/override.conf",
        "/etc/systemd/system/app.service",
        "/usr/bin/apk",
        "/sbin/systemd-run",
    ] {
        assert!(!is_forbidden_package_path(path), "{path} was forbidden");
    }
}

#[test]
fn a_relative_link_that_stays_inside_passes() {
    let mut entry = file("/usr/bin/tool");
    entry.link = Some("../lib/p/tool".into());
    validate(&recipe(""), &outcome(entry)).expect("relative link");
}

#[test]
fn setuid_and_setgid_files_are_recorded_without_hidden_switches() {
    let mut setuid = file("/usr/bin/p");
    setuid.mode = 0o4755;
    validate(&recipe(""), &outcome(setuid)).expect("setuid file");
    let mut setgid = file("/usr/bin/g");
    setgid.mode = 0o2755;
    validate(&recipe(""), &outcome(setgid)).expect("setgid file");
}

#[test]
fn a_link_to_a_sensitive_host_path_is_refused() {
    let mut entry = file("/usr/share/p/link");
    entry.link = Some("/etc/shadow".into());
    let error = validate(&recipe(""), &outcome(entry)).expect_err("sensitive link accepted");
    assert!(format!("{error}").contains("host-sensitive"));
}

#[test]
fn a_link_to_a_manager_path_is_refused() {
    let mut entry = file("/usr/share/p/link");
    entry.link = Some("/etc/portalis/config".into());
    let error = validate(&recipe(""), &outcome(entry)).expect_err("manager link accepted");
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
fn a_top_level_system_directory_is_refused() {
    let error =
        validate(&recipe(""), &outcome(file("/etc"))).expect_err("top-level directory accepted");
    assert!(format!("{error}").contains("system directory"));
}

#[test]
fn a_prebuilt_package_can_use_chrome_cron_and_cron_paths() {
    for package in ["google-chrome", "not-chrome"] {
        validate(
            &recipe_named(package, ""),
            &outcome(file("/etc/cron.daily/google-chrome")),
        )
        .unwrap_or_else(|error| panic!("{package} was refused: {error:#}"));
    }
}
