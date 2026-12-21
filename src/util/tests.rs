use crate::util::limits::ceiling_within;
use crate::util::sandbox::{network_left_open, read_only_view};

#[test]
fn hex_matches_formatting_for_every_byte() {
    let all: Vec<u8> = (0..=255).collect();
    let expected: String = all.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(super::hex(&all), expected);
    assert_eq!(super::hex(&[]), "");
    assert_eq!(super::hex(&[0x00]), "00");
    assert_eq!(super::hex(&[0x0f, 0x10, 0x7f, 0x80, 0xff]), "0f107f80ff");
}

#[test]
fn single_thread_guard_checks_the_supplied_count() {
    assert!(super::require_single_threaded_with_count(1).is_ok());
    assert!(super::require_single_threaded_with_count(2).is_err());
}

#[test]
fn the_build_view_never_mounts_the_whole_root() {
    for (host, inside) in read_only_view() {
        assert_ne!(host, "/", "the host root was mounted: {inside}");
        assert!(host.starts_with('/'), "a relative mount crept in: {host}");
    }
}

#[test]
fn the_build_view_offers_the_toolchain() {
    let view = read_only_view();
    for wanted in ["/usr/bin", "/usr/lib", "/usr/include"] {
        assert!(
            view.iter().any(|(host, _)| host == wanted),
            "{wanted} is missing from the build view"
        );
    }
}

#[test]
fn an_offline_step_is_refused_without_confinement() {
    assert!(network_left_open(false, "none"));
}

#[test]
fn an_offline_step_is_allowed_with_socket_confinement() {
    assert!(!network_left_open(false, "bubblewrap"));
    assert!(!network_left_open(false, "landlock"));
}

#[test]
fn a_step_that_may_use_the_network_is_never_refused() {
    assert!(!network_left_open(true, "none"));
    assert!(!network_left_open(true, "landlock"));
}

#[test]
fn only_a_truthy_value_turns_a_switch_on() {
    for value in ["0", "", "false", "no", "off", " 0 "] {
        assert!(
            !super::parse_env_flag(Some(value.to_string())),
            "{value:?} enabled the switch"
        );
    }
    for value in ["1", "true", "YES", " on "] {
        assert!(
            super::parse_env_flag(Some(value.to_string())),
            "{value:?} did not enable it"
        );
    }
    assert!(!super::parse_env_flag(None), "an unset switch was on");
}

use super::*;
use crate::util::config::{split_list, strip_comment};

#[test]
fn a_ceiling_never_exceeds_the_inherited_hard_limit() {
    let infinite = u64::MAX;
    assert_eq!(ceiling_within(4096, 1024, infinite), 1024);
    assert_eq!(ceiling_within(4096, infinite, 2048), 2048);
    assert_eq!(ceiling_within(4096, infinite, infinite), 4096);
    assert_eq!(ceiling_within(4096, 512, 2048), 512);
}

#[test]
fn conf_parses_values_lists_and_blocks() {
    let conf = Conf::parse(
        "# comment\n\
             package.name = xkbcomp\n\
             package.version = \"1.4.7\"\n\
             build.args = --disable-static, \"--with-x,really\"\n\
             example.flag = false\n\
             example.enabled = true\n\
             example.block.0.content = <<DIFF\n\
             --- a/x\n\
             +++ b/x\n\
             DIFF\n",
    )
    .expect("parses");
    assert_eq!(conf.get("package.name").as_deref(), Some("xkbcomp"));
    assert_eq!(conf.get("package.version").as_deref(), Some("1.4.7"));
    assert_eq!(
        conf.list("build.args"),
        vec![
            "--disable-static".to_string(),
            "--with-x,really".to_string()
        ]
    );
    assert!(!conf.flag("example.flag", true).expect("flag"));
    assert!(conf.flag("example.enabled", false).expect("flag"));
    assert_eq!(
        conf.get("example.block.0.content").as_deref(),
        Some("--- a/x\n+++ b/x\n")
    );
}

#[test]
fn conf_repeats_blocks_and_strips_trailing_comments() {
    let text = "\
example.block = <<PATCH
file = a.patch
content = <<DIFF
--- a/x
+++ b/x
DIFF
PATCH
example.block = <<PATCH
file = b.patch
PATCH
name = value # trailing note
quoted = \"keep # inside\"
";
    let conf = Conf::parse_with(text, &["example.block"]).expect("parses");
    let patches = conf.all("example.block");
    assert_eq!(patches.len(), 2);
    let first = Conf::parse(&patches[0]).expect("inner patch");
    assert_eq!(first.get("file").as_deref(), Some("a.patch"));
    assert_eq!(first.get("content").as_deref(), Some("--- a/x\n+++ b/x\n"));
    assert_eq!(conf.get("name").as_deref(), Some("value"));
    assert_eq!(conf.get("quoted").as_deref(), Some("keep # inside"));
}

#[test]
fn conf_rejects_malformed_lines_and_unterminated_blocks() {
    assert!(Conf::parse("no separator here\n").is_err());
    assert!(Conf::parse("bad key = value\n").is_err());
    assert!(Conf::parse("key = <<END\nbody\n").is_err());
    assert!(Conf::parse("key = maybe\n")
        .and_then(|conf| conf.flag("key", false))
        .is_err());
    assert!(Conf::parse("key = 1\nkey = 2\n").is_err());
}

#[test]
fn state_lock_creates_the_lock_file() {
    let dir = tempfile::tempdir().unwrap();
    let paths = crate::paths::Paths::at(dir.path());
    let _lock = lock_state(&paths).unwrap();
    assert!(paths.lock_file().exists());
}

#[test]
fn build_sandbox_allows_declared_writable() {
    if !sandbox_enabled() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let writable = dir.path().join("rw");
    std::fs::create_dir_all(&writable).unwrap();
    let policy = SandboxPolicy {
        network: false,
        writable: vec![writable.to_string_lossy().into_owned()],
        read: Vec::new(),
        deps: Vec::new(),
        workspace: None,
    };
    let mut log = std::fs::File::create(dir.path().join("log")).unwrap();
    let target = writable.join("ok");
    let result = run_logged_as(
        "sh",
        &["-c".to_string(), format!("touch {}", target.display())],
        dir.path(),
        &mut log,
        &[],
        Some((0, 0)),
        Some(&policy),
    );
    assert!(result.is_ok(), "writable path was rejected: {result:?}");
    assert!(target.exists());
}

#[test]
fn build_sandbox_defaults_to_no_network() {
    if !sandbox_enabled() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mut log = std::fs::File::create(dir.path().join("log")).unwrap();
    let probe = "tail -n +3 /proc/net/dev | grep -v 'lo:' | grep -q ':'";
    let blocked = run_logged_as(
        "sh",
        &["-c".to_string(), probe.to_string()],
        dir.path(),
        &mut log,
        &[],
        Some((0, 0)),
        None,
    );
    assert!(blocked.is_err(), "network namespace was not isolated");
    let policy = SandboxPolicy {
        network: true,
        writable: Vec::new(),
        read: Vec::new(),
        deps: Vec::new(),
        workspace: None,
    };
    let allowed = run_logged_as(
        "sh",
        &["-c".to_string(), probe.to_string()],
        dir.path(),
        &mut log,
        &[],
        Some((0, 0)),
        Some(&policy),
    );
    assert!(
        allowed.is_ok(),
        "network=true did not share the host network"
    );
}

#[test]
fn state_lock_serializes_writers() {
    use std::time::{Duration, Instant};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    let held = lock_state(&crate::paths::Paths::at(&path)).unwrap();
    let started = Instant::now();
    let waiter = std::thread::spawn(move || {
        let _lock = lock_state(&crate::paths::Paths::at(&path)).unwrap();
        Instant::now()
    });
    std::thread::sleep(Duration::from_millis(200));
    drop(held);
    let acquired = waiter.join().unwrap();
    assert!(
        acquired.duration_since(started) >= Duration::from_millis(150),
        "second lock was not serialized"
    );
}

#[test]
fn build_sandbox_makes_usr_read_only() {
    if !sandbox_enabled() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mut log = std::fs::File::create(dir.path().join("log")).unwrap();
    let result = run_logged_as(
        "sh",
        &["-c".to_string(), "test ! -w /usr/bin".to_string()],
        dir.path(),
        &mut log,
        &[],
        Some((0, 0)),
        None,
    );
    assert!(
        result.is_ok(),
        "sandbox did not make /usr/bin read-only: {result:?}"
    );
}

#[test]
fn only_private_directory_names_are_recognized() {
    assert_eq!(private_dir_name("portalis-123-0"), Some((123, 0)));
    assert_eq!(private_dir_name("portalis-1-63"), Some((1, 63)));
    assert_eq!(private_dir_name("portalis-proc-1"), None);
    assert_eq!(private_dir_name("portalis-1-2-3"), None);
    assert_eq!(private_dir_name("portalis-1-"), None);
}

#[test]
fn a_hash_inside_quotes_belongs_to_the_value() {
    assert_eq!(strip_comment("a 'b#c' d"), "a 'b#c' d");
    assert_eq!(strip_comment(r#"a "b#c" d"#), r#"a "b#c" d"#);
    assert_eq!(strip_comment("a b # c"), "a b ");
}

#[test]
fn a_quoted_comma_stays_inside_one_item() {
    let items = split_list(r#"/a,"/b,c",'/d,e'"#);
    assert_eq!(items, vec!["/a", "/b,c", "/d,e"]);
}
