use super::env::check_scrubbed;
use super::*;
use crate::scrub::{scrub_mappings, scrub_stage_allowing};

/// Fails when a field of `Build` is neither hashed nor listed as excluded.
#[test]
fn recipe_hash_covers_every_build_field() {
    let hashed = ["args", "system"];
    let excluded: [&str; 0] = [];
    // the field list comes from the struct declaration, not from the
    // serialized form, which skips fields marked skip_serializing
    let source = include_str!("../recipe/types.rs");
    let block = source
        .split_once("pub struct Build {")
        .expect("Build is declared")
        .1
        .split_once("\n}")
        .expect("Build ends")
        .0;
    let declared: Vec<&str> = block
        .lines()
        .filter_map(|line| line.trim().strip_prefix("pub "))
        .filter_map(|rest| rest.split(':').next())
        .map(|name| name.trim())
        .collect();
    assert!(!declared.is_empty(), "no fields found in Build");
    for field in &declared {
        assert!(
            hashed.contains(field) || excluded.contains(field),
            "build.{field} is neither hashed into the store path nor listed as excluded"
        );
    }
    let value = serde_json::to_value(&sample("").build).expect("build serializes");
    let fields: Vec<&str> = value
        .as_object()
        .expect("build is an object")
        .keys()
        .map(|name| name.as_str())
        .collect();
    for field in hashed {
        assert!(
            declared.contains(&field),
            "recipe_hash hashes build.{field}, which no longer exists"
        );
        if field != "jobs" {
            assert!(fields.contains(&field), "build.{field} does not serialize");
        }
    }
}

#[test]
fn a_declared_privileged_bit_changes_the_store_path() {
    let plain = recipe_hash(&sample(""), &[], true).expect("hash");
    let suid = recipe_hash(&sample("install.setuid = usr/bin/x\n"), &[], true).expect("hash");
    let sgid = recipe_hash(&sample("install.setgid = usr/bin/y:5\n"), &[], true).expect("hash");
    assert_ne!(plain, suid, "install.setuid did not move the store path");
    assert_ne!(plain, sgid, "install.setgid did not move the store path");
}

#[test]
fn a_build_input_changes_the_store_path() {
    let base = recipe_hash(&sample(""), &[], true).expect("hash");
    let changed = recipe_hash(&sample("build.args = --changed\n"), &[], true).expect("hash");
    assert_ne!(base, changed, "a build input left the store path unchanged");
}

fn sample(extra: &str) -> crate::recipe::Recipe {
    let text = format!(
        "package.name = pkg
             package.version = 1.0
             source.file = pkg-1.0.tar.gz
             source.sha256 = {}
             build.system = custom
             install.prefix = /usr
{extra}",
        "a".repeat(64)
    );
    crate::recipe::Recipe::parse(&text).expect("sample recipe parses")
}

#[test]
fn prose_and_core_count_do_not_move_the_store_path() {
    let plain = sample("");
    let described = sample(
        "package.description = a longer sentence
",
    );
    let hash = |recipe: &crate::recipe::Recipe| recipe_hash(recipe, &[], true).expect("hash");
    assert_eq!(
        hash(&plain),
        hash(&described),
        "a description changed the store path"
    );
}

#[test]
fn scrub_stage_rewrites_text_and_reports_binaries() {
    let root = tempfile::tempdir().expect("tempdir");
    let paths = Paths::at(root.path());
    let work = paths.state_dir().join("build-STAGE");
    let stage = work.join("stage");
    std::fs::create_dir_all(stage.join("usr/share")).expect("stage dir");
    let mappings = scrub_mappings(&work, &paths);

    let config = stage.join("usr/share/buildinfo.conf");
    std::fs::write(&config, format!("dir={}/src\n", work.display())).expect("write config");
    let binary = stage.join("usr/share/tool");
    let mut payload = b"\x7fELF".to_vec();
    payload.extend_from_slice(format!("{}/src", work.display()).as_bytes());
    std::fs::write(&binary, &payload).expect("write binary");

    let report = scrub_stage_allowing(&stage, &mappings, &[]).expect("scrub stage");
    let leaked = report.leaked;

    assert_eq!(leaked, 1, "the compiled file should be reported");
    let text = std::fs::read_to_string(&config).expect("read config");
    assert!(text.contains("/build/src"), "{text}");
    assert!(!text.contains("build-STAGE"), "{text}");
    assert_eq!(std::fs::read(&binary).expect("read binary"), payload);
}

#[test]
fn a_store_runpath_is_not_a_builder_path() {
    let root = tempfile::tempdir().expect("tempdir");
    let paths = Paths::at(root.path());
    let work = paths.state_dir().join("build-RPATH");
    let stage = work.join("stage");
    std::fs::create_dir_all(stage.join("usr/bin")).expect("stage dir");
    let store = root.path().join("portalis/store/git-1.0");
    let binary = stage.join("usr/bin/git");
    let mut payload = b"\x7fELF".to_vec();
    payload.extend_from_slice(format!("{}/usr/lib", store.display()).as_bytes());
    std::fs::write(&binary, &payload).expect("binary");
    let mappings = scrub_mappings(&work, &paths);

    let report =
        scrub_stage_allowing(&stage, &mappings, std::slice::from_ref(&store)).expect("scrub stage");
    assert_eq!(report.leaked, 0, "a store runpath was reported as a leak");
}

#[test]
fn scrub_file_replaces_builder_paths() {
    let root = tempfile::tempdir().expect("tempdir");
    let paths = Paths::at(root.path());
    let work = paths.state_dir().join("build-ABC123");
    std::fs::create_dir_all(&work).expect("work dir");
    let log = root.path().join("build.log");
    std::fs::write(
        &log,
        format!(
            "cc {}/src/main.c -o {}/stage/usr/bin/tool\n",
            work.display(),
            work.display()
        ),
    )
    .expect("write log");

    crate::scrub::scrub_file(&log, &scrub_mappings(&work, &paths)).expect("scrub");

    let text = std::fs::read_to_string(&log).expect("read log");
    assert!(!text.contains("build-ABC123"), "{text}");
    assert!(text.contains("/build/src/main.c"), "{text}");
    assert!(text.contains("/build/stage/usr/bin/tool"), "{text}");
}

#[test]
fn source_scrub_respects_the_path_leak_override() {
    let root = tempfile::tempdir().expect("tempdir");
    let paths = Paths::at(root.path());
    let work = paths.state_dir().join("build-ABC123");
    let stage = work.join("stage");
    std::fs::create_dir_all(stage.join("usr/bin")).expect("stage dir");
    let file = stage.join("usr/bin/tool");
    let mut payload = b"\x7fELF".to_vec();
    payload.extend_from_slice(work.to_string_lossy().as_bytes());
    std::fs::write(&file, payload).expect("binary");
    let map = scrub_mappings(&work, &paths);

    let checked = check_scrubbed(&stage, true, &map, &[]);
    assert!(
        checked.is_ok(),
        "a source build kept blocking on a leaked path"
    );
}

#[test]
fn scrub_mappings_replace_the_most_specific_prefix() {
    let root = tempfile::tempdir().expect("tempdir");
    let paths = Paths::at(root.path());
    let work = paths.state_dir().join("build-XYZ");
    let mappings = scrub_mappings(&work, &paths);
    assert_eq!(mappings[0].0, work.to_string_lossy());
    assert_eq!(mappings[0].1, "/build");
    let root_mapping = mappings
        .iter()
        .find(|(from, _)| from == &root.path().to_string_lossy().to_string())
        .expect("root mapping");
    assert_eq!(root_mapping.1, "");
    assert!(mappings.len() >= 2);
}

#[test]
fn prune_logs_keeps_the_newest_logs_within_the_limit() {
    let root = tempfile::tempdir().expect("tempdir");
    let paths = Paths::at(root.path());
    std::fs::create_dir_all(paths.logs()).expect("logs dir");
    let now = std::time::SystemTime::now();
    for index in 0..util::BUILD_LOGS_PER_PACKAGE {
        let path = paths.logs().join(format!("alpha-1.0-{index:04}.log"));
        std::fs::write(&path, b"x").expect("write log");
        let stamp =
            now - std::time::Duration::from_secs((util::BUILD_LOGS_PER_PACKAGE - index + 1) as u64);
        let times = std::fs::FileTimes::new().set_modified(stamp);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open log")
            .set_times(times)
            .expect("set times");
    }
    let current = paths.logs().join("alpha-1.0-current.log");
    std::fs::write(&current, b"x").expect("write log");

    prune_logs(&paths, "alpha", "1.0", util::BUILD_LOGS_PER_PACKAGE);

    let left = std::fs::read_dir(paths.logs()).expect("read logs").count();
    assert_eq!(left, util::BUILD_LOGS_PER_PACKAGE);
    assert!(current.exists(), "the current build log was pruned");
    assert!(!paths.logs().join("alpha-1.0-0000.log").exists());
}

#[test]
fn rejects_special_files_in_the_build_tree() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fifo = dir.path().join("pipe");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo available");
    assert!(status.success());
    let collected = collect_files(dir.path());
    assert!(collected.is_err());
}
