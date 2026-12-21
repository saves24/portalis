use super::*;
use crate::store::layout::{HostIntegrationEntry, Manifest};
use crate::store::plan::{PackageMetadata, PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan};
use std::path::Path;
use std::path::PathBuf;

fn manifest(id: &str, name: &str, target: &str, sha: &str, unit: &str) -> Manifest {
    Manifest {
        id: id.into(),
        archive_sha256: "x".into(),
        entry: Some(target.into()),
        commands: vec![name.to_string()],
        host_entry: None,
        plan: StorePlan {
            metadata: PackageMetadata {
                name: name.into(),
                version: "1".into(),
                depends: vec![],
            },
            packages: vec![],
            entries: vec![
                PlanEntry {
                    source: PathBuf::new(),
                    target: target.into(),
                    host_path: None,
                    package: Some(name.to_string()),
                    original_mode: None,
                    original_capability: None,
                    identity: None,
                    mode: 0o755,
                    kind: PlanEntryKind::File { sha256: sha.into() },
                    origin: PlanEntryOrigin::Package,
                },
                PlanEntry {
                    source: PathBuf::new(),
                    target: format!("/usr/lib/systemd/system/{unit}"),
                    host_path: None,
                    package: Some(name.to_string()),
                    original_mode: None,
                    original_capability: None,
                    identity: None,
                    mode: 0o644,
                    kind: PlanEntryKind::File {
                        sha256: "unit".into(),
                    },
                    origin: PlanEntryOrigin::Package,
                },
            ],
            missing: vec![],
            package_lifecycle: vec![],
            owners: BTreeMap::new(),
            hardlinks: BTreeMap::new(),
        },
        active: true,
        host_integration: vec![HostIntegrationEntry {
            path: format!("/usr/local/lib/systemd/system/{unit}"),
            mode: 0o644,
            kind: PlanEntryKind::File { sha256: "u".into() },
        }],
        runtime_capability: None,
        dependency_layers: Vec::new(),
    }
}

fn store(
    root: &Path,
    id: &str,
    software: &str,
    target: &str,
    sha: &str,
    declaration: &str,
) -> ActiveStore {
    let path = root.join("portalis/stores").join(software).join(id);
    fs::create_dir_all(path.join("usr/lib/portalis")).unwrap();
    fs::create_dir_all(path.join("usr/lib/systemd/system")).unwrap();
    fs::write(path.join("usr/lib/portalis/group.toml"), declaration).unwrap();
    let unit_name = format!("{software}.service");
    fs::write(
        path.join(format!("usr/lib/systemd/system/{unit_name}")),
        format!("[Unit]\nDescription=d\n[Service]\nExecStart={target}\n"),
    )
    .unwrap();
    ActiveStore {
        entry: StoreEntry {
            id: id.into(),
            manifest: manifest(id, software, target, sha, &format!("{software}.service")),
            path,
            archived: false,
        },
        software: software.into(),
        declaration: declaration::parse(declaration).ok(),
    }
}

const MAIN: &str =
    "schema = 1\nname = \"demo\"\nrole = \"main\"\nrequired = \"demo\"\noptional = \"helper\"\n";
const SUPPORT: &str = "schema = 1\nname = \"demo\"\nrole = \"support\"\n";

#[test]
fn keeps_at_most_five_generations_and_prunes_older_ones() {
    let temp = tempfile::tempdir().unwrap();
    let paths = Paths::at(temp.path());
    let main = store(temp.path(), "main1", "demo", "/usr/bin/demo", "a0", MAIN);
    let helper = store(
        temp.path(),
        "helper1",
        "helper",
        "/usr/bin/helper",
        "b0",
        SUPPORT,
    );
    let mut first_sha = String::new();
    for round in 0..7u8 {
        let mut main = main.clone();
        let mut helper = helper.clone();
        main.entry.manifest = manifest(
            "main1",
            "demo",
            "/usr/bin/demo",
            &format!("a{round}"),
            "demo.service",
        );
        helper.entry.manifest = manifest(
            "helper1",
            "helper",
            "/usr/bin/helper",
            &format!("b{round}"),
            "helper.service",
        );
        paths.ensure_layout().unwrap();
        let outcome = sync_group(&paths, &[main, helper], "demo").unwrap();
        if round == 0 {
            assert_eq!(outcome.generation, 1);
            first_sha = model::current_snapshot(&paths, "demo")
                .unwrap()
                .content_sha256;
        }
    }
    let snapshot = model::current_snapshot(&paths, "demo").unwrap();
    assert_eq!(snapshot.generation, 7);
    assert_ne!(snapshot.content_sha256, first_sha);
    let generations: Vec<u64> = fs::read_dir(model::snapshots_dir(&paths, "demo"))
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse().ok()))
        .collect();
    assert_eq!(generations.len(), 5);
    assert!(generations.contains(&7) && generations.contains(&3));
    for generation in &generations {
        let snapshot = model::read_snapshot(&paths, "demo", *generation).unwrap();
        assert_eq!(snapshot.members.len(), 2);
    }
}

#[test]
fn missing_optional_member_creates_generation_and_skips_unchanged() {
    let temp = tempfile::tempdir().unwrap();
    let paths = Paths::at(temp.path());
    let main = store(temp.path(), "main1", "demo", "/usr/bin/demo", "aa", MAIN);
    let helper = store(
        temp.path(),
        "helper1",
        "helper",
        "/usr/bin/helper",
        "bb",
        SUPPORT,
    );
    sync_group(&paths, &[main.clone(), helper], "demo").unwrap();
    let before = model::current_snapshot(&paths, "demo").unwrap();
    let outcome = sync_group(&paths, std::slice::from_ref(&main), "demo").unwrap();
    assert!(outcome.changed);
    let after = model::current_snapshot(&paths, "demo").unwrap();
    assert_eq!(after.generation, before.generation + 1);
    assert!(after
        .members
        .iter()
        .any(|m| m.software == "helper" && m.missing && !m.required));
    assert!(after.required_missing().is_empty());
    let outcome = sync_group(&paths, &[main], "demo").unwrap();
    assert!(!outcome.changed);
    assert_eq!(
        model::current_snapshot(&paths, "demo").unwrap().generation,
        after.generation
    );
}

#[test]
fn missing_required_member_blocks_group_start() {
    let temp = tempfile::tempdir().unwrap();
    let paths = Paths::at(temp.path());
    let main = store(temp.path(), "main1", "demo", "/usr/bin/demo", "aa", MAIN);
    let helper = store(
        temp.path(),
        "helper1",
        "helper",
        "/usr/bin/helper",
        "bb",
        SUPPORT,
    );
    sync_group(&paths, &[main.clone(), helper], "demo").unwrap();
    let outcome = sync_group(&paths, &[], "demo").unwrap();
    assert!(outcome.changed);
    let after = model::current_snapshot(&paths, "demo").unwrap();
    assert_eq!(after.required_missing(), vec!["demo"]);
    assert!(after
        .members
        .iter()
        .any(|m| m.software == "helper" && m.missing && !m.required));
}

#[test]
fn conflicting_member_paths_are_rejected_without_publishing() {
    let temp = tempfile::tempdir().unwrap();
    let paths = Paths::at(temp.path());
    let main = store(temp.path(), "main1", "demo", "/usr/bin/demo", "aa", MAIN);
    let mut helper = store(
        temp.path(),
        "helper1",
        "helper",
        "/usr/bin/helper",
        "bb",
        SUPPORT,
    );
    helper.entry.manifest.plan.entries.push(PlanEntry {
        source: PathBuf::new(),
        target: "/usr/bin/demo".into(),
        host_path: None,
        package: None,
        original_mode: None,
        original_capability: None,
        identity: None,
        mode: 0o755,
        kind: PlanEntryKind::File {
            sha256: "different".into(),
        },
        origin: PlanEntryOrigin::Package,
    });
    assert!(sync_group(&paths, &[main, helper], "demo").is_err());
    assert!(model::current_snapshot(&paths, "demo").is_none());
}

#[test]
fn member_units_are_released_when_missing_and_restored_on_reinstall() {
    let temp = tempfile::tempdir().unwrap();
    let paths = Paths::at(temp.path());
    let main = store(temp.path(), "main1", "demo", "/usr/bin/demo", "aa", MAIN);
    let helper = store(
        temp.path(),
        "helper1",
        "helper",
        "/usr/bin/helper",
        "bb",
        SUPPORT,
    );
    sync_group(&paths, &[main.clone(), helper.clone()], "demo").unwrap();
    let demo_unit = paths.under_path(Path::new("/usr/local/lib/systemd/system/demo.service"));
    let helper_unit = paths.under_path(Path::new("/usr/local/lib/systemd/system/helper.service"));
    let broker_unit = paths.under_path(Path::new(
        "/usr/local/lib/systemd/system/portalis-group-demo.service",
    ));
    assert!(demo_unit.is_file() && helper_unit.is_file() && broker_unit.is_file());
    let body = fs::read_to_string(&helper_unit).unwrap();
    assert!(body.contains("# portalis-group-unit=demo:helper.service"));
    assert!(body.contains("group-launchers/demo/helper.service"));
    assert!(body.contains("Wants=portalis-group-demo.service"));

    // helper (optional) disappears: its host unit is released, main unit stays
    sync_group(&paths, std::slice::from_ref(&main), "demo").unwrap();
    assert!(!helper_unit.exists());
    assert!(demo_unit.is_file());

    // reinstall helper: unit is restored
    sync_group(&paths, &[main, helper], "demo").unwrap();
    assert!(helper_unit.is_file());
}

#[test]
fn one_store_can_be_shared_by_two_groups() {
    let temp = tempfile::tempdir().unwrap();
    let paths = Paths::at(temp.path());
    let demo_decl = "schema = 1\nname = \"demo\"\nrole = \"main\"\nrequired = \"demo\"\n";
    let other_decl = "schema = 1\nname = \"other\"\nrole = \"main\"\nrequired = \"extra demo\"\n";
    let mut demo = store(
        temp.path(),
        "main1",
        "demo",
        "/usr/bin/demo",
        "aa",
        demo_decl,
    );
    let mut extra = store(
        temp.path(),
        "extra1",
        "extra",
        "/usr/bin/extra",
        "cc",
        other_decl,
    );
    for entry in [&mut demo, &mut extra] {
        entry.entry.manifest.host_integration.clear();
        entry
            .entry
            .manifest
            .plan
            .entries
            .retain(|plan| !plan.target.contains("/systemd/system/"));
    }
    // 'extra' is main of group other and 'demo' is a required support of 'other'
    sync_group(&paths, &[demo.clone(), extra.clone()], "demo").unwrap();
    sync_group(&paths, &[extra.clone(), demo.clone()], "other").unwrap();
    let demo_snapshot = model::current_snapshot(&paths, "demo").unwrap();
    let other_snapshot = model::current_snapshot(&paths, "other").unwrap();
    assert!(demo_snapshot
        .members
        .iter()
        .any(|m| m.software == "demo" && m.role == Role::Main));
    assert!(other_snapshot
        .members
        .iter()
        .any(|m| m.software == "demo" && m.role == Role::Support && m.required));
    // removing demo marks it missing in both groups
    sync_group(&paths, std::slice::from_ref(&extra), "other").unwrap();
    sync_group(&paths, &[extra], "demo").unwrap();
    let other_snapshot = model::current_snapshot(&paths, "other").unwrap();
    assert!(other_snapshot
        .members
        .iter()
        .any(|m| m.software == "demo" && m.missing && m.required));
    let demo_snapshot = model::current_snapshot(&paths, "demo").unwrap();
    assert!(demo_snapshot
        .members
        .iter()
        .any(|m| m.software == "demo" && m.missing));
}

#[test]
fn inspect_derives_status_from_snapshot_and_manifests() {
    let temp = tempfile::tempdir().unwrap();
    let paths = Paths::at(temp.path());
    let main = store(temp.path(), "main1", "demo", "/usr/bin/demo", "aa", MAIN);
    let helper = store(
        temp.path(),
        "helper1",
        "helper",
        "/usr/bin/helper",
        "bb",
        SUPPORT,
    );
    sync_group(&paths, &[main.clone(), helper.clone()], "demo").unwrap();
    let snapshot = model::current_snapshot(&paths, "demo").unwrap();
    let health = super::super::inspect::inspect_snapshot(
        &paths,
        "demo",
        Some("demo".into()),
        &snapshot,
        &[main.entry.clone(), helper.entry.clone()],
        "",
    );
    assert!(health.startup_allowed, "{health:?}");
    assert_eq!(health.status, "active");
    // optional member store disappears from the installed set
    let health = super::super::inspect::inspect_snapshot(
        &paths,
        "demo",
        Some("demo".into()),
        &snapshot,
        std::slice::from_ref(&main.entry),
        "",
    );
    assert!(health.startup_allowed, "{health:?}");
    assert_eq!(health.missing_optional, vec!["helper"]);
    // required member (main) disappears
    let health = super::super::inspect::inspect_snapshot(
        &paths,
        "demo",
        Some("demo".into()),
        &snapshot,
        &[],
        "",
    );
    assert!(!health.startup_allowed, "{health:?}");
    assert!(health.missing_required.contains(&"demo".to_string()));
}

#[test]
fn unit_blocked_by_store_analysis_is_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let paths = Paths::at(temp.path());
    let main = store(temp.path(), "main1", "demo", "/usr/bin/demo", "aa", MAIN);
    std::fs::write(
        main.entry.path.join("usr/lib/systemd/system/demo.service"),
        "[Unit]\nDescription=d\n[Service]\nUser=nobody\nExecStart=/usr/bin/demo\n",
    )
    .unwrap();
    let error = sync_group(&paths, std::slice::from_ref(&main), "demo").unwrap_err();
    assert!(format!("{error:#}").contains("compatibility"), "{error:#}");
    assert!(model::current_snapshot(&paths, "demo").is_none());
}
